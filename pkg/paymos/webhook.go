package paymos

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// WebhookFailureReason identifies the fail-closed verification failure category.
type WebhookFailureReason string

const (
	ReasonInvalidMaxPayload  WebhookFailureReason = "invalid_max_payload"
	ReasonPayloadTooLarge    WebhookFailureReason = "payload_too_large"
	ReasonInvalidTolerance   WebhookFailureReason = "invalid_tolerance"
	ReasonInvalidClock       WebhookFailureReason = "invalid_clock"
	ReasonMissingSignature   WebhookFailureReason = "missing_signature"
	ReasonDuplicateSignature WebhookFailureReason = "duplicate_signature_header"
	ReasonForbiddenAlias     WebhookFailureReason = "forbidden_header_alias"
	ReasonInvalidHeader      WebhookFailureReason = "invalid_header"
	ReasonMalformedHeader    WebhookFailureReason = "malformed_header"
	ReasonTimestampExpired   WebhookFailureReason = "timestamp_expired"
	ReasonTimestampInFuture  WebhookFailureReason = "timestamp_in_future"
	ReasonSignatureMismatch  WebhookFailureReason = "signature_mismatch"
	ReasonInvalidPayload     WebhookFailureReason = "invalid_payload"

	// MaxWebhookIdentifierLength is the maximum permitted byte length for event_id and event_type.
	MaxWebhookIdentifierLength = 256
)

var (
	// ErrPayloadTooLarge indicates a request or response payload exceeded the strict body cap.
	ErrPayloadTooLarge = errors.New("payload exceeds maximum allowed size (1 MiB)")

	// ErrInvalidContentEncoding indicates a disallowed Content-Encoding header was rejected.
	ErrInvalidContentEncoding = errors.New("Content-Encoding must be absent or single identity token")

	// Non-prefixed constant-work dummy HMAC key used when secret material is
	// absent or invalid to keep HMAC work uniform with zero secret-presence oracle.
	dummyWebhookHMACKey = []byte("paymos-argo-constant-work-pad-00")

	disallowedWebhookSecretPrefixes = []string{
		"pk_live_", "pk_test_", "pk_",
		"rk_live_", "rk_test_", "rk_",
		"sk_live_", "sk_test_", "sk_",
		"rs_live_", "rs_test_", "rs_",
		"wgt_live_", "wgt_test_", "wgt_",
	}
	bareWebhookSecretPrefixes = map[string]struct{}{
		"whsec_":      {},
		"whsec_live_": {},
		"whsec_test_": {},
	}
)

// ZeroBytes overwrites a byte slice in place to minimize secret lifetime in memory.
func ZeroBytes(b []byte) {
	clear(b)
}

// Int64Ptr returns a pointer to v for optional VerifyOptions fields.
func Int64Ptr(v int64) *int64 {
	return &v
}

// ParsedWebhookHeader holds a strictly validated X-Webhook-Signature header.
type ParsedWebhookHeader struct {
	Timestamp    int64
	TimestampStr string
	Signatures   []string
	Digests      [][]byte
}

// VerifyOptions configures fail-closed Paymos webhook signature verification.
type VerifyOptions struct {
	// SecondarySecret enables zero-downtime key rotation alongside the primary secret.
	// Verification ALWAYS fails closed when the primary secret is empty or invalid,
	// even if SecondarySecret is configured.
	SecondarySecret string

	// MaxAgeSeconds overrides the maximum past age in seconds (default 300; valid [0, 86400]).
	MaxAgeSeconds *int64

	// MaxFutureSkewSeconds overrides the maximum future clock skew in seconds (default 300; valid [0, 86400]).
	MaxFutureSkewSeconds *int64

	// MaxPayloadBytes overrides the maximum body size in bytes (default 1 MiB; valid [1, 1 MiB]).
	MaxPayloadBytes *int64

	// NowUnix pins the reference Unix epoch second. When nil, time.Now().Unix() is used.
	// When non-nil and <= 0 (or > MaxUnixTimestamp), verification fails closed.
	NowUnix *int64
}

// WebhookVerificationResult is a structured fail-closed verification outcome with zero secret echo.
type WebhookVerificationResult struct {
	Valid          bool                 `json:"valid"`
	Reason         WebhookFailureReason `json:"reason,omitempty"`
	Message        string               `json:"message,omitempty"`
	Timestamp      int64                `json:"timestamp,omitempty"`
	MatchedIndex   int                  `json:"matched_index"`
	MatchedSecret  string               `json:"matched_secret,omitempty"` // "primary", "secondary", or ""
	SignatureCount int                  `json:"signature_count"`
	SkewSeconds    int64                `json:"skew_seconds"`
}

// WebhookVerificationError is returned by ConstructWebhookEvent when signature verification fails.
type WebhookVerificationError struct {
	Reason      WebhookFailureReason
	Message     string
	Timestamp   int64
	SkewSeconds int64
}

func (e *WebhookVerificationError) Error() string {
	if e == nil {
		return "invalid webhook signature"
	}
	return e.Message
}

// WebhookPayloadError is returned when a signed or strict RFC 8259 JSON payload is invalid.
type WebhookPayloadError struct {
	Reason  string
	Message string
}

func (e *WebhookPayloadError) Error() string {
	if e == nil {
		return "invalid payload"
	}
	return e.Message
}

// WebhookEvent represents a verified, strictly parsed Paymos webhook event envelope.
type WebhookEvent struct {
	EventID           string         `json:"event_id"`
	EventType         string         `json:"event_type"`
	Version           int            `json:"version"`
	OccurredAt        int64          `json:"occurred_at"`
	Data              map[string]any `json:"data"`
	VerifiedTimestamp int64          `json:"verified_timestamp"`
	MatchedSecret     string         `json:"matched_secret"`
}

// ReadBoundedBody reads raw payload bytes from r while enforcing a strict
// streaming byte cap (1..1048576 bytes) via io.LimitReader before full buffering.
func ReadBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	if r == nil {
		return nil, errors.New("body reader is nil")
	}
	if maxBytes < 1 || maxBytes > MaxWebhookPayloadBytes {
		return nil, errors.New("max_body_bytes must be between 1 and 1048576")
	}
	buf, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, ErrPayloadTooLarge
		}
		return nil, errors.New("failed to read request body")
	}
	if int64(len(buf)) > maxBytes {
		return nil, ErrPayloadTooLarge
	}
	return buf, nil
}

// ValidateContentEncodingHeader strictly validates Content-Encoding header values:
// absent is allowed; if present, rejects empty, comma-containing, duplicate,
// control-bearing, or non-"identity" values.
func ValidateContentEncodingHeader(values []string) error {
	if len(values) == 0 {
		return nil
	}
	if len(values) > 1 {
		return ErrInvalidContentEncoding
	}
	v := values[0]
	if v == "" || !utf8.ValidString(v) || ContainsControlChar(v) || strings.IndexByte(v, ',') >= 0 {
		return ErrInvalidContentEncoding
	}
	trimmed := strings.Trim(v, " \t")
	if trimmed == "" || !strings.EqualFold(trimmed, "identity") {
		return ErrInvalidContentEncoding
	}
	return nil
}

func isValidRFC9110HeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' ||
			c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' ||
			c == '`' || c == '|' || c == '~'
		if !ok {
			return false
		}
	}
	return true
}

func hasForbiddenHeaderValueChar(val string) bool {
	if !utf8.ValidString(val) {
		return true
	}
	for _, r := range val {
		if (r <= 0x08) || (r >= 0x0A && r <= 0x1F) || (r >= 0x7F && r <= 0x9F) || r == 0x2028 || r == 0x2029 {
			return true
		}
	}
	return false
}

// IsValidRFC9110HeaderName reports whether name conforms to RFC 9110 header token syntax.
func IsValidRFC9110HeaderName(name string) bool {
	return isValidRFC9110HeaderName(name)
}

// HasForbiddenHeaderValueChar reports whether val contains disallowed control or invalid UTF-8 bytes.
func HasForbiddenHeaderValueChar(val string) bool {
	return hasForbiddenHeaderValueChar(val)
}

// ValidateWebhookSecret validates a Paymos webhook signing secret (whsec_*).
func ValidateWebhookSecret(secret string) error {
	if secret == "" || len(secret) > MaxCredentialLength || !utf8.ValidString(secret) {
		return errors.New("webhook signing secret must be non-empty valid UTF-8 within maximum length")
	}
	if ContainsWhitespaceOrControl(secret) || !isPrintableASCIIOnly(secret) {
		return errors.New("webhook signing secret must be printable ASCII without whitespace or control characters")
	}
	lower := strings.ToLower(secret)
	for _, prefix := range disallowedWebhookSecretPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return errors.New("webhook signing secret must not use a Paymos API key, API secret, or widget token prefix")
		}
	}
	if _, bare := bareWebhookSecretPrefixes[lower]; bare {
		return errors.New("webhook signing secret must include secret material after its prefix")
	}
	if !strings.HasPrefix(secret, "whsec_") || len(secret) <= len("whsec_") {
		return errors.New("webhook signing secret must start with whsec_")
	}
	return nil
}

// ValidateWebhookSecretBytes validates a webhook secret byte slice without retaining secret content.
func ValidateWebhookSecretBytes(secret []byte) error {
	if len(secret) == 0 || len(secret) > MaxCredentialLength || !utf8.Valid(secret) {
		return errors.New("webhook signing secret must be non-empty valid UTF-8 within maximum length")
	}
	for _, b := range secret {
		if b < 0x21 || b > 0x7e {
			return errors.New("webhook signing secret must be printable ASCII without whitespace or control characters")
		}
	}
	if !bytes.HasPrefix(secret, []byte("whsec_")) || len(secret) <= len("whsec_") {
		return errors.New("webhook signing secret must start with whsec_")
	}
	if bytes.EqualFold(secret, []byte("whsec_live_")) || bytes.EqualFold(secret, []byte("whsec_test_")) {
		return errors.New("webhook signing secret must include secret material after its prefix")
	}
	return nil
}

// ParseWebhookSignatureHeader strictly parses X-Webhook-Signature in O(N):
//
//	t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]
func ParseWebhookSignatureHeader(header string) (ParsedWebhookHeader, error) {
	n := len(header)
	if n == 0 || n > MaxWebhookHeaderBytes {
		return ParsedWebhookHeader{}, errors.New("signature header is empty or exceeds 4096 bytes")
	}
	for i := 0; i < n; i++ {
		b := header[i]
		if b < 0x21 || b >= 0x7f {
			return ParsedWebhookHeader{}, errors.New("signature header contains whitespace, control, or non-ASCII bytes")
		}
	}

	var (
		hasTimestamp bool
		timestamp    int64
		timestampStr string
		sigs         []string
		digests      [][]byte
		segCount     int
	)

	start := 0
	for start <= n {
		end := start
		for end < n && header[end] != ',' {
			end++
		}
		segCount++
		if segCount > 64 {
			return ParsedWebhookHeader{}, errors.New("signature header contains too many segments")
		}
		part := header[start:end]
		if part == "" {
			return ParsedWebhookHeader{}, errors.New("signature header contains empty segment")
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 || eq == len(part)-1 {
			return ParsedWebhookHeader{}, errors.New("signature header segment must be key=value")
		}
		key := part[:eq]
		val := part[eq+1:]
		if strings.IndexByte(val, '=') >= 0 {
			return ParsedWebhookHeader{}, errors.New("signature header value must not contain '='")
		}

		switch key {
		case "t":
			if hasTimestamp {
				return ParsedWebhookHeader{}, errors.New("signature header must contain exactly one t= field")
			}
			ts, ok := parsePositiveCanonicalUnixTimestamp(val)
			if !ok {
				return ParsedWebhookHeader{}, errors.New("signature timestamp must be a positive Unix integer without leading zeros")
			}
			hasTimestamp = true
			timestamp = ts
			timestampStr = val

		case "v1":
			if len(sigs) >= MaxWebhookSignatures {
				return ParsedWebhookHeader{}, errors.New("signature header exceeds maximum 16 v1 signatures")
			}
			if len(val) != 64 || !isLowerHex(val) {
				return ParsedWebhookHeader{}, errors.New("v1 signature must be 64 lowercase hex characters")
			}
			digest, err := hex.DecodeString(val)
			if err != nil || len(digest) != sha256.Size {
				return ParsedWebhookHeader{}, errors.New("v1 signature hex decoding failed")
			}
			sigs = append(sigs, val)
			digests = append(digests, digest)

		default:
			if !isFutureVersionKey(key) || len(val) < 2 || len(val)%2 != 0 || !isLowerHex(val) {
				return ParsedWebhookHeader{}, errors.New("signature header contains unsupported field")
			}
		}

		if end == n {
			break
		}
		start = end + 1
		if start == n {
			return ParsedWebhookHeader{}, errors.New("signature header contains trailing comma")
		}
	}

	if !hasTimestamp || len(digests) == 0 {
		return ParsedWebhookHeader{}, errors.New("signature header must include t= and at least one v1=")
	}

	return ParsedWebhookHeader{
		Timestamp:    timestamp,
		TimestampStr: timestampStr,
		Signatures:   sigs,
		Digests:      digests,
	}, nil
}

// SignWebhookPayload computes lowercase hex HMAC-SHA256 over "{timestamp}.{rawBody}".
func SignWebhookPayload(secret string, timestamp int64, rawBody []byte) (string, error) {
	if err := ValidateWebhookSecret(secret); err != nil {
		return "", err
	}
	if timestamp < 1 || timestamp > MaxUnixTimestamp {
		return "", errors.New("webhook timestamp must be a positive Unix second")
	}
	secBuf := []byte(secret)
	defer ZeroBytes(secBuf)
	mac := hmac.New(sha256.New, secBuf)
	_, _ = mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// BuildWebhookSignatureHeader builds a Paymos X-Webhook-Signature header with
// optional dual-v1= rotation signature.
func BuildWebhookSignatureHeader(secret string, timestamp int64, rawBody []byte, secondarySecret string) (string, error) {
	primary, err := SignWebhookPayload(secret, timestamp, rawBody)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("t=")
	b.WriteString(strconv.FormatInt(timestamp, 10))
	b.WriteString(",v1=")
	b.WriteString(primary)
	if secondarySecret != "" {
		secondary, err := SignWebhookPayload(secondarySecret, timestamp, rawBody)
		if err != nil {
			return "", err
		}
		b.WriteString(",v1=")
		b.WriteString(secondary)
	}
	return b.String(), nil
}

// VerifyWebhookSignatureDetailedBytes verifies X-Webhook-Signature fail-closed in
// non-short-circuiting branchless constant time across ALL (secret, v1) pairs.
func VerifyWebhookSignatureDetailedBytes(rawBody []byte, header string, primarySecret, secondarySecret []byte, opts VerifyOptions) WebhookVerificationResult {
	maxPayload := MaxWebhookPayloadBytes
	if opts.MaxPayloadBytes != nil {
		maxPayload = *opts.MaxPayloadBytes
	}
	if maxPayload < 1 || maxPayload > MaxWebhookPayloadBytes {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       ReasonInvalidMaxPayload,
			Message:      "max_payload_bytes must be between 1 and 1048576.",
			MatchedIndex: -1,
		}
	}
	if int64(len(rawBody)) > maxPayload {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       ReasonPayloadTooLarge,
			Message:      "Webhook payload exceeds maximum allowed size (1 MiB).",
			MatchedIndex: -1,
		}
	}

	maxAge := DefaultWebhookToleranceSeconds
	if opts.MaxAgeSeconds != nil {
		maxAge = *opts.MaxAgeSeconds
	}
	if maxAge < MinWebhookToleranceSeconds || maxAge > MaxWebhookToleranceSeconds {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       ReasonInvalidTolerance,
			Message:      "max_age_seconds must be between 0 and 86400.",
			MatchedIndex: -1,
		}
	}

	maxFuture := DefaultWebhookToleranceSeconds
	if opts.MaxFutureSkewSeconds != nil {
		maxFuture = *opts.MaxFutureSkewSeconds
	}
	if maxFuture < MinWebhookToleranceSeconds || maxFuture > MaxWebhookToleranceSeconds {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       ReasonInvalidTolerance,
			Message:      "max_future_skew_seconds must be between 0 and 86400.",
			MatchedIndex: -1,
		}
	}

	var nowUnix int64
	if opts.NowUnix != nil {
		nowUnix = *opts.NowUnix
	} else {
		nowUnix = time.Now().Unix()
	}
	if nowUnix < 1 || nowUnix > MaxUnixTimestamp {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       ReasonInvalidClock,
			Message:      "Reference Unix timestamp must be positive.",
			MatchedIndex: -1,
		}
	}

	if header == "" {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       ReasonMissingSignature,
			Message:      "Missing X-Webhook-Signature header.",
			MatchedIndex: -1,
		}
	}
	parsed, err := ParseWebhookSignatureHeader(header)
	if err != nil {
		return WebhookVerificationResult{
			Valid:        false,
			Reason:       ReasonMalformedHeader,
			Message:      "Malformed X-Webhook-Signature header.",
			MatchedIndex: -1,
		}
	}

	age := nowUnix - parsed.Timestamp
	skew := age
	if skew < 0 {
		skew = -skew
	}
	if age > maxAge {
		return WebhookVerificationResult{
			Valid:          false,
			Reason:         ReasonTimestampExpired,
			Message:        "Webhook timestamp is older than max_age_seconds.",
			Timestamp:      parsed.Timestamp,
			MatchedIndex:   -1,
			SignatureCount: len(parsed.Digests),
			SkewSeconds:    skew,
		}
	}
	if -age > maxFuture {
		return WebhookVerificationResult{
			Valid:          false,
			Reason:         ReasonTimestampInFuture,
			Message:        "Webhook timestamp exceeds max_future_skew_seconds.",
			Timestamp:      parsed.Timestamp,
			MatchedIndex:   -1,
			SignatureCount: len(parsed.Digests),
			SkewSeconds:    skew,
		}
	}

	primaryValid := ValidateWebhookSecretBytes(primarySecret) == nil
	hasSecondary := len(secondarySecret) > 0
	secondaryValid := !hasSecondary || ValidateWebhookSecretBytes(secondarySecret) == nil
	configValid := primaryValid && secondaryValid

	prefix := make([]byte, len(parsed.TimestampStr)+1)
	copy(prefix, parsed.TimestampStr)
	prefix[len(parsed.TimestampStr)] = '.'

	firstKey := dummyWebhookHMACKey
	if configValid {
		firstKey = primarySecret
	}
	primaryMAC := hmac.New(sha256.New, firstKey)
	_, _ = primaryMAC.Write(prefix)
	_, _ = primaryMAC.Write(rawBody)
	primaryExpected := primaryMAC.Sum(nil)
	defer ZeroBytes(primaryExpected)
	primaryMatchedBit, primaryIdx := matchAllDigestsBranchless(parsed.Digests, primaryExpected)

	secondKey := dummyWebhookHMACKey
	useSecondary := configValid && hasSecondary
	if useSecondary {
		secondKey = secondarySecret
	}
	secMAC := hmac.New(sha256.New, secondKey)
	_, _ = secMAC.Write(prefix)
	_, _ = secMAC.Write(rawBody)
	secExpected := secMAC.Sum(nil)
	defer ZeroBytes(secExpected)
	secMatchedBit, secIdx := matchAllDigestsBranchless(parsed.Digests, secExpected)

	cfgMask := boolToMask(configValid)
	secMask := boolToMask(useSecondary)
	primaryMatchedBit &= cfgMask
	secMatchedBit &= secMask

	if primaryMatchedBit == 1 {
		return WebhookVerificationResult{
			Valid:          true,
			Timestamp:      parsed.Timestamp,
			MatchedIndex:   primaryIdx,
			MatchedSecret:  "primary",
			SignatureCount: len(parsed.Digests),
			SkewSeconds:    skew,
		}
	}
	if secMatchedBit == 1 {
		return WebhookVerificationResult{
			Valid:          true,
			Timestamp:      parsed.Timestamp,
			MatchedIndex:   secIdx,
			MatchedSecret:  "secondary",
			SignatureCount: len(parsed.Digests),
			SkewSeconds:    skew,
		}
	}

	return WebhookVerificationResult{
		Valid:          false,
		Reason:         ReasonSignatureMismatch,
		Message:        "Webhook signature verification failed.",
		Timestamp:      parsed.Timestamp,
		MatchedIndex:   -1,
		SignatureCount: len(parsed.Digests),
		SkewSeconds:    skew,
	}
}

func boolToMask(b bool) int {
	if b {
		return 1
	}
	return 0
}

func matchAllDigestsBranchless(digests [][]byte, expected []byte) (matched int, firstIdx int) {
	firstIdx = -1
	for i, candidate := range digests {
		eq := subtle.ConstantTimeCompare(expected, candidate)
		take := eq & (1 ^ matched)
		firstIdx = subtle.ConstantTimeSelect(take, i, firstIdx)
		matched |= eq
	}
	return matched, firstIdx
}

// VerifyWebhookSignatureDetailed verifies X-Webhook-Signature fail-closed in
// non-short-circuiting constant time across primary and optional secondary secrets.
func VerifyWebhookSignatureDetailed(rawBody []byte, header, secret string, opts VerifyOptions) WebhookVerificationResult {
	primaryBuf := []byte(secret)
	defer ZeroBytes(primaryBuf)
	var secBuf []byte
	if opts.SecondarySecret != "" {
		secBuf = []byte(opts.SecondarySecret)
		defer ZeroBytes(secBuf)
	}
	return VerifyWebhookSignatureDetailedBytes(rawBody, header, primaryBuf, secBuf, opts)
}

// VerifyWebhookSignature returns true iff signature verification succeeds at nowUnix.
func VerifyWebhookSignature(rawBody []byte, header, secret string, nowUnix int64) bool {
	return VerifyWebhookSignatureDetailed(rawBody, header, secret, VerifyOptions{
		NowUnix: Int64Ptr(nowUnix),
	}).Valid
}

// ConstructWebhookEventBytes verifies X-Webhook-Signature fail-closed using raw
// secret byte slices and strictly parses the RFC 8259 Paymos JSON envelope.
func ConstructWebhookEventBytes(rawBody []byte, header string, primarySecret, secondarySecret []byte, opts VerifyOptions) (*WebhookEvent, error) {
	res := VerifyWebhookSignatureDetailedBytes(rawBody, header, primarySecret, secondarySecret, opts)
	if !res.Valid {
		return nil, &WebhookVerificationError{
			Reason:      res.Reason,
			Message:     res.Message,
			Timestamp:   res.Timestamp,
			SkewSeconds: res.SkewSeconds,
		}
	}
	ev, err := ParseWebhookEvent(rawBody, false)
	if err != nil {
		return nil, err
	}
	ev.VerifiedTimestamp = res.Timestamp
	ev.MatchedSecret = res.MatchedSecret
	return ev, nil
}

// ConstructWebhookEvent verifies X-Webhook-Signature fail-closed and parses the
// Paymos JSON webhook event envelope.
func ConstructWebhookEvent(rawBody []byte, header, secret string, opts VerifyOptions) (*WebhookEvent, error) {
	primaryBuf := []byte(secret)
	defer ZeroBytes(primaryBuf)
	var secBuf []byte
	if opts.SecondarySecret != "" {
		secBuf = []byte(opts.SecondarySecret)
		defer ZeroBytes(secBuf)
	}
	return ConstructWebhookEventBytes(rawBody, header, primaryBuf, secBuf, opts)
}

// ---------------------------------------------------------------------------
// Strict RFC 8259 JSON parser (duplicate keys incl. \uXXXX, depth <= 32,
// numeric length <= 64 / exponent DoS guard, lone surrogates, trailing garbage)
// ---------------------------------------------------------------------------

type strictJSONParser struct {
	src []byte
	pos int
}

// DecodeStrictRFC8259Object parses raw as a single RFC 8259 JSON object while
// rejecting invalid UTF-8, UTF-8 BOM, lone UTF-16 surrogates, duplicate keys
// (including \uXXXX escape aliases), nesting depth > 32, oversized/exponent-DoS
// numbers, and trailing tokens.
func DecodeStrictRFC8259Object(raw []byte) (map[string]any, error) {
	if !utf8.Valid(raw) {
		return nil, &WebhookPayloadError{Reason: "invalid_utf8", Message: "JSON payload must be valid UTF-8."}
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "JSON payload must not contain a UTF-8 BOM."}
	}
	p := &strictJSONParser{src: raw}
	p.skipWS()
	if p.pos >= len(p.src) || p.src[p.pos] != '{' {
		return nil, &WebhookPayloadError{Reason: "invalid_payload", Message: "JSON payload must be an object."}
	}
	val, err := p.parseObject(1)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "JSON payload must contain a single object without trailing tokens."}
	}
	return val, nil
}

func (p *strictJSONParser) skipWS() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *strictJSONParser) parseValue(depth int) (any, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Unexpected end of JSON input."}
	}
	switch p.src[p.pos] {
	case '{':
		return p.parseObject(depth + 1)
	case '[':
		return p.parseArray(depth + 1)
	case '"':
		return p.parseString()
	case 't':
		if bytes.HasPrefix(p.src[p.pos:], []byte("true")) {
			p.pos += 4
			return true, nil
		}
		return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Invalid JSON literal."}
	case 'f':
		if bytes.HasPrefix(p.src[p.pos:], []byte("false")) {
			p.pos += 5
			return false, nil
		}
		return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Invalid JSON literal."}
	case 'n':
		if bytes.HasPrefix(p.src[p.pos:], []byte("null")) {
			p.pos += 4
			return nil, nil
		}
		return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Invalid JSON literal."}
	default:
		if p.src[p.pos] == '-' || (p.src[p.pos] >= '0' && p.src[p.pos] <= '9') {
			return p.parseNumber()
		}
		return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Unexpected JSON token."}
	}
}

func (p *strictJSONParser) parseObject(depth int) (map[string]any, error) {
	if depth > MaxJSONDepth {
		return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "JSON nesting depth exceeds limit."}
	}
	p.pos++ // consume '{'
	p.skipWS()
	obj := make(map[string]any)
	if p.pos < len(p.src) && p.src[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Expected JSON string key."}
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, dup := obj[key]; dup {
			return nil, &WebhookPayloadError{Reason: "duplicate_key", Message: "JSON object must not contain duplicate keys."}
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Expected ':' after JSON object key."}
		}
		p.pos++
		val, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		obj[key] = val

		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Unterminated JSON object."}
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return obj, nil
		}
		if p.src[p.pos] != ',' {
			return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Expected ',' or '}' in JSON object."}
		}
		p.pos++
	}
}

func (p *strictJSONParser) parseArray(depth int) ([]any, error) {
	if depth > MaxJSONDepth {
		return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "JSON nesting depth exceeds limit."}
	}
	p.pos++ // consume '['
	p.skipWS()
	arr := make([]any, 0)
	if p.pos < len(p.src) && p.src[p.pos] == ']' {
		p.pos++
		return arr, nil
	}
	for {
		val, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Unterminated JSON array."}
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return arr, nil
		}
		if p.src[p.pos] != ',' {
			return nil, &WebhookPayloadError{Reason: "invalid_json", Message: "Expected ',' or ']' in JSON array."}
		}
		p.pos++
	}
}

func (p *strictJSONParser) parseString() (string, error) {
	p.pos++ // consume '"'
	var b strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '"' {
			p.pos++
			return b.String(), nil
		}
		if c < 0x20 {
			return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Unescaped control character in JSON string."}
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.src) {
				return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Unterminated JSON escape sequence."}
			}
			esc := p.src[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				cu, ok := p.readHex4()
				if !ok {
					return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Invalid \\uXXXX escape in JSON string."}
				}
				if cu >= 0xD800 && cu <= 0xDBFF {
					if p.pos+2 > len(p.src) || p.src[p.pos] != '\\' || p.src[p.pos+1] != 'u' {
						return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Unpaired high UTF-16 surrogate in JSON string."}
					}
					p.pos += 2
					lo, ok2 := p.readHex4()
					if !ok2 || lo < 0xDC00 || lo > 0xDFFF {
						return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Invalid low UTF-16 surrogate in JSON string."}
					}
					combined := rune(0x10000 + ((uint32(cu) - 0xD800) << 10) + (uint32(lo) - 0xDC00))
					b.WriteRune(combined)
				} else if cu >= 0xDC00 && cu <= 0xDFFF {
					return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Unpaired low UTF-16 surrogate in JSON string."}
				} else {
					b.WriteRune(rune(cu))
				}
			default:
				return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Unsupported escape sequence in JSON string."}
			}
			continue
		}
		if c < 0x80 {
			b.WriteByte(c)
			p.pos++
			continue
		}
		r, size := utf8.DecodeRune(p.src[p.pos:])
		if r == utf8.RuneError && size == 1 {
			return "", &WebhookPayloadError{Reason: "invalid_utf8", Message: "Invalid UTF-8 byte in JSON string."}
		}
		b.WriteRune(r)
		p.pos += size
	}
	return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Unterminated JSON string."}
}

func (p *strictJSONParser) readHex4() (uint16, bool) {
	if p.pos+4 > len(p.src) {
		return 0, false
	}
	var v uint16
	for i := 0; i < 4; i++ {
		d := hexRuneVal(rune(p.src[p.pos+i]))
		if d < 0 {
			return 0, false
		}
		v = (v << 4) | uint16(d)
	}
	p.pos += 4
	return v, true
}

func (p *strictJSONParser) parseNumber() (json.Number, error) {
	start := p.pos
	if p.src[p.pos] == '-' {
		p.pos++
		if p.pos >= len(p.src) {
			return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Invalid JSON number."}
		}
	}
	if p.src[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Leading zeros are not permitted in JSON numbers."}
		}
	} else if p.src[p.pos] >= '1' && p.src[p.pos] <= '9' {
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
			if p.pos-start > MaxJSONNumberLen {
				return "", &WebhookPayloadError{Reason: "invalid_json", Message: "JSON numeric token exceeds maximum length."}
			}
		}
	} else {
		return "", &WebhookPayloadError{Reason: "invalid_json", Message: "Invalid JSON number."}
	}

	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		p.pos++
		fracStart := p.pos
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
			if p.pos-start > MaxJSONNumberLen {
				return "", &WebhookPayloadError{Reason: "invalid_json", Message: "JSON numeric token exceeds maximum length."}
			}
		}
		if p.pos == fracStart {
			return "", &WebhookPayloadError{Reason: "invalid_json", Message: "JSON fraction must contain at least one digit."}
		}
	}

	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		expStart := p.pos
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
			if p.pos-start > MaxJSONNumberLen {
				return "", &WebhookPayloadError{Reason: "invalid_json", Message: "JSON numeric token exceeds maximum length."}
			}
		}
		if p.pos == expStart {
			return "", &WebhookPayloadError{Reason: "invalid_json", Message: "JSON exponent must contain at least one digit."}
		}
		expDigits := strings.TrimLeft(string(p.src[expStart:p.pos]), "0")
		if len(expDigits) > 3 {
			return "", &WebhookPayloadError{Reason: "invalid_json", Message: "JSON numeric exponent exceeds safe bounds."}
		}
		if expDigits != "" {
			expVal, err := strconv.Atoi(expDigits)
			if err != nil || expVal > 308 {
				return "", &WebhookPayloadError{Reason: "invalid_json", Message: "JSON numeric exponent exceeds safe bounds."}
			}
		}
	}

	if p.pos-start > MaxJSONNumberLen {
		return "", &WebhookPayloadError{Reason: "invalid_json", Message: "JSON numeric token exceeds maximum length."}
	}
	return json.Number(string(p.src[start:p.pos])), nil
}

// ValidateWebhookIdentifier validates event_id or event_type strings.
func ValidateWebhookIdentifier(s string) bool {
	if s == "" || len(s) > MaxWebhookIdentifierLength || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || isDisallowedControlRune(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// StrictJSONInt64 parses a strictly canonical non-negative integer json.Number
// ("0" or [1-9][0-9]*; rejects "+1", "01", "-1", fractions, and exponents).
func StrictJSONInt64(v any) (int64, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	s := num.String()
	if s == "" || len(s) > 19 {
		return 0, false
	}
	if s == "0" {
		return 0, true
	}
	if s[0] < '1' || s[0] > '9' {
		return 0, false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func strictJSONInt(v any) (int, bool) {
	n, ok := StrictJSONInt64(v)
	if !ok || n < 1 || n > 2147483647 {
		return 0, false
	}
	return int(n), true
}

// ParseWebhookEvent strictly parses and validates a verified raw UTF-8 Paymos
// webhook JSON envelope using the RFC 8259 parser, enforcing the invoice.paid_late
// terminal status invariant (status remains expired or underpaid with paid_late_at set,
// NEVER paid).
func ParseWebhookEvent(rawBody []byte, requireKnownEventType bool) (*WebhookEvent, error) {
	obj, err := DecodeStrictRFC8259Object(rawBody)
	if err != nil {
		return nil, err
	}

	eventID, ok := obj["event_id"].(string)
	if !ok || !ValidateWebhookIdentifier(eventID) {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook event_id must be a valid non-empty identifier without whitespace or controls.",
		}
	}

	eventType, ok := obj["event_type"].(string)
	if !ok || !ValidateWebhookIdentifier(eventType) || !isPrintableASCIIOnly(eventType) {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook event_type must be a valid non-empty ASCII identifier without whitespace or controls.",
		}
	}
	if requireKnownEventType && !IsWebhookEventType(eventType) {
		return nil, &WebhookPayloadError{
			Reason:  "unknown_event_type",
			Message: "Webhook event_type is not a recognized Paymos event.",
		}
	}

	ver, ok := strictJSONInt(obj["version"])
	if !ok || ver < 1 {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook version must be a positive integer.",
		}
	}

	occ, ok := StrictJSONInt64(obj["occurred_at"])
	if !ok || occ < 1 || occ > MaxUnixTimestamp {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook occurred_at must be a positive Unix timestamp within valid bounds.",
		}
	}

	dataObj, ok := obj["data"].(map[string]any)
	if !ok || dataObj == nil {
		return nil, &WebhookPayloadError{
			Reason:  "invalid_payload",
			Message: "Webhook data must be a JSON object.",
		}
	}

	if eventType == "invoice.paid_late" {
		statusStr, _ := dataObj["status"].(string)
		if statusStr != string(InvoiceExpired) && statusStr != string(InvoiceUnderpaid) {
			return nil, &WebhookPayloadError{
				Reason:  "invalid_paid_late_status",
				Message: "invoice.paid_late must keep terminal status expired or underpaid, never paid.",
			}
		}
		paidLateAt, ok := StrictJSONInt64(dataObj["paid_late_at"])
		if !ok || paidLateAt < 1 || paidLateAt > MaxUnixTimestamp {
			return nil, &WebhookPayloadError{
				Reason:  "missing_paid_late_at",
				Message: "invoice.paid_late must include a valid positive paid_late_at timestamp.",
			}
		}
	}

	return &WebhookEvent{
		EventID:    eventID,
		EventType:  eventType,
		Version:    ver,
		OccurredAt: occ,
		Data:       dataObj,
	}, nil
}

func parsePositiveCanonicalUnixTimestamp(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 12 || s[0] < '1' || s[0] > '9' {
		return 0, false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 1 || v > MaxUnixTimestamp {
		return 0, false
	}
	return v, true
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isFutureVersionKey(key string) bool {
	if len(key) < 2 || len(key) > 8 || key[0] != 'v' || key == "v0" || key == "v1" {
		return false
	}
	if key[1] < '1' || key[1] > '9' {
		return false
	}
	for i := 2; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return false
		}
	}
	return true
}
