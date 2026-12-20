package paymos

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// KeyRole identifies the Paymos Merchant API key role determined by prefix.
type KeyRole string

const (
	KeyRolePayment KeyRole = "payment"
	KeyRolePayout  KeyRole = "payout"
)

// KeyEnvironment identifies the Paymos environment selected purely by credential prefix
// on the single shared host https://api.paymos.io.
type KeyEnvironment string

const (
	KeyEnvironmentLive    KeyEnvironment = "live"
	KeyEnvironmentSandbox KeyEnvironment = "sandbox"
)

// KeyMetadata holds validated classification metadata for a Paymos Merchant API key.
type KeyMetadata struct {
	Role        KeyRole
	Environment KeyEnvironment
	MaskedKey   string
}

// MaxHTTPMethodLength is the maximum permitted ASCII HTTP method token length.
const MaxHTTPMethodLength = 32

// SignedRequest holds canonical Paymos Merchant API v1 HMAC-SHA256 authentication output.
type SignedRequest struct {
	Timestamp     string
	BodySHA256    string
	StringToSign  string
	Signature     string
	Authorization string
	Headers       map[string]string
}

// String returns a redacted representation safe for logging.
func (s SignedRequest) String() string {
	return fmt.Sprintf(
		"SignedRequest{Timestamp:%q BodySHA256:%q Signature:%q Authorization:%q}",
		s.Timestamp,
		s.BodySHA256,
		Redacted,
		AuthorizationSchemePrefix+Redacted,
	)
}

// GoString returns a redacted representation safe for %#v formatting.
func (s SignedRequest) GoString() string {
	return s.String()
}

// SHA256BodyHash returns lowercase hex SHA-256 of exact UTF-8 body bytes, or ""
// when body is empty. The Paymos wire contract NEVER hashes an empty body to e3b0c442...
func SHA256BodyHash(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// ValidateAPIBaseURL strictly locks the Paymos Merchant API origin to
// https://api.paymos.io (optional single trailing '/').
//
// Loopback HTTP origins are permitted ONLY when allowLoopbackHTTP is explicitly
// true, and strictly limited to canonical:
//   - http://127.0.0.1[:port]
//   - http://localhost[:port]
//   - http://[::1][:port]
//
// Rejects userinfo, non-canonical IPs, explicit ports on api.paymos.io, non-root
// paths, query strings, fragments, percent-escapes, backslashes, whitespace, and controls.
func ValidateAPIBaseURL(raw string, allowLoopbackHTTP bool) (string, error) {
	if raw == "" || len(raw) > MaxURLLength {
		return "", errors.New("API base URL must be " + CanonicalAPIBaseURL)
	}
	if !isPrintableASCIIOnly(raw) || ContainsControlChar(raw) {
		return "", errors.New("API base URL must contain printable ASCII without whitespace or controls")
	}
	if strings.ContainsAny(raw, `\?#%@;{}|^<>"'`+"`") {
		return "", errors.New("API base URL must not contain userinfo, query strings, fragments, percent-escapes, or backslashes")
	}

	if len(raw) >= len("https://") && strings.EqualFold(raw[:len("https://")], "https://") {
		rest := raw[len("https://"):]
		authority := rest
		pathPart := ""
		if idx := strings.IndexByte(rest, '/'); idx != -1 {
			authority = rest[:idx]
			pathPart = rest[idx:]
		}
		if pathPart != "" && pathPart != "/" {
			return "", errors.New("API base URL must be a root origin without a path prefix")
		}
		if strings.ContainsAny(authority, ":[]") || strings.HasSuffix(authority, ".") {
			return "", errors.New("API base URL must not specify an explicit port, trailing dot, or IP literal for api.paymos.io")
		}
		if strings.EqualFold(authority, APIHost) {
			return CanonicalAPIBaseURL, nil
		}
		return "", errors.New("API base URL must strictly match " + CanonicalAPIBaseURL)
	}

	if allowLoopbackHTTP && len(raw) > len("http://") && strings.EqualFold(raw[:len("http://")], "http://") {
		rest := raw[len("http://"):]
		authority := rest
		pathPart := ""
		if idx := strings.IndexByte(rest, '/'); idx != -1 {
			authority = rest[:idx]
			pathPart = rest[idx:]
		}
		if pathPart != "" && pathPart != "/" {
			return "", errors.New("loopback API base URL must be a root origin without a path prefix")
		}
		normalized, ok := NormalizeStrictLoopbackAuthority(authority)
		if !ok {
			return "", errors.New("untrusted loopback API base URL rejected")
		}
		candidate := "http://" + normalized
		parsed, err := url.Parse(candidate)
		if err != nil || parsed.Scheme != "http" || parsed.User != nil ||
			parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
			return "", errors.New("loopback API base URL failed structural verification")
		}
		return candidate, nil
	}

	return "", errors.New("untrusted API base URL rejected: Paymos Merchant API is locked to " + CanonicalAPIBaseURL)
}

// NormalizeStrictLoopbackAuthority validates and normalizes a strict loopback
// authority without scheme or path:
//   - localhost[:port]
//   - exact 127.0.0.1[:port]
//   - exact [::1][:port]
func NormalizeStrictLoopbackAuthority(authority string) (string, bool) {
	if authority == "" {
		return "", false
	}

	// Case 1: exact [::1] or [::1]:port
	if strings.HasPrefix(authority, "[") {
		if authority == "[::1]" {
			return "[::1]", true
		}
		if strings.HasPrefix(authority, "[::1]:") {
			portStr := authority[len("[::1]:"):]
			if isCanonicalPort(portStr) {
				return "[::1]:" + portStr, true
			}
		}
		return "", false
	}

	host := authority
	portStr := ""
	if hasColon := strings.IndexByte(authority, ':'); hasColon >= 0 {
		host = authority[:hasColon]
		portStr = authority[hasColon+1:]
		if strings.IndexByte(portStr, ':') >= 0 || !isCanonicalPort(portStr) {
			return "", false
		}
	}

	// Case 2: localhost[:port]
	if strings.EqualFold(host, "localhost") {
		if portStr != "" {
			return "localhost:" + portStr, true
		}
		return "localhost", true
	}

	// Case 3: exact 127.0.0.1[:port]
	if host == "127.0.0.1" {
		if portStr != "" {
			return "127.0.0.1:" + portStr, true
		}
		return "127.0.0.1", true
	}

	return "", false
}

func isCanonicalPort(portStr string) bool {
	if len(portStr) == 0 || len(portStr) > 5 || portStr[0] == '0' {
		return false
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return false
		}
	}
	p, err := strconv.Atoi(portStr)
	return err == nil && p >= 1 && p <= 65535
}

// ClassifyAPIKey validates and classifies a Paymos Merchant API key using strict
// lowercase prefixes (pk_live_*, pk_test_*, rk_live_*, rk_test_*), rejecting wgt_*.
func ClassifyAPIKey(apiKey string) (KeyMetadata, error) {
	if apiKey == "" || len(apiKey) > MaxCredentialLength {
		return KeyMetadata{}, errors.New("API key must be non-empty and within maximum length")
	}
	for i := 0; i < len(apiKey); i++ {
		b := apiKey[i]
		if b <= 0x20 || b >= 0x7f || b == ':' {
			return KeyMetadata{}, errors.New("API key must be printable ASCII without whitespace, colons, or control characters")
		}
	}
	if startsWithASCIICIString(apiKey, 0, "wgt_") {
		return KeyMetadata{}, errors.New("widget keys (wgt_*) cannot sign Merchant API requests")
	}
	switch {
	case strings.HasPrefix(apiKey, "pk_live_") && len(apiKey) > len("pk_live_"):
		return KeyMetadata{Role: KeyRolePayment, Environment: KeyEnvironmentLive, MaskedKey: MaskKey(apiKey)}, nil
	case strings.HasPrefix(apiKey, "pk_test_") && len(apiKey) > len("pk_test_"):
		return KeyMetadata{Role: KeyRolePayment, Environment: KeyEnvironmentSandbox, MaskedKey: MaskKey(apiKey)}, nil
	case strings.HasPrefix(apiKey, "rk_live_") && len(apiKey) > len("rk_live_"):
		return KeyMetadata{Role: KeyRolePayout, Environment: KeyEnvironmentLive, MaskedKey: MaskKey(apiKey)}, nil
	case strings.HasPrefix(apiKey, "rk_test_") && len(apiKey) > len("rk_test_"):
		return KeyMetadata{Role: KeyRolePayout, Environment: KeyEnvironmentSandbox, MaskedKey: MaskKey(apiKey)}, nil
	default:
		return KeyMetadata{}, errors.New("API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_")
	}
}

// ValidateAPISecret validates a Paymos Merchant API signing secret.
// Paymos ALWAYS issues sk_live_* / sk_test_* secrets for both pk_* and rk_* keys
// (NEVER rs_* or wgt_*).
func ValidateAPISecret(apiSecret string) (KeyEnvironment, error) {
	if apiSecret == "" || len(apiSecret) > MaxCredentialLength || !utf8.ValidString(apiSecret) {
		return "", errors.New("API secret must be non-empty valid UTF-8 within maximum length")
	}
	if ContainsWhitespaceOrControl(apiSecret) || !isPrintableASCIIOnly(apiSecret) {
		return "", errors.New("API secret must be printable ASCII without whitespace or control characters")
	}
	switch {
	case strings.HasPrefix(apiSecret, "sk_live_") && len(apiSecret) > len("sk_live_"):
		return KeyEnvironmentLive, nil
	case strings.HasPrefix(apiSecret, "sk_test_") && len(apiSecret) > len("sk_test_"):
		return KeyEnvironmentSandbox, nil
	default:
		return "", errors.New("API secret must use a strict lowercase prefix: sk_live_ or sk_test_")
	}
}

// ValidateCredentialPair validates an API key + API secret pair, enforcing
// sk_live_*/sk_test_* secrets only and live/test environment matching.
func ValidateCredentialPair(apiKey, apiSecret string) (KeyMetadata, error) {
	meta, err := ClassifyAPIKey(apiKey)
	if err != nil {
		return KeyMetadata{}, err
	}
	secEnv, err := ValidateAPISecret(apiSecret)
	if err != nil {
		return KeyMetadata{}, err
	}
	if meta.Environment != secEnv {
		return KeyMetadata{}, errors.New("API key and API secret environments must match (live with sk_live_*, test with sk_test_*)")
	}
	return meta, nil
}

// RFC3986Escape percent-encodes a UTF-8 string keeping only unreserved RFC 3986
// characters (A-Z, a-z, 0-9, '-', '_', '.', '~') literal and using uppercase hex.
func RFC3986Escape(s string) string {
	return rfc3986EncodeBytes([]byte(s), true)
}

func rfc3986EncodeBytes(raw []byte, upper bool) string {
	const upperHex = "0123456789ABCDEF"
	const lowerHex = "0123456789abcdef"
	digits := lowerHex
	if upper {
		digits = upperHex
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(digits[c>>4])
			b.WriteByte(digits[c&0x0f])
		}
	}
	return b.String()
}

func hasMalformedPercentEscape(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHexRune(rune(s[i+1])) || !isHexRune(rune(s[i+2])) {
				return true
			}
			i += 2
		}
	}
	return false
}

func percentDecodeOnce(s string) (string, bool) {
	if hasMalformedPercentEscape(s) {
		return "", false
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			hi := hexRuneVal(rune(s[i+1]))
			lo := hexRuneVal(rune(s[i+2]))
			out = append(out, byte((hi<<4)|lo))
			i += 2
		} else {
			out = append(out, s[i])
		}
	}
	if !utf8.Valid(out) {
		return "", false
	}
	return string(out), true
}

func iterativelyDecodePercent(s string, maxPasses int) ([]string, bool) {
	forms := make([]string, 0, maxPasses+1)
	forms = append(forms, s)
	cur := s
	for pass := 0; pass < maxPasses; pass++ {
		next, ok := percentDecodeOnce(cur)
		if !ok {
			return nil, false
		}
		if next == cur {
			return forms, true
		}
		forms = append(forms, next)
		cur = next
	}
	finalCheck, ok := percentDecodeOnce(cur)
	if !ok || finalCheck != cur {
		return nil, false
	}
	return forms, true
}

// DecodePercentFixedPoint decodes percent-escapes up to MaxPercentDecodePasses (6)
// passes, returning all observed forms or false on malformed/over-nested encoding.
func DecodePercentFixedPoint(s string) ([]string, bool) {
	return iterativelyDecodePercent(s, MaxPercentDecodePasses)
}

func hasDotSegment(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// ValidateAPIPath validates a Paymos API request path across raw and up to 6
// percent-decoding passes (both full path and individual segments).
func ValidateAPIPath(path string) (string, error) {
	if path == "" || len(path) > MaxURLLength || path[0] != '/' || strings.Contains(path, "//") {
		return "", errors.New("request path must start with '/' and must not contain empty interior segments")
	}
	for i := 0; i < len(path); i++ {
		b := path[i]
		if b <= 0x20 || b >= 0x7f {
			return "", errors.New("request path must contain printable ASCII without whitespace or control characters")
		}
		switch b {
		case '?', '#', '\\', ';', '"', '<', '>', '{', '}', '|', '^', '`', '\'':
			return "", errors.New("request path contains disallowed characters")
		}
	}
	if hasMalformedPercentEscape(path) {
		return "", errors.New("request path contains malformed percent-encoding")
	}

	fullForms, ok := DecodePercentFixedPoint(path)
	if !ok {
		return "", errors.New("request path contains malformed or excessively nested percent-encoding")
	}
	for _, form := range fullForms {
		if strings.Contains(form, "//") || strings.ContainsAny(form, `;?#\`) || hasDotSegment(form) || ContainsControlChar(form) {
			return "", errors.New("request path failed multi-pass normalization validation")
		}
		if ContainsAnchoredSecretPrefix(form) {
			return "", errors.New("request path must not contain Paymos credential prefixes")
		}
	}

	for _, seg := range strings.Split(path, "/") {
		forms, segOK := DecodePercentFixedPoint(seg)
		if !segOK {
			return "", errors.New("request path segment contains malformed or excessively nested percent-encoding")
		}
		for _, form := range forms {
			if form == "." || form == ".." || strings.ContainsAny(form, `/\;?#`) || ContainsControlChar(form) {
				return "", errors.New("request path segment contains disallowed percent-encoded characters")
			}
			if ContainsAnchoredSecretPrefix(form) {
				return "", errors.New("request path segment must not contain Paymos credential prefixes")
			}
		}
	}
	return path, nil
}

func hasRoutePrefix(lowerPath, prefix string) bool {
	if len(lowerPath) > 1 && strings.HasSuffix(lowerPath, "/") {
		lowerPath = lowerPath[:len(lowerPath)-1]
	}
	return lowerPath == prefix || strings.HasPrefix(lowerPath, prefix+"/")
}

// IsUnsignedTimeRoute reports whether path (raw or up to 6-pass percent-decoded)
// targets /v1/time* or /v1/sandbox/time*.
func IsUnsignedTimeRoute(path string) (bool, error) {
	cleanPath, err := ValidateAPIPath(path)
	if err != nil {
		return false, err
	}
	forms, ok := DecodePercentFixedPoint(cleanPath)
	if !ok || len(forms) == 0 {
		return false, errors.New("request path failed percent-decoding validation")
	}
	for _, form := range forms {
		lower := strings.ToLower(form)
		if hasRoutePrefix(lower, "/v1/time") || hasRoutePrefix(lower, "/v1/sandbox/time") {
			return true, nil
		}
	}
	return false, nil
}

// ValidateKeyForRoute enforces Paymos route, role, and environment boundaries
// across all 6-pass percent-decoded path forms.
func ValidateKeyForRoute(meta KeyMetadata, path string) error {
	cleanPath, err := ValidateAPIPath(path)
	if err != nil {
		return err
	}
	forms, ok := DecodePercentFixedPoint(cleanPath)
	if !ok || len(forms) == 0 {
		return errors.New("request path failed percent-decoding validation")
	}

	for _, form := range forms {
		lower := strings.ToLower(form)
		if hasRoutePrefix(lower, "/v1/time") || hasRoutePrefix(lower, "/v1/sandbox/time") {
			return errors.New("system time endpoints (/v1/time and /v1/sandbox/time) are unsigned and must not be signed")
		}
		if hasRoutePrefix(lower, "/v1/sandbox") && meta.Environment != KeyEnvironmentSandbox {
			return errors.New("sandbox routes require test credentials (pk_test_* / rk_test_*)")
		}
	}

	decoded := strings.ToLower(forms[len(forms)-1])
	switch {
	case hasRoutePrefix(decoded, "/v1/balances"),
		hasRoutePrefix(decoded, "/v1/withdrawals"),
		hasRoutePrefix(decoded, "/v1/sandbox/balances"),
		hasRoutePrefix(decoded, "/v1/sandbox/withdrawals"):
		if meta.Role != KeyRolePayout {
			return errors.New("balances and withdrawals routes require a payout key (rk_live_* / rk_test_*)")
		}
		return nil

	case hasRoutePrefix(decoded, "/v1/invoices"),
		hasRoutePrefix(decoded, "/v1/refunds"),
		hasRoutePrefix(decoded, "/v1/payment-channels"),
		hasRoutePrefix(decoded, "/v1/payment-channel-deposits"),
		hasRoutePrefix(decoded, "/v1/sandbox/invoices"),
		hasRoutePrefix(decoded, "/v1/sandbox/refunds"),
		hasRoutePrefix(decoded, "/v1/sandbox/payment-channels"),
		hasRoutePrefix(decoded, "/v1/sandbox/payment-channel-deposits"):
		if meta.Role != KeyRolePayment {
			return errors.New("invoices, refunds, and payment-channel routes require a payment key (pk_live_* / pk_test_*)")
		}
		return nil

	default:
		return errors.New("unsupported Paymos Merchant API route for HMAC signing")
	}
}

func rejectCredentialInQueryComponent(value, label string) error {
	if value == "" {
		return nil
	}
	if RedactSecrets(value) == Redacted {
		return errors.New(label + " contains disallowed credentials or deeply nested escape evasion")
	}
	variants, exceeded := DecodeEscapedVariants(value)
	if exceeded {
		return errors.New(label + " contains excessively nested escapes")
	}
	for _, variant := range variants {
		if ContainsControlChar(variant) {
			return errors.New(label + " must not contain control characters")
		}
		if ContainsAnchoredSecretPrefix(variant) {
			return errors.New(label + " must not contain Paymos credential prefixes")
		}
	}
	return nil
}

// CanonicalQuery encodes url.Values per the Paymos HMAC wire contract:
// RFC 3986 encode-before-sort (sorted encoded keys, then sorted encoded repeated
// values), with a leading "?" when non-empty and "" when empty.
func CanonicalQuery(params url.Values) (string, error) {
	if len(params) == 0 {
		return "", nil
	}
	type pair struct {
		k string
		v string
	}
	pairs := make([]pair, 0, len(params))
	for k, vals := range params {
		if k == "" || !utf8.ValidString(k) || ContainsControlChar(k) {
			return "", errors.New("query key must be non-empty valid UTF-8 without control characters")
		}
		if err := rejectCredentialInQueryComponent(k, "query key"); err != nil {
			return "", err
		}
		if len(vals) == 0 {
			return "", errors.New("query parameter value list must not be empty")
		}
		ek := RFC3986Escape(k)
		for _, v := range vals {
			if v == "" || !utf8.ValidString(v) || ContainsControlChar(v) {
				return "", errors.New("query value must be non-empty valid UTF-8 without control characters")
			}
			if err := rejectCredentialInQueryComponent(v, "query value"); err != nil {
				return "", err
			}
			pairs = append(pairs, pair{k: ek, v: RFC3986Escape(v)})
		}
	}
	if len(pairs) == 0 {
		return "", nil
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	b.WriteByte('?')
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String(), nil
}

// CanonicalizeQuery validates and canonicalizes a raw query string (with or
// without leading "?") using strict RFC 3986 encode-before-sort semantics.
func CanonicalizeQuery(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if raw == "?" {
		return "", errors.New("query string must not be a bare '?'")
	}
	if !isPrintableASCIIOnly(raw) || strings.ContainsAny(raw, `#\{}[]|^<>"'`+"`") {
		return "", errors.New("query string must be printable ASCII without whitespace, controls, or disallowed delimiters")
	}
	trimmed := strings.TrimPrefix(raw, "?")
	if trimmed == "" {
		return "", errors.New("query string must not be a bare '?'")
	}
	if strings.Contains(trimmed, "?") {
		return "", errors.New("query string must not contain multiple '?' characters")
	}

	params := make(url.Values)
	for _, seg := range strings.Split(trimmed, "&") {
		eq := strings.IndexByte(seg, '=')
		if eq <= 0 || eq == len(seg)-1 {
			return "", errors.New("each query parameter must be formatted as non-empty key=value")
		}
		rawK := seg[:eq]
		rawV := seg[eq+1:]
		if strings.IndexByte(rawV, '=') >= 0 {
			return "", errors.New("query parameter values must percent-encode '=' as '%3D'")
		}
		decK, ok := percentDecodeOnce(rawK)
		if !ok || decK == "" || ContainsControlChar(decK) {
			return "", errors.New("query parameter key has invalid percent-encoding or control characters")
		}
		decV, ok := percentDecodeOnce(rawV)
		if !ok || decV == "" || ContainsControlChar(decV) {
			return "", errors.New("query parameter value has invalid percent-encoding or control characters")
		}
		if err := rejectCredentialInQueryComponent(rawK, "query key"); err != nil {
			return "", err
		}
		if err := rejectCredentialInQueryComponent(rawV, "query value"); err != nil {
			return "", err
		}
		params.Add(decK, decV)
	}
	return CanonicalQuery(params)
}

// BuildStringToSign builds the canonical Paymos Merchant API string-to-sign:
//
//	{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}
func BuildStringToSign(timestamp int64, method, path, query string, body []byte) (string, error) {
	if timestamp < 1 || timestamp > MaxUnixTimestamp {
		return "", errors.New("timestamp must be a positive Unix epoch second")
	}
	if !isAlphaASCIIString(method) {
		return "", errors.New("HTTP method must be a non-empty ASCII alphabetic token")
	}
	cleanPath, err := ValidateAPIPath(path)
	if err != nil {
		return "", err
	}
	normQuery, err := CanonicalizeQuery(query)
	if err != nil {
		return "", err
	}
	tsStr := strconv.FormatInt(timestamp, 10)
	bodyHash := SHA256BodyHash(body)
	return tsStr + "\n" + strings.ToUpper(method) + "\n" + cleanPath + "\n" + normQuery + "\n" + bodyHash, nil
}

// SignRequest computes canonical Paymos Merchant API v1 HMAC-SHA256 headers
// while enforcing credential pair validation, 6-pass percent-decoded path &
// route/role/env checks, and zeroing temporary secret buffers.
func SignRequest(apiKey, apiSecret string, timestamp int64, method, path, query string, body []byte) (SignedRequest, error) {
	meta, err := ValidateCredentialPair(apiKey, apiSecret)
	if err != nil {
		return SignedRequest{}, err
	}
	cleanPath, err := ValidateAPIPath(path)
	if err != nil {
		return SignedRequest{}, err
	}
	if err := ValidateKeyForRoute(meta, cleanPath); err != nil {
		return SignedRequest{}, err
	}
	canonical, err := BuildStringToSign(timestamp, method, cleanPath, query, body)
	if err != nil {
		return SignedRequest{}, err
	}

	tsStr := strconv.FormatInt(timestamp, 10)
	bodyHash := SHA256BodyHash(body)

	secretBytes := []byte(apiSecret)
	defer ZeroBytes(secretBytes)
	mac := hmac.New(sha256.New, secretBytes)
	_, _ = mac.Write([]byte(canonical))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	auth := AuthorizationSchemePrefix + apiKey + ":" + sig

	return SignedRequest{
		Timestamp:     tsStr,
		BodySHA256:    bodyHash,
		StringToSign:  canonical,
		Signature:     sig,
		Authorization: auth,
		Headers: map[string]string{
			AuthorizationHeader:    auth,
			RequestTimestampHeader: tsStr,
		},
	}, nil
}

func isAlphaASCIIString(s string) bool {
	if len(s) == 0 || len(s) > MaxHTTPMethodLength {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return false
		}
	}
	return true
}
