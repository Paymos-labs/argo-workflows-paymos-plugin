package paymos

import (
	"encoding/json"
	"math/bits"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// Redacted is the canonical redaction replacement marker.
	Redacted = "[REDACTED]"

	// DefaultEllipsis is the default truncation suffix for RedactAndTruncate.
	DefaultEllipsis = "..."

	// MinExplicitSecretLength is the minimum rune length for explicit caller
	// secrets passed to RedactSecrets to avoid corrupting short prose tokens.
	MinExplicitSecretLength = 6

	// MaxCredentialLength is the maximum permitted length in bytes for API keys,
	// API secrets, and webhook signing secrets.
	MaxCredentialLength = 256

	// MaxDecodePasses is the maximum bounded number of escape-decoding passes
	// before failing closed on deeply nested escape evasion.
	MaxDecodePasses = 6

	maxChallengeParamLen       = 17 // len("error_description")
	maxChallengeValueLen       = 128
	maxUnquotedChallengeValLen = 64
	maxNFIntermediates         = 16
	maxAuthVisPrefix           = 64
	maxDerivedViewRunes        = 3_000_000
)

var (
	credentialPrefixes = []string{
		"pk_live_", "pk_test_",
		"rk_live_", "rk_test_",
		"sk_live_", "sk_test_",
		"rs_live_", "rs_test_",
		"whsec_", "wgt_",
	}

	shortAnchoredPrefixes = []string{
		"pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_",
	}

	authProseStopwords = map[string]struct{}{
		"authentication": {}, "authorization": {}, "basic": {}, "bearer": {},
		"credentials": {}, "credential": {}, "token": {}, "tokens": {},
		"header": {}, "headers": {}, "scheme": {}, "signature": {},
		"signing": {}, "secret": {}, "verification": {}, "digest": {},
		"validation": {}, "setup": {}, "mode": {}, "access": {},
		"auth": {}, "request": {}, "payload": {}, "mismatch": {},
		"missing": {}, "invalid": {}, "required": {}, "failed": {},
		"error": {}, "paymos": {}, "expired": {}, "expiration": {},
		"revoked": {}, "refreshed": {}, "format": {}, "type": {},
		"prefix": {}, "length": {}, "status": {},
	}

	challengeParamNames = map[string]struct{}{
		"realm":             {},
		"charset":           {},
		"error":             {},
		"error_description": {},
		"error_uri":         {},
		"scope":             {},
	}

	redactedRunes = []rune(Redacted)
	redactedUpper = strings.ToUpper(Redacted)
)

// mappedView stores compact 13-byte-per-rune views (int32 offsets + int8 quote level)
// keeping worst-case memory strictly bounded well below a 128 MiB sidecar container limit.
type mappedView struct {
	runes      []rune
	origStarts []int32
	origEnds   []int32
	bsLevel    []int8 // 0 = raw quote or non-quote; 1..MaxDecodePasses = decoded from \" / \' on that pass
}

type byteSpan struct {
	start int
	end   int
}

type ctrlStringWatermark struct {
	nextTerm int
	termEnd  int
}

type csKind uint8

const (
	csKindNone csKind = 0
	csKindOSC  csKind = 1 << 0 // \x1b] / 0x9D
	csKindDCS  csKind = 1 << 1 // \x1bP / 0x90
	csKindSOS  csKind = 1 << 2 // \x1bX / 0x98
	csKindPM   csKind = 1 << 3 // \x1b^ / 0x9E
	csKindAPC  csKind = 1 << 4 // \x1b_ / 0x9F
)

var allCSKinds = []csKind{csKindOSC, csKindDCS, csKindSOS, csKindPM, csKindAPC}

func isASCIIAlpha(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isASCIILower(r rune) bool { return r >= 'a' && r <= 'z' }
func isASCIIUpper(r rune) bool { return r >= 'A' && r <= 'Z' }
func isASCIIDigit(r rune) bool { return r >= '0' && r <= '9' }
func isASCIIAlnum(r rune) bool { return isASCIIAlpha(r) || isASCIIDigit(r) }

func isHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func hexRuneVal(r rune) int {
	switch {
	case r >= '0' && r <= '9':
		return int(r - '0')
	case r >= 'a' && r <= 'f':
		return int(r-'a') + 10
	case r >= 'A' && r <= 'F':
		return int(r-'A') + 10
	default:
		return -1
	}
}

func isPrintableASCIIOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

func isDisallowedControlRune(r rune) bool {
	return r <= 0x1F || (r >= 0x7F && r <= 0x9F) || r == 0x2028 || r == 0x2029
}

func isRawC1SequenceByte(b byte) bool {
	return b == 0x90 || b == 0x98 || b == 0x9B || b == 0x9C || b == 0x9D || b == 0x9E || b == 0x9F
}

func classify7BitCSKind(b byte) (kind csKind, allowBEL bool) {
	switch b {
	case ']':
		return csKindOSC, true
	case 'P':
		return csKindDCS, false
	case 'X':
		return csKindSOS, false
	case '^':
		return csKindPM, false
	case '_':
		return csKindAPC, false
	default:
		return csKindNone, false
	}
}

func classifyC1CSKind(r rune) (kind csKind, allowBEL bool) {
	switch r {
	case 0x9D:
		return csKindOSC, true
	case 0x90:
		return csKindDCS, false
	case 0x98:
		return csKindSOS, false
	case 0x9E:
		return csKindPM, false
	case 0x9F:
		return csKindAPC, false
	default:
		return csKindNone, false
	}
}

func is2ByteECMA48ESCByte(b byte) bool {
	if b < 0x30 || b > 0x7E {
		return false
	}
	switch b {
	case '[', ']', 'P', 'X', '^', '_':
		return false
	default:
		return true
	}
}

func isCredentialDelimiter(r rune) bool {
	switch r {
	case '"', '\'', '`', '<', '>', ',', ';', '(', ')', '[', ']', '{', '}', '\\', '&':
		return true
	default:
		return false
	}
}

func isCredentialBodyRune(r rune) bool {
	return r > 0x20 && r < 0x7F && !isCredentialDelimiter(r)
}

func isAuthTokenRune(r rune) bool {
	return r > 0x20 && r < 0x7F && !isCredentialDelimiter(r)
}

func isBasicTokenRune(r rune) bool {
	return isASCIIAlnum(r) || r == '+' || r == '/' || r == '=' || r == ':' || r == '-' || r == '_'
}

func isBasicTrailingDelimiter(r rune) bool {
	switch r {
	case '@', '?', '!', '#', '$', '*', '~', '|', '^':
		return true
	default:
		return false
	}
}

func isAuthSeparator(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f' || r == '+'
}

func isV1Whitespace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f'
}

func isChallengeValueBadStart(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', ',', ';', ':', '}', ']', ')', '"', '\'', '\\', '<', '>', '&':
		return true
	default:
		return false
	}
}

func isChallengeAfterCloseOK(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', ',', ';', ')', ']', '}', '"', '\'':
		return true
	default:
		return false
	}
}

func isStrictUnquotedChallengeValue(tok []rune) bool {
	if len(tok) == 0 || len(tok) > maxUnquotedChallengeValLen {
		return false
	}
	dots := 0
	for _, r := range tok {
		if r == '.' {
			dots++
			if dots >= 2 {
				return false
			}
			continue
		}
		if isASCIIAlnum(r) {
			continue
		}
		switch r {
		case '!', '#', '$', '%', '&', '\'', '*', '-', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func startsWithASCIICIRunes(runes []rune, offset int, targetLower string) bool {
	tLen := len(targetLower)
	if offset < 0 || offset+tLen > len(runes) {
		return false
	}
	for k := 0; k < tLen; k++ {
		c := runes[offset+k]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != rune(targetLower[k]) {
			return false
		}
	}
	return true
}

func startsWithASCIICIString(s string, offset int, targetLower string) bool {
	tLen := len(targetLower)
	if offset < 0 || offset+tLen > len(s) {
		return false
	}
	for k := 0; k < tLen; k++ {
		c := s[offset+k]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != targetLower[k] {
			return false
		}
	}
	return true
}

func startsWithRunes(runes []rune, offset int, target []rune) bool {
	if offset < 0 || offset+len(target) > len(runes) {
		return false
	}
	for k, tr := range target {
		if runes[offset+k] != tr {
			return false
		}
	}
	return true
}

// ContainsControlChar reports whether s contains C0 controls (0x00..0x1F),
// DEL (0x7F), C1 controls (0x80..0x9F), or Unicode line/paragraph separators (U+2028/U+2029).
func ContainsControlChar(s string) bool {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b := s[i]
			if b <= 0x1F || (b >= 0x7F && b <= 0x9F) {
				return true
			}
			i++
			continue
		}
		if isDisallowedControlRune(r) {
			return true
		}
		i += size
	}
	return false
}

// ContainsLoneSurrogate reports whether s contains invalid UTF-8 bytes
// (including WTF-8 encoded UTF-16 surrogate code points U+D800..U+DFFF).
func ContainsLoneSurrogate(s string) bool {
	return !utf8.ValidString(s)
}

// ContainsRawLoneJSONSurrogate reports whether raw JSON text contains an
// unpaired \uD800..\uDFFF escape sequence.
func ContainsRawLoneJSONSurrogate(s string) bool {
	n := len(s)
	for i := 0; i < n; i++ {
		if s[i] != '\\' {
			continue
		}
		bsStart := i
		for i < n && s[i] == '\\' {
			i++
		}
		if (i-bsStart)%2 == 0 || i >= n {
			i--
			continue
		}
		if (s[i] == 'u' || s[i] == 'U') && i+4 < n && isNHexString(s, i+1, 4) {
			v, err := strconv.ParseUint(s[i+1:i+5], 16, 32)
			if err != nil {
				continue
			}
			cu := uint32(v)
			if cu >= 0xD800 && cu <= 0xDBFF {
				if i+10 < n && s[i+5] == '\\' && (s[i+6] == 'u' || s[i+6] == 'U') && isNHexString(s, i+7, 4) {
					v2, err2 := strconv.ParseUint(s[i+7:i+11], 16, 32)
					if err2 == nil && v2 >= 0xDC00 && v2 <= 0xDFFF {
						i += 10
						continue
					}
				}
				return true
			}
			if cu >= 0xDC00 && cu <= 0xDFFF {
				return true
			}
		}
	}
	return false
}

func isNHexString(s string, start, count int) bool {
	if start+count > len(s) {
		return false
	}
	for k := start; k < start+count; k++ {
		if !isHexRune(rune(s[k])) {
			return false
		}
	}
	return true
}

// ContainsWhitespaceOrControl reports whether s contains whitespace or disallowed controls.
func ContainsWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || isDisallowedControlRune(r) {
			return true
		}
	}
	return false
}

// ContainsAnchoredSecretPrefix reports whether s contains a Paymos credential
// prefix (pk_, rk_, sk_, rs_, whsec_, wgt_) anchored at start-of-string or after
// any non-ASCII-alphanumeric separator.
func ContainsAnchoredSecretPrefix(s string) bool {
	if len(s) < 3 {
		return false
	}
	n := len(s)
	for i := 0; i <= n-3; i++ {
		if i > 0 && isASCIIAlnum(rune(s[i-1])) {
			continue
		}
		b := s[i]
		if b != 'p' && b != 'P' && b != 'r' && b != 'R' && b != 's' && b != 'S' && b != 'w' && b != 'W' {
			continue
		}
		for _, pref := range shortAnchoredPrefixes {
			if startsWithASCIICIString(s, i, pref) {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Strictly O(N) ECMA-48 control-string & ANSI scrubbing with monotonic watermarks
// ---------------------------------------------------------------------------

func scanControlStringTermBytes(text string, bodyStart int, allowBEL bool, wm *ctrlStringWatermark) (int, bool) {
	n := len(text)
	if wm != nil && bodyStart <= wm.nextTerm {
		if wm.termEnd >= 0 {
			return wm.termEnd, true
		}
		if bodyStart < wm.nextTerm {
			return 0, false
		}
	}
	j := bodyStart
	for j < n {
		b := text[j]
		if b < 0x80 {
			if allowBEL && b == 0x07 {
				if wm != nil {
					wm.nextTerm = j
					wm.termEnd = j + 1
				}
				return j + 1, true
			}
			if b == 0x1B {
				if j+1 < n && text[j+1] == '\\' {
					if wm != nil {
						wm.nextTerm = j
						wm.termEnd = j + 2
					}
					return j + 2, true
				}
				if wm != nil {
					wm.nextTerm = j
					wm.termEnd = -1
				}
				return 0, false
			}
			if b == '\n' || b == '\r' {
				if wm != nil {
					wm.nextTerm = j
					wm.termEnd = -1
				}
				return 0, false
			}
			j++
			continue
		}

		r, size := utf8.DecodeRuneInString(text[j:])
		if r == utf8.RuneError && size == 1 {
			if b == 0x9C {
				if wm != nil {
					wm.nextTerm = j
					wm.termEnd = j + 1
				}
				return j + 1, true
			}
			if b == 0x90 || b == 0x98 || b == 0x9B || b == 0x9D || b == 0x9E || b == 0x9F {
				if wm != nil {
					wm.nextTerm = j
					wm.termEnd = -1
				}
				return 0, false
			}
			j++
			continue
		}
		if r == 0x9C {
			if wm != nil {
				wm.nextTerm = j
				wm.termEnd = j + size
			}
			return j + size, true
		}
		if r == 0x90 || r == 0x98 || r == 0x9B || r == 0x9D || r == 0x9E || r == 0x9F {
			if wm != nil {
				wm.nextTerm = j
				wm.termEnd = -1
			}
			return 0, false
		}
		j += size
	}
	if wm != nil {
		wm.nextTerm = n
		wm.termEnd = -1
	}
	return 0, false
}

func consumeCSITailBytes(text string, start, fallback int) int {
	n := len(text)
	j := start
	for j < n && text[j] >= 0x30 && text[j] <= 0x3F {
		j++
	}
	for j < n && text[j] >= 0x20 && text[j] <= 0x2F {
		j++
	}
	if j < n {
		if strings.HasPrefix(text[j:], Redacted) {
			return j
		}
		if text[j] >= 0x40 && text[j] <= 0x7E {
			return j + 1
		}
	}
	return fallback
}

func consume7BitESCString(text string, i int, oscWM, stWM *ctrlStringWatermark) int {
	n := len(text)
	if i+1 >= n {
		return i + 1
	}
	if strings.HasPrefix(text[i+1:], Redacted) {
		return i + 1
	}
	next := text[i+1]
	if next == '[' {
		return consumeCSITailBytes(text, i+2, i+1)
	}
	if kind, allowBEL := classify7BitCSKind(next); kind != csKindNone {
		wm := stWM
		if allowBEL {
			wm = oscWM
		}
		if end, ok := scanControlStringTermBytes(text, i+2, allowBEL, wm); ok {
			return end
		}
		return i + 1
	}
	if next >= 0x20 && next <= 0x2F {
		j := i + 1
		for j < n && j-(i+1) < maxNFIntermediates && text[j] >= 0x20 && text[j] <= 0x2F {
			j++
		}
		if j < n {
			if strings.HasPrefix(text[j:], Redacted) {
				return j
			}
			if text[j] >= 0x30 && text[j] <= 0x7E {
				return j + 1
			}
		}
		return i + 1
	}
	if is2ByteECMA48ESCByte(next) {
		return i + 2
	}
	return i + 1
}

// ScrubControlChars strips ANSI CSI, OSC/DCS/SOS/PM/APC control strings,
// ECMA-48 nF and 2-byte ESC sequences (7-bit ESC, UTF-8 C1, and raw 8-bit C1),
// invalid UTF-8 / lone UTF-16 surrogates, and C0/DEL/C1 controls in strict O(N)
// time while protecting "[REDACTED]" markers against CSI fusion.
func ScrubControlChars(text string) string {
	if text == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(text))
	n := len(text)
	oscWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1}
	stWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1}

	for i := 0; i < n; {
		b := text[i]
		if b == 0x1B {
			i = consume7BitESCString(text, i, &oscWM, &stWM)
			continue
		}
		if b < 0x80 {
			if b == '\r' && i+1 < n && text[i+1] == '\n' {
				out.WriteByte(' ')
				i += 2
				continue
			}
			if b == '\r' || b == '\n' || b == '\t' {
				out.WriteByte(' ')
			} else if b >= 0x20 && b != 0x7F {
				out.WriteByte(b)
			}
			i++
			continue
		}

		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			if b == 0x9B {
				i = consumeCSITailBytes(text, i+1, i+1)
				continue
			}
			if kind, allowBEL := classifyC1CSKind(rune(b)); kind != csKindNone {
				wm := &stWM
				if allowBEL {
					wm = &oscWM
				}
				if end, ok := scanControlStringTermBytes(text, i+1, allowBEL, wm); ok {
					i = end
				} else {
					i++
				}
				continue
			}
			i++
			continue
		}
		if r == 0x9B {
			i = consumeCSITailBytes(text, i+size, i+size)
			continue
		}
		if kind, allowBEL := classifyC1CSKind(r); kind != csKindNone {
			wm := &stWM
			if allowBEL {
				wm = &oscWM
			}
			if end, ok := scanControlStringTermBytes(text, i+size, allowBEL, wm); ok {
				i = end
			} else {
				i += size
			}
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			out.WriteByte(' ')
		} else if !isDisallowedControlRune(r) {
			out.WriteRune(r)
		}
		i += size
	}
	return out.String()
}

// MaskKey returns a log-safe masked representation of a Paymos key (e.g. "pk_test_****")
// and returns "****" for unrecognized non-empty strings so arbitrary secrets never leak.
func MaskKey(key string) string {
	if strings.TrimSpace(key) == "" {
		return "(not configured)"
	}
	if ContainsControlChar(key) || ContainsLoneSurrogate(key) {
		return "(invalid)"
	}
	scrubbed := strings.TrimSpace(ScrubControlChars(key))
	if scrubbed == "" {
		return "(not configured)"
	}
	for _, pref := range credentialPrefixes {
		if startsWithASCIICIString(scrubbed, 0, pref) {
			return scrubbed[:len(pref)] + "****"
		}
	}
	return "****"
}

// ---------------------------------------------------------------------------
// Multi-pass O(N) escape decoder (strictly linear on 64 KB+ backslash runs)
// ---------------------------------------------------------------------------

func isValidPercentRunes(r []rune, i int) bool {
	return i+2 < len(r) && r[i] == '%' && isHexRune(r[i+1]) && isHexRune(r[i+2])
}

func isNHexRunes(r []rune, start, count int) bool {
	if start+count > len(r) {
		return false
	}
	for k := start; k < start+count; k++ {
		if !isHexRune(r[k]) {
			return false
		}
	}
	return true
}

func parseBracedUnicode(r []rune, braceIdx int) (closeIdx int, cp rune, ok bool) {
	n := len(r)
	if braceIdx >= n || r[braceIdx] != '{' {
		return 0, 0, false
	}
	p := braceIdx + 1
	sawZero := false
	for p < n && r[p] == '0' {
		sawZero = true
		p++
	}
	sigStart := p
	sigDigits := 0
	for p < n && sigDigits < 6 && isHexRune(r[p]) {
		p++
		sigDigits++
	}
	if (!sawZero && sigDigits == 0) || p >= n || r[p] != '}' {
		return 0, 0, false
	}
	var val uint32
	for k := sigStart; k < p; k++ {
		val = (val << 4) | uint32(hexRuneVal(r[k]))
	}
	if val > 0x10FFFF {
		return 0, 0, false
	}
	return p, rune(val), true
}

func parse8HexUnicode(r []rune, start int) (cp rune, ok bool) {
	if !isNHexRunes(r, start, 8) {
		return 0, false
	}
	var val uint32
	for k := start; k < start+8; k++ {
		val = (val << 4) | uint32(hexRuneVal(r[k]))
	}
	if val > 0x10FFFF {
		return 0, false
	}
	return rune(val), true
}

func jsonControlEscape(r rune) (rune, bool) {
	switch r {
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case 'b':
		return '\b', true
	case 'f':
		return '\f', true
	default:
		return 0, false
	}
}

func isNonQuoteBackslashEscapeTarget(r []rune, idx int) bool {
	if idx >= len(r) {
		return false
	}
	nxt := r[idx]
	if nxt == '/' {
		return true
	}
	if _, ok := jsonControlEscape(nxt); ok {
		return true
	}
	if (nxt == 'x' || nxt == 'X') && isNHexRunes(r, idx+1, 2) {
		return true
	}
	if nxt == 'U' {
		if _, ok := parse8HexUnicode(r, idx+1); ok {
			return true
		}
	}
	if nxt == 'u' || nxt == 'U' {
		if isNHexRunes(r, idx+1, 4) {
			return true
		}
		if _, _, ok := parseBracedUnicode(r, idx+1); ok {
			return true
		}
	}
	return false
}

func hasDecodableEscape(r []rune) bool {
	n := len(r)
	for i := 0; i < n; i++ {
		ch := r[i]
		if ch == '%' && isValidPercentRunes(r, i) {
			return true
		}
		if ch == '\\' {
			bsStart := i
			for i < n && r[i] == '\\' {
				i++
			}
			k := i - bsStart
			if i >= n {
				return false
			}
			nxt := r[i]
			if nxt == '"' || nxt == '\'' {
				if k%2 == 1 {
					return true
				}
			} else if isNonQuoteBackslashEscapeTarget(r, i) {
				return true
			}
			i--
		}
	}
	return false
}

func buildInitialView(text string) mappedView {
	n := len(text)
	runes := make([]rune, 0, n)
	starts := make([]int32, 0, n)
	ends := make([]int32, 0, n)
	levels := make([]int8, 0, n)
	for i := 0; i < n; {
		b := text[i]
		if b < 0x80 {
			runes = append(runes, rune(b))
			starts = append(starts, int32(i))
			ends = append(ends, int32(i+1))
			levels = append(levels, 0)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			if isRawC1SequenceByte(b) {
				r = rune(b)
			}
		}
		runes = append(runes, r)
		starts = append(starts, int32(i))
		ends = append(ends, int32(i+size))
		levels = append(levels, 0)
		i += size
	}
	return mappedView{runes: runes, origStarts: starts, origEnds: ends, bsLevel: levels}
}

func decodeOneMappedPass(view mappedView, passNum int) (mappedView, bool) {
	s := view.runes
	inStarts := view.origStarts
	inEnds := view.origEnds
	inLevels := view.bsLevel
	n := len(s)

	outRunes := make([]rune, 0, n)
	outStarts := make([]int32, 0, n)
	outEnds := make([]int32, 0, n)
	outLevels := make([]int8, 0, n)
	changed := false
	pLevel := int8(passNum)

	for i := 0; i < n; {
		ch := s[i]

		// 1. Backslash runs processed strictly in O(k) — zero O(N^2) rescanning.
		if ch == '\\' {
			bsEnd := i
			for bsEnd < n && s[bsEnd] == '\\' {
				bsEnd++
			}
			k := bsEnd - i
			if bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'') {
				if k%2 == 0 {
					outRunes = append(outRunes, s[i:bsEnd]...)
					outStarts = append(outStarts, inStarts[i:bsEnd]...)
					outEnds = append(outEnds, inEnds[i:bsEnd]...)
					outLevels = append(outLevels, inLevels[i:bsEnd]...)
					i = bsEnd
					continue
				}
				if k%4 == 1 {
					litPairs := (k - 1) / 2
					for m := 0; m < litPairs; m++ {
						outRunes = append(outRunes, '\\')
						outStarts = append(outStarts, inStarts[i+m*2])
						outEnds = append(outEnds, inEnds[i+m*2+1])
						outLevels = append(outLevels, 0)
					}
					outRunes = append(outRunes, s[bsEnd])
					outStarts = append(outStarts, inStarts[bsEnd-1])
					outEnds = append(outEnds, inEnds[bsEnd])
					outLevels = append(outLevels, pLevel)
					changed = true
					i = bsEnd + 1
					continue
				}
				newCount := (k - 1) / 2
				for m := 0; m < newCount; m++ {
					st := inStarts[i+m*2]
					en := inEnds[i+m*2+1]
					if m == newCount-1 {
						en = inEnds[bsEnd-1]
					}
					outRunes = append(outRunes, '\\')
					outStarts = append(outStarts, st)
					outEnds = append(outEnds, en)
					outLevels = append(outLevels, 0)
				}
				changed = true
				i = bsEnd
				continue
			}

			if k >= 2 {
				if bsEnd < n && isNonQuoteBackslashEscapeTarget(s, bsEnd) {
					pairs := k / 2
					for m := 0; m < pairs; m++ {
						outRunes = append(outRunes, '\\')
						outStarts = append(outStarts, inStarts[i+m*2])
						outEnds = append(outEnds, inEnds[i+m*2+1])
						outLevels = append(outLevels, 0)
					}
					changed = true
					i += pairs * 2
					continue
				}
				outRunes = append(outRunes, s[i:bsEnd]...)
				outStarts = append(outStarts, inStarts[i:bsEnd]...)
				outEnds = append(outEnds, inEnds[i:bsEnd]...)
				outLevels = append(outLevels, inLevels[i:bsEnd]...)
				i = bsEnd
				continue
			}
		}

		// 2. Braced Unicode escape \u{000...H}
		if ch == '\\' && i+1 < n && (s[i+1] == 'u' || s[i+1] == 'U') {
			if closeIdx, cp, ok := parseBracedUnicode(s, i+2); ok {
				emitted := cp
				if cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) {
					emitted = utf8.RuneError
				}
				outRunes = append(outRunes, emitted)
				outStarts = append(outStarts, inStarts[i])
				outEnds = append(outEnds, inEnds[closeIdx])
				outLevels = append(outLevels, 0)
				changed = true
				i = closeIdx + 1
				continue
			}
		}

		// 3a. 8-hex Unicode escape \UXXXXXXXX
		if ch == '\\' && i+1 < n && s[i+1] == 'U' && isNHexRunes(s, i+2, 8) {
			cp8, ok := parse8HexUnicode(s, i+2)
			emitted := utf8.RuneError
			if ok && !(cp8 >= 0xD800 && cp8 <= 0xDFFF) {
				emitted = cp8
			}
			outRunes = append(outRunes, emitted)
			outStarts = append(outStarts, inStarts[i])
			outEnds = append(outEnds, inEnds[i+9])
			outLevels = append(outLevels, 0)
			changed = true
			i += 10
			continue
		}

		// 3b. 4-hex Unicode escape \uXXXX (combining valid UTF-16 surrogate pairs)
		if ch == '\\' && i+1 < n && (s[i+1] == 'u' || s[i+1] == 'U') && isNHexRunes(s, i+2, 4) {
			cu := (hexRuneVal(s[i+2]) << 12) | (hexRuneVal(s[i+3]) << 8) | (hexRuneVal(s[i+4]) << 4) | hexRuneVal(s[i+5])
			if cu >= 0xD800 && cu <= 0xDBFF &&
				i+11 < n && s[i+6] == '\\' && (s[i+7] == 'u' || s[i+7] == 'U') && isNHexRunes(s, i+8, 4) {
				lo := (hexRuneVal(s[i+8]) << 12) | (hexRuneVal(s[i+9]) << 8) | (hexRuneVal(s[i+10]) << 4) | hexRuneVal(s[i+11])
				if lo >= 0xDC00 && lo <= 0xDFFF {
					combined := rune(0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00))
					outRunes = append(outRunes, combined)
					outStarts = append(outStarts, inStarts[i])
					outEnds = append(outEnds, inEnds[i+11])
					outLevels = append(outLevels, 0)
					changed = true
					i += 12
					continue
				}
			}
			emitted := rune(cu)
			if cu >= 0xD800 && cu <= 0xDFFF {
				emitted = utf8.RuneError
			}
			outRunes = append(outRunes, emitted)
			outStarts = append(outStarts, inStarts[i])
			outEnds = append(outEnds, inEnds[i+5])
			outLevels = append(outLevels, 0)
			changed = true
			i += 6
			continue
		}

		// 4. 2-hex escape \xXX
		if ch == '\\' && i+1 < n && (s[i+1] == 'x' || s[i+1] == 'X') && isNHexRunes(s, i+2, 2) {
			cp := rune((hexRuneVal(s[i+2]) << 4) | hexRuneVal(s[i+3]))
			outRunes = append(outRunes, cp)
			outStarts = append(outStarts, inStarts[i])
			outEnds = append(outEnds, inEnds[i+3])
			outLevels = append(outLevels, 0)
			changed = true
			i += 4
			continue
		}

		// 5. JSON escaped slash \/ and single-char control escapes
		if ch == '\\' && i+1 < n {
			nxt := s[i+1]
			if nxt == '/' {
				outRunes = append(outRunes, nxt)
				outStarts = append(outStarts, inStarts[i])
				outEnds = append(outEnds, inEnds[i+1])
				outLevels = append(outLevels, 0)
				changed = true
				i += 2
				continue
			}
			if ctrl, ok := jsonControlEscape(nxt); ok {
				outRunes = append(outRunes, ctrl)
				outStarts = append(outStarts, inStarts[i])
				outEnds = append(outEnds, inEnds[i+1])
				outLevels = append(outLevels, 0)
				changed = true
				i += 2
				continue
			}
		}

		// 6. Percent-encoding %XX
		if ch == '%' && isValidPercentRunes(s, i) {
			bVal := (hexRuneVal(s[i+1]) << 4) | hexRuneVal(s[i+2])
			if bVal < 0x80 {
				outRunes = append(outRunes, rune(bVal))
				outStarts = append(outStarts, inStarts[i])
				outEnds = append(outEnds, inEnds[i+2])
				outLevels = append(outLevels, 0)
				changed = true
				i += 3
				continue
			}
			runStart := i
			rawBytes := make([]byte, 0, 8)
			for i < n && isValidPercentRunes(s, i) {
				b := (hexRuneVal(s[i+1]) << 4) | hexRuneVal(s[i+2])
				if b < 0x80 {
					break
				}
				rawBytes = append(rawBytes, byte(b))
				i += 3
			}
			for bi := 0; bi < len(rawBytes); {
				dr, dsz := utf8.DecodeRune(rawBytes[bi:])
				if dr != utf8.RuneError || dsz != 1 {
					origPos := runStart + 3*bi
					origEndPos := runStart + 3*(bi+dsz) - 1
					outRunes = append(outRunes, dr)
					outStarts = append(outStarts, inStarts[origPos])
					outEnds = append(outEnds, inEnds[origEndPos])
					outLevels = append(outLevels, 0)
					changed = true
					bi += dsz
					continue
				}
				origPos := runStart + 3*bi
				if rb := rawBytes[bi]; rb >= 0x80 && rb <= 0x9F {
					outRunes = append(outRunes, rune(rb))
					outStarts = append(outStarts, inStarts[origPos])
					outEnds = append(outEnds, inEnds[origPos+2])
					outLevels = append(outLevels, 0)
					changed = true
					bi++
					continue
				}
				// Invalid standalone non-UTF-8 byte (0xA0..0xFF, e.g. "%aa" in "100%aaaa..."):
				// preserve the original %XX runes literally instead of turning them into a
				// skippable U+FFFD control rune.
				outRunes = append(outRunes, s[origPos], s[origPos+1], s[origPos+2])
				outStarts = append(outStarts, inStarts[origPos], inStarts[origPos+1], inStarts[origPos+2])
				outEnds = append(outEnds, inEnds[origPos], inEnds[origPos+1], inEnds[origPos+2])
				outLevels = append(outLevels, inLevels[origPos], inLevels[origPos+1], inLevels[origPos+2])
				bi++
			}
			continue
		}

		outRunes = append(outRunes, ch)
		outStarts = append(outStarts, inStarts[i])
		outEnds = append(outEnds, inEnds[i])
		outLevels = append(outLevels, inLevels[i])
		i++
	}

	return mappedView{runes: outRunes, origStarts: outStarts, origEnds: outEnds, bsLevel: outLevels}, changed
}

func runesEqual(a, b []rune) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func scanControlStringTermRunes(s []rune, bodyStart int, allowBEL bool, wm *ctrlStringWatermark) (int, bool) {
	n := len(s)
	if wm != nil && bodyStart <= wm.nextTerm {
		if wm.termEnd >= 0 {
			return wm.termEnd, true
		}
		if bodyStart < wm.nextTerm {
			return 0, false
		}
	}
	j := bodyStart
	for j < n {
		c := s[j]
		if (allowBEL && c == 0x07) || c == 0x9C {
			if wm != nil {
				wm.nextTerm = j
				wm.termEnd = j + 1
			}
			return j + 1, true
		}
		if c == 0x1B {
			if j+1 < n && s[j+1] == '\\' {
				if wm != nil {
					wm.nextTerm = j
					wm.termEnd = j + 2
				}
				return j + 2, true
			}
			if wm != nil {
				wm.nextTerm = j
				wm.termEnd = -1
			}
			return 0, false
		}
		if c == 0x90 || c == 0x98 || c == 0x9B || c == 0x9D || c == 0x9E || c == 0x9F || c == '\n' || c == '\r' {
			if wm != nil {
				wm.nextTerm = j
				wm.termEnd = -1
			}
			return 0, false
		}
		j++
	}
	if wm != nil {
		wm.nextTerm = n
		wm.termEnd = -1
	}
	return 0, false
}

func inspectViewEscapes(v mappedView) (csMask csKind, hasESCOrCSI bool) {
	s := v.runes
	n := len(s)
	for i := 0; i < n; i++ {
		r := s[i]
		if r == 0x1B {
			hasESCOrCSI = true
			if i+1 < n && s[i+1] < 0x80 {
				if k, _ := classify7BitCSKind(byte(s[i+1])); k != csKindNone {
					csMask |= k
				}
			}
		} else if r == 0x9B {
			hasESCOrCSI = true
		} else if r >= 0x90 && r <= 0x9F {
			if k, _ := classifyC1CSKind(r); k != csKindNone {
				csMask |= k
			}
		}
	}
	return csMask, hasESCOrCSI
}

func stripTerminatedControlStrings(view mappedView, unwrapKind csKind) (mappedView, bool) {
	s := view.runes
	inStarts := view.origStarts
	inEnds := view.origEnds
	inLevels := view.bsLevel
	n := len(s)

	outRunes := make([]rune, 0, n)
	outStarts := make([]int32, 0, n)
	outEnds := make([]int32, 0, n)
	outLevels := make([]int8, 0, n)
	changed := false
	oscWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1}
	stWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1}

	for i := 0; i < n; {
		r := s[i]
		if r == 0x1B && i+1 < n && s[i+1] < 0x80 {
			if k, allowBEL := classify7BitCSKind(byte(s[i+1])); k != csKindNone {
				if k != unwrapKind {
					wm := &stWM
					if allowBEL {
						wm = &oscWM
					}
					if end, ok := scanControlStringTermRunes(s, i+2, allowBEL, wm); ok {
						changed = true
						i = end
						continue
					}
				}
			}
		} else if r >= 0x90 && r <= 0x9F {
			if k, allowBEL := classifyC1CSKind(r); k != csKindNone {
				if k != unwrapKind {
					wm := &stWM
					if allowBEL {
						wm = &oscWM
					}
					if end, ok := scanControlStringTermRunes(s, i+1, allowBEL, wm); ok {
						changed = true
						i = end
						continue
					}
				}
			}
		}
		outRunes = append(outRunes, r)
		outStarts = append(outStarts, inStarts[i])
		outEnds = append(outEnds, inEnds[i])
		outLevels = append(outLevels, inLevels[i])
		i++
	}
	return mappedView{runes: outRunes, origStarts: outStarts, origEnds: outEnds, bsLevel: outLevels}, changed
}

// buildCSIUnwrappedView builds a single O(N) view that strips standard SGR CSI
// sequences ([0-9;]*m) and splice controls completely, while stripping ONLY the
// introducers (\x1b[, \x9b) of non-SGR CSIs that actually carry parameter or
// intermediate bytes (e.g. "\x1b[256 " in "HMAC-SHA\x1b[256 mykey:SIG",
// "\x1b[1=" in "v\x1b[1=0123..."). Zero-param non-SGR CSIs (e.g. "\x1b[K",
// "\x1b[s") and non-CSI ESC sequences are preserved intact so the Optional-CSI
// Shift-Or NFA and explicit-secret trie can skip OR emit each independently.
func buildCSIUnwrappedView(view mappedView) (mappedView, bool) {
	s := view.runes
	inStarts := view.origStarts
	inEnds := view.origEnds
	inLevels := view.bsLevel
	n := len(s)

	outRunes := make([]rune, 0, n)
	outStarts := make([]int32, 0, n)
	outEnds := make([]int32, 0, n)
	outLevels := make([]int8, 0, n)
	changed := false

	for i := 0; i < n; {
		r := s[i]
		if r == 0x1B {
			if i+1 < n && s[i+1] == '[' {
				pStart := i + 2
				j := pStart
				for j < n && s[j] >= 0x30 && s[j] <= 0x3F {
					j++
				}
				intStart := j
				for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
					j++
				}
				if j < n && s[j] >= 0x40 && s[j] <= 0x7E {
					if isStandardSGRCSIRunes(s, pStart, intStart, j, s[j]) {
						changed = true
						i = j + 1
						continue
					}
					if j == pStart {
						// Complete zero-param non-SGR CSI (e.g. \x1b[K, \x1b[s): preserve
						// "\x1b[" + final byte together so Optional-CSI NFA/trie can skip-or-emit
						// and aborted "\x1b[" prefixes never re-fuse with following parameter bytes.
						outRunes = append(outRunes, s[i], s[i+1], s[j])
						outStarts = append(outStarts, inStarts[i], inStarts[i+1], inStarts[j])
						outEnds = append(outEnds, inEnds[i], inEnds[i+1], inEnds[j])
						outLevels = append(outLevels, inLevels[i], inLevels[i+1], inLevels[j])
						i = j + 1
						continue
					}
				}
				// Param/intermediate-bearing non-SGR CSI OR aborted "\x1b[" (e.g. "\x1b[\x1b[256 "):
				// strip ONLY "\x1b[" so payload bytes remain visible and never re-fuse.
				changed = true
				i += 2
				continue
			}
			// Non-CSI ESC: preserve intact for Optional-CSI NFA/trie & control-string strippers.
			outRunes = append(outRunes, r)
			outStarts = append(outStarts, inStarts[i])
			outEnds = append(outEnds, inEnds[i])
			outLevels = append(outLevels, inLevels[i])
			i++
			continue
		}
		if r == 0x9B {
			pStart := i + 1
			j := pStart
			for j < n && s[j] >= 0x30 && s[j] <= 0x3F {
				j++
			}
			intStart := j
			for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
				j++
			}
			if j < n && s[j] >= 0x40 && s[j] <= 0x7E {
				if isStandardSGRCSIRunes(s, pStart, intStart, j, s[j]) {
					changed = true
					i = j + 1
					continue
				}
				if j == pStart {
					// Complete zero-param C1 CSI (e.g. \xc2\x9bK, \xc2\x9bs): preserve intact.
					outRunes = append(outRunes, r, s[j])
					outStarts = append(outStarts, inStarts[i], inStarts[j])
					outEnds = append(outEnds, inEnds[i], inEnds[j])
					outLevels = append(outLevels, inLevels[i], inLevels[j])
					i = j + 1
					continue
				}
			}
			// Param/intermediate-bearing C1 CSI OR aborted 0x9B (e.g. "\xc2\x9b\xc2\x9b256 "):
			// strip ONLY 0x9B so payload bytes remain visible and never re-fuse.
			changed = true
			i++
			continue
		}
		if r == utf8.RuneError || r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t') {
			changed = true
			i++
			continue
		}
		outRunes = append(outRunes, r)
		outStarts = append(outStarts, inStarts[i])
		outEnds = append(outEnds, inEnds[i])
		outLevels = append(outLevels, inLevels[i])
		i++
	}
	return mappedView{runes: outRunes, origStarts: outStarts, origEnds: outEnds, bsLevel: outLevels}, changed
}

// buildExplicitStrippedView builds an O(N) ANSI/control-stripped view for explicit
// Aho-Corasick matching when caller secrets are provided.
func buildExplicitStrippedView(view mappedView) (mappedView, bool) {
	s := view.runes
	inStarts := view.origStarts
	inEnds := view.origEnds
	inLevels := view.bsLevel
	n := len(s)

	outRunes := make([]rune, 0, n)
	outStarts := make([]int32, 0, n)
	outEnds := make([]int32, 0, n)
	outLevels := make([]int8, 0, n)
	changed := false
	oscWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1}
	stWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1}

	for i := 0; i < n; {
		r := s[i]
		if r == 0x1B {
			changed = true
			if i+1 >= n {
				i++
				continue
			}
			nxt := s[i+1]
			if nxt == '[' {
				j := i + 2
				for j < n && s[j] >= 0x30 && s[j] <= 0x3F {
					j++
				}
				for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
					j++
				}
				if j < n && s[j] >= 0x40 && s[j] <= 0x7E {
					i = j + 1
				} else {
					i++
				}
				continue
			}
			if nxt < 0x80 {
				if k, allowBEL := classify7BitCSKind(byte(nxt)); k != csKindNone {
					wm := &stWM
					if allowBEL {
						wm = &oscWM
					}
					if end, ok := scanControlStringTermRunes(s, i+2, allowBEL, wm); ok {
						i = end
						continue
					}
					i++
					continue
				}
			}
			if nxt >= 0x20 && nxt <= 0x2F {
				j := i + 1
				for j < n && j-(i+1) < maxNFIntermediates && s[j] >= 0x20 && s[j] <= 0x2F {
					j++
				}
				if j < n && s[j] >= 0x30 && s[j] <= 0x7E {
					i = j + 1
					continue
				}
				i++
				continue
			}
			if nxt < 0x80 && is2ByteECMA48ESCByte(byte(nxt)) {
				i += 2
				continue
			}
			i++
			continue
		}
		if r == 0x9B {
			changed = true
			j := i + 1
			for j < n && s[j] >= 0x30 && s[j] <= 0x3F {
				j++
			}
			for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
				j++
			}
			if j < n && s[j] >= 0x40 && s[j] <= 0x7E {
				i = j + 1
			} else {
				i++
			}
			continue
		}
		if r == 0x90 || r == 0x98 || r == 0x9D || r == 0x9E || r == 0x9F {
			changed = true
			if _, allowBEL := classifyC1CSKind(r); true {
				wm := &stWM
				if allowBEL {
					wm = &oscWM
				}
				if end, ok := scanControlStringTermRunes(s, i+1, allowBEL, wm); ok {
					i = end
					continue
				}
			}
			i++
			continue
		}
		if r == utf8.RuneError || r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t') {
			changed = true
			i++
			continue
		}
		outRunes = append(outRunes, r)
		outStarts = append(outStarts, inStarts[i])
		outEnds = append(outEnds, inEnds[i])
		outLevels = append(outLevels, inLevels[i])
		i++
	}
	return mappedView{runes: outRunes, origStarts: outStarts, origEnds: outEnds, bsLevel: outLevels}, changed
}

func buildMappedViews(text string, includeControlViews bool) ([]mappedView, bool) {
	if len(text) > maxDerivedViewRunes {
		return nil, true
	}
	initial := buildInitialView(text)
	views := make([]mappedView, 0, MaxDecodePasses+4)
	views = append(views, initial)
	totalRunes := len(initial.runes)

	appendDecodes := func(start mappedView, startPass int) bool {
		cur := start
		for pass := startPass + 1; pass <= MaxDecodePasses; pass++ {
			if !hasDecodableEscape(cur.runes) {
				return false
			}
			nxt, changed := decodeOneMappedPass(cur, pass)
			if !changed || runesEqual(nxt.runes, cur.runes) {
				return false
			}
			totalRunes += len(nxt.runes)
			if totalRunes > maxDerivedViewRunes {
				return true
			}
			views = append(views, nxt)
			cur = nxt
			if pass == MaxDecodePasses && hasDecodableEscape(cur.runes) {
				probe, probeChanged := decodeOneMappedPass(cur, pass+1)
				if probeChanged && !runesEqual(probe.runes, cur.runes) {
					return true
				}
			}
		}
		return false
	}

	if strings.IndexByte(text, '\\') >= 0 || strings.IndexByte(text, '%') >= 0 {
		if appendDecodes(initial, 0) {
			return views, true
		}
	}

	if includeControlViews {
		appendUnwrapped := func(v mappedView) bool {
			if _, hasESCOrCSI := inspectViewEscapes(v); !hasESCOrCSI {
				return false
			}
			unwrapped, ch := buildCSIUnwrappedView(v)
			if !ch || len(unwrapped.runes) == 0 {
				return false
			}
			totalRunes += len(unwrapped.runes)
			if totalRunes > maxDerivedViewRunes {
				return true
			}
			views = append(views, unwrapped)
			return false
		}

		baseCount := len(views)
		for idx := 0; idx < baseCount; idx++ {
			base := views[idx]
			csMask, _ := inspectViewEscapes(base)

			if appendUnwrapped(base) {
				return views, true
			}

			if csMask == csKindNone {
				continue
			}
			if stripped, ch := stripTerminatedControlStrings(base, csKindNone); ch {
				totalRunes += len(stripped.runes)
				if totalRunes > maxDerivedViewRunes {
					return views, true
				}
				views = append(views, stripped)
				if appendUnwrapped(stripped) {
					return views, true
				}
				decStart := len(views)
				if appendDecodes(stripped, idx) {
					return views, true
				}
				for d := decStart; d < len(views); d++ {
					if appendUnwrapped(views[d]) {
						return views, true
					}
				}
			}
			if bits.OnesCount8(uint8(csMask)) >= 2 {
				for _, targetKind := range allCSKinds {
					if csMask&targetKind == 0 {
						continue
					}
					if stripped, ch := stripTerminatedControlStrings(base, targetKind); ch {
						totalRunes += len(stripped.runes)
						if totalRunes > maxDerivedViewRunes {
							return views, true
						}
						views = append(views, stripped)
						if appendUnwrapped(stripped) {
							return views, true
						}
						decStart := len(views)
						if appendDecodes(stripped, idx) {
							return views, true
						}
						for d := decStart; d < len(views); d++ {
							if appendUnwrapped(views[d]) {
								return views, true
							}
						}
					}
				}
			}
		}
	}

	return views, false
}

// ---------------------------------------------------------------------------
// Single-pass O(N) Optional-CSI Shift-Or bitmask NFA over all 15 built-in patterns
// ---------------------------------------------------------------------------

type patKind uint8

const (
	patCred patKind = iota
	patAuth
	patV1
)

type shiftOrPattern struct {
	text      string
	kind      patKind
	scheme    string
	length    int
	acceptBit uint16
	charMask  [128]uint16
}

const numShiftOrPatterns = 15

var (
	shiftOrPatterns  [numShiftOrPatterns]shiftOrPattern
	shiftOrStartMask [128]uint16
)

func init() {
	defs := [numShiftOrPatterns]struct {
		text   string
		kind   patKind
		scheme string
	}{
		{"pk_live_", patCred, ""},
		{"pk_test_", patCred, ""},
		{"rk_live_", patCred, ""},
		{"rk_test_", patCred, ""},
		{"sk_live_", patCred, ""},
		{"sk_test_", patCred, ""},
		{"rs_live_", patCred, ""},
		{"rs_test_", patCred, ""},
		{"whsec_", patCred, ""},
		{"wgt_", patCred, ""},
		{"hmac-sha256", patAuth, "hmac"},
		{"bearer", patAuth, "bearer"},
		{"basic", patAuth, "basic"},
		{"token", patAuth, "token"},
		{"v1", patV1, ""},
	}
	for idx, d := range defs {
		p := shiftOrPattern{
			text:      d.text,
			kind:      d.kind,
			scheme:    d.scheme,
			length:    len(d.text),
			acceptBit: uint16(1) << (len(d.text) - 1),
		}
		for pos := 0; pos < len(d.text); pos++ {
			ch := d.text[pos]
			p.charMask[ch] |= uint16(1) << pos
		}
		shiftOrPatterns[idx] = p
		shiftOrStartMask[d.text[0]] |= uint16(1) << idx
	}
}

type tokKind uint8

const (
	tokNormal tokKind = iota
	tokSkip
	tokOptional
)

type nfaToken struct {
	kind          tokKind
	emitRune      rune
	spanStart     int
	spanEnd       int
	nextI         int
	prevQuoteHint rune
	hasSpaceInter bool
	allHexCSILen  int
}

func isStandardSGRCSIRunes(s []rune, pStart, intStart, finIdx int, fin rune) bool {
	if fin != 'm' || intStart != finIdx {
		return false
	}
	for k := pStart; k < intStart; k++ {
		if !isASCIIDigit(s[k]) && s[k] != ';' {
			return false
		}
	}
	return true
}

func isAllHexNonSGRCSI(s []rune, pStart, intStart, finIdx int, fin rune) (int, bool) {
	if intStart != finIdx || !isHexRune(fin) {
		return 0, false
	}
	for k := pStart; k < intStart; k++ {
		if !isHexRune(s[k]) {
			return 0, false
		}
	}
	return (finIdx - pStart) + 1, true
}

func nextNFAToken(view mappedView, i int) nfaToken {
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	n := len(s)
	r := s[i]

	// 7-bit ESC sequences
	if r == 0x1B {
		if i+1 >= n {
			return nfaToken{kind: tokSkip, nextI: i + 1}
		}
		if startsWithRunes(s, i+1, redactedRunes) {
			return nfaToken{kind: tokSkip, nextI: i + 1}
		}
		nxt := s[i+1]
		if nxt == '[' {
			pStart := i + 2
			j := pStart
			for j < n && s[j] >= 0x30 && s[j] <= 0x3F {
				j++
			}
			intStart := j
			var interQuote rune
			hasSpace := false
			for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
				if s[j] == '"' || s[j] == '\'' {
					interQuote = s[j]
				}
				if s[j] == ' ' {
					hasSpace = true
				}
				j++
			}
			if j < n {
				if startsWithRunes(s, j, redactedRunes) {
					return nfaToken{kind: tokSkip, nextI: j}
				}
				if s[j] >= 0x40 && s[j] <= 0x7E {
					fin := s[j]
					if isStandardSGRCSIRunes(s, pStart, intStart, j, fin) {
						return nfaToken{kind: tokSkip, nextI: j + 1}
					}
					hexLen, _ := isAllHexNonSGRCSI(s, pStart, intStart, j, fin)
					return nfaToken{
						kind:          tokOptional,
						emitRune:      fin,
						spanStart:     int(os[i]),
						spanEnd:       int(oe[j]),
						nextI:         j + 1,
						prevQuoteHint: interQuote,
						hasSpaceInter: hasSpace,
						allHexCSILen:  hexLen,
					}
				}
			}
			return nfaToken{kind: tokSkip, nextI: i + 1}
		}
		if nxt >= 0x20 && nxt <= 0x2F {
			j := i + 1
			var interQuote rune
			hasSpace := false
			for j < n && j-(i+1) < maxNFIntermediates && s[j] >= 0x20 && s[j] <= 0x2F {
				if s[j] == '"' || s[j] == '\'' {
					interQuote = s[j]
				}
				if s[j] == ' ' {
					hasSpace = true
				}
				j++
			}
			if j < n {
				if startsWithRunes(s, j, redactedRunes) {
					return nfaToken{kind: tokSkip, nextI: j}
				}
				if s[j] >= 0x30 && s[j] <= 0x7E {
					return nfaToken{
						kind:          tokOptional,
						emitRune:      s[j],
						spanStart:     int(os[i]),
						spanEnd:       int(oe[j]),
						nextI:         j + 1,
						prevQuoteHint: interQuote,
						hasSpaceInter: hasSpace,
					}
				}
			}
			return nfaToken{kind: tokSkip, nextI: i + 1}
		}
		if nxt == ']' || nxt == '^' {
			return nfaToken{kind: tokSkip, nextI: i + 2}
		}
		if nxt == '_' || nxt == 'P' || nxt == 'X' {
			return nfaToken{
				kind:      tokOptional,
				emitRune:  nxt,
				spanStart: int(os[i]),
				spanEnd:   int(oe[i+1]),
				nextI:     i + 2,
			}
		}
		if nxt < 0x80 && is2ByteECMA48ESCByte(byte(nxt)) {
			return nfaToken{
				kind:      tokOptional,
				emitRune:  nxt,
				spanStart: int(os[i]),
				spanEnd:   int(oe[i+1]),
				nextI:     i + 2,
			}
		}
		return nfaToken{kind: tokSkip, nextI: i + 1}
	}

	// 8-bit C1 CSI (\xc2\x9b or raw 0x9b)
	if r == 0x9B {
		pStart := i + 1
		j := pStart
		for j < n && s[j] >= 0x30 && s[j] <= 0x3F {
			j++
		}
		intStart := j
		var interQuote rune
		hasSpace := false
		for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
			if s[j] == '"' || s[j] == '\'' {
				interQuote = s[j]
			}
			if s[j] == ' ' {
				hasSpace = true
			}
			j++
		}
		if j < n {
			if startsWithRunes(s, j, redactedRunes) {
				return nfaToken{kind: tokSkip, nextI: j}
			}
			if s[j] >= 0x40 && s[j] <= 0x7E {
				fin := s[j]
				if isStandardSGRCSIRunes(s, pStart, intStart, j, fin) {
					return nfaToken{kind: tokSkip, nextI: j + 1}
				}
				hexLen, _ := isAllHexNonSGRCSI(s, pStart, intStart, j, fin)
				return nfaToken{
					kind:          tokOptional,
					emitRune:      fin,
					spanStart:     int(os[i]),
					spanEnd:       int(oe[j]),
					nextI:         j + 1,
					prevQuoteHint: interQuote,
					hasSpaceInter: hasSpace,
					allHexCSILen:  hexLen,
				}
			}
		}
		return nfaToken{kind: tokSkip, nextI: i + 1}
	}

	// C1 control-string introducers & splice controls
	if r == utf8.RuneError || r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t') {
		return nfaToken{kind: tokSkip, nextI: i + 1}
	}

	return nfaToken{
		kind:      tokNormal,
		emitRune:  r,
		spanStart: int(os[i]),
		spanEnd:   int(oe[i]),
		nextI:     i + 1,
	}
}

// ---------------------------------------------------------------------------
// Quote nesting & RFC 9110 WWW-Authenticate / Proxy-Authenticate guard
// ---------------------------------------------------------------------------

func isRedactedPlaceholderToken(tok []rune) bool {
	if runesEqual(tok, redactedRunes) {
		return true
	}
	if len(tok) == len(redactedRunes)+1 && tok[len(tok)-1] == '.' && runesEqual(tok[:len(redactedRunes)], redactedRunes) {
		return true
	}
	return false
}

func isAuthProseWord(tok []rune) bool {
	if len(tok) == 0 {
		return false
	}
	allLower := true
	allUpper := true
	titleCase := isASCIIUpper(tok[0])
	for idx, r := range tok {
		if !isASCIIAlpha(r) {
			return false
		}
		if isASCIIUpper(r) {
			allLower = false
			if idx > 0 {
				titleCase = false
			}
		} else {
			allUpper = false
		}
	}
	if !(allLower || allUpper || titleCase) {
		return false
	}
	_, ok := authProseStopwords[strings.ToLower(string(tok))]
	return ok
}

func looksLikeBearerToken(tok []rune) bool {
	if len(tok) < 4 || isRedactedPlaceholderToken(tok) || isAuthProseWord(tok) {
		return false
	}
	if len(tok) >= 6 {
		return true
	}
	for _, r := range tok {
		if !isASCIILower(r) {
			return true
		}
	}
	return false
}

func looksLikeBasicToken(tok []rune) bool {
	if len(tok) < 4 || isRedactedPlaceholderToken(tok) || isAuthProseWord(tok) {
		return false
	}
	hasUpper := false
	hasLower := false
	hasSpecial := false
	for _, r := range tok {
		switch {
		case isASCIIUpper(r):
			hasUpper = true
		case isASCIILower(r):
			hasLower = true
		case isASCIIDigit(r) || r == '+' || r == '/' || r == '=' || r == ':' || r == '-' || r == '_':
			hasSpecial = true
		default:
			return false
		}
	}
	if len(tok) >= 8 {
		return true
	}
	return (hasUpper && hasLower) || hasSpecial
}

func isEnglishContractionAt(s []rune, idx int) bool {
	if idx <= 0 || idx+1 >= len(s) || s[idx] != '\'' || !isASCIIAlpha(s[idx-1]) {
		return false
	}
	wordStart := idx - 1
	for wordStart > 0 && isASCIIAlpha(s[wordStart-1]) {
		wordStart--
	}
	wordLen := idx - wordStart
	if wordLen == 1 && (s[wordStart] == 'o' || s[wordStart] == 'O') {
		if wordStart == 0 || !isASCIIAlnum(s[wordStart-1]) {
			if idx+5 < len(s) && (idx+6 >= len(s) || !isASCIIAlnum(s[idx+6])) {
				tail := string(s[idx+1 : idx+6])
				if tail == "clock" || (s[wordStart] == 'O' && tail == "CLOCK") {
					return true
				}
			}
		}
	}
	if wordLen == 1 && (s[wordStart] == 'I' || s[wordStart] == 'i') {
		if wordStart == 0 || !isASCIIAlnum(s[wordStart-1]) {
			upperPrefix := s[wordStart] == 'I'
			c1 := s[idx+1]
			if idx+2 >= len(s) || !isASCIIAlnum(s[idx+2]) {
				if c1 == 'm' || c1 == 'd' || (upperPrefix && (c1 == 'M' || c1 == 'D')) {
					return true
				}
			}
			if idx+2 < len(s) && (idx+3 >= len(s) || !isASCIIAlnum(s[idx+3])) {
				c2 := s[idx+2]
				if (c1 == 'v' && c2 == 'e') || (c1 == 'l' && c2 == 'l') {
					return true
				}
				if upperPrefix && ((c1 == 'V' && c2 == 'E') || (c1 == 'L' && c2 == 'L')) {
					return true
				}
			}
		}
		return false
	}
	if wordLen < 2 {
		return false
	}
	prevAllUpper := true
	for k := wordStart; k < idx; k++ {
		if !isASCIIUpper(s[k]) {
			prevAllUpper = false
			break
		}
	}
	c1 := s[idx+1]
	if idx+2 >= len(s) || !isASCIIAlnum(s[idx+2]) {
		switch c1 {
		case 's', 't', 'm', 'd':
			return true
		case 'S', 'T', 'M', 'D':
			return prevAllUpper
		default:
			return false
		}
	}
	if idx+2 < len(s) && (idx+3 >= len(s) || !isASCIIAlnum(s[idx+3])) {
		c2 := s[idx+2]
		if (c1 == 'r' && c2 == 'e') || (c1 == 'v' && c2 == 'e') || (c1 == 'l' && c2 == 'l') {
			return true
		}
		if prevAllUpper && ((c1 == 'R' && c2 == 'E') || (c1 == 'V' && c2 == 'E') || (c1 == 'L' && c2 == 'L')) {
			return true
		}
	}
	return false
}

func isEnglishPluralPossessiveAt(s []rune, idx int) bool {
	return idx >= 2 && s[idx] == '\'' &&
		(s[idx-1] == 's' || s[idx-1] == 'S') &&
		isASCIIAlpha(s[idx-2]) &&
		(idx+1 >= len(s) || !isASCIIAlnum(s[idx+1]))
}

func escapedBackslashLevel(oddK int) int {
	return bits.TrailingZeros(uint(oddK + 1))
}

type quoteKind uint8

const (
	quoteRaw quoteKind = iota
	quoteDecoded
	quoteEscaped
)

type quoteFrame struct {
	quote rune
	kind  quoteKind
	level int
}

type quoteTracker struct {
	runes      []rune
	origStarts []int32
	origEnds   []int32
	bsLevel    []int8
	pos        int
	stack      []quoteFrame
}

func (qt *quoteTracker) isOpen(q rune, kind quoteKind, level int) bool {
	for _, fr := range qt.stack {
		if fr.quote == q && fr.kind == kind && fr.level == level {
			return true
		}
	}
	return false
}

func (qt *quoteTracker) toggle(q rune, kind quoteKind, level int) {
	for i := len(qt.stack) - 1; i >= 0; i-- {
		fr := qt.stack[i]
		if fr.quote == q && fr.kind == kind && fr.level == level {
			qt.stack = qt.stack[:i]
			return
		}
	}
	qt.stack = append(qt.stack, quoteFrame{quote: q, kind: kind, level: level})
}

func (qt *quoteTracker) advanceTo(target int) {
	s := qt.runes
	os := qt.origStarts
	oe := qt.origEnds
	lvl := qt.bsLevel
	n := len(s)
	if target > n {
		target = n
	}
	for qt.pos < target {
		c := s[qt.pos]
		if c == '\n' || c == '\r' {
			if os == nil || oe == nil || oe[qt.pos]-os[qt.pos] == 1 {
				qt.stack = qt.stack[:0]
			}
			qt.pos++
			continue
		}
		if c == '\\' {
			bsStart := qt.pos
			for qt.pos < n && s[qt.pos] == '\\' {
				qt.pos++
			}
			k := qt.pos - bsStart
			if k%2 == 1 && qt.pos < n {
				escapedChar := s[qt.pos]
				if escapedChar == '"' || escapedChar == '\'' {
					escLvl := escapedBackslashLevel(k)
					if escapedChar == '\'' && isEnglishContractionAt(s, qt.pos) {
						qt.pos++
						continue
					}
					if escapedChar == '\'' && !qt.isOpen('\'', quoteEscaped, escLvl) && isEnglishPluralPossessiveAt(s, qt.pos) {
						qt.pos++
						continue
					}
					qt.toggle(escapedChar, quoteEscaped, escLvl)
				}
				qt.pos++
			}
			continue
		}
		if c == '"' || c == '\'' {
			dl := 0
			if lvl != nil {
				dl = int(lvl[qt.pos])
			}
			if dl == 0 && os != nil && oe != nil && oe[qt.pos]-os[qt.pos] > 1 {
				qt.pos++
				continue
			}
			kind := quoteRaw
			if dl > 0 {
				kind = quoteDecoded
			}
			if c == '\'' && isEnglishContractionAt(s, qt.pos) {
				qt.pos++
				continue
			}
			if c == '\'' && !qt.isOpen('\'', kind, dl) && isEnglishPluralPossessiveAt(s, qt.pos) {
				qt.pos++
				continue
			}
			qt.toggle(c, kind, dl)
		}
		qt.pos++
	}
}

// hasAuthenticateChallengeContext reports whether schemeStart is directly preceded
// on the same line (within 256 runes, without crossing JSON object braces or another
// key/header ':') by a WWW-Authenticate or Proxy-Authenticate header.
func hasAuthenticateChallengeContext(s []rune, schemeStart int) bool {
	if schemeStart <= 0 {
		return false
	}
	floor := schemeStart - 256
	if floor < 0 {
		floor = 0
	}
	for k := schemeStart - 1; k >= floor; k-- {
		c := s[k]
		if c == '\n' || c == '\r' || c == '{' || c == '}' {
			return false
		}
		if c != ':' {
			continue
		}
		// Extract the header/key identifier immediately before ':'.
		hEnd := k
		for hEnd > floor && (s[hEnd-1] == ' ' || s[hEnd-1] == '\t' || s[hEnd-1] == '"' || s[hEnd-1] == '\'') {
			hEnd--
		}
		hStart := hEnd
		for hStart > floor && (isASCIIAlnum(s[hStart-1]) || s[hStart-1] == '-' || s[hStart-1] == '_') {
			hStart--
		}
		hLen := hEnd - hStart
		if hLen == len("www-authenticate") && startsWithASCIICIRunes(s, hStart, "www-authenticate") {
			return true
		}
		if hLen == len("proxy-authenticate") && startsWithASCIICIRunes(s, hStart, "proxy-authenticate") {
			return true
		}
		if hLen > 0 {
			// Any other key/header identifier before ':' (e.g. Authorization:, "cred":)
			// immediately terminates challenge context lookup.
			return false
		}
	}
	return false
}

// isRFC9110ChallengeParamAt performs a bounded O(1) check against RFC 9110
// challenge parameters ONLY in WWW-Authenticate / Proxy-Authenticate context,
// strictly requiring realm= values to be quoted (never unquoted).
func isRFC9110ChallengeParamAt(view mappedView, rawQT, viewQT *quoteTracker, schemeStart, tokStart, coreEnd int) bool {
	s := view.runes
	lvl := view.bsLevel
	n := len(s)

	if !hasAuthenticateChallengeContext(s, schemeStart) {
		return false
	}

	limit := tokStart + maxChallengeParamLen + 1
	if limit > coreEnd {
		limit = coreEnd
	}
	eqIdx := -1
	for k := tokStart; k < limit; k++ {
		if s[k] == '=' {
			eqIdx = k
			break
		}
	}
	if eqIdx <= tokStart {
		return false
	}
	if eqIdx+1 < n && s[eqIdx+1] == '=' {
		return false
	}
	paramName := strings.ToLower(string(s[tokStart:eqIdx]))
	if _, ok := challengeParamNames[paramName]; !ok {
		return false
	}

	if eqIdx+1 < coreEnd {
		// realm= MUST be strictly quoted (never unquoted).
		if paramName == "realm" {
			return false
		}
		if coreEnd < n && (s[coreEnd] == 0x1B || s[coreEnd] == 0x9B || s[coreEnd] == 0x00) {
			return false
		}
		return isStrictUnquotedChallengeValue(s[eqIdx+1 : coreEnd])
	}

	if coreEnd >= n {
		return false
	}

	var (
		q        rune
		escLvl   int
		decLvl   int
		valStart int
	)

	ch := s[coreEnd]
	if ch == '\\' {
		bsEnd := coreEnd
		for bsEnd < n && s[bsEnd] == '\\' {
			bsEnd++
		}
		k := bsEnd - coreEnd
		if k%2 == 1 && bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'') {
			q = s[bsEnd]
			escLvl = escapedBackslashLevel(k)
			valStart = bsEnd + 1
		} else {
			return false
		}
	} else if ch == '"' || ch == '\'' {
		q = ch
		if lvl != nil && lvl[coreEnd] > 0 {
			decLvl = int(lvl[coreEnd])
			valStart = coreEnd + 1
		} else {
			if rawQT.isOpen(q, quoteRaw, 0) || viewQT.isOpen(q, quoteRaw, 0) {
				return false
			}
			valStart = coreEnd + 1
		}
	} else {
		return false
	}

	if escLvl > 0 && viewQT.isOpen(q, quoteEscaped, escLvl) {
		return false
	}
	if decLvl > 0 && viewQT.isOpen(q, quoteDecoded, decLvl) {
		return false
	}
	if valStart >= n || isChallengeValueBadStart(s[valStart]) {
		return false
	}

	scanLimit := valStart + maxChallengeValueLen
	if scanLimit > n {
		scanLimit = n
	}

	foundClose := -1
	afterClose := -1

	for p := valStart; p < scanLimit; {
		c := s[p]
		if c <= 0x1F || c >= 0x7F || c == '{' || c == '}' || c == '[' || c == ']' {
			return false
		}
		if escLvl > 0 {
			if c == q {
				return false
			}
			if c == '\\' {
				bsEnd := p
				for bsEnd < n && s[bsEnd] == '\\' {
					bsEnd++
				}
				k := bsEnd - p
				if bsEnd < n && s[bsEnd] == q {
					if k%2 == 0 {
						return false
					}
					cLvl := escapedBackslashLevel(k)
					if cLvl == escLvl {
						foundClose = p
						afterClose = bsEnd + 1
						break
					}
					if cLvl < escLvl {
						return false
					}
					p = bsEnd + 1
					continue
				}
				p = bsEnd
				if k%2 == 1 && p < n {
					p++
				}
				continue
			}
		} else if decLvl > 0 {
			if c == q {
				if lvl != nil && int(lvl[p]) == decLvl {
					foundClose = p
					afterClose = p + 1
					break
				}
				if lvl == nil || int(lvl[p]) < decLvl {
					return false
				}
			}
		} else {
			if c == '\\' {
				if p+1 < n {
					p += 2
					continue
				}
				return false
			}
			if c == q && (lvl == nil || lvl[p] == 0) {
				foundClose = p
				afterClose = p + 1
				break
			}
		}
		p++
	}

	if foundClose <= valStart {
		return false
	}
	if afterClose < n && !isChallengeAfterCloseOK(s[afterClose]) {
		if !((escLvl > 0 || decLvl > 0) && s[afterClose] == '\\') {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Single-pass Shift-Or NFA driver + O(N) Watermarked Credential / Auth / v1 collectors
// ---------------------------------------------------------------------------

type shiftOrScanner struct {
	rawView mappedView
	view    mappedView
	rawQT   quoteTracker
	viewQT  quoteTracker
	rawIdx  int

	// Monotonic watermarks guarantee strictly O(N) scanning across repeated
	// overlapping prefixes/schemes/whitespace runs (e.g. 100k "Bearer:" or 4k "Token=").
	credRunStart int
	credRunEnd   int
	credBodyEnd  int
	credAllStars bool

	v1WsRunStart int
	v1WsRunEnd   int

	authNoSepRunStart int
	authNoSepRunEnd   int
	authNoSepHasSep   bool

	authSepRunStart   int
	authSepRunEnd     int
	authSepRunLastSep int

	authDecoyStart   int
	authDecoyEnd     int
	authDecoyFailPos int

	authQuotedPos     int
	authQuotedSchemes uint8

	authOptLookStart int
	authOptLookEnd   int
	authOptLookIsSep bool
	authOptLookIsQ   bool

	authRunStart             int
	authRunEnd               int
	authRunEndByte           int
	authRunNoDotEndByte      int
	authRunTrailingDots      int
	authRunHadCtrl           bool
	authRunFirstNonBasic     int // index in view.runes of first non-Basic rune, or -1 if none
	authRunLastNonBasic      int // index in view.runes of last non-Basic rune, or -1 if none
	authRunNextNonBasic      int // monotonic cursor for Basic non-Basic scanning inside cached run
	authRunLastColon         int // last index of ':' inside the run, or -1 if none
	authRunTrailingQEnd      int // byte end if run ended with `="..."` quoted param value, else -1
	authRunEndsWithEqQuote   bool
	authRunTrailingQNonEmpty bool
	authRunTrailingQRedacted bool

	lastSpanStart int
	lastSpanEnd   int
}

func (sc *shiftOrScanner) emitSpan(outSpans *[]byteSpan, start, end int) {
	if start < 0 || end <= start {
		return
	}
	// Fast O(1) subsumption elision prevents quadratic span accumulation on
	// overlapping runs like strings.Repeat("Bearer:", 100_000).
	if sc.lastSpanStart >= 0 && start >= sc.lastSpanStart && end <= sc.lastSpanEnd {
		return
	}
	*outSpans = append(*outSpans, byteSpan{start: start, end: end})
	if start < sc.lastSpanStart || sc.lastSpanStart < 0 || end > sc.lastSpanEnd {
		sc.lastSpanStart = start
		sc.lastSpanEnd = end
	}
}

func (sc *shiftOrScanner) advanceQuotesTo(viewIdx int) {
	origByte := sc.view.origStarts[viewIdx]
	rawLen := len(sc.rawView.runes)
	for sc.rawIdx < rawLen && sc.rawView.origStarts[sc.rawIdx] < origByte {
		sc.rawIdx++
	}
	sc.rawQT.advanceTo(sc.rawIdx)
	sc.viewQT.advanceTo(viewIdx)
}

func (sc *shiftOrScanner) scanCredBody(startByte, bodyStart int, outSpans *[]byteSpan) {
	s := sc.view.runes
	oe := sc.view.origEnds
	n := len(s)
	if bodyStart >= n {
		return
	}
	if sc.credRunStart <= bodyStart && bodyStart < sc.credRunEnd {
		if !sc.credAllStars && sc.credBodyEnd > startByte {
			sc.emitSpan(outSpans, startByte, sc.credBodyEnd)
		}
		return
	}

	p := bodyStart
	lastBodyByte := -1
	lastTrimDotByte := -1
	allStars := true
	hasVisible := false
	trailingDot := false

	for p < n {
		tok := nextNFAToken(sc.view, p)
		if tok.kind == tokSkip {
			p = tok.nextI
			continue
		}
		if tok.kind == tokOptional {
			if isCredentialBodyRune(tok.emitRune) {
				hasVisible = true
				if tok.emitRune != '*' {
					allStars = false
				}
				if tok.emitRune != '.' {
					lastTrimDotByte = tok.spanEnd
					trailingDot = false
				} else {
					trailingDot = true
				}
				lastBodyByte = tok.spanEnd
			}
			p = tok.nextI
			continue
		}
		ch := tok.emitRune
		if ch == '%' {
			if isValidPercentRunes(s, p) {
				decByte := (hexRuneVal(s[p+1]) << 4) | hexRuneVal(s[p+2])
				if decByte <= 0x20 || decByte == 0x7F || (decByte < 0x80 && isCredentialDelimiter(rune(decByte))) {
					break
				}
				hasVisible = true
				allStars = false
				lastBodyByte = int(oe[p+2])
				lastTrimDotByte = lastBodyByte
				trailingDot = false
				p += 3
				continue
			}
			hasVisible = true
			allStars = false
			lastBodyByte = tok.spanEnd
			lastTrimDotByte = lastBodyByte
			trailingDot = false
			p = tok.nextI
			continue
		}
		if ch == '\\' && p+1 < n && s[p+1] == '/' {
			hasVisible = true
			allStars = false
			lastBodyByte = int(oe[p+1])
			lastTrimDotByte = lastBodyByte
			trailingDot = false
			p += 2
			continue
		}
		if isCredentialBodyRune(ch) {
			hasVisible = true
			if ch != '*' {
				allStars = false
			}
			if ch != '.' {
				lastTrimDotByte = tok.spanEnd
				trailingDot = false
			} else {
				trailingDot = true
			}
			lastBodyByte = tok.spanEnd
			p = tok.nextI
			continue
		}
		break
	}

	endByte := lastBodyByte
	if trailingDot && lastTrimDotByte > startByte {
		endByte = lastTrimDotByte
	}

	sc.credRunStart = bodyStart
	sc.credRunEnd = p
	sc.credBodyEnd = endByte
	sc.credAllStars = !hasVisible || allStars

	if hasVisible && !allStars && endByte > startByte {
		sc.emitSpan(outSpans, startByte, endByte)
	}
}

func (sc *shiftOrScanner) scanV1Value(afterV1 int, leadQuote rune, outSpans *[]byteSpan) {
	s := sc.view.runes
	os := sc.view.origStarts
	n := len(s)
	p := afterV1
	if p >= n {
		return
	}

	matchedQuote := false
	if leadQuote != 0 {
		qScan := p
		for qScan < n {
			tok := nextNFAToken(sc.view, qScan)
			if tok.kind == tokSkip {
				qScan = tok.nextI
				continue
			}
			if (tok.kind == tokNormal || tok.kind == tokOptional) && tok.emitRune == leadQuote {
				matchedQuote = true
				p = tok.nextI
			}
			break
		}
	}

	// Skip whitespace + ANSI/controls before '=' or ':'.
	p = sc.skipV1WSAndControls(p)
	if p >= n {
		return
	}

	// Support both normal '=' / ':' AND optional-ESC '\x1b=' / '\x1b:'.
	sepTok := nextNFAToken(sc.view, p)
	if (sepTok.kind == tokNormal || sepTok.kind == tokOptional) && sepTok.emitRune == '=' {
		p = sepTok.nextI
	} else if (sepTok.kind == tokNormal || sepTok.kind == tokOptional) && sepTok.emitRune == ':' && matchedQuote {
		p = sepTok.nextI
	} else {
		return
	}

	// Skip whitespace + ANSI/controls after '=' or ':'.
	p = sc.skipV1WSAndControls(p)
	if p >= n {
		return
	}

	// Optional opening quote (normal OR optional-ESC '\x1b"' / '\x1b\''), followed by inner whitespace.
	qTok := nextNFAToken(sc.view, p)
	if (qTok.kind == tokNormal || qTok.kind == tokOptional) && (qTok.emitRune == '"' || qTok.emitRune == '\'') {
		p = sc.skipV1WSAndControls(qTok.nextI)
	}
	if p >= n {
		return
	}

	hexStartByte := -1
	lastHexEndByte := -1
	hexCount := 0
	for p < n {
		tok := nextNFAToken(sc.view, p)
		if tok.kind == tokSkip {
			p = tok.nextI
			continue
		}
		if tok.kind == tokOptional {
			if tok.allHexCSILen > 0 {
				if hexStartByte < 0 {
					hexStartByte = tok.spanStart
				}
				hexCount += tok.allHexCSILen
				lastHexEndByte = tok.spanEnd
			} else if isHexRune(tok.emitRune) {
				if hexStartByte < 0 {
					hexStartByte = tok.spanStart
				}
				hexCount++
				lastHexEndByte = tok.spanEnd
			}
			p = tok.nextI
			continue
		}
		if isHexRune(tok.emitRune) {
			if hexStartByte < 0 {
				hexStartByte = int(os[p])
			}
			hexCount++
			lastHexEndByte = tok.spanEnd
			p = tok.nextI
			continue
		}
		break
	}

	if hexStartByte < 0 || lastHexEndByte <= hexStartByte {
		return
	}
	rightOK := p >= n || !isASCIIAlnum(s[p])
	if hexCount >= 64 || (hexCount >= 16 && rightOK) {
		sc.emitSpan(outSpans, hexStartByte, lastHexEndByte)
	}
}

func (sc *shiftOrScanner) skipV1WSAndControls(p int) int {
	s := sc.view.runes
	n := len(s)
	if sc.v1WsRunStart <= p && p < sc.v1WsRunEnd {
		return sc.v1WsRunEnd
	}
	start := p
	for p < n {
		tok := nextNFAToken(sc.view, p)
		if tok.kind == tokSkip {
			p = tok.nextI
			continue
		}
		if tok.kind == tokOptional {
			if tok.emitRune == '=' || tok.emitRune == ':' || tok.emitRune == '"' || tok.emitRune == '\'' || isHexRune(tok.emitRune) {
				break
			}
			p = tok.nextI
			continue
		}
		if isV1Whitespace(tok.emitRune) {
			p = tok.nextI
			continue
		}
		break
	}
	if p-start >= 4 && p > sc.v1WsRunEnd {
		sc.v1WsRunStart = start
		sc.v1WsRunEnd = p
	}
	return p
}

// skipDecoyQuotePairs skips zero or more empty or whitespace-only quote pairs
// (e.g., `Bearer "" "" REALTOKEN99`, `Bearer " " REALTOKEN99`) monotonically in O(N)
// without ever skipping a closing quote of an already-open outer string.
func (sc *shiftOrScanner) skipDecoyQuotePairs(p int) int {
	if sc.authDecoyStart <= p && p < sc.authDecoyEnd {
		return sc.authDecoyEnd
	}
	if p == sc.authDecoyFailPos {
		return p
	}
	s := sc.view.runes
	lvl := sc.view.bsLevel
	n := len(s)
	startP := p

	for p < n && (s[p] == '"' || s[p] == '\'') {
		q := s[p]
		dl0 := 0
		if lvl != nil {
			dl0 = int(lvl[p])
		}
		// Scan only whitespace inside the candidate decoy quote pair.
		qScan := p + 1
		for qScan < n && (s[qScan] == ' ' || s[qScan] == '\t') {
			qScan++
		}
		if qScan >= n || s[qScan] != q {
			break
		}
		dl1 := 0
		if lvl != nil {
			dl1 = int(lvl[qScan])
		}
		if dl0 != dl1 {
			break
		}
		sc.advanceQuotesTo(p)
		qKind := quoteRaw
		if dl0 > 0 {
			qKind = quoteDecoded
		}
		if sc.viewQT.isOpen(q, qKind, dl0) || (dl0 == 0 && sc.rawQT.isOpen(q, quoteRaw, 0)) {
			break
		}

		afterPair := qScan + 1
		extraSep := 0
		for afterPair < n {
			tok := nextNFAToken(sc.view, afterPair)
			if tok.kind == tokSkip {
				afterPair = tok.nextI
				continue
			}
			if tok.kind == tokNormal && (isAuthSeparator(tok.emitRune) || tok.emitRune == ':' || tok.emitRune == '=') {
				extraSep++
				afterPair = tok.nextI
				continue
			}
			break
		}
		if extraSep == 0 || afterPair >= n {
			break
		}
		p = afterPair
	}
	if p > startP {
		if p > sc.authDecoyEnd {
			sc.authDecoyStart = startP
			sc.authDecoyEnd = p
		}
	} else if startP < n && (s[startP] == '"' || s[startP] == '\'') {
		sc.authDecoyFailPos = startP
	}
	return p
}

func authSchemeBit(scheme string) uint8 {
	switch scheme {
	case "bearer":
		return 1 << 0
	case "basic":
		return 1 << 1
	case "token":
		return 1 << 2
	case "hmac":
		return 1 << 3
	default:
		return 1 << 4
	}
}

// scanQuotedTailAfterEquals consumes a quoted value directly following `param=`
// (e.g. `Authorization: Basic realm="SECRETTOKEN99"`, `Authorization: Basic id="SECRETTOKEN99"`)
// and returns its exclusive original byte end, whether it contained non-whitespace content,
// and whether its inner content is strictly the "[REDACTED]" placeholder.
func (sc *shiftOrScanner) scanQuotedTailAfterEquals(qIdx int) (endByte int, nonEmpty bool, isRedacted bool) {
	s := sc.view.runes
	oe := sc.view.origEnds
	lvl := sc.view.bsLevel
	n := len(s)
	if qIdx >= n || (s[qIdx] != '"' && s[qIdx] != '\'') {
		return -1, false, false
	}
	q := s[qIdx]
	dl0 := 0
	if lvl != nil {
		dl0 = int(lvl[qIdx])
	}
	p := qIdx + 1
	lastEnd := int(oe[qIdx])
	var innerBuf [16]rune
	innerLen := 0
	totalInner := 0
	addInner := func(r rune) {
		if r == ' ' || r == '\t' {
			return
		}
		if innerLen < len(innerBuf) {
			innerBuf[innerLen] = r
			innerLen++
		}
		totalInner++
	}
	for p < n {
		c := s[p]
		if c == '\n' || c == '\r' {
			break
		}
		if c == '\\' && dl0 == 0 && p+1 < n {
			addInner(c)
			addInner(s[p+1])
			lastEnd = int(oe[p+1])
			p += 2
			continue
		}
		lastEnd = int(oe[p])
		if c == q {
			dl := 0
			if lvl != nil {
				dl = int(lvl[p])
			}
			if dl0 == 0 && dl == 0 {
				return lastEnd, totalInner > 0, totalInner == len(redactedRunes) && runesEqual(innerBuf[:innerLen], redactedRunes)
			}
			if dl0 > 0 && (dl == dl0 || dl == 0) {
				return lastEnd, totalInner > 0, totalInner == len(redactedRunes) && runesEqual(innerBuf[:innerLen], redactedRunes)
			}
		}
		addInner(c)
		p++
	}
	return lastEnd, totalInner > 0, totalInner == len(redactedRunes) && runesEqual(innerBuf[:innerLen], redactedRunes)
}

func (sc *shiftOrScanner) scanAuthValue(scheme string, schemeStartIdx, afterScheme int, outSpans *[]byteSpan) {
	s := sc.view.runes
	os := sc.view.origStarts
	oe := sc.view.origEnds
	lvl := sc.view.bsLevel
	n := len(s)

	// Fast O(1) short-circuit: if afterScheme lies inside an already-scanned unquoted
	// auth run whose full extent is already subsumed by the last emitted redaction span,
	// no new bytes can be covered.
	if sc.authRunStart <= afterScheme && afterScheme < sc.authRunEnd &&
		!sc.authRunEndsWithEqQuote && sc.lastSpanStart >= 0 &&
		int(os[afterScheme]) >= sc.lastSpanStart && sc.authRunEndByte <= sc.lastSpanEnd {
		return
	}

	p := afterScheme
	sepCount := 0
	noSepStart := afterScheme
	sepRunStart := -1
	sepRunLastSep := -1

	// Monotonic O(1) watermark for sepCount == 0 runs of tokSkip / non-separator tokOptional
	// (defeats O(N^2) CPU DoS on repeated "\x1bT\x1bo\x1bk\x1be\x1bn", "\x1b[T...", "\x1b[B...").
	if sc.authNoSepRunStart <= p && p < sc.authNoSepRunEnd {
		if !sc.authNoSepHasSep {
			return
		}
		p = sc.authNoSepRunEnd
	}

	for p < n {
		// Monotonic O(1) watermark for consecutive separator / tokSkip runs once sepCount >= 0.
		if sc.authSepRunStart <= p && p < sc.authSepRunEnd {
			if p < sc.authSepRunLastSep {
				if sepCount == 0 && p > noSepStart && p > sc.authNoSepRunEnd {
					sc.authNoSepRunStart = noSepStart
					sc.authNoSepRunEnd = p
					sc.authNoSepHasSep = true
				}
				sepCount++
				p = sc.authSepRunEnd
				continue
			}
			if sepCount > 0 {
				p = sc.authSepRunEnd
				continue
			}
		}

		tok := nextNFAToken(sc.view, p)
		if tok.kind == tokSkip {
			p = tok.nextI
			continue
		}
		if tok.kind == tokOptional {
			// Separator emitted by 2-byte / nF ESC (e.g. \x1b=, \x1b:, \x1b =).
			if isAuthSeparator(tok.emitRune) || tok.emitRune == ':' || tok.emitRune == '=' {
				if sepCount == 0 && p > noSepStart && p > sc.authNoSepRunEnd {
					sc.authNoSepRunStart = noSepStart
					sc.authNoSepRunEnd = p
					sc.authNoSepHasSep = true
				}
				if sepRunStart < 0 {
					sepRunStart = p
				}
				sepRunLastSep = tok.nextI
				sepCount++
				p = tok.nextI
				continue
			}
			// CSI / nF ESC carrying whitespace in its intermediate bytes before a
			// token-start final byte (e.g. Bearer\x1b[ REALTOKEN99).
			if tok.hasSpaceInter {
				if sepCount == 0 && p > noSepStart && p > sc.authNoSepRunEnd {
					sc.authNoSepRunStart = noSepStart
					sc.authNoSepRunEnd = p
					sc.authNoSepHasSep = true
				}
				sepCount++
				break
			}
			// Non-separator optional escape before any separator (e.g. Bearer\x1b[K REALTOKEN99).
			if sepCount == 0 {
				p = tok.nextI
				continue
			}
			// After >=1 separator: watermarked O(N) lookahead over any contiguous run of
			// tokSkip and non-separator tokOptional tokens (e.g. "Bearer \x1b[K\x1b[31m REALTOKEN99",
			// "Bearer \x1b[K\x1b[A REALTOKEN99", "Bearer \x1b[K\x1b[A \"REALTOKEN99\"").
			if sc.authOptLookStart <= p && p < sc.authOptLookEnd {
				if sc.authOptLookIsSep {
					p = sc.authOptLookEnd
					continue
				}
				if sc.authOptLookIsQ {
					p = sc.authOptLookEnd
					break
				}
				break
			}
			la := tok.nextI
			foundSep := false
			foundQuote := false
			for la < n {
				lt := nextNFAToken(sc.view, la)
				if lt.kind == tokSkip {
					la = lt.nextI
					continue
				}
				if lt.kind == tokOptional {
					if isAuthSeparator(lt.emitRune) || lt.emitRune == ':' || lt.emitRune == '=' || lt.hasSpaceInter {
						foundSep = true
						break
					}
					la = lt.nextI
					continue
				}
				if lt.kind == tokNormal {
					if isAuthSeparator(lt.emitRune) || lt.emitRune == ':' || lt.emitRune == '=' {
						foundSep = true
					} else if lt.emitRune == '"' || lt.emitRune == '\'' {
						foundQuote = true
					}
				}
				break
			}
			if la > sc.authOptLookEnd {
				sc.authOptLookStart = p
				sc.authOptLookEnd = la
				sc.authOptLookIsSep = foundSep
				sc.authOptLookIsQ = foundQuote
			}
			if foundSep {
				p = la
				continue
			}
			if foundQuote {
				p = la
				break
			}
			break
		}
		if tok.kind == tokNormal && (isAuthSeparator(tok.emitRune) || tok.emitRune == ':' || tok.emitRune == '=') {
			if sepCount == 0 && p > noSepStart && p > sc.authNoSepRunEnd {
				sc.authNoSepRunStart = noSepStart
				sc.authNoSepRunEnd = p
				sc.authNoSepHasSep = true
			}
			if sepRunStart < 0 {
				sepRunStart = p
			}
			sepRunLastSep = tok.nextI
			sepCount++
			p = tok.nextI
			continue
		}
		break
	}
	if sepRunStart >= 0 && p > sc.authSepRunEnd {
		sc.authSepRunStart = sepRunStart
		sc.authSepRunEnd = p
		sc.authSepRunLastSep = sepRunLastSep
	}
	if sepCount == 0 {
		if p > noSepStart && p > sc.authNoSepRunEnd {
			sc.authNoSepRunStart = noSepStart
			sc.authNoSepRunEnd = p
			sc.authNoSepHasSep = false
		}
		return
	}
	if p >= n {
		return
	}

	// Skip zero or more empty / whitespace-only decoy quote pairs monotonically.
	p = sc.skipDecoyQuotePairs(p)
	if p >= n {
		return
	}

	// Check whether value opens with a quote (raw or JSON-escaped `\"`/`\'`).
	quoted := false
	quoteOpenIdx := -1
	var openQuote rune
	openQuoteLevel := 0
	if s[p] == '"' || s[p] == '\'' {
		dl := 0
		if lvl != nil {
			dl = int(lvl[p])
		}
		if dl > 0 || oe[p]-os[p] == 1 {
			sc.advanceQuotesTo(p)
			if dl == 0 {
				if sc.rawQT.isOpen(s[p], quoteRaw, 0) || sc.viewQT.isOpen(s[p], quoteRaw, 0) {
					return
				}
				quoted = true
				quoteOpenIdx = p
				openQuote = s[p]
				openQuoteLevel = 0
				p++
			} else {
				if sc.viewQT.isOpen(s[p], quoteDecoded, dl) {
					return
				}
				quoted = true
				quoteOpenIdx = p
				openQuote = s[p]
				openQuoteLevel = dl
				p++
			}
		}
	}

	if p >= n {
		return
	}

	// Monotonic per-scheme cache for quoted values at quoteOpenIdx
	// (defeats O(N^2) CPU DoS when repeated tokOptional schemes fan into a long quoted value).
	if quoted && quoteOpenIdx >= 0 {
		bit := authSchemeBit(scheme)
		if sc.authQuotedPos == quoteOpenIdx && (sc.authQuotedSchemes&bit) != 0 {
			return
		}
		if sc.authQuotedPos != quoteOpenIdx {
			sc.authQuotedPos = quoteOpenIdx
			sc.authQuotedSchemes = bit
		} else {
			sc.authQuotedSchemes |= bit
		}
	}

	innerStart := p

	// Strictly O(N) watermarked fast path for unquoted overlapping auth runs
	// (defeats quadratic CPU + OOM on strings.Repeat("Token=", 4000) and strings.Repeat("Bearer:", 100_000)).
	// When rem <= maxAuthVisPrefix AND the run contained controls/escapes, fall through
	// to the bounded (<= 64 rune = O(1)) NFA loop so CSI digits are never miscounted as token chars.
	if !quoted && sc.authRunStart <= innerStart && innerStart < sc.authRunEnd &&
		(sc.authRunEnd-innerStart > maxAuthVisPrefix || !sc.authRunHadCtrl) {
		rem := sc.authRunEnd - innerStart
		startByte := int(os[innerStart])
		endByte := sc.authRunNoDotEndByte
		if endByte <= startByte {
			endByte = sc.authRunEndByte
		}
		if rem > maxAuthVisPrefix {
			switch scheme {
			case "basic":
				if sc.authRunLastNonBasic < innerStart {
					sc.emitSpan(outSpans, startByte, endByte)
				} else {
					// Advance monotonic nextNonBasic cursor to the first non-Basic token >= innerStart.
					k := sc.authRunNextNonBasic
					if k < innerStart {
						k = innerStart
					}
					if sc.authRunHadCtrl {
						for k < sc.authRunEnd {
							tok := nextNFAToken(sc.view, k)
							if tok.kind == tokSkip {
								k = tok.nextI
								continue
							}
							if tok.kind == tokOptional {
								if isBasicTokenRune(tok.emitRune) {
									k = tok.nextI
									continue
								}
								break
							}
							if isBasicTokenRune(tok.emitRune) {
								k = tok.nextI
								continue
							}
							break
						}
					} else {
						for k < sc.authRunEnd && isBasicTokenRune(s[k]) {
							k++
						}
					}
					sc.authRunNextNonBasic = k
					if k > innerStart && k < sc.authRunEnd && isBasicTrailingDelimiter(s[k]) {
						basicOK := false
						if k-innerStart > maxAuthVisPrefix {
							basicOK = true
						} else if !sc.authRunHadCtrl {
							basicOK = looksLikeBasicToken(s[innerStart:k])
						} else {
							var bVis [maxAuthVisPrefix]rune
							bLen := 0
							for bk := innerStart; bk < k && bLen < maxAuthVisPrefix; {
								bt := nextNFAToken(sc.view, bk)
								if bt.kind == tokSkip {
									bk = bt.nextI
									continue
								}
								bVis[bLen] = bt.emitRune
								bLen++
								bk = bt.nextI
							}
							basicOK = looksLikeBasicToken(bVis[:bLen])
						}
						if basicOK {
							sc.emitSpan(outSpans, startByte, int(os[k]))
						}
					}
				}
			case "hmac":
				sc.emitSpan(outSpans, startByte, endByte)
			default:
				sc.emitSpan(outSpans, startByte, endByte)
			}
			return
		}
		// Short tail (<= 64 runes, no controls) within cached run: O(1) bounded inspection.
		var visBuf [maxAuthVisPrefix]rune
		visLen := 0
		for k := innerStart; k < sc.authRunEnd && visLen < maxAuthVisPrefix; {
			if startsWithRunes(s, k, redactedRunes) {
				for _, rr := range redactedRunes {
					if visLen < maxAuthVisPrefix {
						visBuf[visLen] = rr
						visLen++
					}
				}
				k += len(redactedRunes)
				continue
			}
			if isAuthTokenRune(s[k]) {
				visBuf[visLen] = s[k]
				visLen++
			}
			k++
		}
		coreLen := visLen
		if sc.authRunTrailingDots > 0 && sc.authRunTrailingDots < visLen {
			coreLen = visLen - sc.authRunTrailingDots
		}
		coreVis := visBuf[:coreLen]
		if len(coreVis) == 0 {
			return
		}
		if scheme == "basic" || scheme == "bearer" {
			sc.advanceQuotesTo(schemeStartIdx)
			coreEndIdx := sc.authRunEnd - sc.authRunTrailingDots
			if coreEndIdx > innerStart && isRFC9110ChallengeParamAt(sc.view, &sc.rawQT, &sc.viewQT, schemeStartIdx, innerStart, coreEndIdx) {
				return
			}
		}
		if sc.authRunEndsWithEqQuote && sc.authRunTrailingQEnd > startByte && sc.authRunTrailingQNonEmpty && !sc.authRunTrailingQRedacted {
			if sc.authRunTrailingQEnd > endByte {
				endByte = sc.authRunTrailingQEnd
			}
			sc.emitSpan(outSpans, startByte, endByte)
			return
		}
		sc.emitAuthClassification(scheme, coreVis, innerStart, startByte, endByte, false, outSpans)
		return
	}

	var visBuf [maxAuthVisPrefix]rune
	visLen := 0
	totalVis := 0
	tokenStartByte := -1
	lastTokEndByte := -1
	lastNonDotEndByte := -1
	trailingDots := 0
	rawRunEnd := p
	hadCtrlInside := false
	firstNonBasicIdx := -1
	lastNonBasicIdx := -1
	lastColonIdx := -1
	lastVisRune := rune(0)

	appendVis := func(r rune, idx int) {
		if visLen < maxAuthVisPrefix {
			visBuf[visLen] = r
			visLen++
		}
		totalVis++
		lastVisRune = r
		if !isBasicTokenRune(r) {
			if firstNonBasicIdx < 0 {
				firstNonBasicIdx = idx
			}
			lastNonBasicIdx = idx
		}
		if r == ':' {
			lastColonIdx = idx
		}
	}

	for p < n {
		tok := nextNFAToken(sc.view, p)
		if tok.kind == tokSkip {
			hadCtrlInside = true
			p = tok.nextI
			continue
		}
		if tok.kind == tokOptional {
			hadCtrlInside = true
			if isAuthTokenRune(tok.emitRune) {
				if tokenStartByte < 0 {
					tokenStartByte = tok.spanStart
				}
				appendVis(tok.emitRune, p)
				lastTokEndByte = tok.spanEnd
				if tok.emitRune == '.' {
					trailingDots++
				} else {
					trailingDots = 0
					lastNonDotEndByte = tok.spanEnd
				}
			}
			p = tok.nextI
			rawRunEnd = p
			continue
		}
		c := tok.emitRune
		if quoted {
			if c == openQuote {
				dl := 0
				if lvl != nil {
					dl = int(lvl[p])
				}
				if openQuoteLevel == 0 {
					if dl == 0 && oe[p]-os[p] == 1 {
						break
					}
					if tokenStartByte < 0 {
						tokenStartByte = int(os[p])
					}
					appendVis(c, p)
					lastTokEndByte = int(oe[p])
					trailingDots = 0
					lastNonDotEndByte = int(oe[p])
					p++
					rawRunEnd = p
					continue
				}
				if dl == openQuoteLevel || (dl == 0 && oe[p]-os[p] == 1) {
					break
				}
			}
			if c == '\\' && openQuoteLevel == 0 {
				if p+1 < n {
					if tokenStartByte < 0 {
						tokenStartByte = int(os[p])
					}
					if (s[p+1] == 'u' || s[p+1] == 'U') && isNHexRunes(s, p+2, 4) {
						for qk := 0; qk < 6; qk++ {
							appendVis(s[p+qk], p+qk)
						}
						lastTokEndByte = int(oe[p+5])
						lastNonDotEndByte = lastTokEndByte
						trailingDots = 0
						p += 6
						rawRunEnd = p
						continue
					}
					if (s[p+1] == 'x' || s[p+1] == 'X') && isNHexRunes(s, p+2, 2) {
						for qk := 0; qk < 4; qk++ {
							appendVis(s[p+qk], p+qk)
						}
						lastTokEndByte = int(oe[p+3])
						lastNonDotEndByte = lastTokEndByte
						trailingDots = 0
						p += 4
						rawRunEnd = p
						continue
					}
					if s[p+1] == openQuote || s[p+1] == '\\' || s[p+1] == '/' {
						appendVis(s[p], p)
						appendVis(s[p+1], p+1)
						lastTokEndByte = int(oe[p+1])
						lastNonDotEndByte = lastTokEndByte
						trailingDots = 0
						p += 2
						rawRunEnd = p
						continue
					}
				}
				break
			}
			if c <= 0x20 || c >= 0x7F {
				break
			}
			if tokenStartByte < 0 {
				tokenStartByte = int(os[p])
			}
			appendVis(c, p)
			lastTokEndByte = int(oe[p])
			if c == '.' {
				trailingDots++
			} else {
				trailingDots = 0
				lastNonDotEndByte = int(oe[p])
			}
			p++
			rawRunEnd = p
			continue
		}

		// Unquoted token scan
		if startsWithRunes(s, p, redactedRunes) {
			if tokenStartByte < 0 {
				tokenStartByte = int(os[p])
			}
			for rk, rr := range redactedRunes {
				appendVis(rr, p+rk)
			}
			lastTokEndByte = int(oe[p+len(redactedRunes)-1])
			lastNonDotEndByte = lastTokEndByte
			trailingDots = 0
			p += len(redactedRunes)
			rawRunEnd = p
			continue
		}
		// Stop before percent-encoded control/space/delimiter bytes (e.g. %0a in Bearer TOK%0anext_line).
		if c == '%' && isValidPercentRunes(s, p) {
			decByte := (hexRuneVal(s[p+1]) << 4) | hexRuneVal(s[p+2])
			if decByte <= 0x20 || decByte == 0x7F || (decByte < 0x80 && isCredentialDelimiter(rune(decByte))) {
				break
			}
		}
		if c == '\\' && p+1 < n && s[p+1] == '/' {
			if tokenStartByte < 0 {
				tokenStartByte = int(os[p])
			}
			appendVis('\\', p)
			appendVis('/', p+1)
			lastTokEndByte = int(oe[p+1])
			lastNonDotEndByte = lastTokEndByte
			trailingDots = 0
			p += 2
			rawRunEnd = p
			continue
		}
		if isAuthTokenRune(c) {
			if tokenStartByte < 0 {
				tokenStartByte = int(os[p])
			}
			appendVis(c, p)
			lastTokEndByte = int(oe[p])
			if c == '.' {
				trailingDots++
			} else {
				trailingDots = 0
				lastNonDotEndByte = int(oe[p])
			}
			p++
			rawRunEnd = p
			continue
		}
		break
	}

	if totalVis == 0 || tokenStartByte < 0 || lastTokEndByte <= tokenStartByte {
		return
	}

	endByte := lastTokEndByte
	coreVis := visBuf[:visLen]
	if !quoted && trailingDots > 0 && trailingDots < totalVis && lastNonDotEndByte > tokenStartByte {
		endByte = lastNonDotEndByte
		if totalVis <= maxAuthVisPrefix && trailingDots < visLen {
			coreVis = visBuf[:visLen-trailingDots]
		}
	}

	// Detect `param="VALUE"` after Basic/Bearer/Token (e.g. `Authorization: Basic realm="SECRETTOKEN99"`,
	// `Authorization: Basic id="SECRETTOKEN99"`, `Authorization: Basic foo.bar="SECRETTOKEN99"`).
	endsWithEqQuote := false
	trailingQEnd := -1
	trailingQNonEmpty := false
	trailingQRedacted := false
	if !quoted && lastVisRune == '=' && p < n && (s[p] == '"' || s[p] == '\'') {
		endsWithEqQuote = true
		trailingQEnd, trailingQNonEmpty, trailingQRedacted = sc.scanQuotedTailAfterEquals(p)
	}

	// Cache unquoted run monotonically (never shrinking) for O(N) handling of overlapping schemes.
	if !quoted && rawRunEnd > innerStart && rawRunEnd > sc.authRunEnd {
		sc.authRunStart = innerStart
		sc.authRunEnd = rawRunEnd
		sc.authRunEndByte = lastTokEndByte
		sc.authRunNoDotEndByte = endByte
		sc.authRunTrailingDots = trailingDots
		sc.authRunHadCtrl = hadCtrlInside
		sc.authRunFirstNonBasic = firstNonBasicIdx
		sc.authRunLastNonBasic = lastNonBasicIdx
		sc.authRunNextNonBasic = firstNonBasicIdx
		sc.authRunLastColon = lastColonIdx
		sc.authRunEndsWithEqQuote = endsWithEqQuote
		sc.authRunTrailingQEnd = trailingQEnd
		sc.authRunTrailingQNonEmpty = trailingQNonEmpty
		sc.authRunTrailingQRedacted = trailingQRedacted
	}

	// RFC 9110 challenge parameter preservation ONLY in WWW-Authenticate / Proxy-Authenticate context.
	if !quoted && !hadCtrlInside && (scheme == "basic" || scheme == "bearer") {
		sc.advanceQuotesTo(schemeStartIdx)
		coreEndIdx := rawRunEnd - trailingDots
		if coreEndIdx > innerStart && isRFC9110ChallengeParamAt(sc.view, &sc.rawQT, &sc.viewQT, schemeStartIdx, innerStart, coreEndIdx) {
			return
		}
	}

	// Non-challenge `key="VALUE"` after Basic/Bearer/Token/HMAC: classify by the quoted value
	// so short keys (`id=`, `k=`) and dotted keys (`foo.bar=`) redact cleanly.
	if endsWithEqQuote && trailingQEnd > tokenStartByte && trailingQNonEmpty && !trailingQRedacted {
		if trailingQEnd > endByte {
			endByte = trailingQEnd
		}
		sc.emitSpan(outSpans, tokenStartByte, endByte)
		return
	}

	if totalVis > maxAuthVisPrefix {
		switch scheme {
		case "basic":
			if firstNonBasicIdx < 0 {
				sc.emitSpan(outSpans, tokenStartByte, endByte)
			} else if firstNonBasicIdx > innerStart && isBasicTrailingDelimiter(s[firstNonBasicIdx]) {
				if firstNonBasicIdx-innerStart > maxAuthVisPrefix || looksLikeBasicToken(s[innerStart:firstNonBasicIdx]) {
					sc.emitSpan(outSpans, tokenStartByte, int(oe[firstNonBasicIdx-1]))
				}
			}
		case "hmac":
			sc.emitSpan(outSpans, tokenStartByte, endByte)
		default:
			sc.emitSpan(outSpans, tokenStartByte, endByte)
		}
		return
	}

	sc.emitAuthClassification(scheme, coreVis, innerStart, tokenStartByte, endByte, hadCtrlInside, outSpans)
}

func (sc *shiftOrScanner) emitAuthClassification(scheme string, coreVis []rune, innerStart, tokenStartByte, endByte int, hadCtrlInside bool, outSpans *[]byteSpan) {
	oe := sc.view.origEnds
	n := len(sc.view.runes)

	switch scheme {
	case "basic":
		basicLen := 0
		for basicLen < len(coreVis) && isBasicTokenRune(coreVis[basicLen]) {
			basicLen++
		}
		if basicLen == len(coreVis) {
			if looksLikeBasicToken(coreVis) {
				sc.emitSpan(outSpans, tokenStartByte, endByte)
			}
			return
		}
		if basicLen > 0 && isBasicTrailingDelimiter(coreVis[basicLen]) && looksLikeBasicToken(coreVis[:basicLen]) {
			basicEndByte := endByte
			if !hadCtrlInside && innerStart+basicLen-1 < n {
				basicEndByte = int(oe[innerStart+basicLen-1])
			}
			sc.emitSpan(outSpans, tokenStartByte, basicEndByte)
		}

	case "hmac":
		hasColon := false
		for _, r := range coreVis {
			if r == ':' {
				hasColon = true
				break
			}
		}
		if !isRedactedPlaceholderToken(coreVis) && !isAuthProseWord(coreVis) && (hasColon || len(coreVis) >= 6) {
			sc.emitSpan(outSpans, tokenStartByte, endByte)
		}

	default:
		if looksLikeBearerToken(coreVis) {
			sc.emitSpan(outSpans, tokenStartByte, endByte)
		}
	}
}

func scanViewShiftOr(rawView, view mappedView, outSpans *[]byteSpan) {
	n := len(view.runes)
	if n == 0 {
		return
	}

	sc := shiftOrScanner{
		rawView: rawView,
		view:    view,
		rawQT: quoteTracker{
			runes:      rawView.runes,
			origStarts: rawView.origStarts,
			origEnds:   rawView.origEnds,
			bsLevel:    rawView.bsLevel,
		},
		viewQT: quoteTracker{
			runes:      view.runes,
			origStarts: view.origStarts,
			origEnds:   view.origEnds,
			bsLevel:    view.bsLevel,
		},
		credRunStart:         -1,
		credRunEnd:           -1,
		v1WsRunStart:         -1,
		v1WsRunEnd:           -1,
		authNoSepRunStart:    -1,
		authNoSepRunEnd:      -1,
		authSepRunStart:      -1,
		authSepRunEnd:        -1,
		authSepRunLastSep:    -1,
		authDecoyStart:       -1,
		authDecoyEnd:         -1,
		authDecoyFailPos:     -1,
		authQuotedPos:        -1,
		authOptLookStart:     -1,
		authOptLookEnd:       -1,
		authRunStart:         -1,
		authRunEnd:           -1,
		authRunFirstNonBasic: -1,
		authRunLastNonBasic:  -1,
		authRunNextNonBasic:  -1,
		authRunLastColon:     -1,
		authRunTrailingQEnd:  -1,
		lastSpanStart:        -1,
		lastSpanEnd:          -1,
	}

	var masks [numShiftOrPatterns]uint16
	var activeMask uint16
	var starts [numShiftOrPatterns][12]int
	var startIdxs [numShiftOrPatterns][12]int
	var leadQuotes [numShiftOrPatterns][12]rune

	viewRunes := view.runes
	viewStarts := view.origStarts
	viewEnds := view.origEnds

	sawSkipGap := false
	prevNormalRune := rune(0)
	prevNormalWasAlnum := false
	prevNormalWasWord := false
	prevJustCompletedAuth := false

	for i := 0; i < n; {
		var tok nfaToken
		r := viewRunes[i]
		if r >= 0x20 && r < 0x7F {
			tok = nfaToken{
				kind:      tokNormal,
				emitRune:  r,
				spanStart: int(viewStarts[i]),
				spanEnd:   int(viewEnds[i]),
				nextI:     i + 1,
			}
		} else {
			tok = nextNFAToken(view, i)
			if tok.kind == tokSkip {
				sawSkipGap = true
				i = tok.nextI
				continue
			}
		}

		lc := tok.emitRune
		if lc >= 'A' && lc <= 'Z' {
			lc += 32
		}

		completedAuthHere := false

		if tok.kind == tokNormal {
			if lc >= 128 {
				for activeMask != 0 {
					p := bits.TrailingZeros16(activeMask)
					activeMask &= activeMask - 1
					masks[p] = 0
				}
			} else if cand := activeMask | shiftOrStartMask[lc]; cand != 0 {
				allowCredOrV1 := sawSkipGap || !prevNormalWasAlnum
				allowAuth := sawSkipGap || !prevNormalWasWord || prevJustCompletedAuth

				for cand != 0 {
					p := bits.TrailingZeros16(cand)
					cand &= cand - 1
					pBit := uint16(1) << p
					pat := &shiftOrPatterns[p]
					cm := pat.charMask[lc]
					if cm == 0 {
						masks[p] = 0
						activeMask &^= pBit
						continue
					}
					oldMask := masks[p]
					shifted := (oldMask << 1) & cm
					if shifted != 0 {
						for k := pat.length - 1; k >= 1; k-- {
							if shifted&(uint16(1)<<k) != 0 {
								starts[p][k] = starts[p][k-1]
								startIdxs[p][k] = startIdxs[p][k-1]
								if pat.kind == patV1 {
									leadQuotes[p][k] = leadQuotes[p][k-1]
								}
							}
						}
					}
					if cm&1 != 0 {
						allow0 := allowCredOrV1
						if pat.kind == patAuth {
							allow0 = allowAuth
						}
						if allow0 {
							shifted |= 1
							starts[p][0] = tok.spanStart
							startIdxs[p][0] = i
							if pat.kind == patV1 {
								if !sawSkipGap && (prevNormalRune == '"' || prevNormalRune == '\'') {
									leadQuotes[p][0] = prevNormalRune
								} else {
									leadQuotes[p][0] = 0
								}
							}
						}
					}
					masks[p] = shifted
					if shifted != 0 {
						activeMask |= pBit
					} else {
						activeMask &^= pBit
					}

					if shifted&pat.acceptBit != 0 {
						lastBit := pat.length - 1
						switch pat.kind {
						case patCred:
							sc.scanCredBody(starts[p][lastBit], tok.nextI, outSpans)
						case patAuth:
							completedAuthHere = true
							sc.scanAuthValue(pat.scheme, startIdxs[p][lastBit], tok.nextI, outSpans)
						case patV1:
							sc.scanV1Value(tok.nextI, leadQuotes[p][lastBit], outSpans)
						}
					}
				}
			}

			sawSkipGap = false
			prevNormalRune = tok.emitRune
			prevNormalWasAlnum = isASCIIAlnum(tok.emitRune)
			prevNormalWasWord = isASCIIAlnum(tok.emitRune) || tok.emitRune == '_'
			prevJustCompletedAuth = completedAuthHere
			i = tok.nextI
			continue
		}

		// tokOptional: union of skip branch (keep oldMask) and keep branch (advance by lc).
		if lc < 128 {
			for cand := activeMask | shiftOrStartMask[lc]; cand != 0; {
				p := bits.TrailingZeros16(cand)
				cand &= cand - 1
				pBit := uint16(1) << p
				pat := &shiftOrPatterns[p]
				cm := pat.charMask[lc]
				if cm == 0 {
					continue
				}
				oldMask := masks[p]
				keepMask := (oldMask << 1) & cm
				var keepStarts [12]int
				var keepStartIdxs [12]int
				var keepQuotes [12]rune
				if keepMask != 0 {
					for k := pat.length - 1; k >= 1; k-- {
						if keepMask&(uint16(1)<<k) != 0 {
							keepStarts[k] = starts[p][k-1]
							keepStartIdxs[k] = startIdxs[p][k-1]
							if pat.kind == patV1 {
								keepQuotes[k] = leadQuotes[p][k-1]
							}
						}
					}
				}
				if cm&1 != 0 {
					keepMask |= 1
					keepStarts[0] = tok.spanStart
					keepStartIdxs[0] = i
					if pat.kind == patV1 {
						if tok.prevQuoteHint != 0 {
							keepQuotes[0] = tok.prevQuoteHint
						} else if !sawSkipGap && (prevNormalRune == '"' || prevNormalRune == '\'') {
							keepQuotes[0] = prevNormalRune
						}
					}
				}
				newMask := oldMask | keepMask
				for k := 0; k < pat.length; k++ {
					bit := uint16(1) << k
					inOld := oldMask&bit != 0
					inKeep := keepMask&bit != 0
					if inKeep && !inOld {
						starts[p][k] = keepStarts[k]
						startIdxs[p][k] = keepStartIdxs[k]
						if pat.kind == patV1 {
							leadQuotes[p][k] = keepQuotes[k]
						}
					} else if inKeep && inOld {
						if keepStarts[k] < starts[p][k] {
							starts[p][k] = keepStarts[k]
							startIdxs[p][k] = keepStartIdxs[k]
						}
						if pat.kind == patV1 && leadQuotes[p][k] == 0 && keepQuotes[k] != 0 {
							leadQuotes[p][k] = keepQuotes[k]
						}
					}
				}
				masks[p] = newMask
				if newMask != 0 {
					activeMask |= pBit
				}

				if keepMask&pat.acceptBit != 0 {
					lastBit := pat.length - 1
					switch pat.kind {
					case patCred:
						sc.scanCredBody(keepStarts[lastBit], tok.nextI, outSpans)
					case patAuth:
						completedAuthHere = true
						sc.scanAuthValue(pat.scheme, keepStartIdxs[lastBit], tok.nextI, outSpans)
					case patV1:
						sc.scanV1Value(tok.nextI, keepQuotes[lastBit], outSpans)
					}
				}
			}
		}

		sawSkipGap = true
		prevNormalWasAlnum = false
		prevNormalWasWord = false
		prevJustCompletedAuth = completedAuthHere
		i = tok.nextI
	}
}

// ---------------------------------------------------------------------------
// Aho-Corasick O(N + sum|P| + matches) explicit-secret matcher
// ---------------------------------------------------------------------------

type acNode struct {
	next       map[rune]int
	fail       int
	outLen     []int
	isTerminal bool
}

type ahoCorasick struct {
	nodes []acNode
}

func buildAhoCorasick(patterns [][]rune) *ahoCorasick {
	if len(patterns) == 0 {
		return nil
	}
	ac := &ahoCorasick{
		nodes: []acNode{{}},
	}
	for _, pat := range patterns {
		if len(pat) == 0 {
			continue
		}
		cur := 0
		for _, r := range pat {
			if ac.nodes[cur].next == nil {
				ac.nodes[cur].next = make(map[rune]int, 2)
			}
			nxt, ok := ac.nodes[cur].next[r]
			if !ok {
				nxt = len(ac.nodes)
				ac.nodes = append(ac.nodes, acNode{})
				ac.nodes[cur].next[r] = nxt
			}
			cur = nxt
		}
		ac.nodes[cur].outLen = append(ac.nodes[cur].outLen, len(pat))
		ac.nodes[cur].isTerminal = true
	}

	queue := make([]int, 0, len(ac.nodes))
	for _, child := range ac.nodes[0].next {
		ac.nodes[child].fail = 0
		queue = append(queue, child)
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for r, v := range ac.nodes[u].next {
			f := ac.nodes[u].fail
			for f != 0 {
				if _, ok := ac.nodes[f].next[r]; ok {
					break
				}
				f = ac.nodes[f].fail
			}
			if nxt, ok := ac.nodes[f].next[r]; ok && nxt != v {
				ac.nodes[v].fail = nxt
			} else {
				ac.nodes[v].fail = 0
			}
			failOut := ac.nodes[ac.nodes[v].fail].outLen
			if len(failOut) > 0 {
				ac.nodes[v].outLen = append(ac.nodes[v].outLen, failOut...)
			}
			queue = append(queue, v)
		}
	}
	return ac
}

func (ac *ahoCorasick) collectSpans(view mappedView, outSpans *[]byteSpan) {
	if ac == nil || len(view.runes) == 0 {
		return
	}
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	state := 0
	for i, r := range s {
		for state != 0 {
			if _, ok := ac.nodes[state].next[r]; ok {
				break
			}
			state = ac.nodes[state].fail
		}
		if nxt, ok := ac.nodes[state].next[r]; ok {
			state = nxt
		}
		if outs := ac.nodes[state].outLen; len(outs) > 0 {
			for _, pLen := range outs {
				startIdx := i - pLen + 1
				if startIdx >= 0 {
					*outSpans = append(*outSpans, byteSpan{start: int(os[startIdx]), end: int(oe[i])})
				}
			}
		}
	}
}

type acActiveState struct {
	node      int
	startByte int32
}

// collectSpansOptionalCSI matches explicit caller secrets across arbitrary combinations
// of SGR/control skips (tokSkip) and non-SGR CSI / 2-byte ESC / nF ESC optional tokens
// (tokOptional: skip OR emit final byte), e.g. "my_\x1b[Kcu\x1b[stom_argo_secret_999"
// and "my_cu\x1b]0;hi\x07\x1b[stom_argo_secret_999".
func (ac *ahoCorasick) collectSpansOptionalCSI(view mappedView, outSpans *[]byteSpan) {
	if ac == nil || len(view.runes) == 0 || len(ac.nodes) <= 1 {
		return
	}
	nodes := ac.nodes
	rootNext := nodes[0].next
	if len(rootNext) == 0 {
		return
	}
	runes := view.runes
	starts := view.origStarts
	ends := view.origEnds
	n := len(runes)

	active := make([]acActiveState, 0, 16)
	nextActive := make([]acActiveState, 0, 16)
	seenGen := make([]uint32, len(nodes))
	posInNext := make([]int, len(nodes))
	var gen uint32

	addNext := func(node int, startByte int32) {
		if seenGen[node] == gen {
			idx := posInNext[node]
			if startByte < nextActive[idx].startByte {
				nextActive[idx].startByte = startByte
			}
			return
		}
		seenGen[node] = gen
		posInNext[node] = len(nextActive)
		nextActive = append(nextActive, acActiveState{node: node, startByte: startByte})
	}

	for i := 0; i < n; {
		var tok nfaToken
		r := runes[i]
		if r >= 0x20 && r < 0x7F {
			tok = nfaToken{
				kind:      tokNormal,
				emitRune:  r,
				spanStart: int(starts[i]),
				spanEnd:   int(ends[i]),
				nextI:     i + 1,
			}
		} else {
			tok = nextNFAToken(view, i)
			if tok.kind == tokSkip {
				i = tok.nextI
				continue
			}
		}

		// Fast path when no prefixes are active and current char cannot start any explicit secret.
		if len(active) == 0 {
			if _, ok := rootNext[tok.emitRune]; !ok {
				i = tok.nextI
				continue
			}
		}

		gen++
		if gen == 0 {
			clear(seenGen)
			gen = 1
		}
		nextActive = nextActive[:0]

		if tok.kind == tokOptional {
			// Skip branch: preserve all currently active trie prefixes unchanged.
			for _, st := range active {
				addNext(st.node, st.startByte)
			}
		}

		// Emit branch: advance every active prefix and start new prefixes from root.
		er := tok.emitRune
		for _, st := range active {
			if v, ok := nodes[st.node].next[er]; ok {
				addNext(v, st.startByte)
				if nodes[v].isTerminal {
					*outSpans = append(*outSpans, byteSpan{start: int(st.startByte), end: tok.spanEnd})
				}
			}
		}
		if v, ok := rootNext[er]; ok {
			sb := int32(tok.spanStart)
			addNext(v, sb)
			if nodes[v].isTerminal {
				*outSpans = append(*outSpans, byteSpan{start: tok.spanStart, end: tok.spanEnd})
			}
		}

		active, nextActive = nextActive, active
		i = tok.nextI
	}
}

func stripSpliceControlsOnlyString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == utf8.RuneError || r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t') {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func expandExplicitSecrets(secrets []string) [][]rune {
	if len(secrets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(secrets)*12)
	add := func(cand string) {
		if utf8.RuneCountInString(cand) < MinExplicitSecretLength {
			return
		}
		if strings.Contains(redactedUpper, strings.ToUpper(cand)) {
			return
		}
		seen[cand] = struct{}{}
	}
	expandOne := func(base string) {
		if utf8.RuneCountInString(base) < MinExplicitSecretLength {
			return
		}
		if strings.Contains(redactedUpper, strings.ToUpper(base)) {
			return
		}
		add(base)
		if b, err := json.Marshal(base); err == nil && len(b) >= 2 {
			jStr := string(b[1 : len(b)-1])
			add(jStr)
			if strings.ContainsRune(jStr, '/') {
				add(strings.ReplaceAll(jStr, "/", `\/`))
			}
		}
		if strings.ContainsRune(base, '/') {
			add(strings.ReplaceAll(base, "/", `\/`))
		}
		pctUpper := rfc3986EncodeBytes([]byte(base), true)
		pctLower := rfc3986EncodeBytes([]byte(base), false)
		add(pctUpper)
		add(pctLower)
		add(rfc3986EncodeBytes([]byte(pctUpper), true))
	}

	for _, s := range secrets {
		if s == "" {
			continue
		}
		variants := []string{s}
		if trimmed := strings.TrimSpace(s); trimmed != s {
			variants = append(variants, trimmed)
		}
		lf := strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
		if lf != s {
			variants = append(variants, lf)
			if lfTrim := strings.TrimSpace(lf); lfTrim != lf {
				variants = append(variants, lfTrim)
			}
		}
		if ContainsControlChar(s) || ContainsLoneSurrogate(s) {
			if scrubbed := ScrubControlChars(s); scrubbed != s {
				variants = append(variants, scrubbed)
			}
			if ctrlOnly := stripSpliceControlsOnlyString(s); ctrlOnly != s {
				variants = append(variants, ctrlOnly)
			}
		}
		for _, v := range variants {
			expandOne(v)
		}
	}
	list := make([]string, 0, len(seen))
	for k := range seen {
		list = append(list, k)
	}
	sort.Slice(list, func(i, j int) bool {
		if len(list[i]) != len(list[j]) {
			return len(list[i]) > len(list[j])
		}
		return list[i] < list[j]
	})
	out := make([][]rune, len(list))
	for i, s := range list {
		out[i] = []rune(s)
	}
	return out
}

func findRunesFrom(haystack, needle []rune, from int) int {
	hLen := len(haystack)
	nLen := len(needle)
	if nLen == 0 || from < 0 || from+nLen > hLen {
		return -1
	}
	for i := from; i <= hLen-nLen; i++ {
		if startsWithRunes(haystack, i, needle) {
			return i
		}
	}
	return -1
}

func mergeSpans(spans []byteSpan, textLen int) []byteSpan {
	valid := make([]byteSpan, 0, len(spans))
	for _, sp := range spans {
		if sp.start >= 0 && sp.start < sp.end && sp.end <= textLen {
			valid = append(valid, sp)
		}
	}
	if len(valid) <= 1 {
		return valid
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].start != valid[j].start {
			return valid[i].start < valid[j].start
		}
		return valid[i].end < valid[j].end
	})
	merged := []byteSpan{valid[0]}
	for _, sp := range valid[1:] {
		last := &merged[len(merged)-1]
		if sp.start <= last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
		} else {
			merged = append(merged, sp)
		}
	}
	return merged
}

func applySpans(text string, spans []byteSpan) string {
	merged := mergeSpans(spans, len(text))
	if len(merged) == 0 {
		return text
	}
	var out strings.Builder
	out.Grow(len(text))
	cursor := 0
	for _, sp := range merged {
		if sp.start > cursor {
			out.WriteString(text[cursor:sp.start])
		}
		out.WriteString(Redacted)
		cursor = sp.end
	}
	if cursor < len(text) {
		out.WriteString(text[cursor:])
	}
	return out.String()
}

func collectAllSpansAcrossViews(views []mappedView, ac *ahoCorasick) []byteSpan {
	if len(views) == 0 {
		return nil
	}
	rawView := views[0]
	var spans []byteSpan
	for _, v := range views {
		if ac != nil {
			ac.collectSpans(v, &spans)
			ac.collectSpansOptionalCSI(v, &spans)
			if stripped, ch := buildExplicitStrippedView(v); ch {
				ac.collectSpans(stripped, &spans)
			}
		}
		scanViewShiftOr(rawView, v, &spans)
	}
	return spans
}

// DecodeEscapedVariants returns the raw and up-to-6-pass escape-decoded text
// variants, plus exceeded=true if nested escapes exceed MaxDecodePasses.
func DecodeEscapedVariants(text string) (variants []string, exceeded bool) {
	if text == "" {
		return nil, false
	}
	views, exc := buildMappedViews(text, false)
	out := make([]string, len(views))
	for i, v := range views {
		out[i] = string(v.runes)
	}
	return out, exc
}

// RedactSecrets redacts Paymos credentials, HMAC/Bearer/Basic/Token auth values,
// v1= and JSON "v1": hex webhook signatures, ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC
// & C0/C1 splice attacks, multi-pass escaped credentials, and explicit caller secrets
// in guaranteed linear O(N) time.
func RedactSecrets(text string, extraSecrets ...string) string {
	if text == "" {
		return ""
	}
	ac := buildAhoCorasick(expandExplicitSecrets(extraSecrets))
	views, exceeded := buildMappedViews(text, true)
	if exceeded {
		return Redacted
	}

	spans := collectAllSpansAcrossViews(views, ac)
	if len(spans) == 0 {
		return text
	}
	result := applySpans(text, spans)

	checkViews, checkExceeded := buildMappedViews(result, true)
	if checkExceeded {
		return Redacted
	}
	if len(collectAllSpansAcrossViews(checkViews, ac)) > 0 {
		return Redacted
	}
	return result
}

// SanitizeForDisplay defeats ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC,
// C0/C1/NUL splice, prefix-gluing, lone-surrogate, and control-bearing
// explicit-secret attacks via RedactSecrets -> ScrubControlChars -> RedactSecrets.
func SanitizeForDisplay(text string, extraSecrets ...string) string {
	if text == "" {
		return ""
	}
	work := RedactSecrets(text, extraSecrets...)
	scrubbed := ScrubControlChars(work)
	return strings.TrimSpace(RedactSecrets(scrubbed, extraSecrets...))
}

// RedactAndTruncate redacts secrets, scrubs controls/surrogates on both text
// and ellipsis, truncates to at most maxRunes Unicode scalar values without
// splitting "[REDACTED]" or multi-byte UTF-8, and verifies post-concatenation safety.
func RedactAndTruncate(text string, maxRunes int, ellipsis string, extraSecrets ...string) string {
	if maxRunes <= 0 || text == "" {
		return ""
	}
	sanitized := SanitizeForDisplay(text, extraSecrets...)
	runes := []rune(sanitized)
	if len(runes) <= maxRunes {
		return sanitized
	}

	safeEllipsis := []rune(SanitizeForDisplay(ellipsis, extraSecrets...))
	if len(safeEllipsis) > maxRunes {
		safeEllipsis = nil
	}
	cut := maxRunes - len(safeEllipsis)

	markerLen := len(redactedRunes)
	searchPos := 0
	for {
		found := findRunesFrom(runes, redactedRunes, searchPos)
		if found < 0 || found >= cut {
			break
		}
		if found < cut && cut < found+markerLen {
			cut = found
			break
		}
		searchPos = found + markerLen
	}

	if len(safeEllipsis) > 0 {
		for cut > 0 && runes[cut-1] == ' ' {
			cut--
		}
	}

	out := string(runes[:cut]) + string(safeEllipsis)
	if ContainsControlChar(out) || RedactSecrets(out, extraSecrets...) != out {
		if maxRunes >= len(redactedRunes) {
			return Redacted
		}
		return ""
	}
	return out
}
