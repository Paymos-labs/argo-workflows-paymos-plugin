package paymos

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

const (
	// ProblemMediaType is the canonical RFC 9457 content type.
	ProblemMediaType = "application/problem+json; charset=utf-8"

	// ErrorDocsBaseURL is the verified Paymos RFC 9457 error reference URL.
	ErrorDocsBaseURL = DocsErrorCodesURL

	// DefaultProblemCode is the fail-closed fallback code when an invalid code is supplied.
	DefaultProblemCode = "internal_error"

	// MaxProblemFieldErrors caps the number of FieldError items serialized per response.
	MaxProblemFieldErrors = 64

	maxProblemCodeLen = 64
)

// FieldError describes an individual validation error in an RFC 9457 ProblemDetails payload.
type FieldError struct {
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// ProblemDetails represents a strict RFC 9457 Problem Details envelope.
type ProblemDetails struct {
	Type   string       `json:"type"`
	Title  string       `json:"title"`
	Status int          `json:"status"`
	Detail string       `json:"detail"`
	Code   string       `json:"code"`
	Field  string       `json:"field,omitempty"`
	Errors []FieldError `json:"errors,omitempty"`
}

// IsValidProblemCode reports whether code matches ^[a-z0-9_.-]{1,64}$.
func IsValidProblemCode(code string) bool {
	if len(code) < 1 || len(code) > maxProblemCodeLen {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func sanitizeProblemCode(code string) string {
	if IsValidProblemCode(code) {
		return code
	}
	return DefaultProblemCode
}

func isValidHTTPSProblemTypeURI(raw string, extraSecrets ...string) bool {
	if raw == "" || len(raw) > MaxURLLength {
		return false
	}
	if !strings.HasPrefix(raw, "https://") {
		return false
	}
	if !isPrintableASCIIOnly(raw) || ContainsControlChar(raw) {
		return false
	}
	if strings.ContainsAny(raw, `\@"<>'`+"`{}|^") {
		return false
	}
	if ContainsAnchoredSecretPrefix(raw) || RedactSecrets(raw, extraSecrets...) != raw {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Hostname() == "" {
		return false
	}
	return true
}

func sanitizeProblemType(rawType, safeCode string, extraSecrets ...string) string {
	if rawType == "about:blank" {
		return rawType
	}
	if isValidHTTPSProblemTypeURI(rawType, extraSecrets...) {
		return rawType
	}
	return ProblemTypeURL(safeCode)
}

// ProblemTypeURL builds the canonical Paymos RFC 9457 problem type URI for code.
func ProblemTypeURL(code string) string {
	return ErrorDocsBaseURL + "#" + sanitizeProblemCode(code)
}

// NewProblemDetails constructs a canonical RFC 9457 ProblemDetails envelope
// with fail-closed secret redaction and control-character scrubbing on all fields.
func NewProblemDetails(status int, code, title, detail string, extraSecrets ...string) ProblemDetails {
	if status < 400 || status > 599 {
		status = http.StatusInternalServerError
	}
	safeCode := sanitizeProblemCode(code)
	return SanitizeProblemDetails(ProblemDetails{
		Type:   ProblemTypeURL(safeCode),
		Title:  title,
		Status: status,
		Detail: detail,
		Code:   safeCode,
	}, extraSecrets...)
}

// SanitizeProblemDetails validates and hardens an arbitrary ProblemDetails
// envelope before serialization.
func SanitizeProblemDetails(p ProblemDetails, extraSecrets ...string) ProblemDetails {
	if p.Status < 400 || p.Status > 599 {
		p.Status = http.StatusInternalServerError
	}
	p.Code = sanitizeProblemCode(p.Code)
	p.Type = sanitizeProblemType(p.Type, p.Code, extraSecrets...)
	p.Title = SanitizeForDisplay(p.Title, extraSecrets...)
	if p.Title == "" {
		p.Title = http.StatusText(p.Status)
		if p.Title == "" {
			p.Title = "Error"
		}
	}
	p.Detail = SanitizeForDisplay(p.Detail, extraSecrets...)
	p.Field = SanitizeForDisplay(p.Field, extraSecrets...)

	if len(p.Errors) > 0 {
		limit := len(p.Errors)
		if limit > MaxProblemFieldErrors {
			limit = MaxProblemFieldErrors
		}
		sanitized := make([]FieldError, limit)
		for i := 0; i < limit; i++ {
			sanitized[i] = FieldError{
				Code:    sanitizeProblemCode(p.Errors[i].Code),
				Field:   SanitizeForDisplay(p.Errors[i].Field, extraSecrets...),
				Message: SanitizeForDisplay(p.Errors[i].Message, extraSecrets...),
			}
		}
		p.Errors = sanitized
	}
	return p
}

// MarshalProblemJSON serializes a hardened RFC 9457 ProblemDetails envelope to JSON bytes.
func MarshalProblemJSON(p ProblemDetails, extraSecrets ...string) []byte {
	safe := SanitizeProblemDetails(p, extraSecrets...)
	body, err := json.Marshal(safe)
	if err != nil {
		return []byte(`{"type":"https://paymos.io/docs/errors/codes#internal_error","title":"Internal Server Error","status":500,"detail":"An internal error occurred.","code":"internal_error"}` + "\n")
	}
	return append(body, '\n')
}

// WriteProblemDetails writes an RFC 9457 ProblemDetails HTTP response with
// mandatory security headers (Content-Type: application/problem+json; charset=utf-8,
// X-Content-Type-Options: nosniff, Cache-Control: no-store).
func WriteProblemDetails(w http.ResponseWriter, p ProblemDetails, extraHeaders map[string]string, extraSecrets ...string) {
	safe := SanitizeProblemDetails(p, extraSecrets...)
	body := MarshalProblemJSON(safe, extraSecrets...)

	hdr := w.Header()
	for k, v := range extraHeaders {
		if isValidRFC9110HeaderName(k) && !hasForbiddenHeaderValueChar(v) {
			hdr.Set(k, SanitizeForDisplay(v, extraSecrets...))
		}
	}
	hdr.Set("Content-Type", ProblemMediaType)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(safe.Status)
	_, _ = w.Write(body)
}
