package argoplugin

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Paymos-labs/argo-workflows-paymos-plugin/pkg/paymos"
)

const (
	argoAuthHeader = "Authorization"
	argoAuthPrefix = "Bearer "
)

var (
	methodOverrideHeaders = map[string]struct{}{
		"x-http-method-override": {},
		"x-method-override":      {},
		"x-http-method":          {},
	}

	allowedTopLevelKeys = map[string]struct{}{
		"workflow": {},
		"template": {},
	}

	allowedActionKeys = map[string]map[string]struct{}{
		"create_invoice": {
			"action":               {},
			"project_id":           {},
			"amount":               {},
			"currency":             {},
			"external_order_id":    {},
			"network":              {},
			"customer_fee_percent": {},
			"client_id":            {},
			"products":             {},
		},
		"get_invoice": {
			"action":     {},
			"invoice_id": {},
		},
		"wait_invoice": {
			"action":          {},
			"invoice_id":      {},
			"requeue_seconds": {},
		},
		"cancel_invoice": {
			"action":     {},
			"invoice_id": {},
			"reason":     {},
		},
		"create_refund": {
			"action":            {},
			"invoice_id":        {},
			"mode":              {},
			"external_order_id": {},
		},
		"create_payment_channel": {
			"action":      {},
			"project_id":  {},
			"external_id": {},
			"network":     {},
		},
		"verify_webhook": {
			"action":            {},
			"signature_header":  {},
			"payload":           {},
			"tolerance_seconds": {},
		},
	}

	allowedProductKeys = map[string]struct{}{
		"title":       {},
		"description": {},
		"quantity":    {},
		"unit_amount": {},
	}
)

// ServerConfig configures the Argo Workflows Executor Plugin HTTP server.
type ServerConfig struct {
	// ArgoToken is the sidecar Bearer token read from ARGO_EXECUTOR_PLUGIN_TOKEN
	// or a mounted Kubernetes Secret/ConfigMap token file (never hardcoded).
	ArgoToken string

	// PaymosClient handles Paymos Merchant API v1 actions. Optional only if the
	// deployment uses verify_webhook exclusively.
	PaymosClient *paymos.Client

	// WebhookSecret is the primary Paymos webhook signing secret (whsec_*) for verify_webhook.
	WebhookSecret string

	// SecondaryWebhookSecret is an optional rotated Paymos webhook signing secret (whsec_*).
	SecondaryWebhookSecret string

	// MaxBodyBytes caps incoming ExecuteTemplateArgs payloads (default 1 MiB, max 1 MiB).
	MaxBodyBytes int64

	// Now provides the wall-clock source for webhook replay window validation
	// (defaults to time.Now; configurable in tests).
	Now func() time.Time
}

// LoadArgoToken reads the Argo Workflows executor plugin token from envToken
// (ARGO_EXECUTOR_PLUGIN_TOKEN) or, if empty, from tokenFilePath (e.g. /var/run/argo/token).
// Fails closed if neither yields a valid non-empty printable ASCII token or if
// tokenFilePath is not a regular file or exceeds bounded size limits.
func LoadArgoToken(envToken, tokenFilePath string) (string, error) {
	raw := strings.TrimSpace(envToken)
	if raw == "" && strings.TrimSpace(tokenFilePath) != "" {
		cleanPath := strings.TrimSpace(tokenFilePath)
		info, err := os.Stat(cleanPath)
		if err != nil {
			return "", errors.New("failed to stat Argo executor plugin token file")
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("Argo executor plugin token file must be a regular file")
		}
		f, err := os.Open(cleanPath)
		if err != nil {
			return "", errors.New("failed to open Argo executor plugin token file")
		}
		defer func() { _ = f.Close() }()

		finfo, err := f.Stat()
		if err != nil || !finfo.Mode().IsRegular() {
			return "", errors.New("Argo executor plugin token file must be a regular file")
		}
		const maxTokenFileBytes = MaxArgoTokenBytes + 64
		data, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
		if err != nil {
			paymos.ZeroBytes(data)
			return "", errors.New("failed to read Argo executor plugin token file")
		}
		if len(data) > maxTokenFileBytes {
			paymos.ZeroBytes(data)
			return "", errors.New("Argo executor plugin token file exceeds maximum allowed size")
		}
		raw = strings.TrimSpace(string(data))
		paymos.ZeroBytes(data)
	}
	if err := ValidateArgoToken(raw); err != nil {
		return "", err
	}
	return raw, nil
}

// ValidateArgoToken validates an Argo sidecar Bearer token.
func ValidateArgoToken(token string) error {
	if token == "" || len(token) > MaxArgoTokenBytes || !utf8.ValidString(token) {
		return errors.New("Argo executor plugin token must be non-empty and <= 4096 bytes")
	}
	if paymos.ContainsWhitespaceOrControl(token) {
		return errors.New("Argo executor plugin token must not contain whitespace or control characters")
	}
	return nil
}

// Server implements http.Handler for the Argo Workflows HTTP Executor Plugin protocol.
type Server struct {
	mu                     sync.RWMutex
	argoToken              []byte
	webhookSecret          []byte
	secondaryWebhookSecret []byte
	closed                 bool
	client                 *paymos.Client
	maxBodyBytes           int64
	now                    func() time.Time
}

// NewServer constructs a hardened Argo Workflows Executor Plugin HTTP handler.
func NewServer(cfg ServerConfig) (*Server, error) {
	if err := ValidateArgoToken(cfg.ArgoToken); err != nil {
		return nil, err
	}
	if cfg.WebhookSecret != "" {
		if err := paymos.ValidateWebhookSecret(cfg.WebhookSecret); err != nil {
			return nil, err
		}
	}
	if cfg.SecondaryWebhookSecret != "" {
		if cfg.WebhookSecret == "" {
			return nil, errors.New("PAYMOS_SECONDARY_WEBHOOK_SECRET requires primary PAYMOS_WEBHOOK_SECRET")
		}
		if err := paymos.ValidateWebhookSecret(cfg.SecondaryWebhookSecret); err != nil {
			return nil, err
		}
	}

	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = paymos.MaxWebhookPayloadBytes
	}
	if maxBody > paymos.MaxWebhookPayloadBytes {
		return nil, errors.New("max_body_bytes must not exceed 1 MiB (1048576 bytes)")
	}

	tokenCopy := make([]byte, len(cfg.ArgoToken))
	copy(tokenCopy, cfg.ArgoToken)

	var whPrimary, whSecondary []byte
	if cfg.WebhookSecret != "" {
		whPrimary = make([]byte, len(cfg.WebhookSecret))
		copy(whPrimary, cfg.WebhookSecret)
	}
	if cfg.SecondaryWebhookSecret != "" {
		whSecondary = make([]byte, len(cfg.SecondaryWebhookSecret))
		copy(whSecondary, cfg.SecondaryWebhookSecret)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Server{
		argoToken:              tokenCopy,
		webhookSecret:          whPrimary,
		secondaryWebhookSecret: whSecondary,
		client:                 cfg.PaymosClient,
		maxBodyBytes:           maxBody,
		now:                    nowFn,
	}, nil
}

// Close zeroes in-memory Argo and Paymos webhook secrets.
func (s *Server) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	paymos.ZeroBytes(s.argoToken)
	paymos.ZeroBytes(s.webhookSecret)
	paymos.ZeroBytes(s.secondaryWebhookSecret)
	s.argoToken = nil
	s.webhookSecret = nil
	s.secondaryWebhookSecret = nil
	s.closed = true
}

// ServeHTTP handles Argo Workflows Executor Plugin HTTP requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		s.writeProblem(w, http.StatusBadRequest, "invalid_request", "Bad Request", "Malformed HTTP request.", nil)
		return
	}

	// Enforce literal request path without percent-encoding, matrix parameters, or double slashes.
	// Only inspect the path component of RequestURI so legitimate percent-encoded query strings
	// are not rejected before method-override checks.
	rawPath := r.URL.Path
	uriPath, _, _ := strings.Cut(r.RequestURI, "?")
	if r.URL.RawPath != "" || strings.ContainsAny(uriPath, "%;\\") || strings.Contains(rawPath, "//") || strings.Contains(rawPath, "..") {
		s.writeProblem(w, http.StatusBadRequest, "invalid_path", "Bad Request", "Request path must be literal without percent-encoding or traversal.", nil)
		return
	}

	switch rawPath {
	case HealthzPath:
		s.handleHealthz(w, r)
	case ExecuteTemplatePath:
		s.handleExecuteTemplate(w, r)
	default:
		s.writeProblem(w, http.StatusNotFound, "not_found", "Not Found", "Endpoint not found.", nil)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method Not Allowed", "Health endpoint requires HTTP GET.", map[string]string{"Allow": http.MethodGet})
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "application/json; charset=utf-8")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

func (s *Server) handleExecuteTemplate(w http.ResponseWriter, r *http.Request) {
	// 1. Strict POST-only & method-override rejection -> 405 + Allow: POST.
	if r.Method != http.MethodPost {
		s.writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method Not Allowed", "Executor plugin endpoint requires HTTP POST.", map[string]string{"Allow": http.MethodPost})
		return
	}
	if hasMethodOverrideQuery(r.URL.RawQuery) {
		s.writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method Not Allowed", "HTTP method override query parameter is not permitted.", map[string]string{"Allow": http.MethodPost})
		return
	}

	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if _, isOverride := methodOverrideHeaders[strings.ToLower(name)]; isOverride {
			s.writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method Not Allowed", "HTTP method override headers are not permitted.", map[string]string{"Allow": http.MethodPost})
			return
		}
	}

	// 2. RFC 9110 header syntax, CL+TE conflicts, duplicate CL/TE -> 400.
	var (
		teVals   []string
		clVals   []string
		ceVals   []string
		ctVals   []string
		authVals []string
	)
	for _, name := range names {
		if !paymos.IsValidRFC9110HeaderName(name) {
			s.writeProblem(w, http.StatusBadRequest, "invalid_header", "Bad Request", "HTTP header name violates RFC 9110 syntax.", nil)
			return
		}
		vals := r.Header[name]
		for _, v := range vals {
			if paymos.HasForbiddenHeaderValueChar(v) {
				s.writeProblem(w, http.StatusBadRequest, "invalid_header", "Bad Request", "HTTP header value contains disallowed control characters.", nil)
				return
			}
		}
		switch strings.ToLower(name) {
		case "transfer-encoding":
			teVals = append(teVals, vals...)
		case "content-length":
			clVals = append(clVals, vals...)
		case "content-encoding":
			ceVals = append(ceVals, vals...)
		case "content-type":
			ctVals = append(ctVals, vals...)
		case "authorization":
			authVals = append(authVals, vals...)
		}
	}

	hasTE := len(teVals) > 0 || len(r.TransferEncoding) > 0
	hasCLHeader := len(clVals) > 0
	hasDeclaredCL, declaredCL, clErr := parseDeclaredContentLength(clVals, r.ContentLength)

	// 3. Reject declared Content-Length > maxBodyBytes immediately BEFORE buffering any body bytes -> 413.
	if clErr == nil && hasDeclaredCL && declaredCL > s.maxBodyBytes {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		s.writeProblem(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Payload Too Large", "Request payload exceeds maximum allowed size (1 MiB).", nil)
		return
	}

	// 4. Enforce Content-Encoding (absent/identity) BEFORE framing & body reads -> 415.
	if err := paymos.ValidateContentEncodingHeader(ceVals); err != nil {
		s.writeProblem(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Unsupported Media Type", "Content-Encoding must be absent or identity.", nil)
		return
	}

	// 5. Reject CL+TE conflicts, invalid/duplicate Transfer-Encoding, and invalid/duplicate Content-Length -> 400.
	if hasTE && (hasCLHeader || r.ContentLength >= 0) {
		s.writeProblem(w, http.StatusBadRequest, "invalid_framing", "Bad Request", "Conflicting Content-Length and Transfer-Encoding headers are not permitted.", nil)
		return
	}
	if err := validateTransferEncoding(teVals, r.TransferEncoding); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "invalid_framing", "Bad Request", err.Error(), nil)
		return
	}
	if clErr != nil {
		s.writeProblem(w, http.StatusBadRequest, "invalid_framing", "Bad Request", clErr.Error(), nil)
		return
	}

	// 6. Enforce Content-Type: application/json BEFORE auth & body buffering -> 415.
	if !isStrictJSONContentType(ctVals) {
		s.writeProblem(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Unsupported Media Type", "Content-Type must be application/json.", nil)
		return
	}

	// 7. Fail-closed constant-time Argo sidecar Bearer token verification -> 401.
	if !s.verifyArgoAuth(authVals) {
		s.writeProblem(w, http.StatusUnauthorized, "unauthorized", "Unauthorized", "Argo executor plugin authentication failed.", map[string]string{
			"WWW-Authenticate": argoAuthPrefix + `realm="argo-executor-plugin"`,
		})
		return
	}

	// 8. Enforce streaming <= 1 MiB body cap & Content-Length consistency -> 413 / 400.
	var rawBody []byte
	var err error
	if r.Body != nil {
		rawBody, err = paymos.ReadBoundedBody(r.Body, s.maxBodyBytes)
		_ = r.Body.Close()
		if err != nil {
			if errors.Is(err, paymos.ErrPayloadTooLarge) {
				s.writeProblem(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Payload Too Large", "Request payload exceeds maximum allowed size (1 MiB).", nil)
				return
			}
			s.writeProblem(w, http.StatusBadRequest, "invalid_payload", "Bad Request", "Request body could not be read.", nil)
			return
		}
	}
	if hasDeclaredCL && int64(len(rawBody)) != declaredCL {
		s.writeProblem(w, http.StatusBadRequest, "invalid_framing", "Bad Request", "Request body length does not match declared Content-Length.", nil)
		return
	}

	// 9. Strict RFC 8259 JSON parsing (duplicate keys, lone surrogates, trailing tokens, depth <= 32).
	argsObj, err := paymos.DecodeStrictRFC8259Object(rawBody)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error(), nil)
		return
	}
	for k := range argsObj {
		if _, ok := allowedTopLevelKeys[k]; !ok {
			s.writeProblem(w, http.StatusBadRequest, "unknown_field", "Bad Request", fmt.Sprintf("Unknown top-level field %q.", paymos.SanitizeForDisplay(k)), nil)
			return
		}
	}

	if wfRaw, exists := argsObj["workflow"]; exists && wfRaw != nil {
		if _, ok := wfRaw.(map[string]any); !ok {
			s.writeProblem(w, http.StatusBadRequest, "validation", "Bad Request", "workflow must be a JSON object.", nil)
			return
		}
	}

	tplObj, ok := argsObj["template"].(map[string]any)
	if !ok || tplObj == nil {
		s.writeProblem(w, http.StatusBadRequest, "validation", "Bad Request", "template must be a JSON object.", nil)
		return
	}

	rawPlugin, hasPlugin := tplObj["plugin"]
	if !hasPlugin || rawPlugin == nil {
		// Exact Argo Workflows multi-plugin sidecar contract: return {} when the template
		// does not declare a plugin block.
		s.writeJSON(w, http.StatusOK, []byte("{}\n"))
		return
	}
	pluginObj, ok := rawPlugin.(map[string]any)
	if !ok {
		s.writeProblem(w, http.StatusBadRequest, "validation", "Bad Request", "template.plugin must be a JSON object.", nil)
		return
	}

	rawPaymosSpec, hasPaymos := pluginObj["paymos"]
	if !hasPaymos {
		// Exact Argo Workflows multi-plugin sidecar contract: return {} when this plugin
		// does not handle the requested template.
		s.writeJSON(w, http.StatusOK, []byte("{}\n"))
		return
	}

	specObj, ok := rawPaymosSpec.(map[string]any)
	if !ok || specObj == nil {
		s.writeProblem(w, http.StatusBadRequest, "validation", "Bad Request", "template.plugin.paymos must be a JSON object.", nil)
		return
	}

	action, ok := specObj["action"].(string)
	if !ok || action == "" {
		s.writeProblem(w, http.StatusBadRequest, "validation", "Bad Request", "template.plugin.paymos.action is required.", nil)
		return
	}
	allowedFields, knownAction := allowedActionKeys[action]
	if !knownAction {
		s.writeProblem(w, http.StatusBadRequest, "validation", "Bad Request", fmt.Sprintf("Unsupported Paymos plugin action %q.", paymos.SanitizeForDisplay(action)), nil)
		return
	}
	for k := range specObj {
		if _, allowed := allowedFields[k]; !allowed {
			s.writeProblem(w, http.StatusBadRequest, "unknown_field", "Bad Request", fmt.Sprintf("Unknown field %q for action %q.", paymos.SanitizeForDisplay(k), action), nil)
			return
		}
	}

	reply, validationErr := s.dispatchAction(r.Context(), action, specObj)
	if validationErr != nil {
		s.writeProblem(w, http.StatusBadRequest, "validation", "Bad Request", validationErr.Error(), nil)
		return
	}

	s.writeExecuteReply(w, reply)
}

func (s *Server) dispatchAction(ctx context.Context, action string, spec map[string]any) (ExecuteTemplateReply, error) {
	switch action {
	case "create_invoice":
		return s.handleCreateInvoice(ctx, spec)
	case "get_invoice":
		return s.handleGetInvoice(ctx, spec)
	case "wait_invoice":
		return s.handleWaitInvoice(ctx, spec)
	case "cancel_invoice":
		return s.handleCancelInvoice(ctx, spec)
	case "create_refund":
		return s.handleCreateRefund(ctx, spec)
	case "create_payment_channel":
		return s.handleCreatePaymentChannel(ctx, spec)
	case "verify_webhook":
		return s.handleVerifyWebhook(spec)
	default:
		return ExecuteTemplateReply{}, errors.New("unsupported Paymos plugin action")
	}
}

func (s *Server) handleCreateInvoice(ctx context.Context, spec map[string]any) (ExecuteTemplateReply, error) {
	projectID, err := requireStringField(spec, "project_id")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if _, err := paymos.ValidateProjectID(projectID); err != nil {
		return ExecuteTemplateReply{}, err
	}

	amount, err := requireStringField(spec, "amount")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	currency, err := requireStringField(spec, "currency")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	normAmount, normCurrency, err := paymos.ValidateAmountForCurrency(amount, currency)
	if err != nil {
		return ExecuteTemplateReply{}, err
	}

	extID, err := requireStringField(spec, "external_order_id")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if _, err := paymos.ValidateExternalOrderID(extID); err != nil {
		return ExecuteTemplateReply{}, err
	}

	req := paymos.CreateInvoiceRequest{
		ProjectID:       projectID,
		Amount:          normAmount,
		Currency:        normCurrency,
		ExternalOrderID: extID,
	}

	if netVal, present, err := optionalStringField(spec, "network"); err != nil {
		return ExecuteTemplateReply{}, err
	} else if present && netVal != "" {
		if paymos.IsFiatCurrency(normCurrency) {
			return ExecuteTemplateReply{}, errors.New("network cannot be specified when currency is a fiat currency")
		}
		wireNet, err := paymos.ToWireNetwork(netVal)
		if err != nil {
			return ExecuteTemplateReply{}, err
		}
		req.Network = wireNet
	}

	if feePct, present, err := optionalIntField(spec, "customer_fee_percent"); err != nil {
		return ExecuteTemplateReply{}, err
	} else if present {
		if feePct < 0 || feePct > 100 {
			return ExecuteTemplateReply{}, errors.New("customer_fee_percent must be between 0 and 100")
		}
		req.CustomerFeePercent = &feePct
	}

	if clientID, present, err := optionalStringField(spec, "client_id"); err != nil {
		return ExecuteTemplateReply{}, err
	} else if present && clientID != "" {
		cleanClientID, err := paymos.ValidateClientID(clientID)
		if err != nil {
			return ExecuteTemplateReply{}, err
		}
		req.ClientID = cleanClientID
	}

	if rawProds, exists := spec["products"]; exists && rawProds != nil {
		arr, ok := rawProds.([]any)
		if !ok || len(arr) < 1 || len(arr) > 50 {
			return ExecuteTemplateReply{}, errors.New("products must be a JSON array of 1..50 items")
		}
		products := make([]paymos.InvoiceProduct, 0, len(arr))
		for _, elem := range arr {
			itemObj, ok := elem.(map[string]any)
			if !ok {
				return ExecuteTemplateReply{}, errors.New("each product item must be a JSON object")
			}
			for k := range itemObj {
				if _, allowed := allowedProductKeys[k]; !allowed {
					return ExecuteTemplateReply{}, fmt.Errorf("unknown product field %q", paymos.SanitizeForDisplay(k))
				}
			}
			title, err := requireStringField(itemObj, "title")
			if err != nil {
				return ExecuteTemplateReply{}, err
			}
			unitAmt, err := requireStringField(itemObj, "unit_amount")
			if err != nil {
				return ExecuteTemplateReply{}, err
			}
			qty, err := requireIntField(itemObj, "quantity")
			if err != nil {
				return ExecuteTemplateReply{}, err
			}
			desc, _, err := optionalStringField(itemObj, "description")
			if err != nil {
				return ExecuteTemplateReply{}, err
			}
			cleanProd, err := paymos.ValidateInvoiceProduct(paymos.InvoiceProduct{
				Title:       title,
				Description: desc,
				Quantity:    qty,
				UnitAmount:  unitAmt,
			})
			if err != nil {
				return ExecuteTemplateReply{}, err
			}
			products = append(products, cleanProd)
		}
		req.Products = products
	}

	if s.client == nil {
		return s.errorNode("Paymos API client is not configured.", false), nil
	}

	inv, apiErr := s.client.CreateInvoice(ctx, req)
	if apiErr != nil {
		return s.apiErrorNode(apiErr), nil
	}

	return ExecuteTemplateReply{
		Node: &NodeResult{
			Phase:   PhaseSucceeded,
			Message: "Paymos invoice created.",
			Outputs: &Outputs{
				Parameters: []Parameter{
					{Name: "invoice_id", Value: inv.InvoiceID},
					{Name: "status", Value: string(inv.Status)},
					{Name: "hosted_checkout_url", Value: inv.HostedCheckoutURL},
					{Name: "is_test", Value: strconv.FormatBool(inv.IsTest)},
				},
			},
		},
	}, nil
}

func (s *Server) handleGetInvoice(ctx context.Context, spec map[string]any) (ExecuteTemplateReply, error) {
	invoiceID, err := requireStringField(spec, "invoice_id")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if _, err := paymos.ValidateInvoiceID(invoiceID); err != nil {
		return ExecuteTemplateReply{}, err
	}
	if s.client == nil {
		return s.errorNode("Paymos API client is not configured.", false), nil
	}

	inv, apiErr := s.client.GetInvoice(ctx, invoiceID)
	if apiErr != nil {
		return s.apiErrorNode(apiErr), nil
	}

	params := []Parameter{
		{Name: "invoice_id", Value: inv.InvoiceID},
		{Name: "status", Value: string(inv.Status)},
		{Name: "is_test", Value: strconv.FormatBool(inv.IsTest)},
	}
	if inv.PaidLateAt != nil {
		params = append(params, Parameter{Name: "paid_late_at", Value: strconv.FormatInt(*inv.PaidLateAt, 10)})
	}
	if inv.HostedCheckoutURL != "" {
		params = append(params, Parameter{Name: "hosted_checkout_url", Value: inv.HostedCheckoutURL})
	}

	return ExecuteTemplateReply{
		Node: &NodeResult{
			Phase:   PhaseSucceeded,
			Message: "Paymos invoice retrieved.",
			Outputs: &Outputs{Parameters: params},
		},
	}, nil
}

func (s *Server) handleWaitInvoice(ctx context.Context, spec map[string]any) (ExecuteTemplateReply, error) {
	invoiceID, err := requireStringField(spec, "invoice_id")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if _, err := paymos.ValidateInvoiceID(invoiceID); err != nil {
		return ExecuteTemplateReply{}, err
	}

	requeueSecs := DefaultWaitRequeueSeconds
	if v, present, err := optionalIntField(spec, "requeue_seconds"); err != nil {
		return ExecuteTemplateReply{}, err
	} else if present {
		if v < MinWaitRequeueSeconds || v > MaxWaitRequeueSeconds {
			return ExecuteTemplateReply{}, fmt.Errorf("requeue_seconds must be between %d and %d", MinWaitRequeueSeconds, MaxWaitRequeueSeconds)
		}
		requeueSecs = v
	}

	if s.client == nil {
		return s.errorNode("Paymos API client is not configured.", false), nil
	}

	inv, apiErr := s.client.GetInvoice(ctx, invoiceID)
	if apiErr != nil {
		return s.apiErrorNode(apiErr), nil
	}

	params := []Parameter{
		{Name: "invoice_id", Value: inv.InvoiceID},
		{Name: "status", Value: string(inv.Status)},
		{Name: "is_test", Value: strconv.FormatBool(inv.IsTest)},
	}
	if inv.PaidLateAt != nil {
		params = append(params, Parameter{Name: "paid_late_at", Value: strconv.FormatInt(*inv.PaidLateAt, 10)})
	}

	switch inv.Status.Category() {
	case "open":
		return ExecuteTemplateReply{
			Node: &NodeResult{
				Phase:   PhaseRunning,
				Message: fmt.Sprintf("Waiting for Paymos invoice settlement (status: %s).", inv.Status),
				Outputs: &Outputs{Parameters: params},
			},
			Requeue: fmt.Sprintf("%ds", requeueSecs),
		}, nil
	case "settled":
		return ExecuteTemplateReply{
			Node: &NodeResult{
				Phase:   PhaseSucceeded,
				Message: fmt.Sprintf("Paymos invoice settled (status: %s).", inv.Status),
				Outputs: &Outputs{Parameters: params},
			},
		}, nil
	default:
		msg := fmt.Sprintf("Paymos invoice reached non-paid terminal status: %s.", inv.Status)
		if inv.PaidLateAt != nil {
			msg = fmt.Sprintf("Paymos invoice ended in terminal status %s with late payment recorded.", inv.Status)
		}
		return ExecuteTemplateReply{
			Node: &NodeResult{
				Phase:   PhaseFailed,
				Message: msg,
				Outputs: &Outputs{Parameters: params},
			},
		}, nil
	}
}

func (s *Server) handleCancelInvoice(ctx context.Context, spec map[string]any) (ExecuteTemplateReply, error) {
	invoiceID, err := requireStringField(spec, "invoice_id")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if _, err := paymos.ValidateInvoiceID(invoiceID); err != nil {
		return ExecuteTemplateReply{}, err
	}
	reason, err := requireStringField(spec, "reason")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	cleanReason, err := paymos.ValidateCancellationReason(reason)
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if s.client == nil {
		return s.errorNode("Paymos API client is not configured.", false), nil
	}

	inv, apiErr := s.client.CancelInvoice(ctx, invoiceID, cleanReason)
	if apiErr != nil {
		return s.apiErrorNode(apiErr), nil
	}

	return ExecuteTemplateReply{
		Node: &NodeResult{
			Phase:   PhaseSucceeded,
			Message: "Paymos invoice cancelled.",
			Outputs: &Outputs{
				Parameters: []Parameter{
					{Name: "invoice_id", Value: inv.InvoiceID},
					{Name: "status", Value: string(inv.Status)},
					{Name: "is_test", Value: strconv.FormatBool(inv.IsTest)},
				},
			},
		},
	}, nil
}

func (s *Server) handleCreateRefund(ctx context.Context, spec map[string]any) (ExecuteTemplateReply, error) {
	invoiceID, err := requireStringField(spec, "invoice_id")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if _, err := paymos.ValidateInvoiceID(invoiceID); err != nil {
		return ExecuteTemplateReply{}, err
	}

	mode, err := requireStringField(spec, "mode")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if mode != "full" && mode != "overpayment" {
		return ExecuteTemplateReply{}, errors.New(`refund mode must be "full" or "overpayment"`)
	}

	externalOrderID, err := requireStringField(spec, "external_order_id")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if _, err := paymos.ValidateRefundExternalOrderID(externalOrderID); err != nil {
		return ExecuteTemplateReply{}, err
	}

	if s.client == nil {
		return s.errorNode("Paymos API client is not configured.", false), nil
	}

	ref, apiErr := s.client.CreateRefund(ctx, paymos.CreateRefundRequest{
		InvoiceID:       invoiceID,
		Mode:            mode,
		ExternalOrderID: externalOrderID,
	})
	if apiErr != nil {
		return s.apiErrorNode(apiErr), nil
	}

	return ExecuteTemplateReply{
		Node: &NodeResult{
			Phase:   PhaseSucceeded,
			Message: "Paymos server-calculated refund created.",
			Outputs: &Outputs{
				Parameters: []Parameter{
					{Name: "withdrawal_id", Value: ref.WithdrawalID},
					{Name: "invoice_id", Value: ref.InvoiceID},
					{Name: "mode", Value: ref.Mode},
					{Name: "amount", Value: ref.Amount},
					{Name: "currency", Value: ref.Currency},
					{Name: "network", Value: ref.Network},
					{Name: "status", Value: ref.Status},
					{Name: "is_test", Value: strconv.FormatBool(ref.IsTest)},
				},
			},
		},
	}, nil
}

func (s *Server) handleCreatePaymentChannel(ctx context.Context, spec map[string]any) (ExecuteTemplateReply, error) {
	projectID, err := requireStringField(spec, "project_id")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if _, err := paymos.ValidateProjectID(projectID); err != nil {
		return ExecuteTemplateReply{}, err
	}

	externalID, err := requireStringField(spec, "external_id")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if _, err := paymos.ValidateExternalOrderID(externalID); err != nil {
		return ExecuteTemplateReply{}, errors.New("external_id: " + err.Error())
	}

	// Optional local selector: validated strictly against the 11 Payment Channel networks
	// (rejecting deposit-only NEAR and SUI) and NEVER sent on the POST /v1/payment-channels wire body.
	var selectedNetwork string
	if rawNet, present, err := optionalStringField(spec, "network"); err != nil {
		return ExecuteTemplateReply{}, err
	} else if present && rawNet != "" {
		normNet, err := paymos.ValidatePaymentChannelNetwork(rawNet)
		if err != nil {
			return ExecuteTemplateReply{}, err
		}
		selectedNetwork = normNet
	}

	if s.client == nil {
		return s.errorNode("Paymos API client is not configured.", false), nil
	}

	ch, apiErr := s.client.CreatePaymentChannel(ctx, paymos.CreatePaymentChannelRequest{
		ProjectID:  projectID,
		ExternalID: externalID,
	})
	if apiErr != nil {
		return s.apiErrorNode(apiErr), nil
	}

	netsJSON, err := json.Marshal(ch.Networks)
	if err != nil {
		return s.errorNode("Failed to serialize Payment Channel networks.", false), nil
	}

	params := []Parameter{
		{Name: "channel_id", Value: ch.ID},
		{Name: "project_id", Value: ch.ProjectID},
		{Name: "external_id", Value: ch.ExternalID},
		{Name: "status", Value: ch.Status},
		{Name: "is_accepting_payments", Value: strconv.FormatBool(ch.IsAcceptingPayments)},
		{Name: "is_fully_provisioned", Value: strconv.FormatBool(ch.IsFullyProvisioned)},
		{Name: "is_test", Value: strconv.FormatBool(ch.IsTest)},
		{Name: "networks_json", Value: string(netsJSON)},
	}

	if selectedNetwork != "" {
		found := false
		for _, n := range ch.Networks {
			if n.Network == selectedNetwork {
				found = true
				params = append(params,
					Parameter{Name: "selected_network", Value: n.Network},
					Parameter{Name: "selected_network_status", Value: n.Status},
				)
				if n.Address != "" {
					params = append(params, Parameter{Name: "address", Value: n.Address})
				}
				break
			}
		}
		if !found {
			return ExecuteTemplateReply{
				Node: &NodeResult{
					Phase:   PhaseFailed,
					Message: fmt.Sprintf("Requested Payment Channel network %s was not returned by Paymos.", selectedNetwork),
					Outputs: &Outputs{Parameters: params},
				},
			}, nil
		}
	}

	return ExecuteTemplateReply{
		Node: &NodeResult{
			Phase:   PhaseSucceeded,
			Message: "Paymos Payment Channel created.",
			Outputs: &Outputs{Parameters: params},
		},
	}, nil
}

func (s *Server) handleVerifyWebhook(spec map[string]any) (ExecuteTemplateReply, error) {
	sigHeader, err := requireStringField(spec, "signature_header")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	payloadStr, err := requireStringField(spec, "payload")
	if err != nil {
		return ExecuteTemplateReply{}, err
	}
	if int64(len(payloadStr)) > paymos.MaxWebhookPayloadBytes {
		return ExecuteTemplateReply{}, errors.New("webhook payload exceeds 1 MiB")
	}

	opts := paymos.VerifyOptions{
		NowUnix: paymos.Int64Ptr(s.now().Unix()),
	}
	if tol, present, err := optionalInt64Field(spec, "tolerance_seconds"); err != nil {
		return ExecuteTemplateReply{}, err
	} else if present {
		if tol < paymos.MinWebhookToleranceSeconds || tol > paymos.MaxWebhookToleranceSeconds {
			return ExecuteTemplateReply{}, errors.New("tolerance_seconds must be between 0 and 86400")
		}
		opts.MaxAgeSeconds = paymos.Int64Ptr(tol)
		opts.MaxFutureSkewSeconds = paymos.Int64Ptr(tol)
	}

	s.mu.RLock()
	primary := append([]byte(nil), s.webhookSecret...)
	secondary := append([]byte(nil), s.secondaryWebhookSecret...)
	s.mu.RUnlock()
	defer paymos.ZeroBytes(primary)
	defer paymos.ZeroBytes(secondary)

	ev, verifyErr := paymos.ConstructWebhookEventBytes([]byte(payloadStr), sigHeader, primary, secondary, opts)
	if verifyErr != nil {
		msg := "Webhook signature verification failed."
		var payloadErr *paymos.WebhookPayloadError
		if errors.As(verifyErr, &payloadErr) {
			msg = payloadErr.Message
		}
		return ExecuteTemplateReply{
			Node: &NodeResult{
				Phase:   PhaseFailed,
				Message: msg,
				Outputs: &Outputs{
					Parameters: []Parameter{
						{Name: "verified", Value: "false"},
					},
				},
			},
		}, nil
	}

	params := []Parameter{
		{Name: "verified", Value: "true"},
		{Name: "event_id", Value: ev.EventID},
		{Name: "event_type", Value: ev.EventType},
		{Name: "matched_secret", Value: ev.MatchedSecret},
	}
	if invID, ok := ev.Data["invoice_id"].(string); ok && invID != "" {
		params = append(params, Parameter{Name: "invoice_id", Value: invID})
	}
	if status, ok := ev.Data["status"].(string); ok && status != "" {
		params = append(params, Parameter{Name: "status", Value: status})
	}
	if paidLateAt, ok := paymos.StrictJSONInt64(ev.Data["paid_late_at"]); ok && paidLateAt > 0 {
		params = append(params, Parameter{Name: "paid_late_at", Value: strconv.FormatInt(paidLateAt, 10)})
	}

	return ExecuteTemplateReply{
		Node: &NodeResult{
			Phase:   PhaseSucceeded,
			Message: "Paymos webhook signature verified.",
			Outputs: &Outputs{Parameters: params},
		},
	}, nil
}

func (s *Server) apiErrorNode(err error) ExecuteTemplateReply {
	var apiErr *paymos.APIError
	if errors.As(err, &apiErr) {
		return s.errorNode(apiErr.Detail, apiErr.Transient)
	}
	return s.errorNode("Paymos API operation failed.", false)
}

func (s *Server) errorNode(message string, transient bool) ExecuteTemplateReply {
	phase := PhaseFailed
	if transient {
		phase = PhaseError
	}
	return ExecuteTemplateReply{
		Node: &NodeResult{
			Phase:   phase,
			Message: message,
		},
	}
}

func (s *Server) verifyArgoAuth(authVals []string) bool {
	s.mu.RLock()
	expected := append([]byte(nil), s.argoToken...)
	closed := s.closed
	s.mu.RUnlock()
	defer paymos.ZeroBytes(expected)

	if closed || len(expected) == 0 || len(authVals) != 1 {
		return false
	}
	val := authVals[0]
	if !strings.HasPrefix(val, argoAuthPrefix) {
		return false
	}
	provided := []byte(val[len(argoAuthPrefix):])
	defer paymos.ZeroBytes(provided)
	if len(provided) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(provided, expected) == 1
}

func (s *Server) extraSecretsForRedaction() []string {
	s.mu.RLock()
	secrets := make([]string, 0, 5)
	if len(s.argoToken) > 0 {
		secrets = append(secrets, string(s.argoToken))
	}
	if len(s.webhookSecret) > 0 {
		secrets = append(secrets, string(s.webhookSecret))
	}
	if len(s.secondaryWebhookSecret) > 0 {
		secrets = append(secrets, string(s.secondaryWebhookSecret))
	}
	client := s.client
	s.mu.RUnlock()
	if client != nil {
		secrets = append(secrets, client.SecretsForRedaction()...)
	}
	return secrets
}

func (s *Server) writeExecuteReply(w http.ResponseWriter, reply ExecuteTemplateReply) {
	secrets := s.extraSecretsForRedaction()
	if reply.Node != nil {
		reply.Node.Message = paymos.SanitizeForDisplay(reply.Node.Message, secrets...)
		if reply.Node.Outputs != nil {
			for i := range reply.Node.Outputs.Parameters {
				reply.Node.Outputs.Parameters[i].Name = paymos.SanitizeForDisplay(reply.Node.Outputs.Parameters[i].Name, secrets...)
				reply.Node.Outputs.Parameters[i].Value = paymos.SanitizeForDisplay(reply.Node.Outputs.Parameters[i].Value, secrets...)
			}
		}
	}
	body, err := json.Marshal(reply)
	if err != nil {
		s.writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal Server Error", "Failed to serialize plugin response.", nil)
		return
	}
	s.writeJSON(w, http.StatusOK, append(body, '\n'))
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, body []byte) {
	hdr := w.Header()
	hdr.Set("Content-Type", "application/json; charset=utf-8")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Server) writeProblem(w http.ResponseWriter, status int, code, title, detail string, extraHeaders map[string]string) {
	secrets := s.extraSecretsForRedaction()
	problem := paymos.NewProblemDetails(status, code, title, detail, secrets...)
	paymos.WriteProblemDetails(w, problem, extraHeaders, secrets...)
}

func requireStringField(m map[string]any, key string) (string, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return "", fmt.Errorf("missing required field %q", key)
	}
	str, ok := raw.(string)
	if !ok || str == "" {
		return "", fmt.Errorf("field %q must be a non-empty string", key)
	}
	return str, nil
}

func optionalStringField(m map[string]any, key string) (string, bool, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return "", false, nil
	}
	str, ok := raw.(string)
	if !ok {
		return "", false, fmt.Errorf("field %q must be a string", key)
	}
	return str, true, nil
}

func requireIntField(m map[string]any, key string) (int, error) {
	v, present, err := optionalIntField(m, key)
	if err != nil {
		return 0, err
	}
	if !present {
		return 0, fmt.Errorf("missing required integer field %q", key)
	}
	return v, nil
}

func optionalIntField(m map[string]any, key string) (int, bool, error) {
	v, present, err := optionalInt64Field(m, key)
	if err != nil || !present {
		return 0, present, err
	}
	if v > 2147483647 {
		return 0, false, fmt.Errorf("field %q exceeds integer bounds", key)
	}
	return int(v), true, nil
}

func optionalInt64Field(m map[string]any, key string) (int64, bool, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return 0, false, nil
	}
	n, ok := paymos.StrictJSONInt64(raw)
	if !ok {
		return 0, false, fmt.Errorf("field %q must be a non-negative integer", key)
	}
	return n, true, nil
}

func isStrictJSONContentType(values []string) bool {
	if len(values) != 1 {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(values[0])
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	for k, v := range params {
		if strings.EqualFold(k, "charset") {
			if !strings.EqualFold(v, "utf-8") {
				return false
			}
			continue
		}
		return false
	}
	return true
}

func hasMethodOverrideQuery(rawQuery string) bool {
	if rawQuery == "" {
		return false
	}
	parts := strings.FieldsFunc(rawQuery, func(r rune) bool {
		return r == '&' || r == ';'
	})
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		if querySegmentHasMethodOverride(seg) {
			return true
		}
		eq := strings.IndexByte(seg, '=')
		candidate := seg
		if eq >= 0 {
			candidate = seg[:eq]
		}
		forms, ok := paymos.DecodePercentFixedPoint(candidate)
		if !ok {
			return true
		}
		for _, form := range forms {
			if querySegmentHasMethodOverride(form) {
				return true
			}
		}
		if eq >= 0 && strings.IndexByte(seg[eq+1:], '%') >= 0 {
			fullForms, ok := paymos.DecodePercentFixedPoint(seg)
			if !ok {
				return true
			}
			for _, form := range fullForms {
				if querySegmentHasMethodOverride(form) {
					return true
				}
			}
		}
	}
	return false
}

func querySegmentHasMethodOverride(seg string) bool {
	for _, sub := range strings.FieldsFunc(seg, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		key := sub
		if eq := strings.IndexByte(sub, '='); eq >= 0 {
			key = sub[:eq]
		}
		if strings.EqualFold(strings.TrimSpace(key), "_method") {
			return true
		}
	}
	return false
}

func validateTransferEncoding(teVals, reqTE []string) error {
	if len(teVals) > 0 {
		if len(teVals) > 1 {
			return errors.New("Duplicate Transfer-Encoding headers are not permitted.")
		}
		te := strings.Trim(teVals[0], " \t")
		if te == "" || strings.IndexByte(te, ',') >= 0 || !strings.EqualFold(te, "chunked") {
			return errors.New("Unsupported Transfer-Encoding value.")
		}
	}
	if len(reqTE) > 0 {
		if len(reqTE) > 1 {
			return errors.New("Multiple Transfer-Encoding values are not permitted.")
		}
		te := strings.Trim(reqTE[0], " \t")
		if te == "" || strings.IndexByte(te, ',') >= 0 || !strings.EqualFold(te, "chunked") {
			return errors.New("Unsupported Transfer-Encoding value.")
		}
	}
	return nil
}

func parseDeclaredContentLength(clVals []string, reqCL int64) (bool, int64, error) {
	if len(clVals) > 0 {
		if len(clVals) > 1 {
			return false, 0, errors.New("Duplicate Content-Length headers are not permitted.")
		}
		raw := clVals[0]
		if strings.IndexByte(raw, ',') >= 0 {
			return false, 0, errors.New("Comma-separated Content-Length values are not permitted.")
		}
		parsed, ok := parseCanonicalNonNegInt64(raw)
		if !ok {
			return false, 0, errors.New("Content-Length must be a canonical non-negative integer.")
		}
		if reqCL >= 0 && reqCL != parsed {
			return false, 0, errors.New("Content-Length header does not match request framing.")
		}
		return true, parsed, nil
	}
	if reqCL >= 0 {
		return true, reqCL, nil
	}
	return false, 0, nil
}

func parseCanonicalNonNegInt64(raw string) (int64, bool) {
	if raw == "" || len(raw) > 19 {
		return 0, false
	}
	if raw == "0" {
		return 0, true
	}
	if raw[0] < '1' || raw[0] > '9' {
		return 0, false
	}
	for i := 1; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}
