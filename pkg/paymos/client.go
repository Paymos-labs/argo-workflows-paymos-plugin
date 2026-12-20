package paymos

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// DefaultTimeout is the default outbound HTTP timeout for Paymos Merchant API requests.
	DefaultTimeout = 15 * time.Second

	// DefaultMaxRetries matches contract.json retry.default_max_retries (2).
	DefaultMaxRetries = 2

	// DefaultBaseRetryDelay matches contract.json retry.default_base_delay_ms (150ms).
	DefaultBaseRetryDelay = 150 * time.Millisecond

	maxRetryDelay = 5 * time.Second
)

var (
	// ErrRedirectNotAllowed indicates an upstream 3xx redirect was refused fail-closed.
	ErrRedirectNotAllowed = errors.New("HTTP redirects are not allowed for Paymos Merchant API requests")

	// ErrResponseTooLarge indicates an upstream Paymos API response exceeded 1 MiB.
	ErrResponseTooLarge = errors.New("upstream Paymos API response exceeds maximum allowed size (1 MiB)")

	// ErrClientClosed indicates the Paymos client has been closed and its secret zeroed.
	ErrClientClosed = errors.New("Paymos client is closed")
)

// APIError describes a sanitized error returned by or during a Paymos Merchant API call.
type APIError struct {
	StatusCode int
	Code       string
	Detail     string
	Transient  bool
}

func (e *APIError) Error() string {
	if e == nil {
		return "Paymos API error"
	}
	if e.StatusCode > 0 {
		return fmt.Sprintf("Paymos API HTTP %d (%s): %s", e.StatusCode, e.Code, e.Detail)
	}
	return fmt.Sprintf("Paymos API error (%s): %s", e.Code, e.Detail)
}

// ClientConfig configures a zero-dependency Paymos Merchant API v1 HTTP client.
type ClientConfig struct {
	APIKey            string
	APISecret         string
	BaseURL           string
	AllowLoopbackHTTP bool
	Timeout           time.Duration
	MaxRetries        *int
	BaseRetryDelay    time.Duration
	UserAgent         string
	Now               func() time.Time
	Transport         http.RoundTripper
}

// Client is a hardened, zero-dependency Paymos Merchant API v1 client.
type Client struct {
	mu             sync.RWMutex
	apiKey         string
	apiSecret      []byte
	closed         bool
	meta           KeyMetadata
	baseURL        string
	userAgent      string
	maxRetries     int
	baseRetryDelay time.Duration
	now            func() time.Time
	httpClient     *http.Client
}

// NewClient constructs a validated Paymos Merchant API v1 client.
// Outbound requests are pinned strictly to https://api.paymos.io unless
// AllowLoopbackHTTP is explicitly true for canonical loopback origins.
func NewClient(cfg ClientConfig) (*Client, error) {
	meta, err := ValidateCredentialPair(cfg.APIKey, cfg.APISecret)
	if err != nil {
		return nil, err
	}

	rawBase := cfg.BaseURL
	if rawBase == "" {
		rawBase = CanonicalAPIBaseURL
	}
	baseURL, err := ValidateAPIBaseURL(rawBase, cfg.AllowLoopbackHTTP)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}

	maxRetries := DefaultMaxRetries
	if cfg.MaxRetries != nil {
		if *cfg.MaxRetries < 0 || *cfg.MaxRetries > 5 {
			return nil, errors.New("max_retries must be between 0 and 5")
		}
		maxRetries = *cfg.MaxRetries
	}

	baseDelay := cfg.BaseRetryDelay
	if baseDelay <= 0 {
		baseDelay = DefaultBaseRetryDelay
	}
	if baseDelay > maxRetryDelay {
		baseDelay = maxRetryDelay
	}

	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = UserAgent
	}
	if !strings.HasPrefix(ua, "paymos-") || ContainsControlChar(ua) {
		return nil, errors.New("user_agent must start with paymos- and contain no control characters")
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	transport := cfg.Transport
	if transport == nil {
		var baseTransport *http.Transport
		if def, ok := http.DefaultTransport.(*http.Transport); ok && def != nil {
			baseTransport = def.Clone()
		} else {
			baseTransport = &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          100,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
			}
		}
		baseTransport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
		transport = baseTransport
	}

	secretCopy := make([]byte, len(cfg.APISecret))
	copy(secretCopy, cfg.APISecret)

	return &Client{
		apiKey:         cfg.APIKey,
		apiSecret:      secretCopy,
		meta:           meta,
		baseURL:        baseURL,
		userAgent:      ua,
		maxRetries:     maxRetries,
		baseRetryDelay: baseDelay,
		now:            nowFn,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return ErrRedirectNotAllowed
			},
		},
	}, nil
}

// Close zeroes the in-memory API secret bytes and prevents further signed requests.
func (c *Client) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ZeroBytes(c.apiSecret)
	c.apiSecret = nil
	c.closed = true
}

// IsSandbox reports whether this client is configured with Sandbox (pk_test_* / rk_test_*) credentials.
func (c *Client) IsSandbox() bool {
	return c.meta.Environment == KeyEnvironmentSandbox
}

// KeyMeta returns validated non-secret key classification metadata.
func (c *Client) KeyMeta() KeyMetadata {
	return c.meta
}

// BaseURL returns the validated Paymos API origin.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// String returns a log-safe redacted representation of Client.
func (c *Client) String() string {
	if c == nil {
		return "paymos.Client<nil>"
	}
	return fmt.Sprintf("paymos.Client{BaseURL:%q Key:%q Role:%q Env:%q}", c.baseURL, c.meta.MaskedKey, c.meta.Role, c.meta.Environment)
}

// GoString returns a log-safe redacted representation for %#v formatting.
func (c *Client) GoString() string {
	return c.String()
}

// SecretsForRedaction returns a snapshot of the configured API key and secret
// for scrubbing error messages and Argo node outputs.
func (c *Client) SecretsForRedaction() []string {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]string, 0, 2)
	if c.apiKey != "" {
		out = append(out, c.apiKey)
	}
	if !c.closed && len(c.apiSecret) > 0 {
		out = append(out, string(c.apiSecret))
	}
	return out
}

// InvoiceProduct represents a line item attached to a Paymos invoice.
type InvoiceProduct struct {
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	Quantity    int    `json:"quantity"`
	UnitAmount  string `json:"unit_amount"`
}

// ValidateInvoiceProduct validates a single CreateInvoiceRequest product item
// against Paymos Merchant API v1 constraints (supporting "0"/"0.00" unit_amount).
func ValidateInvoiceProduct(item InvoiceProduct) (InvoiceProduct, error) {
	if !utf8.ValidString(item.Title) || ContainsControlChar(item.Title) {
		return InvoiceProduct{}, errors.New("product title must be valid UTF-8 without control characters")
	}
	trimmedTitle := strings.TrimSpace(item.Title)
	titleRunes := utf8.RuneCountInString(trimmedTitle)
	if titleRunes < 1 || titleRunes > 200 {
		return InvoiceProduct{}, errors.New("product title must be 1..200 characters after trimming")
	}
	if ContainsAnchoredSecretPrefix(item.Title) || RedactSecrets(item.Title) != item.Title {
		return InvoiceProduct{}, errors.New("product title must not contain credentials")
	}
	if item.Quantity < 1 || item.Quantity > 2147483647 {
		return InvoiceProduct{}, errors.New("product quantity must be a positive 32-bit integer")
	}
	unitAmt, err := ValidateProductUnitAmount(item.UnitAmount)
	if err != nil {
		return InvoiceProduct{}, errors.New("product unit_amount: " + err.Error())
	}
	if item.Description != "" {
		if !utf8.ValidString(item.Description) || ContainsControlChar(item.Description) {
			return InvoiceProduct{}, errors.New("product description must be valid UTF-8 without control characters")
		}
		if utf8.RuneCountInString(strings.TrimSpace(item.Description)) > 2000 {
			return InvoiceProduct{}, errors.New("product description must not exceed 2000 characters")
		}
		if ContainsAnchoredSecretPrefix(item.Description) || RedactSecrets(item.Description) != item.Description {
			return InvoiceProduct{}, errors.New("product description must not contain credentials")
		}
	}
	return InvoiceProduct{
		Title:       item.Title,
		Description: item.Description,
		Quantity:    item.Quantity,
		UnitAmount:  unitAmt,
	}, nil
}

// CreateInvoiceRequest defines exact Paymos Merchant API v1 parameters for POST /v1/invoices.
type CreateInvoiceRequest struct {
	ProjectID          string           `json:"project_id"`
	Amount             string           `json:"amount"`
	Currency           string           `json:"currency"`
	ExternalOrderID    string           `json:"external_order_id"`
	Network            string           `json:"network,omitempty"`
	CustomerFeePercent *int             `json:"customer_fee_percent,omitempty"`
	ClientID           string           `json:"client_id,omitempty"`
	Products           []InvoiceProduct `json:"products,omitempty"`
}

// Invoice represents a validated Paymos invoice resource.
type Invoice struct {
	InvoiceID         string        `json:"invoice_id"`
	ProjectID         string        `json:"project_id,omitempty"`
	Status            InvoiceStatus `json:"status"`
	IsFinal           bool          `json:"is_final"`
	IsTest            bool          `json:"is_test"`
	HostedCheckoutURL string        `json:"hosted_checkout_url,omitempty"`
	PaidLateAt        *int64        `json:"paid_late_at,omitempty"`
	CreatedAt         int64         `json:"created_at,omitempty"`
	UpdatedAt         int64         `json:"updated_at,omitempty"`
}

// CreateRefundRequest defines server-calculated parameters for POST /v1/refunds.
// Paymos computes refund amounts, currency, network, and destination server-side.
type CreateRefundRequest struct {
	InvoiceID       string `json:"invoice_id"`
	Mode            string `json:"mode"`
	ExternalOrderID string `json:"external_order_id"`
}

// Refund represents a validated Paymos refund resource returned by POST /v1/refunds.
type Refund struct {
	WithdrawalID    string `json:"withdrawal_id"`
	InvoiceID       string `json:"invoice_id"`
	Mode            string `json:"mode"`
	Amount          string `json:"amount"`
	Currency        string `json:"currency"`
	Network         string `json:"network"`
	Status          string `json:"status"`
	FirstSender     string `json:"first_sender,omitempty"`
	ExternalOrderID string `json:"external_order_id,omitempty"`
	ProjectID       string `json:"project_id,omitempty"`
	Type            string `json:"type,omitempty"`
	IsTest          bool   `json:"is_test"`
	CreatedAt       int64  `json:"created_at,omitempty"`
}

// CreatePaymentChannelRequest defines the exact Paymos Merchant API v1 request body
// for POST /v1/payment-channels: strictly (project_id, external_id).
type CreatePaymentChannelRequest struct {
	ProjectID  string `json:"project_id"`
	ExternalID string `json:"external_id"`
}

// PaymentChannelToken describes an enabled token on a Payment Channel network rail.
type PaymentChannelToken struct {
	Symbol         string  `json:"symbol"`
	MinimumDeposit *string `json:"minimum_deposit,omitempty"`
}

// PaymentChannelNetwork describes one provisioned or provisioning rail on a Payment Channel.
type PaymentChannelNetwork struct {
	Network string                `json:"network"`
	Status  string                `json:"status"`
	Address string                `json:"address,omitempty"`
	Tokens  []PaymentChannelToken `json:"tokens"`
}

// PaymentChannel represents a validated Paymos Payment Channel wire contract.
type PaymentChannel struct {
	ID                  string                  `json:"id"`
	ProjectID           string                  `json:"project_id"`
	ExternalID          string                  `json:"external_id"`
	Status              string                  `json:"status"`
	IsAcceptingPayments bool                    `json:"is_accepting_payments"`
	IsFullyProvisioned  bool                    `json:"is_fully_provisioned"`
	IsTest              bool                    `json:"is_test"`
	AppliedFeePercent   float64                 `json:"applied_fee_percent,omitempty"`
	CustomerFeePercent  int                     `json:"customer_fee_percent,omitempty"`
	Networks            []PaymentChannelNetwork `json:"networks"`
	CreatedAt           int64                   `json:"created_at,omitempty"`
	UpdatedAt           int64                   `json:"updated_at,omitempty"`
}

// GetTime calls the unsigned GET /v1/time endpoint.
func (c *Client) GetTime(ctx context.Context) (int64, error) {
	obj, err := c.doJSON(ctx, http.MethodGet, "/v1/time", "", nil, false)
	if err != nil {
		return 0, err
	}
	for _, field := range []string{"unix", "timestamp", "server_time"} {
		if v, ok := obj[field]; ok {
			if ts, okInt := StrictJSONInt64(v); okInt && ts >= 1 && ts <= MaxUnixTimestamp {
				return ts, nil
			}
		}
	}
	return 0, &APIError{Code: "invalid_response", Detail: "Upstream /v1/time response missing valid Unix timestamp."}
}

// CreateInvoice creates a Paymos invoice via POST /v1/invoices and enforces
// project_id (prj_*), required external_order_id, canonical currency/amount precision,
// is_test == client.IsSandbox(), and Hosted Checkout URL binding to the returned invoice_id.
func (c *Client) CreateInvoice(ctx context.Context, req CreateInvoiceRequest) (*Invoice, error) {
	if c.meta.Role != KeyRolePayment {
		return nil, &APIError{Code: "permission", Detail: "Creating invoices requires a payment API key (pk_live_* / pk_test_*)."}
	}
	projectID, err := ValidateProjectID(req.ProjectID)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}
	amount, currency, err := ValidateAmountForCurrency(req.Amount, req.Currency)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}
	extID, err := ValidateExternalOrderID(req.ExternalOrderID)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}

	wireReq := CreateInvoiceRequest{
		ProjectID:       projectID,
		Amount:          amount,
		Currency:        currency,
		ExternalOrderID: extID,
	}
	if req.Network != "" {
		if IsFiatCurrency(currency) {
			return nil, &APIError{Code: "validation", Detail: "network cannot be specified when currency is a fiat currency"}
		}
		wireNet, err := ToWireNetwork(req.Network)
		if err != nil {
			return nil, &APIError{Code: "validation", Detail: err.Error()}
		}
		wireReq.Network = wireNet
	}
	if req.CustomerFeePercent != nil {
		pct := *req.CustomerFeePercent
		if pct < 0 || pct > 100 {
			return nil, &APIError{Code: "validation", Detail: "customer_fee_percent must be between 0 and 100"}
		}
		wireReq.CustomerFeePercent = &pct
	}
	if req.ClientID != "" {
		cid, err := ValidateClientID(req.ClientID)
		if err != nil {
			return nil, &APIError{Code: "validation", Detail: err.Error()}
		}
		wireReq.ClientID = cid
	}
	if len(req.Products) > 0 {
		if len(req.Products) > 50 {
			return nil, &APIError{Code: "validation", Detail: "products must contain between 1 and 50 items"}
		}
		cleanProds := make([]InvoiceProduct, 0, len(req.Products))
		for _, item := range req.Products {
			cleanItem, err := ValidateInvoiceProduct(item)
			if err != nil {
				return nil, &APIError{Code: "validation", Detail: err.Error()}
			}
			cleanProds = append(cleanProds, cleanItem)
		}
		wireReq.Products = cleanProds
	}

	body, err := json.Marshal(wireReq)
	if err != nil {
		return nil, &APIError{Code: "internal_error", Detail: "Failed to serialize invoice request."}
	}

	obj, err := c.doJSON(ctx, http.MethodPost, "/v1/invoices", "", body, true)
	if err != nil {
		return nil, err
	}
	return c.parseInvoiceObject(obj, "", true)
}

// GetInvoice fetches an invoice via GET /v1/invoices/{id} and verifies invoice_id,
// wire status, is_test environment match, checkout URL binding, and paid_late_at invariants.
func (c *Client) GetInvoice(ctx context.Context, invoiceID string) (*Invoice, error) {
	if c.meta.Role != KeyRolePayment {
		return nil, &APIError{Code: "permission", Detail: "Fetching invoices requires a payment API key (pk_live_* / pk_test_*)."}
	}
	cleanID, err := ValidateInvoiceID(invoiceID)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}
	obj, err := c.doJSON(ctx, http.MethodGet, "/v1/invoices/"+cleanID, "", nil, true)
	if err != nil {
		return nil, err
	}
	return c.parseInvoiceObject(obj, cleanID, false)
}

// CancelInvoice cancels an open invoice via POST /v1/invoices/{id}/cancel sending {"reason": reason}.
func (c *Client) CancelInvoice(ctx context.Context, invoiceID, reason string) (*Invoice, error) {
	if c.meta.Role != KeyRolePayment {
		return nil, &APIError{Code: "permission", Detail: "Cancelling invoices requires a payment API key (pk_live_* / pk_test_*)."}
	}
	cleanID, err := ValidateInvoiceID(invoiceID)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}
	cleanReason, err := ValidateCancellationReason(reason)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}
	body, err := json.Marshal(struct {
		Reason string `json:"reason"`
	}{Reason: cleanReason})
	if err != nil {
		return nil, &APIError{Code: "internal_error", Detail: "Failed to serialize cancellation request."}
	}
	obj, err := c.doJSON(ctx, http.MethodPost, "/v1/invoices/"+cleanID+"/cancel", "", body, true)
	if err != nil {
		return nil, err
	}
	return c.parseInvoiceObject(obj, cleanID, false)
}

// CreateRefund triggers a server-calculated refund via POST /v1/refunds sending
// ONLY {invoice_id, mode, external_order_id}.
func (c *Client) CreateRefund(ctx context.Context, req CreateRefundRequest) (*Refund, error) {
	if c.meta.Role != KeyRolePayment {
		return nil, &APIError{Code: "permission", Detail: "Creating refunds requires a payment API key (pk_live_* / pk_test_*)."}
	}
	invoiceID, err := ValidateInvoiceID(req.InvoiceID)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}
	if req.Mode != "full" && req.Mode != "overpayment" {
		return nil, &APIError{Code: "validation", Detail: "refund mode must be \"full\" or \"overpayment\""}
	}
	extOrderID, err := ValidateRefundExternalOrderID(req.ExternalOrderID)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}

	wireReq := CreateRefundRequest{
		InvoiceID:       invoiceID,
		Mode:            req.Mode,
		ExternalOrderID: extOrderID,
	}
	body, err := json.Marshal(wireReq)
	if err != nil {
		return nil, &APIError{Code: "internal_error", Detail: "Failed to serialize refund request."}
	}

	obj, err := c.doJSON(ctx, http.MethodPost, "/v1/refunds", "", body, true)
	if err != nil {
		return nil, err
	}

	wdrID, _ := obj["withdrawal_id"].(string)
	retInvID, _ := obj["invoice_id"].(string)
	retMode, _ := obj["mode"].(string)
	retAmt, _ := obj["amount"].(string)
	retCur, _ := obj["currency"].(string)
	retNet, _ := obj["network"].(string)
	retStatus, _ := obj["status"].(string)

	if wdrID == "" || ContainsControlChar(wdrID) {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund response missing valid withdrawal_id."}
	}
	if retInvID != invoiceID {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund invoice_id mismatch."}
	}
	if retMode != req.Mode {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund mode mismatch."}
	}
	if retAmt == "" || retCur == "" || retNet == "" || retStatus == "" {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund response missing required wire fields."}
	}
	if err := validateCanonicalDecimal(retAmt, 20, 18, false); err != nil {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund amount is not a valid canonical positive decimal."}
	}
	normCur, _, err := ValidateCryptoCurrency(retCur)
	if err != nil {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund currency is invalid."}
	}
	normNet, err := ValidateWithdrawalNetwork(retNet)
	if err != nil {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund network is invalid or deposit-only."}
	}
	if ContainsControlChar(retStatus) || strings.TrimSpace(retStatus) != retStatus {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund status contains disallowed characters."}
	}

	out := &Refund{
		WithdrawalID:    wdrID,
		InvoiceID:       retInvID,
		Mode:            retMode,
		Amount:          retAmt,
		Currency:        normCur,
		Network:         normNet,
		Status:          retStatus,
		ExternalOrderID: extOrderID,
	}
	if rawFS, exists := obj["first_sender"]; exists && rawFS != nil {
		fs, ok := rawFS.(string)
		if !ok || ContainsControlChar(fs) {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund first_sender is invalid."}
		}
		out.FirstSender = fs
	}
	if rawPrj, exists := obj["project_id"]; exists && rawPrj != nil {
		prj, ok := rawPrj.(string)
		if !ok || ContainsControlChar(prj) {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund project_id is invalid."}
		}
		out.ProjectID = prj
	}
	if rawTyp, exists := obj["type"]; exists && rawTyp != nil {
		typ, ok := rawTyp.(string)
		if !ok || ContainsControlChar(typ) {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund type is invalid."}
		}
		out.Type = typ
	}
	isTest, ok := obj["is_test"].(bool)
	if !ok {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream refund response missing boolean is_test."}
	}
	if isTest != c.IsSandbox() {
		return nil, &APIError{Code: "environment_mismatch", Detail: "Upstream refund is_test flag does not match configured API key environment."}
	}
	out.IsTest = isTest
	if ts, ok := StrictJSONInt64(obj["created_at"]); ok {
		out.CreatedAt = ts
	}
	return out, nil
}

// CreatePaymentChannel creates or idempotently retrieves a Paymos Payment Channel via
// POST /v1/payment-channels sending strictly {"project_id", "external_id"}, and validates
// every rail in networks[] against the 11 Payment Channel networks (rejecting NEAR and SUI).
func (c *Client) CreatePaymentChannel(ctx context.Context, req CreatePaymentChannelRequest) (*PaymentChannel, error) {
	if c.meta.Role != KeyRolePayment {
		return nil, &APIError{Code: "permission", Detail: "Creating payment channels requires a payment API key (pk_live_* / pk_test_*)."}
	}
	projectID, err := ValidateProjectID(req.ProjectID)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}
	extID, err := ValidateExternalOrderID(req.ExternalID)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: "external_id: " + err.Error()}
	}

	wireReq := CreatePaymentChannelRequest{
		ProjectID:  projectID,
		ExternalID: extID,
	}

	body, err := json.Marshal(wireReq)
	if err != nil {
		return nil, &APIError{Code: "internal_error", Detail: "Failed to serialize payment channel request."}
	}

	obj, err := c.doJSON(ctx, http.MethodPost, "/v1/payment-channels", "", body, true)
	if err != nil {
		return nil, err
	}

	id, _ := obj["id"].(string)
	if id == "" || ContainsControlChar(id) {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel response missing valid id."}
	}

	retProjectID := projectID
	if rawPrj, exists := obj["project_id"]; exists && rawPrj != nil {
		prj, ok := rawPrj.(string)
		if !ok || prj != projectID {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel project_id is invalid or mismatched."}
		}
		retProjectID = prj
	}

	retExternalID := extID
	if rawExt, exists := obj["external_id"]; exists && rawExt != nil {
		ext, ok := rawExt.(string)
		if !ok || ext != extID {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel external_id is invalid or mismatched."}
		}
		retExternalID = ext
	}

	status, _ := obj["status"].(string)
	if status != "active" && status != "blocked" && status != "provisioning" {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel response returned unknown status."}
	}

	isTest, ok := obj["is_test"].(bool)
	if !ok {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel response missing boolean is_test."}
	}
	if isTest != c.IsSandbox() {
		return nil, &APIError{Code: "environment_mismatch", Detail: "Upstream payment channel is_test flag does not match configured API key environment."}
	}

	isAccepting := false
	if rawAcc, exists := obj["is_accepting_payments"]; exists && rawAcc != nil {
		v, ok := rawAcc.(bool)
		if !ok {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel is_accepting_payments must be a boolean."}
		}
		isAccepting = v
	}

	isProvisioned := false
	if rawProv, exists := obj["is_fully_provisioned"]; exists && rawProv != nil {
		v, ok := rawProv.(bool)
		if !ok {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel is_fully_provisioned must be a boolean."}
		}
		isProvisioned = v
	}

	rawNets, ok := obj["networks"].([]any)
	if !ok {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel response missing networks array."}
	}
	networks := make([]PaymentChannelNetwork, 0, len(rawNets))
	for _, entry := range rawNets {
		netObj, ok := entry.(map[string]any)
		if !ok {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel network entry must be an object."}
		}
		rawNetCode, _ := netObj["network"].(string)
		normNet, err := ValidatePaymentChannelNetwork(rawNetCode)
		if err != nil {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel returned unsupported or deposit-only network rail."}
		}
		netStatus, _ := netObj["status"].(string)
		if netStatus != "active" && netStatus != "provisioning" {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel network entry has unknown status."}
		}
		var addr string
		if rawAddr, exists := netObj["address"]; exists && rawAddr != nil {
			a, ok := rawAddr.(string)
			if !ok || a == "" || ContainsControlChar(a) {
				return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel network address is invalid."}
			}
			addr = a
		}
		var tokens []PaymentChannelToken
		if rawTokens, exists := netObj["tokens"]; exists && rawTokens != nil {
			tokArr, ok := rawTokens.([]any)
			if !ok {
				return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel network tokens must be an array."}
			}
			tokens = make([]PaymentChannelToken, 0, len(tokArr))
			for _, te := range tokArr {
				tokObj, ok := te.(map[string]any)
				if !ok {
					return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel token entry must be an object."}
				}
				rawSym, _ := tokObj["symbol"].(string)
				sym, _, err := ValidateCryptoCurrency(rawSym)
				if err != nil {
					return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel token symbol is invalid."}
				}
				var minDep *string
				if rawMin, hasMin := tokObj["minimum_deposit"]; hasMin && rawMin != nil {
					m, ok := rawMin.(string)
					if !ok || m == "" || ContainsControlChar(m) {
						return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel token minimum_deposit must be a string."}
					}
					minDep = &m
				}
				tokens = append(tokens, PaymentChannelToken{
					Symbol:         sym,
					MinimumDeposit: minDep,
				})
			}
		} else {
			tokens = []PaymentChannelToken{}
		}
		networks = append(networks, PaymentChannelNetwork{
			Network: normNet,
			Status:  netStatus,
			Address: addr,
			Tokens:  tokens,
		})
	}

	out := &PaymentChannel{
		ID:                  id,
		ProjectID:           retProjectID,
		ExternalID:          retExternalID,
		Status:              status,
		IsAcceptingPayments: isAccepting,
		IsFullyProvisioned:  isProvisioned,
		IsTest:              isTest,
		Networks:            networks,
	}
	if rawApplied, exists := obj["applied_fee_percent"]; exists && rawApplied != nil {
		num, ok := rawApplied.(json.Number)
		if !ok {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel applied_fee_percent must be a number."}
		}
		f, err := num.Float64()
		if err != nil {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel applied_fee_percent is not a valid number."}
		}
		out.AppliedFeePercent = f
	}
	if rawCustFee, exists := obj["customer_fee_percent"]; exists && rawCustFee != nil {
		v, ok := StrictJSONInt64(rawCustFee)
		if !ok || v < 0 || v > 100 {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream payment channel customer_fee_percent must be an integer 0..100."}
		}
		out.CustomerFeePercent = int(v)
	}
	if ts, ok := StrictJSONInt64(obj["created_at"]); ok {
		out.CreatedAt = ts
	}
	if ts, ok := StrictJSONInt64(obj["updated_at"]); ok {
		out.UpdatedAt = ts
	}
	return out, nil
}

func (c *Client) parseInvoiceObject(obj map[string]any, expectedID string, requireCheckoutURL bool) (*Invoice, error) {
	rawID, _ := obj["invoice_id"].(string)
	invID, err := ValidateInvoiceID(rawID)
	if err != nil {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream invoice response missing valid invoice_id (inv_*)."}
	}
	if expectedID != "" && invID != expectedID {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream invoice_id does not match requested invoice_id."}
	}

	statusStr, _ := obj["status"].(string)
	status, ok := ParseInvoiceStatus(statusStr)
	if !ok {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream invoice response returned unknown wire status."}
	}

	isTest, ok := obj["is_test"].(bool)
	if !ok {
		return nil, &APIError{Code: "invalid_response", Detail: "Upstream invoice response missing boolean is_test."}
	}
	if isTest != c.IsSandbox() {
		return nil, &APIError{Code: "environment_mismatch", Detail: "Upstream invoice is_test flag does not match configured API key environment."}
	}

	var checkoutURL string
	if rawHostedVal, exists := obj["hosted_checkout_url"]; exists && rawHostedVal != nil {
		rawHosted, ok := rawHostedVal.(string)
		if !ok {
			return nil, &APIError{Code: "invalid_checkout_url", Detail: "Upstream hosted_checkout_url must be a string."}
		}
		if rawHosted != "" {
			validated, err := ValidateCheckoutURLForInvoice(rawHosted, invID)
			if err != nil {
				return nil, &APIError{Code: "invalid_checkout_url", Detail: "Upstream hosted_checkout_url failed allowlist or invoice_id binding verification."}
			}
			checkoutURL = validated
		}
	}
	if rawPaymentVal, exists := obj["payment_url"]; exists && rawPaymentVal != nil {
		rawPayment, ok := rawPaymentVal.(string)
		if !ok {
			return nil, &APIError{Code: "invalid_checkout_url", Detail: "Upstream payment_url must be a string."}
		}
		if rawPayment != "" {
			validated, err := ValidateCheckoutURLForInvoice(rawPayment, invID)
			if err != nil {
				return nil, &APIError{Code: "invalid_checkout_url", Detail: "Upstream payment_url failed allowlist or invoice_id binding verification."}
			}
			if checkoutURL == "" {
				checkoutURL = validated
			}
		}
	}
	if requireCheckoutURL && checkoutURL == "" {
		return nil, &APIError{Code: "invalid_checkout_url", Detail: "Upstream create-invoice response missing allowlisted hosted_checkout_url."}
	}

	var paidLateAt *int64
	if rawLate, exists := obj["paid_late_at"]; exists && rawLate != nil {
		ts, ok := StrictJSONInt64(rawLate)
		if !ok || ts < 1 || ts > MaxUnixTimestamp {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream invoice paid_late_at must be a positive Unix timestamp."}
		}
		// Canonical invariant: paid_late_at is ONLY valid on expired or underpaid invoices (NEVER paid).
		if status != InvoiceExpired && status != InvoiceUnderpaid {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream invoice has paid_late_at set on non-expired/non-underpaid status."}
		}
		paidLateAt = &ts
	}

	inv := &Invoice{
		InvoiceID:         invID,
		Status:            status,
		IsFinal:           status.IsTerminal(),
		IsTest:            isTest,
		HostedCheckoutURL: checkoutURL,
		PaidLateAt:        paidLateAt,
	}
	if prj, ok := obj["project_id"].(string); ok {
		inv.ProjectID = prj
	}
	if isFin, ok := obj["is_final"].(bool); ok {
		inv.IsFinal = isFin
	}
	if ts, ok := StrictJSONInt64(obj["created_at"]); ok {
		inv.CreatedAt = ts
	}
	if ts, ok := StrictJSONInt64(obj["updated_at"]); ok {
		inv.UpdatedAt = ts
	}
	return inv, nil
}

func (c *Client) signSnapshot(timestamp int64, method, path, query string, body []byte) (SignedRequest, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed || len(c.apiSecret) == 0 {
		return SignedRequest{}, ErrClientClosed
	}
	return SignRequest(c.apiKey, string(c.apiSecret), timestamp, method, path, query, body)
}

func (c *Client) secretCopyForRedaction() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed || len(c.apiSecret) == 0 {
		return ""
	}
	return string(c.apiSecret)
}

func (c *Client) doJSON(ctx context.Context, method, path, query string, body []byte, signed bool) (map[string]any, error) {
	cleanPath, err := ValidateAPIPath(path)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}
	normQuery, err := CanonicalizeQuery(query)
	if err != nil {
		return nil, &APIError{Code: "validation", Detail: err.Error()}
	}
	fullURL := c.baseURL + cleanPath + normQuery

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if ctx.Err() != nil {
			return nil, &APIError{Code: "cancelled", Detail: "Request context cancelled.", Transient: true}
		}

		var bodyReader io.Reader
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
		if err != nil {
			return nil, &APIError{Code: "internal_error", Detail: "Failed to construct Paymos HTTP request."}
		}
		req.Header.Set("User-Agent", c.userAgent)
		req.Header.Set("Accept", "application/json, application/problem+json")
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}

		if signed {
			ts := c.now().Unix()
			signedReq, err := c.signSnapshot(ts, method, cleanPath, normQuery, body)
			if err != nil {
				return nil, &APIError{Code: "authentication", Detail: SanitizeForDisplay(err.Error())}
			}
			for k, v := range signedReq.Headers {
				req.Header.Set(k, v)
			}
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if errors.Is(err, ErrRedirectNotAllowed) {
				return nil, &APIError{Code: "redirect_not_allowed", Detail: ErrRedirectNotAllowed.Error()}
			}
			if attempt < c.maxRetries && isSafeRetryMethod(method) {
				if waitErr := sleepWithContext(ctx, c.retryDelay(attempt, "")); waitErr != nil {
					return nil, &APIError{Code: "cancelled", Detail: "Request context cancelled during retry.", Transient: true}
				}
				continue
			}
			sec := c.secretCopyForRedaction()
			return nil, &APIError{
				Code:      "transport_error",
				Detail:    SanitizeForDisplay("Upstream Paymos API transport error.", sec, c.apiKey),
				Transient: true,
			}
		}

		respBody, readErr := readBoundedUpstream(resp.Body, MaxResponseBytes)
		_ = resp.Body.Close()

		if readErr != nil {
			if errors.Is(readErr, ErrResponseTooLarge) {
				return nil, &APIError{Code: "response_too_large", Detail: ErrResponseTooLarge.Error()}
			}
			if attempt < c.maxRetries && isSafeRetryMethod(method) {
				if waitErr := sleepWithContext(ctx, c.retryDelay(attempt, "")); waitErr != nil {
					return nil, &APIError{Code: "cancelled", Detail: "Request context cancelled during retry.", Transient: true}
				}
				continue
			}
			return nil, &APIError{Code: "transport_error", Detail: "Failed to read Paymos API response.", Transient: true}
		}

		// Per contract.json: 429 retries GET/HEAD/OPTIONS/POST; 5xx retries GET/HEAD/OPTIONS only.
		if resp.StatusCode == http.StatusTooManyRequests && attempt < c.maxRetries && (isSafeRetryMethod(method) || method == http.MethodPost) {
			if waitErr := sleepWithContext(ctx, c.retryDelay(attempt, resp.Header.Get("Retry-After"))); waitErr != nil {
				return nil, &APIError{Code: "cancelled", Detail: "Request context cancelled during rate-limit backoff.", Transient: true}
			}
			continue
		}
		if resp.StatusCode >= 500 && resp.StatusCode <= 599 && attempt < c.maxRetries && isSafeRetryMethod(method) {
			if waitErr := sleepWithContext(ctx, c.retryDelay(attempt, resp.Header.Get("Retry-After"))); waitErr != nil {
				return nil, &APIError{Code: "cancelled", Detail: "Request context cancelled during server backoff.", Transient: true}
			}
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, c.parseErrorResponse(resp.StatusCode, respBody)
		}

		obj, err := DecodeStrictRFC8259Object(respBody)
		if err != nil {
			return nil, &APIError{Code: "invalid_response", Detail: "Upstream Paymos API returned invalid RFC 8259 JSON."}
		}
		return obj, nil
	}

	return nil, &APIError{Code: "transport_error", Detail: "Paymos API request failed after retries.", Transient: true}
}

func (c *Client) parseErrorResponse(status int, body []byte) *APIError {
	code := mapContractErrorCode(status)
	detail := http.StatusText(status)
	if detail == "" {
		detail = "Paymos API request failed."
	}

	sec := c.secretCopyForRedaction()
	if len(body) > 0 {
		if obj, err := DecodeStrictRFC8259Object(body); err == nil {
			if rawCode, ok := obj["code"].(string); ok && IsValidProblemCode(rawCode) {
				code = rawCode
			}
			if rawDetail, ok := obj["detail"].(string); ok && rawDetail != "" {
				detail = RedactAndTruncate(rawDetail, 256, DefaultEllipsis, sec, c.apiKey)
			} else if rawTitle, ok := obj["title"].(string); ok && rawTitle != "" {
				detail = RedactAndTruncate(rawTitle, 256, DefaultEllipsis, sec, c.apiKey)
			}
		}
	}

	return &APIError{
		StatusCode: status,
		Code:       code,
		Detail:     SanitizeForDisplay(detail, sec, c.apiKey),
		Transient:  status == http.StatusTooManyRequests || (status >= 500 && status <= 599),
	}
}

func mapContractErrorCode(status int) string {
	switch status {
	case 400:
		return "validation"
	case 401:
		return "authentication"
	case 403:
		return "permission"
	case 404:
		return "not_found"
	case 409:
		return "conflict"
	case 410:
		return "gone"
	case 429:
		return "rate_limit"
	case 500:
		return "server"
	case 503:
		return "unavailable"
	default:
		if status >= 500 {
			return "server"
		}
		return "api_error"
	}
}

func readBoundedUpstream(r io.Reader, maxBytes int64) ([]byte, error) {
	buf, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > maxBytes {
		return nil, ErrResponseTooLarge
	}
	return buf, nil
}

func isSafeRetryMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func (c *Client) retryDelay(attempt int, retryAfter string) time.Duration {
	const maxSecs = int64(maxRetryDelay / time.Second)
	if trimmed := strings.TrimSpace(retryAfter); trimmed != "" {
		if secs, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			if secs > 0 {
				if secs >= maxSecs {
					return maxRetryDelay
				}
				return time.Duration(secs) * time.Second
			}
			if secs == 0 {
				return 0
			}
		} else if errors.Is(err, strconv.ErrRange) && isPositiveASCIIInteger(trimmed) {
			return maxRetryDelay
		} else if t, err := http.ParseTime(trimmed); err == nil {
			delta := t.Sub(c.now())
			if delta <= 0 {
				return 0
			}
			if delta > maxRetryDelay {
				return maxRetryDelay
			}
			return delta
		}
	}
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 20 {
		return maxRetryDelay
	}
	d := c.baseRetryDelay << attempt
	if d <= 0 || d > maxRetryDelay {
		d = maxRetryDelay
	}
	return d
}

func isPositiveASCIIInteger(s string) bool {
	if s == "" {
		return false
	}
	nonZero := false
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		if s[i] != '0' {
			nonZero = true
		}
	}
	return nonZero
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
