package paymos

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestClient(t *testing.T, baseURL string) *Client {
	t.Helper()
	zero := 0
	c, err := NewClient(ClientConfig{
		APIKey:            "pk_test_key",
		APISecret:         "sk_test_secret",
		BaseURL:           baseURL,
		AllowLoopbackHTTP: true,
		MaxRetries:        &zero,
		Now:               func() time.Time { return time.Unix(1700000000, 0) },
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestClientRejects3xxRedirect(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid/steal", http.StatusFound)
	}))
	defer ts.Close()

	c := newTestClient(t, ts.URL)
	if _, err := c.GetInvoice(context.Background(), "inv_redir_1"); err == nil || !strings.Contains(err.Error(), "redirects are not allowed") {
		t.Fatalf("expected redirect rejection, got %v", err)
	}
}

func TestClientRejectsOversizedResponseOver1MiB(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"invoice_id":"inv_big_1","pad":"` + strings.Repeat("a", int(MaxResponseBytes)+64) + `"}`))
	}))
	defer ts.Close()

	c := newTestClient(t, ts.URL)
	if _, err := c.GetInvoice(context.Background(), "inv_big_1"); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("expected 1 MiB response cap error, got %v", err)
	}
}

func TestClientRejectsIsTestMismatchAndCheckoutURLMismatch(t *testing.T) {
	t.Run("is_test_mismatch", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"invoice_id":"inv_env_1","status":"awaiting_client","is_test":false,"hosted_checkout_url":"https://checkout.paymos.io/invoice/inv_env_1"}`))
		}))
		defer ts.Close()

		c := newTestClient(t, ts.URL)
		if _, err := c.CreateInvoice(context.Background(), CreateInvoiceRequest{
			ProjectID:       "prj_demo",
			Amount:          "10.00",
			Currency:        "USD",
			ExternalOrderID: "ord-env-1",
		}); err == nil || !strings.Contains(err.Error(), "is_test") {
			t.Fatalf("expected is_test mismatch error, got %v", err)
		}
	})

	t.Run("checkout_url_wrong_invoice_id", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"invoice_id":"inv_real_1","status":"awaiting_client","is_test":true,"hosted_checkout_url":"https://checkout.paymos.io/invoice/inv_other_2"}`))
		}))
		defer ts.Close()

		c := newTestClient(t, ts.URL)
		if _, err := c.CreateInvoice(context.Background(), CreateInvoiceRequest{
			ProjectID:       "prj_demo",
			Amount:          "10.00",
			Currency:        "USD",
			ExternalOrderID: "ord-url-1",
		}); err == nil || !strings.Contains(err.Error(), "hosted_checkout_url") {
			t.Fatalf("expected hosted_checkout_url binding error, got %v", err)
		}
	})

	t.Run("checkout_url_untrusted_host", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"invoice_id":"inv_real_1","status":"awaiting_client","is_test":true,"hosted_checkout_url":"https://evil.example/invoice/inv_real_1"}`))
		}))
		defer ts.Close()

		c := newTestClient(t, ts.URL)
		if _, err := c.CreateInvoice(context.Background(), CreateInvoiceRequest{
			ProjectID:       "prj_demo",
			Amount:          "10.00",
			Currency:        "USD",
			ExternalOrderID: "ord-host-1",
		}); err == nil {
			t.Fatal("expected untrusted checkout host error")
		}
	})

	t.Run("checkout_url_non_string_rejected", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"invoice_id":"inv_real_1","status":"awaiting_client","is_test":true,"hosted_checkout_url":12345}`))
		}))
		defer ts.Close()

		c := newTestClient(t, ts.URL)
		if _, err := c.GetInvoice(context.Background(), "inv_real_1"); err == nil {
			t.Fatal("expected non-string hosted_checkout_url to fail closed")
		}
	})
}

func TestClientRealContractsCancelReasonPaymentChannelAndRefundIsTest(t *testing.T) {
	var seenCancelBody map[string]any
	var seenRefundKeys map[string]any
	var seenChannelKeys map[string]any
	var seenInvoiceBody map[string]any

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/invoices":
			_ = json.Unmarshal(body, &seenInvoiceBody)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"invoice_id":"inv_prod_1","project_id":"prj_demo","status":"awaiting_client","is_test":true,"hosted_checkout_url":"https://checkout.paymos.io/invoice/inv_prod_1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel":
			_ = json.Unmarshal(body, &seenCancelBody)
			_, _ = w.Write([]byte(`{"invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","status":"cancelled","is_test":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/refunds":
			_ = json.Unmarshal(body, &seenRefundKeys)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","mode":"full","amount":"10.00","currency":"USDT","network":"TRC20","status":"created","first_sender":"TAddr","type":"refund","project_id":"prj_1","is_test":true,"created_at":1700000000}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/payment-channels":
			_ = json.Unmarshal(body, &seenChannelKeys)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"pc_ch_1","project_id":"prj_demo","external_id":"customer-42","status":"active","is_accepting_payments":true,"is_fully_provisioned":false,"is_test":true,"applied_fee_percent":1.0,"customer_fee_percent":0,"networks":[{"network":"TRC20","status":"active","address":"TQ1Address","tokens":[{"symbol":"USDT","minimum_deposit":"1.000000"}]},{"network":"TON","status":"provisioning","tokens":[{"symbol":"USDT"}]}],"created_at":1700000000,"updated_at":1700000000}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/time":
			if r.Header.Get(AuthorizationHeader) != "" || r.Header.Get(RequestTimestampHeader) != "" {
				t.Errorf("/v1/time must be unsigned")
			}
			_, _ = w.Write([]byte(`{"unix":1700000000}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	c := newTestClient(t, ts.URL)

	// CreateInvoice: real Merchant API v1 fields including crypto + network and zero-priced free bonus products
	feePct := 50
	invCreate, err := c.CreateInvoice(context.Background(), CreateInvoiceRequest{
		ProjectID:          "prj_demo",
		Amount:             "25.00",
		Currency:           "USDT",
		ExternalOrderID:    "order-100",
		Network:            "TRC20",
		CustomerFeePercent: &feePct,
		ClientID:           "cust-77",
		Products: []InvoiceProduct{
			{Title: "Main Plan", Quantity: 1, UnitAmount: "25.00"},
			{Title: "Free Add-on", Description: "Included", Quantity: 1, UnitAmount: "0.00"},
			{Title: "Zero Integer Gift", Quantity: 1, UnitAmount: "0"},
		},
	})
	if err != nil || invCreate.InvoiceID != "inv_prod_1" {
		t.Fatalf("CreateInvoice failed: inv=%+v err=%v", invCreate, err)
	}
	if seenInvoiceBody["external_order_id"] != "order-100" || seenInvoiceBody["network"] != "TRC20" || seenInvoiceBody["client_id"] != "cust-77" {
		t.Fatalf("unexpected CreateInvoice wire body: %v", seenInvoiceBody)
	}

	// CreateInvoice validation failures: fiat + network, missing external_order_id, wgt_ prefix, secret in product title
	if _, err := c.CreateInvoice(context.Background(), CreateInvoiceRequest{
		ProjectID: "prj_demo", Amount: "10.00", Currency: "USD", ExternalOrderID: "ord-fiat-net", Network: "TRC20",
	}); err == nil {
		t.Fatal("CreateInvoice must reject non-empty network when currency is fiat")
	}
	if _, err := c.CreateInvoice(context.Background(), CreateInvoiceRequest{
		ProjectID: "prj_demo", Amount: "10.00", Currency: "USD",
	}); err == nil {
		t.Fatal("CreateInvoice must require external_order_id")
	}
	if _, err := c.CreateInvoice(context.Background(), CreateInvoiceRequest{
		ProjectID: "prj_demo", Amount: "10.00", Currency: "USD", ExternalOrderID: "wgt_reserved_1",
	}); err == nil {
		t.Fatal("CreateInvoice must reject wgt_ external_order_id")
	}
	if _, err := c.CreateInvoice(context.Background(), CreateInvoiceRequest{
		ProjectID: "prj_demo", Amount: "10.00", Currency: "USD", ExternalOrderID: "ord-sec",
		Products: []InvoiceProduct{{Title: "pk_test_leaked", Quantity: 1, UnitAmount: "10.00"}},
	}); err == nil {
		t.Fatal("CreateInvoice must reject credential prefix in product title")
	}

	// CancelInvoice sends {"reason": ...} and enforces <= 500 UTF-16 code units
	inv, err := c.CancelInvoice(context.Background(), "inv_74BPZFhr9qy9Uz2fbRkdJX", "customer changed mind")
	if err != nil {
		t.Fatalf("CancelInvoice: %v", err)
	}
	if inv.Status != InvoiceCancelled || seenCancelBody["reason"] != "customer changed mind" {
		t.Fatalf("CancelInvoice status=%q body=%v", inv.Status, seenCancelBody)
	}
	if _, err := c.CancelInvoice(context.Background(), "inv_74BPZFhr9qy9Uz2fbRkdJX", "   "); err == nil {
		t.Fatal("CancelInvoice must reject blank reason")
	}
	// Exact UTF-16 boundary checks: 500 Cyrillic 'я' OK / 501 fail; 250 '😀' (500 UTF-16 units) OK / + 'я' (501) fail
	if _, err := c.CancelInvoice(context.Background(), "inv_74BPZFhr9qy9Uz2fbRkdJX", strings.Repeat("я", 500)); err != nil {
		t.Fatalf("500 Cyrillic UTF-16 units must succeed: %v", err)
	}
	if _, err := c.CancelInvoice(context.Background(), "inv_74BPZFhr9qy9Uz2fbRkdJX", strings.Repeat("я", 501)); err == nil {
		t.Fatal("501 Cyrillic UTF-16 units must be rejected")
	}
	if _, err := c.CancelInvoice(context.Background(), "inv_74BPZFhr9qy9Uz2fbRkdJX", strings.Repeat("😀", 250)); err != nil {
		t.Fatalf("250 astral emoji (500 UTF-16 units) must succeed: %v", err)
	}
	if _, err := c.CancelInvoice(context.Background(), "inv_74BPZFhr9qy9Uz2fbRkdJX", strings.Repeat("😀", 250)+"я"); err == nil {
		t.Fatal("250 astral emoji + 1 BMP rune (501 UTF-16 units) must be rejected")
	}

	// CreatePaymentChannel: exact wire body {"project_id", "external_id"} and real networks[] response
	ch, err := c.CreatePaymentChannel(context.Background(), CreatePaymentChannelRequest{
		ProjectID:  "prj_demo",
		ExternalID: "customer-42",
	})
	if err != nil {
		t.Fatalf("CreatePaymentChannel: %v", err)
	}
	if len(seenChannelKeys) != 2 || seenChannelKeys["project_id"] != "prj_demo" || seenChannelKeys["external_id"] != "customer-42" {
		t.Fatalf("PaymentChannel wire request must contain ONLY project_id & external_id, got %v", seenChannelKeys)
	}
	if ch.ID != "pc_ch_1" || len(ch.Networks) != 2 || ch.Networks[0].Network != "TRC20" || ch.Networks[0].Address != "TQ1Address" || ch.Networks[1].Network != "TON" || ch.Networks[1].Address != "" {
		t.Fatalf("unexpected PaymentChannel parsed response: %+v", ch)
	}

	// CreateRefund sends ONLY {invoice_id, mode, external_order_id}, accepts 1..200 bytes & wgt_ prefix, and validates required is_test
	for _, extID := range []string{"refund-order-1", strings.Repeat("r", 150), "wgt_refund_order_1"} {
		ref, err := c.CreateRefund(context.Background(), CreateRefundRequest{
			InvoiceID:       "inv_74BPZFhr9qy9Uz2fbRkdJX",
			Mode:            "full",
			ExternalOrderID: extID,
		})
		if err != nil {
			t.Fatalf("CreateRefund(%q): %v", extID, err)
		}
		if ref.WithdrawalID != "wdr_ref_1" || !ref.IsTest || len(seenRefundKeys) != 3 {
			t.Fatalf("unexpected refund result=%+v wireKeys=%v", ref, seenRefundKeys)
		}
	}
	if _, err := c.CreateRefund(context.Background(), CreateRefundRequest{
		InvoiceID: "inv_74BPZFhr9qy9Uz2fbRkdJX", Mode: "full", ExternalOrderID: strings.Repeat("r", 201),
	}); err == nil {
		t.Fatal("CreateRefund must reject 201-byte external_order_id")
	}
	if _, err := c.CreateRefund(context.Background(), CreateRefundRequest{
		InvoiceID: "inv_74BPZFhr9qy9Uz2fbRkdJX", Mode: "full", ExternalOrderID: "wgt_sk_test_leaked99",
	}); err == nil {
		t.Fatal("CreateRefund must still reject embedded Paymos credentials after wgt_ prefix")
	}

	serverTime, err := c.GetTime(context.Background())
	if err != nil || serverTime != 1700000000 {
		t.Fatalf("GetTime = (%d, %v)", serverTime, err)
	}
}

func TestClientRejectsDepositOnlyPaymentChannelNetworksMissingRefundIsTestAndRetryAfterOverflow(t *testing.T) {
	// Upstream returning deposit-only NEAR or SUI in PaymentChannel networks[] MUST fail closed
	for _, depOnly := range []string{"NEAR", "SUI"} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"pc_bad","project_id":"prj_demo","external_id":"cust-1","status":"active","is_accepting_payments":true,"is_fully_provisioned":true,"is_test":true,"networks":[{"network":"` + depOnly + `","status":"active","address":"addr","tokens":[{"symbol":"USDT"}]}]}`))
		}))
		c := newTestClient(t, ts.URL)
		if _, err := c.CreatePaymentChannel(context.Background(), CreatePaymentChannelRequest{
			ProjectID:  "prj_demo",
			ExternalID: "cust-1",
		}); err == nil {
			ts.Close()
			t.Fatalf("expected upstream PaymentChannel rail %s to be rejected fail-closed", depOnly)
		}
		ts.Close()
	}

	// CreateRefund missing is_test MUST fail closed (MEDIUM-5) & malformed refund wire fields MUST fail closed (LOW-2)
	badRefundPayloads := []struct {
		name string
		body string
	}{
		{"missing_is_test", `{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"10.00","currency":"USDT","network":"TRC20","status":"created"}`},
		{"zero_amount", `{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"0","currency":"USDT","network":"TRC20","status":"created","is_test":true}`},
		{"invalid_amount", `{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"-5.00","currency":"USDT","network":"TRC20","status":"created","is_test":true}`},
		{"invalid_currency", `{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"10.00","currency":"BTC","network":"TRC20","status":"created","is_test":true}`},
		{"deposit_only_network_near", `{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"10.00","currency":"USDT","network":"NEAR","status":"created","is_test":true}`},
		{"deposit_only_network_sui", `{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"10.00","currency":"USDT","network":"SUI","status":"created","is_test":true}`},
		{"control_in_status", `{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"10.00","currency":"USDT","network":"TRC20","status":"created\u001b","is_test":true}`},
		{"control_in_first_sender", `{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"10.00","currency":"USDT","network":"TRC20","status":"created","first_sender":"TAddr\n","is_test":true}`},
		{"control_in_project_id", `{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"10.00","currency":"USDT","network":"TRC20","status":"created","project_id":"prj_1\r","is_test":true}`},
		{"control_in_type", `{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"10.00","currency":"USDT","network":"TRC20","status":"created","type":"refund\u0000","is_test":true}`},
	}
	for _, tc := range badRefundPayloads {
		tsBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(tc.body))
		}))
		cBad := newTestClient(t, tsBad.URL)
		if _, err := cBad.CreateRefund(context.Background(), CreateRefundRequest{
			InvoiceID: "inv_1", Mode: "full", ExternalOrderID: "ref-bad",
		}); err == nil {
			tsBad.Close()
			t.Fatalf("CreateRefund case %q must fail closed", tc.name)
		}
		tsBad.Close()
	}

	tsNoTest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tsNoTest.Close()

	// Retry-After integer overflow protection & RFC 9110 HTTP-date support (MEDIUM-2)
	cDelay := newTestClient(t, tsNoTest.URL)
	if d := cDelay.retryDelay(0, "9223372037"); d != maxRetryDelay {
		t.Fatalf("Retry-After 9223372037 must clamp to %v without overflow, got %v", maxRetryDelay, d)
	}
	if d := cDelay.retryDelay(0, "999999999999999999999999"); d != maxRetryDelay {
		t.Fatalf("huge Retry-After integer must clamp to %v, got %v", maxRetryDelay, d)
	}
	if d := cDelay.retryDelay(0, "0"); d != 0 {
		t.Fatalf("Retry-After 0 = %v, want 0", d)
	}
	httpDate3s := time.Unix(1700000003, 0).UTC().Format(http.TimeFormat)
	if d := cDelay.retryDelay(0, httpDate3s); d != 3*time.Second {
		t.Fatalf("Retry-After HTTP-date (+3s) = %v, want 3s", d)
	}
	httpDate60s := time.Unix(1700000060, 0).UTC().Format(http.TimeFormat)
	if d := cDelay.retryDelay(0, httpDate60s); d != maxRetryDelay {
		t.Fatalf("Retry-After HTTP-date (+60s) = %v, want %v", d, maxRetryDelay)
	}
	httpDatePast := time.Unix(1699999990, 0).UTC().Format(http.TimeFormat)
	if d := cDelay.retryDelay(0, httpDatePast); d != 0 {
		t.Fatalf("Retry-After past HTTP-date = %v, want 0", d)
	}

	// StrictJSONInt64 hardening (LOW-4)
	for _, bad := range []json.Number{"+1", "01", "-1", "1.0", "1e2", ""} {
		if _, ok := StrictJSONInt64(bad); ok {
			t.Fatalf("StrictJSONInt64(%q) must fail", bad)
		}
	}
	if n, ok := StrictJSONInt64(json.Number("0")); !ok || n != 0 {
		t.Fatalf("StrictJSONInt64(0) = (%d, %v)", n, ok)
	}
	if n, ok := StrictJSONInt64(json.Number("42")); !ok || n != 42 {
		t.Fatalf("StrictJSONInt64(42) = (%d, %v)", n, ok)
	}

	// SecretsForRedaction returns API key + secret while open and zeroes secret on Close (LOW-5)
	secs := cDelay.SecretsForRedaction()
	if len(secs) != 2 || secs[0] != "pk_test_key" || secs[1] != "sk_test_secret" {
		t.Fatalf("SecretsForRedaction while open = %v", secs)
	}
	cDelay.Close()
	secsAfter := cDelay.SecretsForRedaction()
	if len(secsAfter) != 1 || secsAfter[0] != "pk_test_key" {
		t.Fatalf("SecretsForRedaction after Close = %v", secsAfter)
	}
}

func TestClientRetriesGET5xxOnly(t *testing.T) {
	var getAttempts atomic.Int32
	var postAttempts atomic.Int32

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1/invoices/inv_retry_1" {
			if getAttempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"type":"about:blank","title":"Service Unavailable","status":503,"detail":"Retry","code":"unavailable"}`))
				return
			}
			_, _ = w.Write([]byte(`{"invoice_id":"inv_retry_1","status":"paid","is_test":true}`))
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/invoices" {
			postAttempts.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"Boom","code":"server"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	retries := 2
	c, err := NewClient(ClientConfig{
		APIKey:            "pk_test_key",
		APISecret:         "sk_test_secret",
		BaseURL:           ts.URL,
		AllowLoopbackHTTP: true,
		MaxRetries:        &retries,
		BaseRetryDelay:    time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	inv, err := c.GetInvoice(context.Background(), "inv_retry_1")
	if err != nil || inv.Status != InvoicePaid || getAttempts.Load() != 2 {
		t.Fatalf("expected GET retry success (attempts=%d): inv=%+v err=%v", getAttempts.Load(), inv, err)
	}

	if _, err := c.CreateInvoice(context.Background(), CreateInvoiceRequest{
		ProjectID:       "prj_demo",
		Amount:          "10.00",
		Currency:        "USD",
		ExternalOrderID: "ord-post-500",
	}); err == nil || postAttempts.Load() != 1 {
		t.Fatalf("POST must NOT retry on 5xx: attempts=%d err=%v", postAttempts.Load(), err)
	}
}
