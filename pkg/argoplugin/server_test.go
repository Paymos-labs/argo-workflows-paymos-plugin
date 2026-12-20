package argoplugin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Paymos-labs/argo-workflows-paymos-plugin/pkg/paymos"
)

const (
	testArgoToken        = "argo-sidecar-secret-token-fixture-01"
	testWebhookPrimary   = "whsec_argo_primary_fixture"
	testWebhookSecondary = "whsec_argo_secondary_fixture"
)

type mockPaymosUpstream struct {
	mu                 sync.Mutex
	invoiceStatuses    map[string]string
	invoicePaidLateAt  map[string]int64
	overrideIsTest     *bool
	overrideCheckout   string
	forceRedirect      bool
	forceOversizedBody bool
	forceLeakyError    bool
	lastRefundRawBody  string
	lastCancelRawBody  string
	lastChannelRawBody string
	lastSignedPath     string
	lastSignedAuth     string
}

func newMockPaymosUpstream(t *testing.T) (*httptest.Server, *mockPaymosUpstream) {
	t.Helper()
	m := &mockPaymosUpstream{
		invoiceStatuses: map[string]string{
			"inv_open_1":      "awaiting_payment",
			"inv_confirm_1":   "confirming",
			"inv_paid_1":      "paid",
			"inv_paid_over_1": "paid_over",
			"inv_expired_1":   "expired",
			"inv_cancel_1":    "awaiting_client",
		},
		invoicePaidLateAt: map[string]int64{
			"inv_expired_1": 1700000900,
		},
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		forceRedir := m.forceRedirect
		forceBig := m.forceOversizedBody
		forceLeaky := m.forceLeakyError
		overrideTest := m.overrideIsTest
		overrideURL := m.overrideCheckout
		m.lastSignedPath = r.URL.Path
		m.lastSignedAuth = r.Header.Get(paymos.AuthorizationHeader)
		m.mu.Unlock()

		if forceRedir {
			http.Redirect(w, r, "https://example.invalid/redirected", http.StatusTemporaryRedirect)
			return
		}
		if forceBig {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"invoice_id":"inv_big","pad":"` + strings.Repeat("x", int(paymos.MaxResponseBytes)+100) + `"}`))
			return
		}
		if forceLeaky {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"type":"about:blank","title":"Upstream Error","status":502,"detail":"upstream echoed sk_test_secret and pk_test_key","code":"server"}`))
			return
		}

		// Verify canonical Paymos HMAC-SHA256 headers on every signed endpoint
		if r.URL.Path != "/v1/time" {
			auth := r.Header.Get(paymos.AuthorizationHeader)
			tsHdr := r.Header.Get(paymos.RequestTimestampHeader)
			if !strings.HasPrefix(auth, paymos.AuthorizationSchemePrefix) || tsHdr == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Missing signature","code":"authentication"}`))
				return
			}
		}

		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		isTest := true
		if overrideTest != nil {
			isTest = *overrideTest
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/invoices":
			checkout := "https://checkout.paymos.io/invoice/inv_created_1"
			if overrideURL != "" {
				checkout = overrideURL
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"invoice_id":          "inv_created_1",
				"project_id":          "prj_store_1",
				"status":              "awaiting_client",
				"is_final":            false,
				"is_test":             isTest,
				"hosted_checkout_url": checkout,
				"payment_url":         "https://pay.paymos.io/i/inv_created_1",
				"created_at":          1700000000,
				"updated_at":          1700000000,
			})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/invoices/"):
			invID := strings.TrimPrefix(r.URL.Path, "/v1/invoices/")
			m.mu.Lock()
			st, ok := m.invoiceStatuses[invID]
			lateAt, hasLate := m.invoicePaidLateAt[invID]
			m.mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"type":"about:blank","title":"Not Found","status":404,"detail":"Invoice not found","code":"not_found"}`))
				return
			}
			resp := map[string]any{
				"invoice_id":          invID,
				"project_id":          "prj_store_1",
				"status":              st,
				"is_test":             isTest,
				"hosted_checkout_url": "https://checkout.paymos.io/invoice/" + invID,
			}
			if hasLate {
				resp["paid_late_at"] = lateAt
			}
			_ = json.NewEncoder(w).Encode(resp)

		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/invoices/") && strings.HasSuffix(r.URL.Path, "/cancel"):
			invID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/invoices/"), "/cancel")
			m.mu.Lock()
			m.lastCancelRawBody = string(body)
			m.invoiceStatuses[invID] = "cancelled"
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"invoice_id": invID,
				"status":     "cancelled",
				"is_test":    isTest,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/refunds":
			m.mu.Lock()
			m.lastRefundRawBody = string(body)
			m.mu.Unlock()
			var req map[string]any
			_ = json.Unmarshal(body, &req)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"withdrawal_id":     "wdr_refund_1",
				"invoice_id":        req["invoice_id"],
				"mode":              req["mode"],
				"external_order_id": req["external_order_id"],
				"amount":            "19.50",
				"currency":          "USDT",
				"network":           "TRC20",
				"status":            "created",
				"first_sender":      "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
				"type":              "refund",
				"project_id":        "prj_store_1",
				"is_test":           isTest,
				"created_at":        1700000000,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/payment-channels":
			m.mu.Lock()
			m.lastChannelRawBody = string(body)
			m.mu.Unlock()
			var req map[string]any
			_ = json.Unmarshal(body, &req)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                    "pc_channel_1",
				"project_id":            req["project_id"],
				"external_id":           req["external_id"],
				"status":                "active",
				"is_accepting_payments": true,
				"is_fully_provisioned":  true,
				"is_test":               isTest,
				"applied_fee_percent":   1.0,
				"customer_fee_percent":  0,
				"networks": []map[string]any{
					{
						"network": "TON",
						"status":  "active",
						"address": "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
						"tokens": []map[string]any{
							{"symbol": "USDT", "minimum_deposit": "1.000000"},
						},
					},
					{
						"network": "TRC20",
						"status":  "active",
						"address": "TQ1TronChannelAddr",
						"tokens": []map[string]any{
							{"symbol": "USDT", "minimum_deposit": "1.000000"},
						},
					},
				},
				"created_at": 1700000000,
				"updated_at": 1700000000,
			})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)
	return ts, m
}

func newTestArgoEnv(t *testing.T) (*httptest.Server, *mockPaymosUpstream) {
	t.Helper()
	upstream, mock := newMockPaymosUpstream(t)
	zero := 0
	client, err := paymos.NewClient(paymos.ClientConfig{
		APIKey:            "pk_test_key",
		APISecret:         "sk_test_secret",
		BaseURL:           upstream.URL,
		AllowLoopbackHTTP: true,
		MaxRetries:        &zero,
		Now:               func() time.Time { return time.Unix(1700000000, 0) },
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(client.Close)

	srv, err := NewServer(ServerConfig{
		ArgoToken:              testArgoToken,
		PaymosClient:           client,
		WebhookSecret:          testWebhookPrimary,
		SecondaryWebhookSecret: testWebhookSecondary,
		Now:                    func() time.Time { return time.Unix(1700000000, 0) },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	argoTS := httptest.NewServer(srv)
	t.Cleanup(argoTS.Close)
	return argoTS, mock
}

func postPlugin(t *testing.T, baseURL, token string, payload any) (*http.Response, []byte) {
	t.Helper()
	var bodyBytes []byte
	switch v := payload.(type) {
	case string:
		bodyBytes = []byte(v)
	case []byte:
		bodyBytes = v
	default:
		var err error
		bodyBytes, err = json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+ExecuteTemplatePath, bytes.NewReader(bodyBytes))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set(argoAuthHeader, argoAuthPrefix+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

func paramMap(t *testing.T, reply ExecuteTemplateReply) map[string]string {
	t.Helper()
	out := make(map[string]string)
	if reply.Node == nil || reply.Node.Outputs == nil {
		return out
	}
	for _, p := range reply.Node.Outputs.Parameters {
		out[p.Name] = p.Value
	}
	return out
}

func wrapPaymosAction(spec map[string]any) map[string]any {
	return map[string]any{
		"workflow": map[string]any{
			"metadata": map[string]any{
				"name":      "paymos-wf-1",
				"namespace": "argo",
			},
		},
		"template": map[string]any{
			"name": "paymos-step",
			"plugin": map[string]any{
				"paymos": spec,
			},
		},
	}
}

func TestArgoExecuteTemplatePathConstant(t *testing.T) {
	if !strings.HasPrefix(ExecuteTemplatePath, "/api") || !strings.HasSuffix(ExecuteTemplatePath, "/v1/template.execute") || len(ExecuteTemplatePath) != 24 {
		t.Fatalf("unexpected ExecuteTemplatePath: %q", ExecuteTemplatePath)
	}
}

func TestArgoPluginE2EAllActions(t *testing.T) {
	argoTS, mock := newTestArgoEnv(t)

	// 1. create_invoice (USD, JPY 0dp, KWD 3dp, XAUT 6dp, USDT + network)
	for _, tc := range []struct {
		amount   string
		currency string
		network  string
	}{
		{"49.00", "USD", ""},
		{"1500", "JPY", ""},
		{"12.345", "KWD", ""},
		{"0.015000", "XAUT", "ERC20"},
		{"25.50", "USDT", "TRC20"},
	} {
		spec := map[string]any{
			"action":               "create_invoice",
			"project_id":           "prj_store_1",
			"amount":               tc.amount,
			"currency":             tc.currency,
			"external_order_id":    "ord-100",
			"customer_fee_percent": 0,
			"client_id":            "client-42",
			"products": []map[string]any{
				{"title": "Order Item", "quantity": 1, "unit_amount": "0.00"},
			},
		}
		if tc.network != "" {
			spec["network"] = tc.network
		}
		resp, raw := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(spec))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("create_invoice (%s %s) status=%d body=%s", tc.amount, tc.currency, resp.StatusCode, string(raw))
		}
		var reply ExecuteTemplateReply
		if err := json.Unmarshal(raw, &reply); err != nil {
			t.Fatalf("unmarshal reply: %v", err)
		}
		if reply.Node == nil || reply.Node.Phase != PhaseSucceeded {
			t.Fatalf("create_invoice phase = %+v", reply.Node)
		}
		pm := paramMap(t, reply)
		if pm["invoice_id"] != "inv_created_1" || pm["status"] != "awaiting_client" || pm["hosted_checkout_url"] != "https://checkout.paymos.io/invoice/inv_created_1" || pm["is_test"] != "true" {
			t.Fatalf("unexpected create_invoice outputs: %v", pm)
		}
	}

	// Invalid amount precision for JPY (0dp), fiat+network, invented fields, and wgt_ external_order_id rejected with 400
	for _, badSpec := range []map[string]any{
		{"action": "create_invoice", "project_id": "prj_store_1", "amount": "1500.5", "currency": "JPY", "external_order_id": "ord-jpy"},
		{"action": "create_invoice", "project_id": "prj_store_1", "amount": "10.00", "currency": "USD", "external_order_id": "ord-fiat-net", "network": "TRC20"},
		{"action": "create_invoice", "project_id": "prj_store_1", "amount": "10.00", "currency": "USD"},
		{"action": "create_invoice", "project_id": "prj_store_1", "amount": "10.00", "currency": "USD", "external_order_id": "wgt_bad"},
		{"action": "create_invoice", "project_id": "prj_store_1", "amount": "10.00", "currency": "USD", "external_order_id": "ord-1", "description": "invented"},
		{"action": "create_invoice", "project_id": "prj_store_1", "amount": "10.00", "currency": "USD", "external_order_id": "ord-1", "expires_in_minutes": 60},
	} {
		resp, _ := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(badSpec))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid create_invoice spec %v, got %d", badSpec, resp.StatusCode)
		}
	}

	// 2. get_invoice (including expired + paid_late_at preserved without rewriting status!)
	resp, raw := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
		"action":     "get_invoice",
		"invoice_id": "inv_expired_1",
	}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get_invoice status=%d body=%s", resp.StatusCode, string(raw))
	}
	var getReply ExecuteTemplateReply
	_ = json.Unmarshal(raw, &getReply)
	pm := paramMap(t, getReply)
	if pm["status"] != "expired" || pm["paid_late_at"] != "1700000900" || pm["is_test"] != "true" {
		t.Fatalf("unexpected get_invoice outputs: %v", pm)
	}

	// 3. wait_invoice: open -> Running + requeue "10s"; custom requeue "30s"; settled -> Succeeded; terminal expired -> Failed with paid_late_at
	{
		resp, raw := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":     "wait_invoice",
			"invoice_id": "inv_open_1",
		}))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("wait_invoice open status=%d body=%s", resp.StatusCode, string(raw))
		}
		var r ExecuteTemplateReply
		_ = json.Unmarshal(raw, &r)
		if r.Node == nil || r.Node.Phase != PhaseRunning || r.Requeue != "10s" {
			t.Fatalf("wait_invoice open expected Running+10s, got %+v", r)
		}

		resp, raw = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":          "wait_invoice",
			"invoice_id":      "inv_confirm_1",
			"requeue_seconds": 30,
		}))
		_ = json.Unmarshal(raw, &r)
		if resp.StatusCode != http.StatusOK || r.Node.Phase != PhaseRunning || r.Requeue != "30s" {
			t.Fatalf("wait_invoice confirming expected Running+30s, got %+v", r)
		}

		resp, raw = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":     "wait_invoice",
			"invoice_id": "inv_paid_1",
		}))
		r = ExecuteTemplateReply{}
		_ = json.Unmarshal(raw, &r)
		if resp.StatusCode != http.StatusOK || r.Node.Phase != PhaseSucceeded || r.Requeue != "" {
			t.Fatalf("wait_invoice paid expected Succeeded with empty requeue, got %+v", r)
		}

		resp, raw = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":     "wait_invoice",
			"invoice_id": "inv_paid_over_1",
		}))
		r = ExecuteTemplateReply{}
		_ = json.Unmarshal(raw, &r)
		if resp.StatusCode != http.StatusOK || r.Node.Phase != PhaseSucceeded || r.Requeue != "" {
			t.Fatalf("wait_invoice paid_over expected Succeeded, got %+v", r)
		}

		resp, raw = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":     "wait_invoice",
			"invoice_id": "inv_expired_1",
		}))
		r = ExecuteTemplateReply{}
		_ = json.Unmarshal(raw, &r)
		epm := paramMap(t, r)
		if resp.StatusCode != http.StatusOK || r.Node.Phase != PhaseFailed || r.Requeue != "" || epm["status"] != "expired" || epm["paid_late_at"] != "1700000900" {
			t.Fatalf("wait_invoice expired expected Failed keeping expired + paid_late_at, got %+v params=%v", r, epm)
		}

		// Out-of-bounds requeue_seconds rejected with 400
		for _, badSec := range []int{4, 301} {
			resp, _ = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
				"action":          "wait_invoice",
				"invoice_id":      "inv_open_1",
				"requeue_seconds": badSec,
			}))
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400 for requeue_seconds=%d, got %d", badSec, resp.StatusCode)
			}
		}
	}

	// 4. cancel_invoice (requires non-empty reason <= 500 UTF-16 code units, sends {"reason": ...})
	{
		resp, raw := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":     "cancel_invoice",
			"invoice_id": "inv_cancel_1",
			"reason":     "customer cancelled order",
		}))
		var r ExecuteTemplateReply
		_ = json.Unmarshal(raw, &r)
		cpm := paramMap(t, r)
		if resp.StatusCode != http.StatusOK || r.Node.Phase != PhaseSucceeded || cpm["status"] != "cancelled" || !strings.Contains(mock.lastCancelRawBody, `"reason":"customer cancelled order"`) {
			t.Fatalf("cancel_invoice failed: status=%d reply=%+v body=%q", resp.StatusCode, r, mock.lastCancelRawBody)
		}
		// Missing or oversized reason rejected with 400
		resp, _ = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":     "cancel_invoice",
			"invoice_id": "inv_cancel_1",
		}))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("cancel_invoice without reason expected 400, got %d", resp.StatusCode)
		}
	}

	// 5. create_refund (server-calculated ONLY; accepts 1..200-byte & wgt_ external_order_id; rejects client-supplied amount/currency/network/address/parts)
	{
		for _, extID := range []string{"refund-ord-1", strings.Repeat("r", 150), "wgt_refund_ord_1"} {
			resp, raw := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
				"action":            "create_refund",
				"invoice_id":        "inv_paid_1",
				"mode":              "full",
				"external_order_id": extID,
			}))
			var r ExecuteTemplateReply
			_ = json.Unmarshal(raw, &r)
			rpm := paramMap(t, r)
			if resp.StatusCode != http.StatusOK || r.Node.Phase != PhaseSucceeded || rpm["withdrawal_id"] != "wdr_refund_1" || rpm["amount"] != "19.50" {
				t.Fatalf("create_refund (%q) failed: status=%d reply=%+v", extID, resp.StatusCode, r)
			}
		}

		// 201-byte refund external_order_id rejected with 400
		resp, _ := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":            "create_refund",
			"invoice_id":        "inv_paid_1",
			"mode":              "full",
			"external_order_id": strings.Repeat("r", 201),
		}))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("create_refund with 201-byte external_order_id must return 400, got %d", resp.StatusCode)
		}

		for _, forbiddenField := range []string{"amount", "currency", "network", "destination_address", "address", "parts"} {
			spec := map[string]any{
				"action":            "create_refund",
				"invoice_id":        "inv_paid_1",
				"mode":              "full",
				"external_order_id": "refund-ord-bad",
				forbiddenField:      "10.00",
			}
			resp, _ = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(spec))
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("create_refund with forbidden field %q must return 400, got %d", forbiddenField, resp.StatusCode)
			}
		}

		// Unknown refund mode rejected with 400
		resp, _ = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":            "create_refund",
			"invoice_id":        "inv_paid_1",
			"mode":              "partial",
			"external_order_id": "refund-ord-badmode",
		}))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for unknown refund mode, got %d", resp.StatusCode)
		}
	}

	// 6. create_payment_channel (exact wire body {"project_id","external_id"}; optional local network selector; rejects NEAR and SUI!)
	{
		resp, raw := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":      "create_payment_channel",
			"project_id":  "prj_store_1",
			"external_id": "customer-42",
			"network":     "TON",
		}))
		var r ExecuteTemplateReply
		_ = json.Unmarshal(raw, &r)
		chpm := paramMap(t, r)
		if resp.StatusCode != http.StatusOK || r.Node.Phase != PhaseSucceeded || chpm["channel_id"] != "pc_channel_1" || chpm["external_id"] != "customer-42" || chpm["selected_network"] != "TON" || chpm["address"] != "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" || !strings.Contains(chpm["networks_json"], `"TRC20"`) {
			t.Fatalf("create_payment_channel failed: status=%d reply=%+v params=%v", resp.StatusCode, r, chpm)
		}
		var wireBody map[string]any
		if err := json.Unmarshal([]byte(mock.lastChannelRawBody), &wireBody); err != nil || len(wireBody) != 2 || wireBody["project_id"] != "prj_store_1" || wireBody["external_id"] != "customer-42" {
			t.Fatalf("create_payment_channel wire body must ONLY contain project_id & external_id, got %q", mock.lastChannelRawBody)
		}

		// Without optional network selector
		resp, raw = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":      "create_payment_channel",
			"project_id":  "prj_store_1",
			"external_id": "customer-42",
		}))
		r = ExecuteTemplateReply{}
		_ = json.Unmarshal(raw, &r)
		if resp.StatusCode != http.StatusOK || r.Node.Phase != PhaseSucceeded || paramMap(t, r)["channel_id"] != "pc_channel_1" {
			t.Fatalf("create_payment_channel without network selector failed: %d %+v", resp.StatusCode, r)
		}

		for _, depOnly := range []string{"NEAR", "SUI"} {
			resp, _ = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
				"action":      "create_payment_channel",
				"project_id":  "prj_store_1",
				"external_id": "customer-42",
				"network":     depOnly,
			}))
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("create_payment_channel must reject %s with 400, got %d", depOnly, resp.StatusCode)
			}
		}

		// Removed invented fields currency/label rejected with 400
		for _, badField := range []string{"currency", "label"} {
			resp, _ = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
				"action":      "create_payment_channel",
				"project_id":  "prj_store_1",
				"external_id": "customer-42",
				badField:      "USDT",
			}))
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("create_payment_channel must reject removed field %q with 400, got %d", badField, resp.StatusCode)
			}
		}
	}

	// 7. verify_webhook (uses server wall clock via ServerConfig.Now; rejects now_unix in RPC schema)
	{
		now := int64(1700000000)
		payload := `{"event_id":"evt_argo_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_paid_1","status":"paid"}}`
		sigPrimary, _ := paymos.BuildWebhookSignatureHeader(testWebhookPrimary, now, []byte(payload), "")
		sigSecondary, _ := paymos.BuildWebhookSignatureHeader(testWebhookSecondary, now, []byte(payload), "")

		for _, tc := range []struct {
			sig           string
			matchedSecret string
		}{
			{sigPrimary, "primary"},
			{sigSecondary, "secondary"},
		} {
			resp, raw := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
				"action":           "verify_webhook",
				"signature_header": tc.sig,
				"payload":          payload,
			}))
			var r ExecuteTemplateReply
			_ = json.Unmarshal(raw, &r)
			wpm := paramMap(t, r)
			if resp.StatusCode != http.StatusOK || r.Node.Phase != PhaseSucceeded || wpm["verified"] != "true" || wpm["event_type"] != "invoice.paid" || wpm["invoice_id"] != "inv_paid_1" || wpm["status"] != "paid" || wpm["matched_secret"] != tc.matchedSecret {
				t.Fatalf("verify_webhook (%s) failed: status=%d reply=%+v params=%v", tc.matchedSecret, resp.StatusCode, r, wpm)
			}
		}

		// MEDIUM-1: client-supplied now_unix MUST be rejected with 400
		resp, _ := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":           "verify_webhook",
			"signature_header": sigPrimary,
			"payload":          payload,
			"now_unix":         now,
		}))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("verify_webhook with client-supplied now_unix must return 400, got %d", resp.StatusCode)
		}

		// Bad signature fails closed with verified=false and ZERO secret echo
		resp, raw := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":           "verify_webhook",
			"signature_header": "t=1700000000,v1=" + strings.Repeat("0", 64),
			"payload":          payload,
		}))
		var badR ExecuteTemplateReply
		_ = json.Unmarshal(raw, &badR)
		if resp.StatusCode != http.StatusOK || badR.Node.Phase != PhaseFailed || paramMap(t, badR)["verified"] != "false" {
			t.Fatalf("bad webhook signature must return Failed+verified=false, got %+v", badR)
		}
		if strings.Contains(string(raw), testWebhookPrimary) || strings.Contains(string(raw), testWebhookSecondary) {
			t.Fatal("webhook secret leaked in response")
		}

		// invoice.paid_late with status="paid" MUST fail closed
		badLatePayload := `{"event_id":"evt_late_bad","event_type":"invoice.paid_late","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_expired_1","status":"paid","paid_late_at":1700000050}}`
		badLateSig, _ := paymos.BuildWebhookSignatureHeader(testWebhookPrimary, now, []byte(badLatePayload), "")
		resp, raw = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
			"action":           "verify_webhook",
			"signature_header": badLateSig,
			"payload":          badLatePayload,
		}))
		badR = ExecuteTemplateReply{}
		_ = json.Unmarshal(raw, &badR)
		if resp.StatusCode != http.StatusOK || badR.Node.Phase != PhaseFailed || paramMap(t, badR)["verified"] != "false" {
			t.Fatalf("invoice.paid_late with status=paid must fail closed, got %+v", badR)
		}
	}

	// 8. Multi-plugin passthrough ({} when template.plugin is absent, null, or omits "paymos"; 400 when non-object)
	{
		for _, tc := range []struct {
			name string
			tpl  map[string]any
		}{
			{"other_plugin", map[string]any{"name": "other-step", "plugin": map[string]any{"otherPlugin": map[string]any{"foo": "bar"}}}},
			{"absent_plugin", map[string]any{"name": "container-step"}},
			{"null_plugin", map[string]any{"name": "script-step", "plugin": nil}},
		} {
			resp, raw := postPlugin(t, argoTS.URL, testArgoToken, map[string]any{
				"workflow": map[string]any{"metadata": map[string]any{"name": "other-wf"}},
				"template": tc.tpl,
			})
			if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(raw)) != "{}" {
				t.Fatalf("multi-plugin passthrough %q expected 200 {}, got %d %q", tc.name, resp.StatusCode, string(raw))
			}
		}

		resp, _ := postPlugin(t, argoTS.URL, testArgoToken, map[string]any{
			"workflow": map[string]any{"metadata": map[string]any{"name": "bad-wf"}},
			"template": map[string]any{"name": "bad-step", "plugin": "not-an-object"},
		})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("non-object template.plugin expected 400, got %d", resp.StatusCode)
		}
	}
}

func TestArgoPluginAuthFramingAndStrictJSON(t *testing.T) {
	argoTS, mock := newTestArgoEnv(t)

	// 401 on missing / wrong Argo Bearer token
	for _, tok := range []string{"", "wrong-token"} {
		resp, raw := postPlugin(t, argoTS.URL, tok, wrapPaymosAction(map[string]any{"action": "get_invoice", "invoice_id": "inv_paid_1"}))
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token=%q expected 401, got %d", tok, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != paymos.ProblemMediaType {
			t.Fatalf("401 Content-Type = %q, want %q", ct, paymos.ProblemMediaType)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("missing security headers on 401")
		}
		if strings.Contains(string(raw), testArgoToken) {
			t.Fatal("Argo token leaked in 401 body")
		}
	}

	// 405 + Allow: POST on GET and method overrides
	req, _ := http.NewRequest(http.MethodGet, argoTS.URL+ExecuteTemplatePath, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("GET expected 405 Allow: POST, got %d Allow=%q", resp.StatusCode, resp.Header.Get("Allow"))
	}

	// Method override header -> 405
	req, _ = http.NewRequest(http.MethodPost, argoTS.URL+ExecuteTemplatePath, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(argoAuthHeader, argoAuthPrefix+testArgoToken)
	req.Header.Set("X-HTTP-Method-Override", "DELETE")
	resp, _ = http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("method override header expected 405, got %d", resp.StatusCode)
	}

	// Method override & fail-closed >6-pass/malformed query params -> 405 Allow: POST (HIGH-3 & MEDIUM-3)
	for _, q := range []string{
		"?_method=PUT",
		"?%5fmethod=DELETE",
		"?%5fmethod%3dDELETE",
		"?%255fmethod=DELETE",
		"?a=1;_method=PUT",
		"?%20_method%20=DELETE",
		"?a=1%2525252525252526_method=DELETE",
		"?a=1%ZZ",
	} {
		req, _ = http.NewRequest(http.MethodPost, argoTS.URL+ExecuteTemplatePath+q, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(argoAuthHeader, argoAuthPrefix+testArgoToken)
		resp, _ = http.DefaultClient.Do(req)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
			t.Fatalf("query override %q expected 405 Allow: POST, got %d Allow=%q", q, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}

	// Benign percent-encoded query strings are NOT falsely rejected as invalid path (HIGH-3)
	for _, benignQ := range []string{"?trace=a%20b"} {
		body, _ := json.Marshal(map[string]any{
			"workflow": map[string]any{"metadata": map[string]any{"name": "ok-wf"}},
			"template": map[string]any{"name": "ok-step"},
		})
		req, _ = http.NewRequest(http.MethodPost, argoTS.URL+ExecuteTemplatePath+benignQ, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(argoAuthHeader, argoAuthPrefix+testArgoToken)
		resp, _ = http.DefaultClient.Do(req)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("benign percent-encoded query %q expected 200, got %d", benignQ, resp.StatusCode)
		}
	}

	// Exact HTTP framing order BEFORE auth / body buffering (HIGH-4)
	srv, err := NewServer(ServerConfig{ArgoToken: testArgoToken})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// 413 declared Content-Length > 1 MiB happens BEFORE 415/400/401 and without reading body
	{
		bigReq := httptest.NewRequest(http.MethodPost, ExecuteTemplatePath, strings.NewReader(`{}`))
		bigReq.ContentLength = paymos.MaxWebhookPayloadBytes + 1
		bigReq.Header.Set("Content-Length", "1048577")
		bigReq.Header.Set("Content-Type", "text/plain") // intentionally wrong to prove 413 precedes 415 & 401
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, bigReq)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("declared CL > 1 MiB without auth expected 413, got %d", rec.Code)
		}
	}

	// 415 Content-Encoding happens BEFORE 400 CL+TE & 401
	{
		ceReq := httptest.NewRequest(http.MethodPost, ExecuteTemplatePath, strings.NewReader(`{}`))
		ceReq.Header.Set("Content-Encoding", "gzip")
		ceReq.Header.Set("Content-Length", "2")
		ceReq.Header.Set("Transfer-Encoding", "chunked")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, ceReq)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("Content-Encoding: gzip before CL+TE/auth expected 415, got %d", rec.Code)
		}
	}

	// 400 CL+TE happens BEFORE 415 Content-Type & 401
	{
		conflictReq := httptest.NewRequest(http.MethodPost, ExecuteTemplatePath, strings.NewReader(`{}`))
		conflictReq.Header.Set("Content-Length", "2")
		conflictReq.Header.Set("Transfer-Encoding", "chunked")
		conflictReq.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, conflictReq)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("CL+TE conflict before Content-Type/auth expected 400, got %d", rec.Code)
		}
	}

	// 415 Content-Type happens BEFORE 401
	{
		ctReq := httptest.NewRequest(http.MethodPost, ExecuteTemplatePath, strings.NewReader(`{}`))
		ctReq.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, ctReq)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("wrong Content-Type without auth expected 415, got %d", rec.Code)
		}
	}

	// 413 on > 1 MiB body (live HTTP roundtrip)
	oversized := `{"workflow":{},"template":{"plugin":{"paymos":{"action":"get_invoice","invoice_id":"` + strings.Repeat("a", int(paymos.MaxWebhookPayloadBytes)+10) + `"}}}}`
	resp, _ = postPlugin(t, argoTS.URL, testArgoToken, oversized)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >1 MiB body, got %d", resp.StatusCode)
	}

	// 415 on non-JSON Content-Type
	req, _ = http.NewRequest(http.MethodPost, argoTS.URL+ExecuteTemplatePath, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set(argoAuthHeader, argoAuthPrefix+testArgoToken)
	resp, _ = http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain, got %d", resp.StatusCode)
	}

	// 415 on disallowed Content-Encoding
	req, _ = http.NewRequest(http.MethodPost, argoTS.URL+ExecuteTemplatePath, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set(argoAuthHeader, argoAuthPrefix+testArgoToken)
	resp, _ = http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for Content-Encoding: gzip, got %d", resp.StatusCode)
	}

	// Strict RFC 8259 JSON rejections -> 400
	badJSONs := []struct {
		name string
		body string
	}{
		{"trailing_tokens", `{"workflow":{},"template":{"plugin":{"other":{}}}} {"extra":1}`},
		{"unknown_top_level", `{"workflow":{},"template":{"plugin":{"other":{}}},"evil":1}`},
		{"unknown_plugin_field", `{"workflow":{},"template":{"plugin":{"paymos":{"action":"get_invoice","invoice_id":"inv_paid_1","extra":true}}}}`},
		{"duplicate_key", `{"workflow":{},"template":{"plugin":{"paymos":{"action":"get_invoice","action":"cancel_invoice","invoice_id":"inv_paid_1"}}}}`},
		{"duplicate_key_unicode_alias", `{"workflow":{},"template":{"plugin":{"paymos":{"action":"get_invoice","\u0061ction":"cancel_invoice","invoice_id":"inv_paid_1"}}}}`},
		{"lone_surrogate", `{"workflow":{},"template":{"plugin":{"paymos":{"action":"get_invoice","invoice_id":"inv_\uD800"}}}}`},
		{"excessive_nesting_depth", strings.Repeat(`{"a":`, 35) + `1` + strings.Repeat(`}`, 35)},
	}
	for _, tc := range badJSONs {
		resp, _ = postPlugin(t, argoTS.URL, testArgoToken, tc.body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("strict JSON case %q expected 400, got %d", tc.name, resp.StatusCode)
		}
	}

	// Upstream security failures (3xx redirect, >1 MiB response, is_test mismatch, bad hosted_checkout_url) -> fail-closed Failed node
	mock.mu.Lock()
	mock.forceRedirect = true
	mock.mu.Unlock()
	resp, raw := postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{"action": "get_invoice", "invoice_id": "inv_paid_1"}))
	var r ExecuteTemplateReply
	_ = json.Unmarshal(raw, &r)
	if resp.StatusCode != http.StatusOK || r.Node == nil || r.Node.Phase != PhaseFailed {
		t.Fatalf("upstream 3xx redirect must fail closed, got %d %+v", resp.StatusCode, r)
	}

	mock.mu.Lock()
	mock.forceRedirect = false
	mock.forceOversizedBody = true
	mock.mu.Unlock()
	resp, raw = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{"action": "get_invoice", "invoice_id": "inv_paid_1"}))
	r = ExecuteTemplateReply{}
	_ = json.Unmarshal(raw, &r)
	if resp.StatusCode != http.StatusOK || r.Node == nil || r.Node.Phase != PhaseFailed {
		t.Fatalf("upstream >1 MiB response must fail closed, got %d %+v", resp.StatusCode, r)
	}

	f := false
	mock.mu.Lock()
	mock.forceOversizedBody = false
	mock.overrideIsTest = &f
	mock.mu.Unlock()
	resp, raw = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
		"action": "create_invoice", "project_id": "prj_store_1", "amount": "10.00", "currency": "USD", "external_order_id": "ord-istest",
	}))
	r = ExecuteTemplateReply{}
	_ = json.Unmarshal(raw, &r)
	if resp.StatusCode != http.StatusOK || r.Node == nil || r.Node.Phase != PhaseFailed {
		t.Fatalf("upstream is_test mismatch must fail closed, got %d %+v", resp.StatusCode, r)
	}

	mock.mu.Lock()
	mock.overrideIsTest = nil
	mock.overrideCheckout = "https://checkout.paymos.io/invoice/inv_wrong_binding"
	mock.mu.Unlock()
	resp, raw = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{
		"action": "create_invoice", "project_id": "prj_store_1", "amount": "10.00", "currency": "USD", "external_order_id": "ord-urlbind",
	}))
	r = ExecuteTemplateReply{}
	_ = json.Unmarshal(raw, &r)
	if resp.StatusCode != http.StatusOK || r.Node == nil || r.Node.Phase != PhaseFailed {
		t.Fatalf("upstream checkout URL binding mismatch must fail closed, got %d %+v", resp.StatusCode, r)
	}

	// LOW-5: Upstream error echoing client credentials MUST be redacted from Argo ExecuteTemplateReply
	mock.mu.Lock()
	mock.overrideCheckout = ""
	mock.forceLeakyError = true
	mock.mu.Unlock()
	resp, raw = postPlugin(t, argoTS.URL, testArgoToken, wrapPaymosAction(map[string]any{"action": "get_invoice", "invoice_id": "inv_paid_1"}))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "sk_test_secret") || strings.Contains(string(raw), "pk_test_key") {
		t.Fatalf("client credentials leaked in Argo reply: %s", string(raw))
	}
	mock.mu.Lock()
	mock.forceLeakyError = false
	mock.mu.Unlock()

	// LOW-2: LoadArgoToken bounds file size and rejects directories/non-regular files
	tmpDir := t.TempDir()
	if _, err := LoadArgoToken("", tmpDir); err == nil {
		t.Fatal("LoadArgoToken must reject directory path")
	}
	bigTokPath := filepath.Join(tmpDir, "big-token")
	if err := os.WriteFile(bigTokPath, bytes.Repeat([]byte("a"), MaxArgoTokenBytes+128), 0o600); err != nil {
		t.Fatalf("write oversized token: %v", err)
	}
	if _, err := LoadArgoToken("", bigTokPath); err == nil {
		t.Fatal("LoadArgoToken must reject oversized token file")
	}

	// Healthz check
	hResp, err := http.Get(argoTS.URL + HealthzPath)
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status = %d", hResp.StatusCode)
	}
}

func TestKubernetesManifestsHardening(t *testing.T) {
	cmRaw, err := os.ReadFile(filepath.Join("..", "..", "manifests", "paymos-executor-plugin-configmap.yaml"))
	if err != nil {
		t.Fatalf("read ConfigMap manifest: %v", err)
	}
	cm := string(cmRaw)
	for _, req := range []string{
		"apiVersion: v1",
		"kind: ConfigMap",
		"workflows.argoproj.io/configmap-type: ExecutorPlugin",
		"runAsNonRoot: true",
		"readOnlyRootFilesystem: true",
		"allowPrivilegeEscalation: false",
		"type: RuntimeDefault",
		"secretKeyRef:",
		"PAYMOS_API_KEY",
		"PAYMOS_API_SECRET",
		"exec:",
		"/paymos-executor-plugin",
		"-healthcheck",
	} {
		if !strings.Contains(cm, req) {
			t.Fatalf("ConfigMap manifest missing required security/Argo clause %q", req)
		}
	}
	if strings.Contains(cm, "httpGet:") {
		t.Fatal("ConfigMap manifest must use exec -healthcheck probes, not httpGet, on loopback sidecar")
	}

	wfRaw, err := os.ReadFile(filepath.Join("..", "..", "manifests", "example-workflow.yaml"))
	if err != nil {
		t.Fatalf("read example workflow manifest: %v", err)
	}
	wf := string(wfRaw)
	for _, req := range []string{
		"kind: Workflow",
		"action: create_invoice",
		"action: wait_invoice",
		"requeue_seconds:",
	} {
		if !strings.Contains(wf, req) {
			t.Fatalf("example workflow manifest missing %q", req)
		}
	}
	if strings.Contains(wf, "expires_in_minutes:") || strings.Contains(wf, "description:") {
		t.Fatal("example workflow manifest must not use invented create_invoice fields")
	}
}
