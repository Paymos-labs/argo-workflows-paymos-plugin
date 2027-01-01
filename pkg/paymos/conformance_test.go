package paymos

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const expectedContractSHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"

type contractDoc struct {
	BaseURL string `json:"base_url"`
	Vectors struct {
		PostSigning struct {
			APIKey        string `json:"api_key"`
			APISecret     string `json:"api_secret"`
			Timestamp     string `json:"timestamp"`
			Method        string `json:"method"`
			Path          string `json:"path"`
			Query         string `json:"query"`
			Body          string `json:"body"`
			BodySHA256    string `json:"body_sha256"`
			Signature     string `json:"signature"`
			Authorization string `json:"authorization"`
		} `json:"post_signing"`
		PostEmptyBodySigning struct {
			APIKey        string `json:"api_key"`
			APISecret     string `json:"api_secret"`
			Timestamp     string `json:"timestamp"`
			Method        string `json:"method"`
			Path          string `json:"path"`
			Query         string `json:"query"`
			Body          string `json:"body"`
			BodySHA256    string `json:"body_sha256"`
			Signature     string `json:"signature"`
			Authorization string `json:"authorization"`
		} `json:"post_empty_body_signing"`
		GetQuerySigning struct {
			APIKey    string `json:"api_key"`
			APISecret string `json:"api_secret"`
			Timestamp string `json:"timestamp"`
			Method    string `json:"method"`
			Path      string `json:"path"`
			Query     string `json:"query"`
			Body      string `json:"body"`
			Signature string `json:"signature"`
		} `json:"get_query_signing"`
		Webhook struct {
			Secret           string `json:"secret"`
			Timestamp        int64  `json:"timestamp"`
			Now              int64  `json:"now"`
			ToleranceSeconds int64  `json:"tolerance_seconds"`
			RawBody          string `json:"raw_body"`
			Signature        string `json:"signature"`
			Header           string `json:"header"`
		} `json:"webhook"`
		TONWebhooks struct {
			Secret  string `json:"secret"`
			Now     int64  `json:"now"`
			Vectors []struct {
				Name      string `json:"name"`
				EventID   string `json:"event_id"`
				EventType string `json:"event_type"`
				Version   int    `json:"version"`
				Header    string `json:"header"`
				RawBody   string `json:"raw_body"`
				Expect    []struct {
					Path  []string `json:"path"`
					Value any      `json:"value"`
				} `json:"expect"`
			} `json:"vectors"`
		} `json:"ton_webhooks"`
	} `json:"vectors"`
}

func loadContract(t *testing.T) ([]byte, contractDoc) {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "contract.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read contract.json: %v", err)
	}
	normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(normalized)
	gotHash := hex.EncodeToString(sum[:])
	if gotHash != expectedContractSHA256 {
		t.Fatalf("contract.json SHA-256 mismatch: got %s want %s", gotHash, expectedContractSHA256)
	}
	var doc contractDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal contract.json: %v", err)
	}
	return raw, doc
}

func TestContractAll20ConformanceVectors(t *testing.T) {
	_, doc := loadContract(t)
	if doc.BaseURL != CanonicalAPIBaseURL {
		t.Fatalf("unexpected base_url: %q", doc.BaseURL)
	}

	verifiedCount := 0

	// 1. post_signing
	{
		v := doc.Vectors.PostSigning
		signed, err := SignRequest(v.APIKey, v.APISecret, 1700000000, v.Method, v.Path, v.Query, []byte(v.Body))
		if err != nil {
			t.Fatalf("post_signing failed: %v", err)
		}
		if signed.BodySHA256 != v.BodySHA256 {
			t.Fatalf("post_signing body_sha256 = %q, want %q", signed.BodySHA256, v.BodySHA256)
		}
		if signed.Signature != v.Signature {
			t.Fatalf("post_signing signature = %q, want %q", signed.Signature, v.Signature)
		}
		if signed.Authorization != v.Authorization {
			t.Fatalf("post_signing authorization = %q, want %q", signed.Authorization, v.Authorization)
		}
		if signed.Signature != "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=" {
			t.Fatalf("post_signing pinned signature mismatch: %q", signed.Signature)
		}
		verifiedCount++
	}

	// 2. post_empty_body_signing
	{
		v := doc.Vectors.PostEmptyBodySigning
		signed, err := SignRequest(v.APIKey, v.APISecret, 1700000000, v.Method, v.Path, v.Query, []byte(v.Body))
		if err != nil {
			t.Fatalf("post_empty_body_signing failed: %v", err)
		}
		if signed.BodySHA256 != "" {
			t.Fatalf("post_empty_body_signing body_sha256 = %q, want empty string", signed.BodySHA256)
		}
		if signed.Signature != v.Signature || signed.Signature != "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=" {
			t.Fatalf("post_empty_body_signing signature = %q, want %q", signed.Signature, v.Signature)
		}
		if signed.Authorization != v.Authorization {
			t.Fatalf("post_empty_body_signing authorization = %q, want %q", signed.Authorization, v.Authorization)
		}
		verifiedCount++
	}

	// 3. get_query_signing (also test unsorted query canonicalization produces identical signature)
	{
		v := doc.Vectors.GetQuerySigning
		signed, err := SignRequest(v.APIKey, v.APISecret, 1700000000, v.Method, v.Path, "?status=paid_over&project_id=prj%2Fa&limit=50&status=paid", nil)
		if err != nil {
			t.Fatalf("get_query_signing failed: %v", err)
		}
		if signed.Signature != v.Signature || signed.Signature != "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=" {
			t.Fatalf("get_query_signing signature = %q, want %q", signed.Signature, v.Signature)
		}
		verifiedCount++
	}

	// 4. webhook (dual v1= rotation header)
	{
		v := doc.Vectors.Webhook
		sigHex, err := SignWebhookPayload(v.Secret, v.Timestamp, []byte(v.RawBody))
		if err != nil {
			t.Fatalf("SignWebhookPayload failed: %v", err)
		}
		if sigHex != v.Signature || sigHex != "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b" {
			t.Fatalf("webhook signature = %q, want %q", sigHex, v.Signature)
		}
		ev, err := ConstructWebhookEvent([]byte(v.RawBody), v.Header, v.Secret, VerifyOptions{
			NowUnix:              Int64Ptr(v.Now),
			MaxAgeSeconds:        Int64Ptr(v.ToleranceSeconds),
			MaxFutureSkewSeconds: Int64Ptr(v.ToleranceSeconds),
		})
		if err != nil {
			t.Fatalf("ConstructWebhookEvent failed: %v", err)
		}
		if ev.EventID != "evt_123" || ev.EventType != "invoice.paid" {
			t.Fatalf("unexpected webhook event: %+v", ev)
		}
		verifiedCount++
	}

	// 5..20. All 16 TON webhook vectors
	if len(doc.Vectors.TONWebhooks.Vectors) != 16 {
		t.Fatalf("expected 16 TON webhook vectors, got %d", len(doc.Vectors.TONWebhooks.Vectors))
	}
	for _, tv := range doc.Vectors.TONWebhooks.Vectors {
		ev, err := ConstructWebhookEvent([]byte(tv.RawBody), tv.Header, doc.Vectors.TONWebhooks.Secret, VerifyOptions{
			NowUnix: Int64Ptr(doc.Vectors.TONWebhooks.Now),
		})
		if err != nil {
			t.Fatalf("TON webhook vector %q failed: %v", tv.Name, err)
		}
		if ev.EventID != tv.EventID || ev.EventType != tv.EventType || ev.Version != tv.Version {
			t.Fatalf("TON vector %q header mismatch: got (%q,%q,%d)", tv.Name, ev.EventID, ev.EventType, ev.Version)
		}
		for _, exp := range tv.Expect {
			got := lookupNested(ev.Data, exp.Path)
			if !valuesMatchJSON(got, exp.Value) {
				t.Fatalf("TON vector %q path %v = %#v (%T), want %#v (%T)", tv.Name, exp.Path, got, got, exp.Value, exp.Value)
			}
		}
		verifiedCount++
	}

	if verifiedCount != 20 {
		t.Fatalf("expected 20 verified contract vectors, got %d", verifiedCount)
	}
}

func lookupNested(m map[string]any, path []string) any {
	var cur any = m
	for _, key := range path {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[key]
	}
	return cur
}

func valuesMatchJSON(got, want any) bool {
	if num, ok := got.(json.Number); ok {
		if wf, okF := want.(float64); okF {
			gf, err := num.Float64()
			return err == nil && gf == wf
		}
	}
	return got == want
}

func TestCatalogInvariants(t *testing.T) {
	if len(Stablecoins()) != 4 {
		t.Fatalf("expected 4 stablecoins, got %d", len(Stablecoins()))
	}
	if len(GoldBackedAssets()) != 1 || GoldBackedAssets()[0] != "XAUT" {
		t.Fatalf("expected single gold-backed asset XAUT, got %v", GoldBackedAssets())
	}
	goldAsset := GoldBackedAssets()[0]
	if IsStablecoin(goldAsset) || !IsGoldBackedAsset(goldAsset) {
		t.Fatal("gold-backed asset must never be classified as a stablecoin")
	}
	if dec, ok := CryptoInvoiceDecimals("XAUT"); !ok || dec != 6 {
		t.Fatalf("XAUT decimals = (%d,%v), want (6,true)", dec, ok)
	}
	for _, sc := range Stablecoins() {
		if dec, ok := CryptoInvoiceDecimals(sc); !ok || dec != 2 {
			t.Fatalf("%s decimals = (%d,%v), want (2,true)", sc, dec, ok)
		}
	}
	if len(FiatCurrencies()) != 45 {
		t.Fatalf("expected 45 ISO 4217 fiats, got %d", len(FiatCurrencies()))
	}
	for _, zero := range []string{"JPY", "KRW", "VND", "CLP"} {
		if d, ok := FiatMinorUnits(zero); !ok || d != 0 {
			t.Fatalf("fiat %s decimals = (%d,%v), want (0,true)", zero, d, ok)
		}
	}
	for _, three := range []string{"BHD", "KWD"} {
		if d, ok := FiatMinorUnits(three); !ok || d != 3 {
			t.Fatalf("fiat %s decimals = (%d,%v), want (3,true)", three, d, ok)
		}
	}
	if len(DepositNetworks()) != 13 {
		t.Fatalf("expected 13 deposit networks, got %d", len(DepositNetworks()))
	}
	if len(WithdrawalNetworks()) != 11 || len(PaymentChannelNetworks()) != 11 {
		t.Fatalf("expected 11 withdrawal & payment channel networks")
	}
	for _, depOnly := range []string{"NEAR", "SUI"} {
		if !IsDepositNetwork(depOnly) || !IsDepositOnlyNetwork(depOnly) {
			t.Fatalf("%s must be deposit-only", depOnly)
		}
		if IsWithdrawalNetwork(depOnly) || IsPaymentChannelNetwork(depOnly) {
			t.Fatalf("%s must be rejected for withdrawals and Payment Channels", depOnly)
		}
		if _, err := ValidatePaymentChannelNetwork(depOnly); err == nil {
			t.Fatalf("ValidatePaymentChannelNetwork(%q) must fail", depOnly)
		}
	}
	if len(InvoiceStatuses()) != 9 {
		t.Fatalf("expected 9 wire invoice statuses, got %d", len(InvoiceStatuses()))
	}
	if len(WebhookEventTypes()) != 18 {
		t.Fatalf("expected 18 webhook events, got %d", len(WebhookEventTypes()))
	}
	if !CanTransitionInvoiceStatus(InvoiceAwaitingClient, InvoiceAwaitingPayment) ||
		!CanTransitionInvoiceStatus(InvoiceConfirming, InvoicePaid) ||
		CanTransitionInvoiceStatus(InvoicePaid, InvoiceExpired) ||
		CanTransitionInvoiceStatus(InvoiceConfirming, InvoiceAwaitingClient) {
		t.Fatal("monotonic invoice status transitions failed")
	}
}

func TestCredentialAndBaseURLCanon(t *testing.T) {
	// Secrets MUST be sk_live_* / sk_test_* for both pk_* and rk_*; NEVER rs_* or wgt_*.
	if _, err := ValidateCredentialPair("pk_test_abc", "sk_test_xyz"); err != nil {
		t.Fatalf("pk_test + sk_test failed: %v", err)
	}
	if _, err := ValidateCredentialPair("rk_test_abc", "sk_test_xyz"); err != nil {
		t.Fatalf("rk_test + sk_test failed: %v", err)
	}
	if _, err := ValidateCredentialPair("rk_live_abc", "sk_live_xyz"); err != nil {
		t.Fatalf("rk_live + sk_live failed: %v", err)
	}
	badPairs := [][2]string{
		{"rk_test_abc", "rs_test_xyz"},
		{"rk_live_abc", "rs_live_xyz"},
		{"pk_test_abc", "rs_test_xyz"},
		{"wgt_test_abc", "sk_test_xyz"},
		{"pk_live_abc", "sk_test_xyz"},
		{"pk_test_abc", "sk_live_xyz"},
		{"pk_test_abc", "whsec_xyz"},
	}
	for _, pair := range badPairs {
		if _, err := ValidateCredentialPair(pair[0], pair[1]); err == nil {
			t.Fatalf("expected error for disallowed pair (%q, %q)", pair[0], pair[1])
		}
	}

	// Sandbox routes strictly require pk_test_* / rk_test_*.
	liveMeta, _ := ClassifyAPIKey("pk_live_abc")
	if err := ValidateKeyForRoute(liveMeta, "/v1/sandbox/invoices/inv_1/simulate-payment"); err == nil {
		t.Fatal("live key must be rejected on /v1/sandbox/*")
	}
	testMeta, _ := ClassifyAPIKey("pk_test_abc")
	if err := ValidateKeyForRoute(testMeta, "/v1/sandbox/invoices/inv_1/simulate-payment"); err != nil {
		t.Fatalf("test key must be accepted on /v1/sandbox/invoices/*: %v", err)
	}
	if err := ValidateKeyForRoute(testMeta, "/v1/balances"); err == nil {
		t.Fatal("payment key must be rejected on /v1/balances")
	}
	payoutMeta, _ := ClassifyAPIKey("rk_test_abc")
	if err := ValidateKeyForRoute(payoutMeta, "/v1/balances"); err != nil {
		t.Fatalf("payout key must be accepted on /v1/balances: %v", err)
	}
	if err := ValidateKeyForRoute(payoutMeta, "/v1/invoices"); err == nil {
		t.Fatal("payout key must be rejected on /v1/invoices")
	}

	// BaseURL validation and AllowLoopbackHTTP opt-in
	if got, err := ValidateAPIBaseURL("https://api.paymos.io/", false); err != nil || got != CanonicalAPIBaseURL {
		t.Fatalf("canonical URL failed: (%q, %v)", got, err)
	}
	if _, err := ValidateAPIBaseURL("http://127.0.0.1:8080", false); err == nil {
		t.Fatal("loopback HTTP must fail when allowLoopbackHTTP=false")
	}
	for _, okLoopback := range []string{
		"http://127.0.0.1",
		"http://127.0.0.1:4355",
		"http://localhost:8080",
		"http://[::1]:9000",
	} {
		if _, err := ValidateAPIBaseURL(okLoopback, true); err != nil {
			t.Fatalf("expected canonical loopback %q to succeed: %v", okLoopback, err)
		}
	}
	for _, badLoopback := range []string{
		"http://127.0.0.2:8080",
		"http://127.1:8080",
		"http://0177.0.0.1:8080",
		"http://[::ffff:127.0.0.1]:8080",
		"http://localhost.evil.com",
		"http://127.0.0.1:8080/v1",
		"http://user:pass@127.0.0.1:8080",
		"https://evil.example.com",
	} {
		if _, err := ValidateAPIBaseURL(badLoopback, true); err == nil {
			t.Fatalf("expected invalid/non-canonical URL %q to be rejected", badLoopback)
		}
	}
}

func TestPaidLateWebhookInvariant(t *testing.T) {
	secret := "whsec_paid_late_fixture"
	now := int64(1700000000)

	// Valid: invoice.paid_late with expired + paid_late_at
	validBody := []byte(`{"event_id":"evt_late_1","event_type":"invoice.paid_late","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_late_1","status":"expired","paid_late_at":1700000050}}`)
	hdr, err := BuildWebhookSignatureHeader(secret, now, validBody, "")
	if err != nil {
		t.Fatalf("build sig: %v", err)
	}
	ev, err := ConstructWebhookEvent(validBody, hdr, secret, VerifyOptions{NowUnix: Int64Ptr(now)})
	if err != nil {
		t.Fatalf("valid invoice.paid_late rejected: %v", err)
	}
	if ev.Data["status"] != "expired" {
		t.Fatalf("status must remain expired, got %v", ev.Data["status"])
	}

	// Invalid: invoice.paid_late claiming status="paid" MUST fail closed!
	badPaidBody := []byte(`{"event_id":"evt_late_bad","event_type":"invoice.paid_late","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_late_1","status":"paid","paid_late_at":1700000050}}`)
	badHdr, _ := BuildWebhookSignatureHeader(secret, now, badPaidBody, "")
	if _, err := ConstructWebhookEvent(badPaidBody, badHdr, secret, VerifyOptions{NowUnix: Int64Ptr(now)}); err == nil {
		t.Fatal("invoice.paid_late with status=paid must be rejected")
	}

	// Invalid: invoice.paid_late missing paid_late_at MUST fail closed!
	noTsBody := []byte(`{"event_id":"evt_late_nots","event_type":"invoice.paid_late","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_late_1","status":"underpaid"}}`)
	noTsHdr, _ := BuildWebhookSignatureHeader(secret, now, noTsBody, "")
	if _, err := ConstructWebhookEvent(noTsBody, noTsHdr, secret, VerifyOptions{NowUnix: Int64Ptr(now)}); err == nil {
		t.Fatal("invoice.paid_late without paid_late_at must be rejected")
	}
}
