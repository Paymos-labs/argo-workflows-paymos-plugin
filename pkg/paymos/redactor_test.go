package paymos

import (
	"strings"
	"testing"
	"time"
)

func TestRedactorWave52And53HostileVectors(t *testing.T) {
	cases := []struct {
		name      string
		payload   string
		forbidden string
		extra     []string
	}{
		{"csi_s_k_K_sk_test", "\x1b[s\x1b[k\x1b[K_test_SECRET99", "SECRET99", nil},
		{"csi_S_K_m_sk_test", "\x1b[S\x1b[K\x1b[m_test_SECRET99", "SECRET99", nil},
		{"hmac_csi_A_B_256", "HMAC-SH\x1b[A\x1b[B256 mykey:SIG123456", "SIG123456", nil},
		{"v1_non_sgr_all_hex_csi", "v1=012345678\x1b[0123456789a\x1b[Kbcdef", "bcdef", nil},
		{"csi_0s_sk_test", "\x1b[0sk_test_REAL99", "REAL99", nil},
		{"esc2_s_k_M_sk_test", "\x1bs\x1bk\x1bM_test_SECRET99", "SECRET99", nil},
		{"bearer_sgr_adjacent_bearer", "Be\x1b[31marerBearer REALTOKEN99", "REALTOKEN99", nil},
		{"c1_utf8_csi_optional", "\xc2\x9bs\xc2\x9bk\xc2\x9bK_test_C1UTF8SEC99", "C1UTF8SEC99", nil},
		{"c1_raw_0x9b_csi_optional", "\x9bs\x9bk\x9bK_test_C1RAWSEC99", "C1RAWSEC99", nil},
		{"nf_esc_space_sk", "\x1b sk\x1b[31m_test_NFSEC99", "NFSEC99", nil},
		{"nf_esc_paren_sk", "\x1b(sk\x1b[31m_test_NFPAR99", "NFPAR99", nil},
		{"json_plain_v1", `{"v1":"8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"}`, "8f62822925c2d12a", nil},
		{"v1_quoted_leading_spaces", `v1= "   0123456789abcdef"`, "0123456789abcdef", nil},
		{"v1_csi_inter_quote", "\x1b[\"v1\"\x1b[m:0123456789abcdef", "0123456789abcdef", nil},
		{"bearer_equals", "Bearer=REALTOKEN99", "REALTOKEN99", nil},
		{"bearer_unicode_quote_inside", `Bearer "REAL\u0022TOKEN99"`, "TOKEN99", nil},
		{"bearer_empty_quotes_decoy", `Bearer "" REALTOKEN99`, "REALTOKEN99", nil},
		{"json_escaped_bearer", `{"h":"Bearer \"REALTOKEN99\""}`, "REALTOKEN99", nil},
		{"percent_sk_test", "%73k_test_PCTSEC99", "PCTSEC99", nil},
		{"double_percent_sk_test", "%2573k_test_DPCTSEC99", "DPCTSEC99", nil},
		{"hex_escape_sk_test", `\x73k_test_HEXSEC99`, "HEXSEC99", nil},
		{"unicode_escape_sk_test", `\u0073k_test_UNISEC99`, "UNISEC99", nil},
		{"unicode_braced_sk_test", `\u{73}k_test_BRACESEC99`, "BRACESEC99", nil},
		{"unicode_8hex_sk_test", `\U00000073k_test_U8SEC99`, "U8SEC99", nil},
		{"osc_split_sk_test", "s\x1bk\x1b]0;title\x07_test_OSCSEC99", "OSCSEC99", nil},
		{"dcs_escM_sk_test", "\x1bPsk\x1bM_test_DCSSEC99\x1b\\", "DCSSEC99", nil},
		{"selective_osc_apc_keep_us", "pk\x1b]0;hi\x07\x1b_test_APCUS99\x1b\\", "APCUS99", nil},
		{"basic_trailing_at", "Basic dXNlcjpwYXNz@example.com", "dXNlcjpwYXNz", nil},
		{"basic_head_splice", "Basic mode\x1b[31mSECRET99", "SECRET99", nil},
		{"explicit_secret", "leaked=my_custom_argo_secret_999 ok", "my_custom_argo_secret_999", []string{"my_custom_argo_secret_999"}},
		// Round-1 CRITICAL-1: Authorization challenge-param spoofing & unquoted WWW-Authenticate realm
		{"crit1_auth_basic_realm_unquoted", "Authorization: Basic realm=SECRETTOKEN99", "SECRETTOKEN99", nil},
		{"crit1_auth_bearer_scope_unquoted", "Authorization" + ": Bearer scope=SECRETTOKEN99", "SECRETTOKEN99", nil},
		{"crit1_auth_basic_realm_quoted", `Authorization: Basic realm="SECRETTOKEN99"`, "SECRETTOKEN99", nil},
		{"crit1_proxy_auth_basic_realm_quoted", `Proxy-Authorization: Basic realm="SECRETTOKEN99"`, "SECRETTOKEN99", nil},
		{"crit1_www_auth_basic_realm_unquoted", "WWW-Authenticate: Basic realm=SECRETTOKEN99", "SECRETTOKEN99", nil},
		// Round-1 CRITICAL-3: Optional-CSI / 2-byte ESC / nF ESC after auth schemes
		{"crit3_bearer_esc_eq", "Bearer\x1b=REALTOKEN99", "REALTOKEN99", nil},
		{"crit3_bearer_esc_sp_eq", "Bearer\x1b =REALTOKEN99", "REALTOKEN99", nil},
		{"crit3_bearer_csi_sp", "Bearer\x1b[ REALTOKEN99", "REALTOKEN99", nil},
		{"crit3_hmac_esc_colon", "HMAC-SHA256\x1b:mykey:SIG123456", "SIG123456", nil},
		{"crit3_bearer_csi_K_sp", "Bearer\x1b[K REALTOKEN99", "REALTOKEN99", nil},
		{"crit3_bearer_sp_csi_K_sp", "Bearer \x1b[K REALTOKEN99", "REALTOKEN99", nil},
		// Round-1 CRITICAL-4: CSI parameter-byte swallowing on HMAC-SHA256 and v1=
		{"crit4_hmac_csi_256", "HMAC-SHA\x1b[256 mykey:SIG123456", "SIG123456", nil},
		{"crit4_hmac_c1_csi_256", "HMAC-SHA\xc2\x9b256 mykey:SIG123456", "SIG123456", nil},
		{"crit4_v1_csi_1_eq", "v\x1b[1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "0123456789abcdef", nil},
		{"crit4_v1_c1_csi_1_eq", "v\xc2\x9b1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "0123456789abcdef", nil},
		// Round-1 HIGH-5: scanV1Value tokOptional separator/quote check
		{"high5_v1_esc_eq", "v1\x1b=0123456789abcdef0123456789abcdef", "0123456789abcdef", nil},
		{"high5_json_v1_esc_colon", "{\"v1\"\x1b:\"0123456789abcdef0123456789abcdef\"}", "0123456789abcdef", nil},
		{"high5_v1_eq_esc_quote", "v1=\x1b\"0123456789abcdef\"", "0123456789abcdef", nil},
		// Round-1 HIGH-6: Repeated & whitespace-filled decoy quotes
		{"high6_bearer_double_empty_quotes", `Bearer "" "" REALTOKEN99`, "REALTOKEN99", nil},
		{"high6_bearer_space_quote", `Bearer " " REALTOKEN99`, "REALTOKEN99", nil},
		{"high6_bearer_multi_ws_quotes", `Bearer "   " "" "  " REALTOKEN99`, "REALTOKEN99", nil},
		// Round-1 MEDIUM-4: Aho-Corasick explicit secrets across ESC/CSI introducers
		{"med4_explicit_secret_csi_split", "my_cu\x1b[stom_argo_secret_999", "secret_999", []string{"my_custom_argo_secret_999"}},
		{"med4_explicit_secret_c1_csi_split", "my_cu\xc2\x9bstom_argo_secret_999", "secret_999", []string{"my_custom_argo_secret_999"}},
		// Round-2 CRITICAL-2: Multi-CSI + \x1b[K and OSC + CSI bypasses (2A-2F)
		{"r2_crit2a_hmac_csi_K_256", "HMAC-SHA\x1b[K\x1b[256 mykey:SIG123456", "SIG123456", nil},
		{"r2_crit2b_v1_csi_K_1_eq", "v\x1b[K\x1b[1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "0123456789abcdef", nil},
		{"r2_crit2c_hmac_osc_csi_256", "HMAC-SHA\x1b]0;title\x07\x1b[256 mykey:SIG123456", "SIG123456", nil},
		{"r2_crit2d_v1_osc_csi_1_eq", "v\x1b]0;hi\x07\x1b[1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "0123456789abcdef", nil},
		{"r2_crit2e_explicit_osc_csi_s", "my_cu\x1b]0;hi\x07\x1b[stom_argo_secret_999", "secret_999", []string{"my_custom_argo_secret_999"}},
		{"r2_crit2f_explicit_csi_K_csi_s", "my_\x1b[Kcu\x1b[stom_argo_secret_999", "secret_999", []string{"my_custom_argo_secret_999"}},
		// Round-2 HIGH-1: Multi-token lookahead after auth scheme separator
		{"r2_high1_bearer_sp_K_sgr_sp", "Bearer \x1b[K\x1b[31m REALTOKEN99", "REALTOKEN99", nil},
		{"r2_high1_bearer_sp_K_A_sp", "Bearer \x1b[K\x1b[A REALTOKEN99", "REALTOKEN99", nil},
		{"r2_high1_bearer_sp_K_A_sp_quoted", "Bearer \x1b[K\x1b[A \"REALTOKEN99\"", "REALTOKEN99", nil},
		// Round-2 HIGH-2: endsWithEqQuote short-key and dotted-key in Authorization
		{"r2_high2_auth_basic_short_id", `Authorization: Basic id="SECRETTOKEN99"`, "SECRETTOKEN99", nil},
		{"r2_high2_auth_bearer_short_k", "Authorization" + `: Bearer k="SECRETTOKEN99"`, "SECRETTOKEN99", nil},
		{"r2_high2_auth_basic_dotted_key", `Authorization: Basic foo.bar="SECRETTOKEN99"`, "SECRETTOKEN99", nil},
		// Round-2 LOW-1: Cross-JSON-key WWW-Authenticate spoofing
		{"r2_low1_cross_json_key_spoof", `{"notice":"WWW-Authenticate: info","cred":"Basic realm=\"SECRETTOKEN99\""}`, "SECRETTOKEN99", nil},
		// Round-3 CRITICAL-2: Aborted \x1b[ / C1 \xc2\x9b CSI re-fusion bypasses
		{"r3_crit2_aborted_csi_hmac", "HMAC-SHA\x1b[\x1b[256 mykey:SIG123456", "SIG123456", nil},
		{"r3_crit2_aborted_csi_v1", "v\x1b[\x1b[1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "0123456789abcdef", nil},
		{"r3_crit2_aborted_c1_hmac", "HMAC-SHA\xc2\x9b\xc2\x9b256 mykey:SIG123456", "SIG123456", nil},
		{"r3_crit2_aborted_c1_v1", "v\xc2\x9b\xc2\x9b1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "0123456789abcdef", nil},
		{"r3_crit2_triple_aborted_csi_hmac", "HMAC-SHA\x1b[\x1b[\x1b[256 mykey:SIG123456", "SIG123456", nil},
		// Round-3 LOW-1: Basic fast-path nextNonBasic cursor across \x1b[K before @host
		{"r3_low1_basic_fastpath_csi_K_before_at", "Basic:a%b:Basic:USER\x1b[K1234@host" + strings.Repeat("a", 70), "USER", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			red := RedactSecrets(tc.payload, tc.extra...)
			if strings.Contains(red, tc.forbidden) || !strings.Contains(red, Redacted) {
				t.Fatalf("RedactSecrets(%q) = %q, must hide %q and contain %q", tc.payload, red, tc.forbidden, Redacted)
			}
			if RedactSecrets(red, tc.extra...) != red {
				t.Fatalf("RedactSecrets not idempotent on %q -> %q", tc.payload, red)
			}

			disp := SanitizeForDisplay(tc.payload, tc.extra...)
			if strings.Contains(disp, tc.forbidden) {
				t.Fatalf("SanitizeForDisplay(%q) = %q, must hide %q", tc.payload, disp, tc.forbidden)
			}
			if SanitizeForDisplay(disp, tc.extra...) != disp {
				t.Fatalf("SanitizeForDisplay not idempotent on %q -> %q", tc.payload, disp)
			}
		})
	}

	// Exact structural checks on JSON and quoted auth formats
	if got := RedactSecrets(`{"v1":"8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"}`); got != `{"v1":"[REDACTED]"}` {
		t.Fatalf("plain JSON v1 redaction = %q", got)
	}
	if got := RedactSecrets(`{"h":"Bearer \"REALTOKEN99\""}`); got != `{"h":"Bearer \"[REDACTED]\""}` {
		t.Fatalf("JSON escaped Bearer redaction = %q", got)
	}
	if got := RedactSecrets(`Bearer "REAL\u0022TOKEN99"`); got != `Bearer "[REDACTED]"` {
		t.Fatalf("Bearer unicode-quote redaction = %q", got)
	}
	if got := RedactSecrets(`Bearer "" REALTOKEN99`); got != `Bearer "" [REDACTED]` {
		t.Fatalf("Bearer empty-quote decoy redaction = %q", got)
	}
	if got := RedactSecrets(`Bearer=REALTOKEN99`); got != `Bearer=[REDACTED]` {
		t.Fatalf("Bearer= redaction = %q", got)
	}
	// Round-1 LOW-1: %XX control boundary stops auth value scan cleanly
	if got := RedactSecrets(`Bearer REALTOKEN99%0anext_line`); got != `Bearer [REDACTED]%0anext_line` {
		t.Fatalf("Bearer %%0a boundary redaction = %q, want %q", got, `Bearer [REDACTED]%0anext_line`)
	}
	// Round-1 HIGH-6 structural checks
	if got := RedactSecrets(`Bearer "" "" REALTOKEN99`); got != `Bearer "" "" [REDACTED]` {
		t.Fatalf("Bearer repeated empty-quote decoy redaction = %q", got)
	}
	if got := RedactSecrets(`Bearer " " REALTOKEN99`); got != `Bearer " " [REDACTED]` {
		t.Fatalf("Bearer whitespace-quote decoy redaction = %q", got)
	}
	// Round-3 LOW-1 structural check: redacts USER\x1b[K1234 while preserving @host...
	if got := RedactSecrets("Basic:a%b:Basic:USER\x1b[K1234@host" + strings.Repeat("a", 70)); got != "Basic:a%b:Basic:[REDACTED]@host"+strings.Repeat("a", 70) {
		t.Fatalf("Basic fast-path \\x1b[K before @host redaction = %q", got)
	}

	// > 6-pass deeply nested escape evasion fails closed to [REDACTED]
	if got := RedactSecrets("%2525252525252561"); got != Redacted {
		t.Fatalf("deeply nested escape must fail closed, got %q", got)
	}
}

func TestRedactorZeroFalsePositivesAndMaskKey(t *testing.T) {
	if got := RedactSecrets("\x1b[31msk_test_SECRET99\x1b[0m done"); got != "\x1b[31m[REDACTED]\x1b[0m done" {
		t.Fatalf("colored secret preservation failed: got %q", got)
	}

	unchanged := []string{
		"\x1b[31mHello World\x1b[0m",
		"v1=0123456789abcde\x1b[0m",
		`WWW-Authenticate: Basic realm="Paymos"`,
		`Proxy-Authenticate: Basic realm="Paymos"`,
		`{"error":"missing Bearer ","code":"ERR_401"}`,
		`{"a":"\"Bearer \"foo12345"}`,
		`Basic 100%valid`,
		`Basic mode`,
		`v1":0123456789abcdef`,
		`pk_test_****`,
		`inv_orders_live_1`,
		// Round-2 MEDIUM-2: watermark zero-FP regressions
		"Basic:a%b:Basic:100%" + strings.Repeat("a", 70),
		"Basic:a%b:Bearer=H\x1b[31mI",
	}
	for _, s := range unchanged {
		if got := RedactSecrets(s); got != s {
			t.Fatalf("false positive on %q: got %q", s, got)
		}
	}

	if got := MaskKey("supersecret1234"); got != "****" {
		t.Fatalf("MaskKey unrecognized secret = %q, want %q", got, "****")
	}
	if got := MaskKey("pk_test_demo123"); got != "pk_test_****" {
		t.Fatalf("MaskKey pk_test = %q, want pk_test_****", got)
	}
	if got := MaskKey(""); got != "(not configured)" {
		t.Fatalf("MaskKey empty = %q", got)
	}
	if got := MaskKey("pk_test_\n"); got != "(invalid)" {
		t.Fatalf("MaskKey control = %q", got)
	}
}

func TestRedactorLinearPerformance64KBBackslashesAnd1MiBCSIFloods(t *testing.T) {
	// 64 KB backslash runs
	bsInputs := []string{
		strings.Repeat(`\`, 65536) + "u0061",
		strings.Repeat(`\`, 65535) + `"`,
		strings.Repeat(`\`, 65536) + `"`,
		strings.Repeat(`\`, 65536),
	}
	for idx, payload := range bsInputs {
		start := time.Now()
		_ = RedactSecrets(payload)
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("64KB backslash run #%d took %v (expected O(N) < 500ms)", idx, elapsed)
		}
	}

	// 1 MiB CSI floods (both SGR and non-SGR optional CSI)
	csiSGR := strings.Repeat("\x1b[31m", 200_000) + "ok"
	start := time.Now()
	if got := RedactSecrets(csiSGR); got != csiSGR {
		t.Fatal("benign 1 MiB SGR CSI flood must remain unchanged")
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("1 MiB SGR CSI flood took %v (expected O(N) < 1s)", elapsed)
	}

	csiOptional := strings.Repeat("\x1b[s", 340_000) + "ok"
	start = time.Now()
	if got := RedactSecrets(csiOptional); got != csiOptional {
		t.Fatal("benign 1 MiB optional CSI flood must remain unchanged")
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("1 MiB optional CSI flood took %v (expected O(N) < 1s)", elapsed)
	}

	// Round-1 CRITICAL-2: Repeated auth-scheme prefix DoS must stay strictly O(N) with bounded memory
	tokenRepeat := strings.Repeat("Token=", 4000)
	start = time.Now()
	redTok := RedactSecrets(tokenRepeat)
	if !strings.Contains(redTok, Redacted) {
		t.Fatal("Token= repeat must redact")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("4000x Token= repeat took %v (expected O(N) < 500ms even under -race)", elapsed)
	}

	bearerRepeat := strings.Repeat("Bearer:", 100_000)
	start = time.Now()
	redBearer := RedactSecrets(bearerRepeat)
	if !strings.Contains(redBearer, Redacted) {
		t.Fatal("Bearer: repeat must redact")
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("100000x Bearer: repeat took %v (expected O(N) < 1s even under -race)", elapsed)
	}

	// Round-2 CRITICAL-1: Repeated tokOptional auth schemes without separator must stay strictly O(N)
	optCases := []struct {
		name      string
		payload   string
		unchanged bool
	}{
		{"esc2_token_100k", strings.Repeat("\x1bT\x1bo\x1bk\x1be\x1bn", 100_000), true},
		{"csi_token_60k", strings.Repeat("\x1b[T\x1b[o\x1b[k\x1b[e\x1b[n", 60_000), true},
		{"csi_bearer_40k", strings.Repeat("\x1b[B\x1b[e\x1b[a\x1b[r\x1b[e\x1b[r", 40_000), true},
		// Round-3 CRITICAL-1: Repeated tokOptional auth schemes fanning into sep run, quoted body, or decoy quotes (1A-1C)
		{"r3_1a_opt_token_50k_spaces_50k", strings.Repeat("\x1bT\x1bo\x1bk\x1be\x1bn", 50_000) + strings.Repeat(" ", 50_000), true},
		{"r3_1b_opt_token_40k_quoted_50k", strings.Repeat("\x1bT\x1bo\x1bk\x1be\x1bn", 40_000) + " \"" + strings.Repeat("a", 50_000) + "\"", false},
		{"r3_1c_opt_token_50k_decoy_16k", strings.Repeat("\x1bT\x1bo\x1bk\x1be\x1bn", 50_000) + " " + strings.Repeat("\"\" ", 16_000), true},
	}
	for _, tc := range optCases {
		start = time.Now()
		got := RedactSecrets(tc.payload)
		if tc.unchanged && got != tc.payload {
			t.Fatalf("%s must remain unchanged when no token follows", tc.name)
		}
		if !tc.unchanged && !strings.Contains(got, Redacted) {
			t.Fatalf("%s must redact quoted token", tc.name)
		}
		if elapsed := time.Since(start); elapsed > 1*time.Second {
			t.Fatalf("%s took %v (expected O(N) < 1s even under -race)", tc.name, elapsed)
		}
	}
}

func BenchmarkRedactOptionalAuthRepeat(b *testing.B) {
	cases := []struct {
		name    string
		payload string
	}{
		{"ESC2_Token_100K", strings.Repeat("\x1bT\x1bo\x1bk\x1be\x1bn", 100_000)},
		{"CSI_Token_60K", strings.Repeat("\x1b[T\x1b[o\x1b[k\x1b[e\x1b[n", 60_000)},
		{"CSI_Bearer_40K", strings.Repeat("\x1b[B\x1b[e\x1b[a\x1b[r\x1b[e\x1b[r", 40_000)},
		{"R3_1A_SepRun_50K", strings.Repeat("\x1bT\x1bo\x1bk\x1be\x1bn", 50_000) + strings.Repeat(" ", 50_000)},
		{"R3_1B_Quoted_50K", strings.Repeat("\x1bT\x1bo\x1bk\x1be\x1bn", 40_000) + " \"" + strings.Repeat("a", 50_000) + "\""},
		{"R3_1C_DecoyQuotes_16K", strings.Repeat("\x1bT\x1bo\x1bk\x1be\x1bn", 50_000) + " " + strings.Repeat("\"\" ", 16_000)},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_ = RedactSecrets(tc.payload)
			}
		})
	}
}

func BenchmarkRedactTokenRepeat4K(b *testing.B) {
	payload := strings.Repeat("Token=", 4000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RedactSecrets(payload)
	}
}

func BenchmarkRedactBearerRepeat100K(b *testing.B) {
	payload := strings.Repeat("Bearer:", 100_000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RedactSecrets(payload)
	}
}

func BenchmarkRedact64KBBackslashRun(b *testing.B) {
	payload := strings.Repeat(`\`, 65536) + "u0061"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RedactSecrets(payload)
	}
}

func BenchmarkRedact1MiBCSIFlood(b *testing.B) {
	payload := strings.Repeat("\x1b[31m", 200_000) + "ok"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RedactSecrets(payload)
	}
}
