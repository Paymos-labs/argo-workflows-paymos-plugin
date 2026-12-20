package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestVersionFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-version"}, mapEnv(nil), &stdout, &stderr, nil); err != nil {
		t.Fatalf("-version failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "paymos-argo-workflows-plugin/") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}
}

func TestStartupValidationAndGracefulShutdown(t *testing.T) {
	// Missing Argo token fails closed
	var stdout, stderr bytes.Buffer
	err := run([]string{"-token-file", "/nonexistent/argo/token"}, mapEnv(map[string]string{
		"PAYMOS_WEBHOOK_SECRET": "whsec_cli_fixture",
	}), &stdout, &stderr, nil)
	if err == nil {
		t.Fatal("expected failure when Argo token is missing")
	}

	// Non-loopback listen address fails closed
	err = run([]string{"-listen", "0.0.0.0:4355"}, mapEnv(map[string]string{
		"ARGO_EXECUTOR_PLUGIN_TOKEN": "tok-123456",
		"PAYMOS_WEBHOOK_SECRET":      "whsec_cli_fixture",
	}), &stdout, &stderr, nil)
	if err == nil {
		t.Fatal("expected failure on non-loopback listen address")
	}

	// Token loaded from file + graceful start/stop on 127.0.0.1:0
	tmpFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tmpFile, []byte("file-mounted-argo-token\n"), 0o600); err != nil {
		t.Fatalf("write temp token: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	stdout.Reset()
	stderr.Reset()
	// LOW-3: Whitespace-padded loopback -listen address trims cleanly before binding
	err = run([]string{"-listen", " 127.0.0.1:0 ", "-token-file", tmpFile}, mapEnv(map[string]string{
		"PAYMOS_WEBHOOK_SECRET": "whsec_cli_fixture",
	}), &stdout, &stderr, ctx)
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "listening on 127.0.0.1:") {
		t.Fatalf("unexpected startup stdout: %q", stdout.String())
	}
}

func TestHealthcheckFlag(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	listenAddr := strings.TrimPrefix(ts.URL, "http://")

	// Succeeds against healthy loopback /healthz WITHOUT any token or Paymos env vars
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-healthcheck", "-listen", " " + listenAddr + " "}, mapEnv(nil), &stdout, &stderr, context.Background()); err != nil {
		t.Fatalf("-healthcheck against live /healthz failed: %v", err)
	}

	// Rejects non-loopback listen address even in -healthcheck mode
	if err := run([]string{"-healthcheck", "-listen", "0.0.0.0:4355"}, mapEnv(nil), &stdout, &stderr, context.Background()); err == nil {
		t.Fatal("-healthcheck must reject non-loopback address")
	}

	// Fails when target is closed/unreachable
	ts.Close()
	if err := run([]string{"-healthcheck", "-listen", listenAddr}, mapEnv(nil), &stdout, &stderr, context.Background()); err == nil {
		t.Fatal("-healthcheck must fail when /healthz listener is down")
	}
}
