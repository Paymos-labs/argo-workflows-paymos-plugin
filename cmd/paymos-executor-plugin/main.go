package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Paymos-labs/argo-workflows-paymos-plugin/pkg/argoplugin"
	"github.com/Paymos-labs/argo-workflows-paymos-plugin/pkg/paymos"
)

func main() {
	if err := run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr, nil); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "error: %s\n", paymos.SanitizeForDisplay(err.Error()))
		os.Exit(1)
	}
}

type runtimeConfig struct {
	ListenAddr             string
	TokenFile              string
	ArgoToken              string
	APIKey                 string
	APISecret              string
	APIBaseURL             string
	AllowLoopbackHTTP      bool
	WebhookSecret          string
	SecondaryWebhookSecret string
	ShowVersion            bool
	Healthcheck            bool
}

func parseRuntimeConfig(args []string, getenv func(string) string, stderr io.Writer) (runtimeConfig, error) {
	fs := flag.NewFlagSet("paymos-executor-plugin", flag.ContinueOnError)
	fs.SetOutput(stderr)

	defaultListen := strings.TrimSpace(getenv("ARGO_EXECUTOR_PLUGIN_LISTEN"))
	if defaultListen == "" {
		defaultListen = argoplugin.DefaultListenAddr
	}
	defaultTokenFile := strings.TrimSpace(getenv("ARGO_EXECUTOR_PLUGIN_TOKEN_FILE"))
	if defaultTokenFile == "" {
		defaultTokenFile = argoplugin.DefaultTokenFile
	}

	var cfg runtimeConfig
	fs.StringVar(&cfg.ListenAddr, "listen", defaultListen, "Loopback listen address for Argo Workflows sidecar RPC")
	fs.StringVar(&cfg.TokenFile, "token-file", defaultTokenFile, "Path to mounted Argo executor plugin token file")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "Print plugin version and exit")
	fs.BoolVar(&cfg.Healthcheck, "healthcheck", false, "Probe local loopback /healthz endpoint and exit 0 when healthy")

	if err := fs.Parse(args); err != nil {
		return runtimeConfig{}, err
	}
	if fs.NArg() > 0 {
		return runtimeConfig{}, errors.New("unexpected positional arguments")
	}

	if cfg.ShowVersion {
		return cfg, nil
	}

	cfg.ListenAddr = strings.TrimSpace(cfg.ListenAddr)
	if err := validateLoopbackListenAddr(cfg.ListenAddr); err != nil {
		return runtimeConfig{}, err
	}

	if cfg.Healthcheck {
		return cfg, nil
	}

	token, err := argoplugin.LoadArgoToken(getenv("ARGO_EXECUTOR_PLUGIN_TOKEN"), cfg.TokenFile)
	if err != nil {
		return runtimeConfig{}, err
	}
	cfg.ArgoToken = token
	cfg.APIKey = strings.TrimSpace(getenv("PAYMOS_API_KEY"))
	cfg.APISecret = strings.TrimSpace(getenv("PAYMOS_API_SECRET"))
	cfg.APIBaseURL = strings.TrimSpace(getenv("PAYMOS_API_BASE_URL"))
	cfg.AllowLoopbackHTTP = strings.EqualFold(strings.TrimSpace(getenv("PAYMOS_ALLOW_LOOPBACK_HTTP")), "true")
	cfg.WebhookSecret = strings.TrimSpace(getenv("PAYMOS_WEBHOOK_SECRET"))
	cfg.SecondaryWebhookSecret = strings.TrimSpace(getenv("PAYMOS_SECONDARY_WEBHOOK_SECRET"))

	if (cfg.APIKey == "") != (cfg.APISecret == "") {
		return runtimeConfig{}, errors.New("PAYMOS_API_KEY and PAYMOS_API_SECRET must both be configured together")
	}
	if cfg.APIKey == "" && cfg.WebhookSecret == "" {
		return runtimeConfig{}, errors.New("configure PAYMOS_API_KEY + PAYMOS_API_SECRET and/or PAYMOS_WEBHOOK_SECRET")
	}
	return cfg, nil
}

func validateLoopbackListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || port == "" {
		return errors.New("listen address must be loopback host:port (e.g. 127.0.0.1:4355)")
	}
	if host != "127.0.0.1" && host != "::1" && !strings.EqualFold(host, "localhost") {
		return errors.New("listen address must bind strictly to loopback (127.0.0.1, localhost, or [::1])")
	}
	return nil
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) error {
	cfg, err := parseRuntimeConfig(args, getenv, stderr)
	if err != nil {
		return err
	}
	if cfg.ShowVersion {
		_, _ = fmt.Fprintln(stdout, paymos.UserAgent)
		return nil
	}
	if cfg.Healthcheck {
		return runHealthcheck(ctx, cfg.ListenAddr)
	}

	var client *paymos.Client
	if cfg.APIKey != "" {
		client, err = paymos.NewClient(paymos.ClientConfig{
			APIKey:            cfg.APIKey,
			APISecret:         cfg.APISecret,
			BaseURL:           cfg.APIBaseURL,
			AllowLoopbackHTTP: cfg.AllowLoopbackHTTP,
		})
		if err != nil {
			return err
		}
		defer client.Close()
	}

	handler, err := argoplugin.NewServer(argoplugin.ServerConfig{
		ArgoToken:              cfg.ArgoToken,
		PaymosClient:           client,
		WebhookSecret:          cfg.WebhookSecret,
		SecondaryWebhookSecret: cfg.SecondaryWebhookSecret,
	})
	if err != nil {
		return err
	}
	defer handler.Close()

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return errors.New("failed to bind loopback listener")
	}

	_, _ = fmt.Fprintf(stdout, "paymos-executor-plugin listening on %s (mode=%s)\n", ln.Addr().String(), describeMode(client, cfg.WebhookSecret != ""))

	if ctx == nil {
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpServer.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		return nil
	case serveErr := <-errCh:
		return serveErr
	}
}

func runHealthcheck(parent context.Context, listenAddr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || port == "" {
		return errors.New("invalid loopback listen address for healthcheck")
	}
	if parent == nil {
		parent = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()

	targetURL := "http://" + net.JoinHostPort(host, port) + argoplugin.HealthzPath
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return errors.New("failed to construct healthcheck request")
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are not allowed for healthcheck")
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("healthcheck request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func describeMode(client *paymos.Client, hasWebhook bool) string {
	switch {
	case client != nil && hasWebhook:
		return fmt.Sprintf("api:%s+webhook", client.KeyMeta().Environment)
	case client != nil:
		return fmt.Sprintf("api:%s", client.KeyMeta().Environment)
	default:
		return "webhook-only"
	}
}
