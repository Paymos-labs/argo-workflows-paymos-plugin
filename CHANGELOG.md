# Changelog

All notable changes to `argo-workflows-paymos-plugin` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Zero-dependency Go 1.22+ Argo Workflows HTTP Executor Plugin (`cmd/paymos-executor-plugin`, `pkg/argoplugin`, `pkg/paymos`).
- Argo Workflows sidecar HTTP server with constant-time `Bearer` token authentication, strict HTTP framing (`405`/`413`/`415`/`400`/`401` RFC 9457 `ProblemDetails`), strict RFC 8259 JSON parsing, and multi-plugin `{}` passthrough.
- Seven `plugin.paymos` template actions: `create_invoice`, `get_invoice`, `wait_invoice` (non-blocking Argo controller requeue `5s..300s`), `cancel_invoice`, `create_refund` (server-calculated `{invoice_id, mode, external_order_id}` only), `create_payment_channel` (11 Payment Channel networks, rejecting deposit-only `NEAR`/`SUI`), and `verify_webhook` (`X-Webhook-Signature` with primary/secondary `whsec_*` rotation and `+/-300s` replay window).
- Canonical Paymos Merchant API v1 client and HMAC-SHA256 signer pinned to `https://api.paymos.io` with all 20/20 `testdata/contract.json` conformance vectors verified.
- Complete Paymos catalog covering 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 dp), gold-backed `XAUT` (6 dp), 45 ISO 4217 fiat currencies, 13 mainnet deposit networks vs 11 withdrawal/Payment Channel networks, 9 canonical invoice statuses with monotonic transitions, and 18 webhook events.
- Single-pass O(N) Optional-CSI Shift-Or bitmask NFA secret redactor, control-character scrubber, and fail-closed `MaskKey`.
- Hardened Kubernetes `ExecutorPlugin` ConfigMap and example multi-step Argo `Workflow` manifests in `manifests/`, multi-stage distroless non-root `Dockerfile`, and GitHub Actions CI matrix (`Go 1.22` & `1.23` on Linux and Windows).
