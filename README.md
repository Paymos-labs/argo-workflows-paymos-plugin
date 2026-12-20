# argo-workflows-paymos-plugin

Zero-dependency Go 1.22+ **Argo Workflows HTTP Executor Plugin** for [Paymos](https://paymos.io/) — orchestrate Paymos invoice creation, non-blocking settlement polling via Argo controller requeue, cancellations, server-calculated refunds, Payment Channels, and fail-closed webhook signature verification directly inside Kubernetes Argo Workflows.

[Paymos](https://paymos.io/) is a custodial crypto payment processor with unified double-entry merchant balances per asset and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. It supports **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimal places) and **gold-backed `XAUT`** (6 invoice decimal places, strictly separate from stablecoins) across **13 mainnet deposit networks** and **11 withdrawal and Payment Channel networks** (`NEAR` and `SUI` are deposit-only), with invoicing in **45 ISO 4217 fiat currencies** or supported crypto assets. Incoming transfers carry a **1.0%** standard processing fee (reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed network fee only).

See the [Paymos Overview Documentation](https://paymos.io/docs/overview), [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies), [Webhooks Guide](https://paymos.io/docs/webhooks), [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify), [Sandbox Testing](https://paymos.io/docs/testing), and [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes).

---

## Features

- **Zero external Go dependencies:** Pure Go 1.22+ standard library (`go.mod` contains zero third-party `require` entries) producing a static distroless non-root container image.
- **Exact Argo Workflows Executor Plugin HTTP specification:** Implements Argo's sidecar RPC route `POST /api/v1/template.execute` on loopback `127.0.0.1:4355` (note: outbound Paymos Merchant API endpoints never use `/api/v1/` and always live under `/v1/...` on `https://api.paymos.io`).
- **Non-blocking `wait_invoice` controller requeue:** Polls open Paymos invoices (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`) by returning `phase: "Running"` with a bounded `requeue` duration (`5s..300s`, default `10s`) instead of holding a pod blocked.
- **Multi-plugin sidecar passthrough:** Returns HTTP `200` `{}` when an Argo template omits `plugin`, sets `plugin: null`, or does not declare `plugin.paymos`.
- **Distroless loopback-safe Kubernetes probes:** Built-in `-healthcheck` CLI probe hits `http://127.0.0.1:4355/healthz` directly from inside the sidecar pod namespace so kubelet probes work cleanly without binding to a pod-network interface.
- **Fail-closed authentication & wire security:**
  - Constant-time `crypto/subtle.ConstantTimeCompare` verification of the Argo sidecar `Bearer` token from `/var/run/argo/token` or `ARGO_EXECUTOR_PLUGIN_TOKEN` in the HTTP `Authorization` header (outbound Paymos Merchant API calls never use `Authorization: Bearer` and always sign with `Authorization: HMAC-SHA256 {api_key}:{base64_signature}` + `X-Request-Timestamp`).
  - Strict HTTP framing (`405` + `Allow: POST`, `413` 1 MiB `io.LimitReader` cap, `415` `application/json`, `400` CL+TE/header/strict RFC 8259 JSON rejection, `401` RFC 9457 `ProblemDetails`).
  - Single shared Paymos API host `https://api.paymos.io` for both Production (`pk_live_*`) and Sandbox (`pk_test_*`) over TLS 1.2+ with 3xx redirects disabled, 1 MiB response cap, `is_test` environment verification, and Hosted Checkout URL binding (`https://checkout.paymos.io/invoice/{id}` / `https://pay.paymos.io/i/{id}`).
  - Single-pass `O(N)` Optional-CSI Shift-Or bitmask NFA secret redactor protecting all Argo node messages and output parameters.

---

## Supported `plugin.paymos` Actions

| Action | Paymos Route / Operation | Required Fields | Output Parameters |
| --- | --- | --- | --- |
| `create_invoice` | `POST /v1/invoices` | `project_id` (`prj_*`), `amount` (canonical string), `currency` (50 currencies), `external_order_id` (optional: `network`, `customer_fee_percent`, `client_id`, `products`) | `invoice_id`, `status`, `hosted_checkout_url`, `is_test` |
| `get_invoice` | `GET /v1/invoices/{id}` | `invoice_id` (`inv_*`) | `invoice_id`, `status`, `is_test`, optional `paid_late_at`, `hosted_checkout_url` |
| `wait_invoice` | `GET /v1/invoices/{id}` (requeue `5s..300s`) | `invoice_id` (`inv_*`), optional `requeue_seconds` (default `10`) | `invoice_id`, `status`, `is_test`, optional `paid_late_at` |
| `cancel_invoice` | `POST /v1/invoices/{id}/cancel` (`{"reason"}`) | `invoice_id` (`inv_*`), `reason` (non-empty, <= 500 UTF-16 code units) | `invoice_id`, `status`, `is_test` |
| `create_refund` | `POST /v1/refunds` (server-calculated) | `invoice_id` (`inv_*`), `mode` (`full` \| `overpayment`), `external_order_id` | `withdrawal_id`, `invoice_id`, `mode`, `amount`, `currency`, `network`, `status`, `is_test` |
| `create_payment_channel` | `POST /v1/payment-channels` (`{"project_id","external_id"}`; validates 11 networks, rejects `NEAR`/`SUI`) | `project_id` (`prj_*`), `external_id` (optional local `network` rail selector) | `channel_id`, `project_id`, `external_id`, `status`, `is_accepting_payments`, `is_fully_provisioned`, `is_test`, `networks_json` (plus `selected_network`, `selected_network_status`, optional `address` when `network` is specified) |
| `verify_webhook` | Local constant-time `X-Webhook-Signature` verification | `signature_header`, `payload` (optional `tolerance_seconds`) | `verified`, `event_id`, `event_type`, `matched_secret`, optional `invoice_id`, `status`, `paid_late_at` |

### `wait_invoice` Lifecycle Semantics

- **Open (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`):** returns `node.phase: "Running"` with `requeue: "<requeue_seconds>s"` so the Argo controller polls cleanly without blocking a container.
- **Settled (`paid`, `paid_over`):** returns `node.phase: "Succeeded"` and unlocks downstream fulfillment steps.
- **Non-paid terminal (`expired`, `underpaid`, `cancelled`):** returns `node.phase: "Failed"` while preserving the exact terminal `status` (including surfacing `paid_late_at` if a late transfer arrived after expiry/underpayment without ever rewriting terminal status to `paid`).

---

## Kubernetes Deployment

1. Enable Executor Plugins on the Argo Workflows controller (`ARGO_EXECUTOR_PLUGINS=true`).
2. Create the Kubernetes Secret holding your Paymos Payment API credentials (`pk_test_*` + `sk_test_*` for Sandbox, or `pk_live_*` + `sk_live_*` for Production — both use `https://api.paymos.io`):

```bash
kubectl -n argo create secret generic paymos-credentials \
  --from-literal=api-key="pk_test_replace_me" \
  --from-literal=api-secret="sk_test_replace_me" \
  --from-literal=webhook-secret="whsec_replace_me"
```

3. Apply the hardened Executor Plugin ConfigMap from [`manifests/paymos-executor-plugin-configmap.yaml`](manifests/paymos-executor-plugin-configmap.yaml):

```bash
kubectl apply -f manifests/paymos-executor-plugin-configmap.yaml
```

4. Submit the example multi-step checkout workflow from [`manifests/example-workflow.yaml`](manifests/example-workflow.yaml):

```bash
argo submit -n argo manifests/example-workflow.yaml -p project_id=prj_your_project_id
```

---

## Configuration Reference

All credentials are injected exclusively via environment variables or mounted token files (never CLI flags):

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `ARGO_EXECUTOR_PLUGIN_TOKEN` | One of token env or file | — | Sidecar authentication token (falls back to `ARGO_EXECUTOR_PLUGIN_TOKEN_FILE`) |
| `ARGO_EXECUTOR_PLUGIN_TOKEN_FILE` | One of token env or file | `/var/run/argo/token` | Mounted Kubernetes token file path |
| `ARGO_EXECUTOR_PLUGIN_LISTEN` | No | `127.0.0.1:4355` | Loopback-only listen address (`127.0.0.1`, `localhost`, or `[::1]`) |
| `PAYMOS_API_KEY` | For API actions | — | Paymos Payment API key (`pk_live_*` or `pk_test_*`) |
| `PAYMOS_API_SECRET` | For API actions | — | Paymos signing secret (`sk_live_*` or `sk_test_*` matching key environment) |
| `PAYMOS_API_BASE_URL` | No | `https://api.paymos.io` | Paymos API origin (strictly locked to `https://api.paymos.io` unless loopback opt-in is enabled) |
| `PAYMOS_ALLOW_LOOPBACK_HTTP` | No | `false` | Opt-in `true` strictly for local test servers on `http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]` |
| `PAYMOS_WEBHOOK_SECRET` | For `verify_webhook` | — | Primary Paymos webhook signing secret (`whsec_*`) |
| `PAYMOS_SECONDARY_WEBHOOK_SECRET` | No | — | Optional secondary `whsec_*` secret for zero-downtime secret rotation |

---

## Build & Verification

```bash
gofmt -l .
go vet ./...
go test -race -count=1 -v ./...
CGO_ENABLED=0 go build -trimpath ./cmd/paymos-executor-plugin
```

## Security & License

- Security disclosures: see [SECURITY.md](SECURITY.md) (`security@paymos.io`).
- License: [MIT](LICENSE) — Copyright (c) 2026 Paymos Labs.
