# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io** (PGP or encrypted archive welcome). Do not open public issues for undisclosed security vulnerabilities.

Include:
- Affected component and version (`paymos-executor-plugin -version`)
- Reproduction steps or proof of concept
- Impact assessment

Paymos Labs acknowledges security reports within 2 business days and coordinates fixes and disclosure with the reporter.

## Security Architecture

- **Zero external runtime dependencies:** Built exclusively on the Go 1.22+ standard library (`go.mod` has zero external `require` dependencies).
- **Argo Workflows sidecar authentication:** Incoming requests to Argo's `template.execute` sidecar RPC endpoint (`POST /api/v1/template.execute`; outbound Paymos Merchant API endpoints never use `/api/v1/` and always live under `/v1/...` on `https://api.paymos.io`) require a `Bearer` token in the HTTP `Authorization` header verified in constant time via `crypto/subtle.ConstantTimeCompare` against `ARGO_EXECUTOR_PLUGIN_TOKEN` or `/var/run/argo/token`. Missing or mismatched tokens fail closed with HTTP `401` RFC 9457 `ProblemDetails`.
- **Canonical Paymos Merchant API signing & host pinning:** Outbound Paymos API requests are strictly locked to `https://api.paymos.io` over TLS 1.2+ with 3xx redirects disabled and a 1 MiB response body cap. Plaintext loopback HTTP (`http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]`) is disabled by default and requires explicit `AllowLoopbackHTTP: true` opt-in for local testing only. Requests are signed with canonical `HMAC-SHA256` (`sk_live_*`/`sk_test_*` secrets only; never `rs_*` or `wgt_*`), enforcing environment (`is_test`) and Hosted Checkout URL (`https://checkout.paymos.io/invoice/{id}` / `https://pay.paymos.io/i/{id}`) binding.
- **Fail-closed webhook verification:** Constant-time, non-short-circuiting branchless `HMAC-SHA256` verification over `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) across primary and secondary `whsec_*` secrets with a `+/-300s` default replay window, preserving `invoice.paid_late` terminal status invariants (`expired`/`underpaid`, never rewritten to `paid`).
- **Strict HTTP framing & RFC 8259 JSON parsing:** Enforces `POST`-only (`405` + `Allow: POST`), rejects `Content-Length` + `Transfer-Encoding` conflicts and method overrides (`400`/`405`), caps request bodies at 1 MiB via `io.LimitReader` (`413`), requires `application/json` (`415`), and rejects duplicate JSON keys (including `\uXXXX` aliases), trailing tokens, lone UTF-16 surrogates, unknown plugin fields, and nesting depth `> 32`.
- **Linear-time O(N) secret redaction & hardened Kubernetes sidecar:** Single-pass O(N) Optional-CSI Shift-Or bitmask NFA redactor scrubs Paymos credentials, auth schemes, `v1=` hex signatures, ANSI/ESC/C1 splices, and multi-pass escapes before any message or output enters Argo node status. Kubernetes manifests enforce `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, and Kubernetes `secretKeyRef` injection.
