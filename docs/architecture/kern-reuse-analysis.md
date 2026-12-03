# KERN reuse analysis

Access date: 2026-12-03. Primary checkout inspected: `/home/tdvorak/Desktop/PROG+HTML/KERN`. The checkout was on a feature branch, so findings were verified against source files rather than assumed branch currency. TORQ must remain independently installable; nothing here creates a runtime dependency on KERN.

| Component | Existing implementation | Reuse decision | Required changes |
|---|---|---|---|
| GitHub App | `internal/github/app.go`, `internal/api/handlers_github_app.go`, `internal/store/github_apps.go`, `migrations/0007_github_apps.sql` | Adapt | Reused manifest conversion, encrypted PEM/webhook-secret storage, app JWT and installation-token caching patterns. Removed CI-specific permissions/events/status logic; TORQ default is read-only `contents` and `metadata`. Multi-installation reconciliation still needs strengthening. |
| Webhooks | `internal/api/handlers_webhook.go`, delivery persistence in store/migrations | Adapt | Reused HMAC verification, durable delivery, asynchronous processing, explicit processed/ignored/failed states. Replaced CI trigger normalization with installation/repository sync handling. Future scanner triggers need provider abstraction. |
| Dashboard | `apps/web/src/components/layout.tsx`, `ui.tsx`, `index.css`, route shell | Adapt | Reused dense console layout, theme tokens, honest empty-state and status-tag patterns. TORQ uses a distinct torque/radar visual identity, orange/teal accent system, dependency-oriented navigation, and Boneyard skeleton primitives. No KERN CI pages copied. |
| Workers | `internal/orchestrator`, runner registration/claiming | Rebuild foundation, revisit | KERN's runner system is CI-execution-specific. TORQ initially uses a smaller Postgres-backed control-plane job queue (`jobs`, `SKIP LOCKED`). Untrusted scanner/update workers must be isolated and may later reuse KERN runner-contract ideas or optionally integrate KERN. |
| Secrets | `internal/secrets/secrets.go` | Reuse/adapt | AES-256-GCM ciphertext+nonce pattern reused. TORQ adds nonce-length validation. Secret masking/artifact storage is not yet needed and was not copied. |
| Authentication | `internal/auth`, `internal/api/handlers_auth.go`, account/session store | Adapt | Reused argon2id PHC hashing, random opaque tokens, SHA-256 token hashes, HttpOnly cookie, login rate limiting, CSRF origin check. TORQ implements a smaller session/API-token surface; CLI browser authorization and team management are future work. |
| API conventions | `internal/api/api.go`, middleware, error handling | Adapt | Reused grouped auth/admin routing, consistent errors, security headers, readiness/liveness endpoints. TORQ uses OpenAPI 3.1 as source for generated frontend types; full parity tests are pending. |
| Project connection model | `internal/store` projects and GitHub resolution | Adapt | Reused org-scoped repository records and connection-owned synchronization. TORQ replaces CI workflow fields with connection/installation/repository metadata. |
| Audit log | `internal/store` audit methods | Adapt | Simple org/user/action/subject audit rows reused. Full retention/query UI pending. |
| Health checks | `cmd/api/main.go`, `/healthz`, `/readyz` | Adapt | Reused liveness/readiness split and graceful shutdown. Integration-specific health is surfaced in the UI, but worker heartbeat diagnostics remain future work. |
| Logging/deployment | zap config, compose, Dockerfile patterns | Adapt | Reused env-driven config, structured logging, Postgres healthcheck, multi-stage web+API image. TORQ profile is smaller; no S3, runner, scaler, updater, or OpenTelemetry yet. |
| CLI | `cmd/kern` | Rebuild foundation | Reused command-oriented behavior and token login concept only. TORQ CLI is intentionally small (`login`, `health`, `projects`, `jobs`, `connections`) until the API stabilizes. |
| CI domain model | workflows, runs, jobs, runners, artifacts, cache, environments | Do not reuse | KERN's core value model is CI execution. TORQ's core value model is dependency intelligence. Copying those tables or semantics would create the wrong product. |

## Architectural conclusion

KERN is an engineering asset, not a runtime dependency. TORQ should copy proven small mechanisms (auth tokens, encryption, manifest flow, migration/boot lifecycle) and adapt architectural patterns, while independently owning its domain model, API, security boundaries, and deployment.
