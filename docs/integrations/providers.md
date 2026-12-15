# Provider connections: setup & webhooks

HEXU connects to forges through `internal/provider` (`RepoClient` read
surface for sync/inventory/archive scans; `WriteClient`-style writers for
fix PRs, issues, comments, and commit statuses where supported) and to OCI
registries through the dedicated OCI v2 client. All provider secrets are
AES-256-GCM sealed at rest (`HEXU_SECRET_KEY`). Webhook receivers verify
signatures before processing and record durable deliveries
(`hexu_list_webhook_deliveries`); replay is admin-only and atomic
(`handlers_webhook_admin.go`).

General flow for every forge: **Integrations -> New connection** (or
`POST /api/v1/connections/provider`), paste credentials, HEXU verifies
identity, sync enqueues repository discovery + inventory, and you select
repositories. Set `HEXU_PUBLIC_URL` to the public HTTPS base URL first -
every webhook/redirect URL below derives from it.

## GitHub App (recommended for GitHub)

1. Settings -> Integrations -> GitHub App -> **Create via manifest flow**
   (per-instance app; HEXU never centralizes a shared private key).
2. GitHub creates the app with permissions: Contents (read; write only if
   fix PRs are enabled), Metadata (read), Pull requests (write, if
   automation), Issues (write, if automation), Commit statuses (write, if
   gating), Webhooks events: push, pull_request, issues,
   issue_comment, installation, installation_repositories.
3. Webhook URL: `https://<your-hexu>/api/v1/webhooks/github` with the
   generated webhook secret (stored sealed).
4. Install on the account/org; HEXU reconciles installations
   (`POST /api/v1/github-app/reconcile`, MCP `hexu_reconcile_github_app`)
   and syncs repositories. Multiple installations per instance are
   supported; a single shared public app is also supported for
   multi-tenant hosting if you operate the key custody yourself.
5. Writes: fix PRs/issues/statuses via installation tokens (scoped,
   short-lived, cached per credential generation). Public repos default
   to confidential disclosure - see
   [github-automation.md](github-automation.md).

## GitHub PAT

1. Create a fine-grained PAT (Contents: read; Pull requests/Issues: write
   only for automation) scoped to the org/repos.
2. Integrations -> GitHub PAT connection: base URL
   (`https://api.github.com` default or your GHES host), token, optional
   namespace filter.
3. Webhook URL: `https://<your-hexu>/api/v1/webhooks/github-pat`.

## GitLab

1. Create a project-group access token or OAuth app:
   `HEXU_GITLAB_URL` (default `https://gitlab.com`),
   `HEXU_GITLAB_CLIENT_ID`/`HEXU_GITLAB_CLIENT_SECRET` for OAuth mode.
2. Webhook: project/group webhook URL
   `https://<your-hexu>/api/v1/webhooks/gitlab`, secret token configured
   in HEXU (verified constant-time as `X-Gitlab-Token`); enable Push,
   Merge request, and Comment events.
3. Nested subgroups are handled (full group path preserved).
4. Writes: merge requests, issues, comments, external commit statuses.

## Gitea

1. Base URL via connection form or `HEXU_GITEA_URL`; PAT or OAuth
   (`HEXU_GITEA_CLIENT_ID`/`SECRET`).
2. Webhook: `https://<your-hexu>/api/v1/webhooks/gitea` (HMAC-SHA256),
   events: push, pull_request, issues, issue_comment.
3. Writes: PRs, issues, comments, commit statuses.

## Forgejo

Same client and flow as Gitea (`HEXU_FORGEJO_URL`, `*_CLIENT_ID/SECRET`),
webhook `https://<your-hexu>/api/v1/webhooks/forgejo`. Instance settings
may need webhook delivery allowed for private networks - HEXU rejects
metadata/private targets per SSRF policy only for outbound notification
destinations; inbound forge webhooks are signature-verified.

## Bitbucket Cloud / Data Center

1. Cloud: app password or OAuth consumer with repository read scopes.
   Data Center: HTTP access token.
2. Webhook: `https://<your-hexu>/api/v1/webhooks/bitbucket`
   (repo:push and related events).
3. Read/sync/inventory/archive only - Bitbucket is a read-only provider:
   automation write attempts return typed
   `409 provider_write_unsupported`.

## Azure DevOps

1. PAT with Code (read) scope (and Build read if you annotate builds).
2. Webhook: `https://<your-hexu>/api/v1/webhooks/azuredevops`
   (code pushed events).
3. Read-only provider (same `409` rule for writes).

## Generic Git

HTTPS git remotes without a forge API: connection base URL plus optional
username/token for HTTPS basic auth (`NewClientForConnectionWithUsername`).
Inventory works over the git protocol surface; no forge webhooks
(no receiver) - rely on scheduled/manual sync, and no writes.

## OCI v2 registries

For container-image digest resolution and scan queueing
(`handlers_registries.go`, `internal/provider/oci.go`):

1. Settings -> Registry connections -> New: registry URL (e.g.
   `https://ghcr.io`), username, secret/password/token (sealed at rest),
   `insecure_skip_verify` only for private test registries.
2. HEXU verifies connectivity with `GET /v2/` and follows the Bearer
   challenge flow (`WWW-Authenticate: Bearer ...`) with your credentials.
3. Resolve `repository:tag` -> immutable `sha256:` digest
   (`POST /api/v1/connections/registries/:id/resolve`). Every resolved
   tag -> `sha256:` digest is recorded in `registry_image_digests`
   (migration `0050`, unique per connection/repository/tag/digest) and listed
   at `GET /api/v1/connections/registries/:id/images`.
4. Queue a digest-pinned container-image scan
   (`POST /api/v1/connections/registries/:id/scan`, write scope): scan workers
   run Trivy/Grype/Syft against `TargetContainerImage` — offline
   `oci-archive:<tar>` or a `controlled-egress` remote pull of
   `<image>@sha256:<digest>` with the image host in `AllowedEgress`. Floating
   tags are never scanned as-is.

Update/write parity: forges with a `WriteClient` (GitHub App/PAT, GitLab,
Gitea, Forgejo) support fix PRs, issues, comments, commit statuses, and native
Check Runs (GitHub natively; GitLab/Gitea/Forgejo as commit statuses).
Bitbucket, Azure DevOps, and generic git remain read-only
(`409 provider_write_unsupported` on write attempts).

## Troubleshooting

- **401s on sync**: token expired/revoked upstream, or wrong base URL
  (self-hosted forges need their public base, not an internal hostname
  the worker cannot resolve - workers never resolve forge hosts; the
  control plane fetches and brokers short-lived credentials).
- **Webhooks not arriving**: check `hexu_list_webhook_deliveries` /
  `/integrations` delivery log; verify signature secret matches, and
  that `HEXU_PUBLIC_URL` is publicly reachable.
- **Write `409 provider_write_unsupported`**: expected on Bitbucket,
  Azure DevOps, and generic git - use a write-capable forge for fix PRs.
