# Enterprise: SSO, RBAC, policy, audit & compliance

Enterprise controls shipped in migrations `0027` (teams/ACLs), `0044`
(security & audit), `0045` (connections), and `0046` (SSO & org policies).
Handlers: `internal/api/handlers_sso.go`, `handlers_policies.go`,
`handlers_audit.go`, `handlers_reports.go`, `handlers_teams.go`.

## OIDC PKCE SSO

Providers are per-org database records (Settings -> SSO), not env vars:

| Field | Meaning |
| --- | --- |
| `slug` / `display_name` | Public identifier; login URLs are `/api/v1/auth/oidc/{slug}/start` and `/callback`, listed unauthenticated at `GET /api/v1/auth/oidc/providers` (slug + display name + org slug only). |
| `issuer_url`, `client_id`, `client_secret` | Standard OIDC discovery; the secret is AES-256-GCM sealed at rest and never returned by the API. |
| `scopes` | Requested OIDC scopes (default `openid profile email`). |
| `jit_enabled`, `default_role` | Just-in-time provisioning: first SSO login creates the user (and org membership) with the configured default role when JIT is on; otherwise unknown users are refused. |
| `group_claim`, `group_team_map` | Map a claims-array group value (e.g. Keycloak `groups`, Okta groups) to HEXU teams, e.g. `{"hexu-admins":"<team-uuid>"}`. Membership is synced at login. |
| `enabled` | Disabled providers cannot start flows. |

Flow: authorization-code + PKCE (S256) with single-use, expiring
`oidc_auth_states` (state, code verifier, nonce consumed atomically on
callback). Works with Keycloak, Okta, Authentik, Microsoft Entra ID, and
Google as generic OIDC issuers - register the redirect URI
`https://<your-hexu>/api/v1/auth/oidc/{slug}/callback` (or the bare
`/api/v1/auth/oidc/callback` form the handler also accepts) with the
provider. ` HEXU_PUBLIC_URL` must be the public HTTPS base.

## Sessions

Cookie sessions (hashed, opaque) are inventoried per user
(`GET /api/v1/auth/sessions`): revoke one session or all other sessions
from Settings/Account. `HEXU_SESSION_TTL` defaults to 14 days. API tokens
are scoped (`read`/`write`/`admin`/`agent:write`), hashed at rest, and
show `last_used_at`; token scopes are enforced server-side on every route.

## RBAC & project ACLs

- Org roles: `owner > admin > member`. Admin/owner manage members, teams,
  providers, policies, and tokens; sole-owner demotion is blocked (`409`).
- Teams (`0027_teams_and_acls.sql`) hold repository grants:
  `read` (view/exports), `triage` (risk-acceptance proposals), `maintain`
  (scans, update plans, remediation, VEX overrides).
- Repositories with no team grants keep default member access; once any
  grant exists, non-admin access requires a matching team grant - enforced
  on single-resource routes and org-wide list/portfolio rollups
  (`WithProjectViewer` filtering).

## Central Org Policy Engine

`internal/policy` evaluates persisted scan evidence against the org policy
(revision-stamped, persisted in `org_policies`, migration `0046`) and
returns a deterministic pass/warn/fail verdict per project evaluation
(`handlers_policies.go`, evaluated automatically after scan completion):

- `allowed_licenses` / `denied_licenses` (SPDX-normalized),
  `warn_unknown_licenses`;
- `block_malicious` (default true - `MAL-*` advisories fail);
- `warn_unpinned_actions` (GitHub Actions without full-SHA pins),
  `warn_floating_images` (Dockerfile/Compose floating tags);
- `sla_days` per severity (`critical`/`high`/`medium`/`low`/`kev`,
  `moderate` normalized to `medium`);
- `fail_on_severity` gate.

Policy writes are admin-only and audited; evaluations are readable per
project and feed Phase 8 PR gating comments.

## Dual-control risk acceptances

Bulk risk acceptances (`0025`) separate requester from approver: members
propose (with reason, scope = finding set, expiry), admins approve/reject,
and approval atomically materializes OpenVEX `affected` assessments.
Requesters cannot self-approve; admins can revoke. `@hexu ignore` records
a 90-day `affected` acceptance, never a false `not_affected` claim.

## Audit Log export

`GET /api/v1/audit-events` (admin/owner session or token only; MCP
`hexu_list_audit_events` requires an admin/owner token) supports
`action`, `user_id`, `subject`, `q` (action/subject/actor text), and
RFC3339 `since`/`until` filters, JSON paging or
`?format=csv` download (`hexu-audit-events.csv`, spreadsheet-safe cell
neutralization). SIEM streaming (Syslog/OTLP/Webhook) is Phase 10.

## Compliance profiles

`GET /api/v1/reports/compliance?profile=<profile>` (default `cra`)
evaluates organization evidence into per-control pass/partial/fail/
missing_evidence verdicts (`internal/store/reports.go`):

| Profile | Control families (evidence-backed) |
| --- | --- |
| `cra` | scan coverage, SBOM availability, intelligence freshness, KEV/critical exposure, VEX governance, audit trail |
| `nis2` | scan coverage, SBOM availability, intelligence freshness, KEV/critical, VEX governance, team ACLs, audit trail |
| `soc2` | scan coverage, intelligence freshness, KEV/critical, VEX governance, team ACLs, audit trail |
| `iso27001` | scan coverage, SBOM availability, intelligence freshness, KEV/critical, VEX governance, team ACLs, audit trail |
| `ntia` | scan coverage, SBOM availability (NTIA minimum elements on exports) |

Invalid profiles return `400 invalid_profile`. Project/portfolio JSON/CSV
reports and OpenVEX export remain available from the project pages.
