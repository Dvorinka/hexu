# Enterprise: SSO, RBAC, policy, audit & compliance

Enterprise controls shipped in migrations `0027` (teams/ACLs), `0044`
(security & audit), `0045` (connections), `0046` (SSO & org policies),
`0051` (SAML/SCIM/SIEM), and `0052` (posture history and trends).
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
- `fail_on_severity` gate;
- `warn_eol_runtimes` / `block_eol_runtimes` EOL runtime/framework signals
  (`0049`, `internal/supplychain/eol.go`).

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
neutralization). SIEM streaming (webhook/syslog_tls/otlp_logs) shipped in
`0051` — see "SIEM audit streaming" below.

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

## SAML 2.0 service provider

Alongside OIDC, orgs can configure SAML 2.0 SP providers (`0051`,
`handlers_saml.go`, admin API under `/api/v1/auth/sso/saml/providers`):

- Public endpoints: `GET /api/v1/auth/saml/providers` (slug + display name
  only), `GET /api/v1/auth/saml/:slug/metadata` (SP metadata XML),
  `GET /api/v1/auth/saml/:slug/start` (AuthnRequest redirect), and
  `POST /api/v1/auth/saml/:slug/acs` (assertion consumer).
- `start` sets the HttpOnly `hexu_saml_state` cookie (signed, expiring) and a
  single-use `saml_auth_states` row keyed by request ID; the ACS callback
  consumes both atomically.
- Assertions are verified with Strict DOM parsing (`internal/auth/saml.go`:
  `dec.Strict = true`, explicit DOM) and full XMLDSig verification —
  enveloped transform digest over the signed element plus signature over
  the canonicalized `SignedInfo`, using spec Exclusive/Inclusive C14N
  (without comments) with `InclusiveNamespaces` honored. Canonicalization
  is byte-verified against libxml2 (`xmllint --exc-c14n`/`--c14n`) in CI,
  including acceptance of externally-signed assertions. SHA-256 families
  only (SHA1/MD5/HMAC fail closed). Verified against audience
  (`ExpectedAudience` = SP entity ID) and destination (`ExpectedDestination`
  = ACS URL), with JIT provisioning and group-to-team mapping mirroring OIDC.
  IdP certificates are sealed at rest.

Register the ACS URL `https://<your-hexu>/api/v1/auth/saml/{slug}/acs` (your
SP entity ID is `/api/v1/auth/saml/{slug}`) with the IdP. A final smoke
test against your production IdP is recommended at rollout time (subject
to Method/Destination/Recipient matching your IdP's configuration).

## SCIM 2.0 provisioning

`0051` adds SCIM 2.0 user/group provisioning (`handlers_scim.go`) for IdP-driven
lifecycle management:

- Base: `/api/v1/scim/v2` with `GET /ServiceProviderConfig`, and full
  `Users`/`Groups` CRUD (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`, list with
  `filter=userName eq "..."`, `startIndex`/`count` paging), served as
  `application/scim+json`.
- Auth: per-org bearer tokens prefixed `hexu_scim_` (shown once on create at
  `POST /api/v1/scim/tokens`, stored hashed, revocable; mismatched/revoked
  tokens are 401). The token's org scopes every SCIM operation.
- SCIM `userName` is the email; unknown users are created as org members
  under the token's org — there is no cross-org provisioning.

## SIEM audit streaming

Audit events stream to external SIEMs (`0051`, `handlers_siem.go`,
`internal/store/siem.go`; admin API `/api/v1/siem/sinks`):

| Mode | Transport |
| --- | --- |
| `webhook` | Signed HTTPS webhook delivery of audit batches |
| `syslog_tls` | Syslog over TLS |
| `otlp_logs` | OTLP logs (`application/json` batches) |

Each sink keeps a durable cursor (`cursor_created_at`/`cursor_event_id`) and
`delivered_count`/`last_error` evidence; `POST /api/v1/siem/sinks/:id/flush`
delivers pending events on demand. A background scheduled flush is a
post-v1.0 follow-up (see TODO.md).

## Posture trends & executive reporting

`0052` adds `org_posture_snapshots` (one point-in-time rollup per org/day from
latest default-branch evidence — historical scans are never re-aggregated as
if current):

- `GET /api/v1/reports/trends` — snapshot series (findings by severity, KEV,
  reachable/imported counts, fixable counts, policy pass rate, remediated-7d,
  average remediation hours).
- `GET /api/v1/reports/executive` — executive summary pack (SLA/MTTR-flavored
  posture: totals, severity mix, KEV exposure, remediation velocity).
- `POST /api/v1/reports/trends/snapshot` (write scope) captures a snapshot on
  demand; otherwise snapshots accrue daily.
