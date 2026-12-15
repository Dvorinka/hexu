# HEXU MCP server (`hexu-mcp`)

`hexu-mcp` is HEXU's official Model Context Protocol server. It speaks MCP
protocol revision `2025-11-25` over standard input/output using
newline-delimited JSON-RPC 2.0 messages. Standard output is reserved for MCP
protocol messages; configuration failures go to standard error.

The server is only an authenticated client of the HEXU HTTP API. It does not
connect to PostgreSQL, execute scanners or remediation agents, or read
artifact bytes.

**52 tools: 45 read-only by default, plus 7 opt-in write tools** exposed
only when `HEXU_MCP_ENABLE_WRITE=true` and the API token carries the
required server-side scope. Human approval (`/approve`) is never exposed
via MCP. Tool definitions live in `internal/mcp/tools.go`
(`func tools()`, `toolListForMode` filters `write: true` definitions unless
write mode is enabled); protocol behavior is covered by
`internal/mcp/server_test.go`.

## Build

```sh
just backend-build
```

The executable is written to `bin/hexu-mcp` (`cmd/hexu-mcp`). It has no
command-line flags.

## Credentials and configuration

The server requires a HEXU API token. HEXU enforces token scopes
server-side: read-only tokens cannot mint tokens, administer workers, or
mutate scan/intelligence state. Every token use updates the token's
server-side `last_used_at` audit metadata. The server requires:

- `HEXU_SERVER`: absolute `http` or `https` base URL, without credentials,
  query parameters, or a fragment. Example: `https://hexu.example.com`.
- `HEXU_API_TOKEN`: a HEXU bearer API token. Use a `read`-scoped token for
  default MCP use; add `agent:write` only when enabling opt-in
  propose/cancel agent actions.
- `HEXU_MCP_ENABLE_WRITE`: optional boolean (`false` default). Set `true`
  only to expose the 7 write tools below (which still require their
  server-side scopes).

Environment variables take precedence. If either value is absent, `hexu-mcp`
reads `{"server":"...","token":"..."}` from `HEXU_MCP_CONFIG`, or from
`~/.config/hexu/config.json` when unset. The file must not be readable by
group or others (mode `0600`); insecure permissions, malformed JSON, and
unknown fields are fatal startup errors. `hexu-mcp` never writes the token
to stdout/stderr and redacts exact token occurrences in upstream responses.

```sh
install -m 700 -d ~/.config/hexu-mcp
umask 077
cat > ~/.config/hexu-mcp/config.json <<'JSON'
{
  "server": "https://hexu.example.com",
  "token": "replace-with-a-read-scoped-token"
}
JSON
chmod 600 ~/.config/hexu-mcp/config.json
export HEXU_MCP_CONFIG=~/.config/hexu-mcp/config.json
```

Do not commit the config file or token.

## MCP client configuration

```json
{
  "mcpServers": {
    "hexu": {
      "command": "/absolute/path/to/bin/hexu-mcp",
      "env": {
        "HEXU_SERVER": "https://hexu.example.com",
        "HEXU_API_TOKEN": "replace-with-a-read-scoped-token"
      }
    }
  }
}
```

## Argument conventions

UUID arguments are validated client-side before any upstream call. Common
optional paging arguments: `limit` (bounded, max 200 unless noted) and
`offset`. `project_id` filters are optional on portfolio-wide tools.
Required arguments are marked *(required)*.

## Read-only tools (45)

| Tool | Title | Parameters | Upstream |
| --- | --- | --- | --- |
| `hexu_overview` | HEXU overview | none | `GET /api/v1/overview` |
| `hexu_list_projects` | List HEXU projects | none | `GET /api/v1/projects` |
| `hexu_get_project_inventory` | Get project inventory | `project_id` *(required)*, `limit`, `offset` | `GET /api/v1/projects/{id}/inventory` |
| `hexu_list_jobs` | List HEXU jobs | `limit` | `GET /api/v1/jobs` |
| `hexu_get_job` | Get HEXU job | `job_id` *(required)* | `GET /api/v1/jobs/{id}` |
| `hexu_list_scan_requests` | List scan requests | `limit` | `GET /api/v1/scan-requests` |
| `hexu_get_scan_request` | Get scan request | `scan_request_id` *(required)* | `GET /api/v1/scan-requests/{id}` |
| `hexu_list_scan_findings` | List scan findings | `scan_request_id` *(required)*, `limit`, `offset` | `GET /api/v1/scan-requests/{id}/findings` |
| `hexu_list_scan_packages` | List scan packages | `scan_request_id` *(required)*, `limit`, `offset` | `GET /api/v1/scan-requests/{id}/packages` |
| `hexu_list_project_findings` | List project findings | `project_id` *(required)*, `limit`, `offset` | `GET /api/v1/projects/{id}/findings` |
| `hexu_list_portfolio_findings` | List portfolio findings | `project_id`, `severity`, `ecosystem`, `source`, `exposure` (`runtime`/`development`/`unknown`), `reachability` (`reachable`/`imported`/`unreachable`/`unknown`), `q`, `limit`, `offset` | `GET /api/v1/findings` |
| `hexu_list_portfolio_advisories` | List portfolio advisories | `project_id`, `severity`, `ecosystem`, `source`, `exposure`, `reachability` (`reachable`/`imported`/`unreachable`/`unknown`), `sort` (`risk`/`repos`/`packages`/`epss`/`advisory`), `q`, `limit`, `offset` | `GET /api/v1/findings/advisories` |
| `hexu_list_automation_items` | List GitHub automation PRs and issues | `project_id`, `kind` (`pull_request`/`issue`), `status` (`open`/`merged`/`closed`/`failed`), `limit` | `GET /api/v1/automation/items` |
| `hexu_get_scan_diff` | Get scan diff | `scan_request_id` *(required)* | `GET /api/v1/scan-requests/{id}/diff` |
| `hexu_list_scan_artifacts` | List scan artifacts | `scan_request_id` *(required)* | artifact metadata only (bytes never exposed) |
| `hexu_list_intelligence_sources` | List intelligence sources | none | `GET /api/v1/intelligence/sources` |
| `hexu_list_intelligence_items` | List intelligence feed items | `source`, `kind` (`advisories`/`all`/`kev`/`malware`/`scores`), `matched_only`, `sort` (`recent`/`impact`/`due_date`/`epss`/`id`), `q`, `limit`, `offset` | `GET /api/v1/intelligence/items` |
| `hexu_list_intelligence_matches` | List intelligence matches | `project_id`, `signal` (`all`/`kev`/`high_epss`/`crit_high`), `source`, `ecosystem`, `sort` (`priority`/`epss`/`severity`/`recent`), `q`, `limit`, `offset` | `GET /api/v1/intelligence/matches` |
| `hexu_list_finding_assessments` | List finding assessments | `project_id` *(required)* | `GET /api/v1/projects/{id}/finding-assessments` |
| `hexu_list_sboms` | List SBOM exports | `project_id`, `limit`, `offset` | `GET /api/v1/sboms` |
| `hexu_get_portfolio_report` | Get portfolio compliance report | none | `GET /api/v1/reports/portfolio` |
| `hexu_get_project_report` | Get project compliance report | `project_id` *(required)* | `GET /api/v1/projects/{id}/report` |
| `hexu_list_project_workspaces` | List project monorepo workspaces | `project_id` *(required)* | `GET /api/v1/projects/{id}/workspaces` |
| `hexu_list_portfolio_campaigns` | List portfolio update campaigns | `limit` (max 100, default 25) | `GET /api/v1/updates/portfolio/campaigns` |
| `hexu_list_update_requests` | List update requests | `project_id`, `limit` | `GET /api/v1/update-requests` |
| `hexu_get_update_schedule` | Get update schedule | `project_id` *(required)* | `GET /api/v1/projects/{id}/update-schedule` |
| `hexu_list_credential_grants` | List brokered credential grants | `project_id`, `limit` | `GET /api/v1/credential-grants` |
| `hexu_get_dependency_graph` | Get project dependency graph | `project_id` *(required)*, `snapshot_id` | `GET /api/v1/projects/{id}/dependency-graph` |
| `hexu_list_remediation_plans` | List remediation plans | `project_id`, `status` (`draft`/`in_progress`/`verifying`/`verified`/`failed`/`cancelled`), `limit` | `GET /api/v1/remediation-plans` |
| `hexu_get_remediation_plan` | Get remediation plan | `remediation_plan_id` *(required)* | `GET /api/v1/remediation-plans/{id}` |
| `hexu_get_severity_policy` | Get severity scoring policy | none | `GET /api/v1/intelligence/policy` |
| `hexu_list_risk_acceptances` | List risk acceptances | `project_id`, `status` (`pending`/`approved`/`rejected`/`cancelled`/`revoked`), `limit` | `GET /api/v1/risk-acceptances` |
| `hexu_get_risk_acceptance` | Get risk acceptance request | `risk_acceptance_id` *(required)* | `GET /api/v1/risk-acceptances/{id}` |
| `hexu_list_org_members` | List organization members | none | `GET /api/v1/org/members` |
| `hexu_list_teams` | List teams | none | `GET /api/v1/teams` |
| `hexu_get_team` | Get team | `team_id` *(required)* | `GET /api/v1/teams/{id}` |
| `hexu_get_observability_status` | Get observability status | none | `GET /api/v1/observability/status` |
| `hexu_get_fleet_status` | Get HA fleet status | none | `GET /api/v1/fleet/status` |
| `hexu_list_agent_workers` | List remediation agent workers | none | `GET /api/v1/agent-workers` |
| `hexu_list_agent_tasks` | List remediation agent tasks | `project_id`, `status` (`queued`/`running`/`proposed`/`approved`/`rejected`/`pr_opened`/`failed`/`cancelled`), `limit` | `GET /api/v1/agent-tasks` |
| `hexu_get_agent_task` | Get remediation agent task | `agent_task_id` *(required)* | `GET /api/v1/agent-tasks/{id}` |
| `hexu_get_github_app_status` | Get GitHub App status | none | `GET /api/v1/github-app/status` |
| `hexu_list_connections` | List provider connections | none | `GET /api/v1/connections` |
| `hexu_list_audit_events` | List audit events | `action`, `q`, `limit`, `offset` - requires admin/owner API token | `GET /api/v1/audit-events` |
| `hexu_list_webhook_deliveries` | List webhook deliveries | `limit` | `GET /api/v1/webhook-deliveries` |

## Opt-in write tools (7)

All require `HEXU_MCP_ENABLE_WRITE=true`; server-side scopes still apply.

| Tool | Title | Parameters | Upstream | Required scope |
| --- | --- | --- | --- | --- |
| `hexu_reconcile_github_app` | Reconcile GitHub App installations | `app_id` | `POST /api/v1/github-app/reconcile` | admin `write` |
| `hexu_sync_connection` | Sync provider connection | `connection_id` *(required)* | `POST /api/v1/connections/{id}/sync` | `write` |
| `hexu_queue_agent_task` | Queue propose-only remediation agent task | `project_id` *(required)*, `title` *(required, 3-140 chars)*, `objective` *(required, 10-4000 chars)*, `provider` (`command`/`claude-code`/`codex`), `remediation_plan_id`, `target_paths` (comma-separated) | `POST /api/v1/projects/{id}/agent-tasks` | `agent:write` |
| `hexu_cancel_agent_task` | Cancel remediation agent task | `agent_task_id` *(required)*, `reason` | `POST /api/v1/agent-tasks/{id}/cancel` | `agent:write` |
| `hexu_quick_scan_project` | Quick OSV scan project | `project_id` *(required)* | `POST /api/v1/projects/{id}/scans/quick` | `write` (maintain) |
| `hexu_open_security_pr` | Open GitHub security fix PR | `project_id` *(required)*; either `group_ecosystem` (`npm`/`golang`/`cargo`/`pypi`/`maven`/`gem`/`composer`/`all`) or `package_name` + `source_path`; optional `ecosystem`, `target_version` | `POST /api/v1/projects/{id}/automation/open-pr` | `write` |
| `hexu_open_security_issue` | Open GitHub security tracking issue | `project_id` *(required)*, `mode` (`package`/`digest`), `package_name`, `ecosystem`, `source_path`, `min_severity` (`critical`/`high`/`medium`/`low`/`all`) | `POST /api/v1/projects/{id}/automation/open-issue` | `write` |

Notes:

- `reachability` filters findings by call-graph/import evidence
  (`reachable`, `imported`, `unreachable`, `unknown`; migration `0049`) on
  `hexu_list_portfolio_findings` and `hexu_list_portfolio_advisories`
  (upstream `?reachability=`). It composes with `exposure` and never
  fabricates evidence: unknown stays unknown.
- `hexu_open_security_pr` validates client-side: provide `group_ecosystem`
  or both `package_name` and `source_path`.
- `hexu_open_security_issue` is refused with `disclosure_confidential`
  when the project keeps vulnerability detail out of GitHub (the default
  for public repositories).
- Agent-task write tools are propose/cancel only; approval stays in the
  authenticated UI/API admin flow.

## Verification

`internal/mcp/server_test.go` covers tool listing by mode, argument
validation, and upstream error handling. Live runtime proof:
`scripts/verify_agents.py` (with `HEXU_VERIFY_MCP`), part of
`./scripts/verify --runtime`.
