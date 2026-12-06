# HEXU MCP server (`hexu-mcp`)

`hexu-mcp` is HEXU's official Model Context Protocol server. It speaks MCP
protocol revision `2025-11-25` over standard input/output using
newline-delimited JSON-RPC 2.0 messages. Standard output is reserved for MCP
protocol messages; configuration failures are written to standard error.

The server is only an authenticated client of the HEXU HTTP API. It does not
connect to PostgreSQL, execute scanners or remediation agents, or read
artifact bytes. By default it operates in strict **read-only mode** (40 tools);
four opt-in write tools (`hexu_queue_agent_task`, `hexu_cancel_agent_task`,
`hexu_reconcile_github_app`, `hexu_sync_connection`) are exposed behind
`HEXU_MCP_ENABLE_WRITE=true` and server-side token scopes (`agent:write` for
agent tasks; org admin/owner `write` scope for GitHub App/connection sync). Human
approval (`/approve`) is never exposed via MCP.

## Build

```sh
just backend-build
```

The executable is written to `bin/hexu-mcp`. It has no command-line flags.

## Credentials and configuration

The server requires a HEXU API token with the `read` scope. HEXU enforces token scopes server-side: read-only tokens cannot mint tokens, administer workers, or mutate scan/intelligence state. Every token use also updates the token's server-side `last_used_at` audit metadata. The server requires:

- `HEXU_SERVER`: absolute `http` or `https` base URL, without credentials,
  query parameters, or a fragment. Example: `https://hexu.example.com`.
- `HEXU_API_TOKEN`: a HEXU bearer API token. Use a token created with only the
  `read` scope for default MCP use, or add `agent:write` only when enabling
  opt-in propose/cancel agent actions.
- `HEXU_MCP_ENABLE_WRITE`: optional boolean (`false` default). Set `true` only
  to expose `hexu_queue_agent_task` and `hexu_cancel_agent_task` (which still
  require server-side `agent:write` token scope).

Environment variables take precedence. If either value is absent, `hexu-mcp`
reads the JSON object `{"server":"...","token":"..."}` from
`HEXU_MCP_CONFIG`, or from `~/.config/hexu/config.json` when
`HEXU_MCP_CONFIG` is unset. This is the same schema written by `hexu login`,
but `hexu login` currently creates a full-scope CLI token; for routine MCP use,
prefer a separately created read-scoped token. The file must not be readable
by group or others (mode `0600`); insecure permissions, malformed JSON, and
unknown fields are fatal startup errors.

Example dedicated configuration:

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

Do not commit the config file or token. `hexu-mcp` never intentionally writes
the token to standard output or standard error, redacts exact token occurrences
in upstream JSON and upstream error text, and uses the token only in the
upstream `Authorization: Bearer` header.

## MCP client configuration

Most MCP clients launch a command and communicate over stdio. The exact client
schema varies, but the server entry is equivalent to:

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

If the client supports inheriting the parent environment or launching a shell
wrapper, prefer `HEXU_MCP_CONFIG` plus a mode-0600 file over placing the token
directly in the client configuration.

After startup, the client must perform the normal MCP lifecycle: send
`initialize`, wait for the response, then send the
`notifications/initialized` notification before calling operational methods.
The server implements `ping`, `initialize`, `tools/list`, and `tools/call`.
Unknown notifications are ignored as required by JSON-RPC; unknown request
methods return `-32601`, malformed JSON returns `-32700`, invalid requests
return `-32600`, and invalid request parameters or unknown tools return
`-32602`.

## Tools

All tools are marked read-only, non-destructive, and idempotent. UUID arguments
must be canonical UUID strings. Integer pagination arguments are validated
before any upstream request.

| Tool | Required arguments | Optional arguments | HEXU API data |
| --- | --- | --- | --- |
| `hexu_overview` | none | none | organization overview counts |
| `hexu_list_projects` | none | none | visible projects |
| `hexu_get_project_inventory` | `project_id` | `limit` 1-500 default 200, `offset` 0-1000000 default 0 | latest repository inventory, ingestion evidence, and one dependency page |
| `hexu_list_jobs` | none | `limit` 1-200 default 100 | recent control-plane jobs |
| `hexu_get_job` | `job_id` | none | one job |
| `hexu_list_scan_requests` | none | `limit` 1-200 default 100 | recent scan requests |
| `hexu_get_scan_request` | `scan_request_id` | none | scan request, artifact metadata, and run attempts |
| `hexu_list_scan_findings` | `scan_request_id` | `limit` 1-500 default 200, `offset` 0-1000000 default 0 | one bounded finding page |
| `hexu_list_scan_packages` | `scan_request_id` | `limit` 1-500 default 200, `offset` 0-1000000 default 0 | one bounded package-evidence page |
| `hexu_list_project_findings` | `project_id` | `limit` 1-500 default 200, `offset` 0-1000000 default 0 | findings from the latest successful dependency-vulnerability scan |
| `hexu_get_scan_diff` | `scan_request_id` | none | scan-to-scan finding diff |
| `hexu_list_scan_artifacts` | `scan_request_id` | none | artifact metadata only, never artifact bytes |
| `hexu_list_intelligence_sources` | none | none | source license, attribution, redistribution class, provenance, and sync state |
| `hexu_list_intelligence_matches` | none | `project_id`, `limit` 1-500 default 200, `offset` 0-1000000 default 0 | deterministic latest-scan KEV/EPSS matches and exploit-likelihood evidence |
| `hexu_list_finding_assessments` | `project_id` | none | governed VEX finding assessments |
| `hexu_list_sboms` | none | `project_id`, `limit` 1-200 default 50, `offset` 0-1000000 default 0 | persisted CycloneDX/SPDX-exportable scan catalog |
| `hexu_get_portfolio_report` | none | none | org-wide scan, SBOM, severity, KEV, and active VEX posture |
| `hexu_get_project_report` | `project_id` | none | project compliance evidence bundle (`hexu.report.project.v1`) |
| `hexu_list_project_workspaces` | `project_id` | none | monorepo workspace directories and change state since the last completed update plan |
| `hexu_list_portfolio_campaigns` | none | `limit` 1-100 default 25 | portfolio-scale incremental update planning campaigns and request rollups |
| `hexu_list_update_requests` | none | `project_id`, `limit` 1-200 default 100 | dry-run update plans, approvals, and PR evidence (`hexu.update.v1`) |
| `hexu_get_update_schedule` | `project_id` | none | project recurring update schedule, grouping policy, and sanitized policy (`hexu.update.v1`) |
| `hexu_list_credential_grants` | none | `project_id`, `limit` 1-200 default 100 | secret-free brokered repository credential grant audit records |
| `hexu_get_dependency_graph` | `project_id` | `snapshot_id` | verified dependency graph nodes, parent-child edges, and license totals |
| `hexu_list_remediation_plans` | none | `project_id`, `status`, `limit` 1-200 default 50 | remediation plans and verification outcomes |
| `hexu_get_remediation_plan` | `remediation_plan_id` | none | single remediation plan with targeted baseline findings |
| `hexu_get_severity_policy` | none | none | organization EPSS thresholds, severity escalation floors, and scoring weights |
| `hexu_list_risk_acceptances` | none | `project_id`, `status`, `limit` 1-200 default 50 | governed bulk risk-acceptance and false-positive suppression workflow requests |
| `hexu_get_risk_acceptance` | `risk_acceptance_id` | none | single risk-acceptance request with bound finding items |
| `hexu_list_org_members` | none | none | organization members and their organization roles |
| `hexu_list_teams` | none | none | access-control teams with member and repository grant counts |
| `hexu_get_team` | `team_id` | none | team detail, assigned members, and repository ACL grants |
| `hexu_get_observability_status` | none | none | secret-free OTLP/HTTP trace export health, metrics auth posture, and live queue/worker counts |
| `hexu_get_fleet_status` | none | none | active control-plane scheduler leadership, worker pool slot capacity/demand, and scan worker liveness/drain status |
| `hexu_list_agent_workers` | none | none | isolated remediation agent workers and declared provider/phase capabilities |
| `hexu_list_agent_tasks` | none | `project_id`, `status`, `limit` 1-200 default 50 | remediation agent tasks (`hexu.agent.v1`) |
| `hexu_get_agent_task` | `agent_task_id` | none | single remediation agent task, proposal, run history, and task-scoped credential grants |
| `hexu_get_github_app_status` | none | none | registered GitHub Apps, installation/webhook URLs, and GitHub connection status |
| `hexu_list_connections` | none | none | connected GitHub, GitLab, Gitea, and Forgejo integration connections (secret-free) |
| `hexu_list_webhook_deliveries` | none | `limit` 1-200 default 100 | recent verified webhook deliveries across repository providers |
| `hexu_reconcile_github_app` *(opt-in write)* | none | `app_id` | refresh GitHub App metadata from GitHub API, adopt/update installations, and queue sync (`HEXU_MCP_ENABLE_WRITE=true`) |
| `hexu_sync_connection` *(opt-in write)* | `connection_id` | none | enqueue repository synchronization for a connected provider (`HEXU_MCP_ENABLE_WRITE=true`) |
| `hexu_queue_agent_task` *(opt-in write)* | `project_id`, `title`, `objective` | `provider`, `remediation_plan_id`, `target_paths` | enqueue a propose-only remediation agent task (`HEXU_MCP_ENABLE_WRITE=true` + `agent:write` scope) |
| `hexu_cancel_agent_task` *(opt-in write)* | `agent_task_id` | `reason` | cancel a non-terminal remediation agent task (`HEXU_MCP_ENABLE_WRITE=true` + `agent:write` scope) |

Successful calls return both:

- `structuredContent`: the HEXU API JSON object (or metadata-only artifact
  projection for `hexu_list_scan_artifacts`); and
- concise text in `content`.

Validation failures, upstream HTTP failures, network failures, malformed
upstream JSON, and unexpected upstream response shapes are returned as MCP tool
execution errors: a successful JSON-RPC response whose result has
`isError: true` and a bounded single-line text message. They are not process
crashes and are not confused with protocol errors.

## Read-only & opt-in write boundaries

By default, all 40 exposed tools are strictly read-only (`HEXU_MCP_ENABLE_WRITE=false`).
Setting `HEXU_MCP_ENABLE_WRITE=true` adds `hexu_reconcile_github_app`,
`hexu_sync_connection`, `hexu_queue_agent_task`, and `hexu_cancel_agent_task`
(44 total), gated server-side by token scopes (`write` + admin role for
GitHub App/connection sync; `agent:write` + repository `maintain` ACLs for
agent tasks). There is intentionally no MCP tool to create scan requests, approve
agent proposals or apply PRs (`POST /agent-tasks/:id/approve` requires `admin`
role + `admin` token scope outside `agent:write`), mutate VEX assessments,
download artifact bytes, or administer users/teams/tokens.
