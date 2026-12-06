# Isolated remediation agent worker (`hexu-agent-worker`, `hexu.agent.v1`)

`cmd/hexu-agent-worker` executes pluggable coding/remediation agents outside `hexu-api` behind two-phase human approval gates.

## Trust boundary

1. **Propose phase (`phase = "propose"`)**:
   - Claims queued tasks matching both worker `phases` and `providers` capabilities (`command`, `claude-code`, `codex`).
   - Materializes immutable repository snapshots (`GET /api/v1/agent-worker/runs/:id/materialize`) into a fresh mode-`0700` workspace (`defer os.RemoveAll`).
   - Strictly receives **zero repository or GitHub credentials**. Calling `/agent-worker/runs/:id/credentials` during `propose` returns `403 propose_credentials_forbidden`.
   - Subprocesses run with `Setpgid: true` and an allowlisted environment stripping all `HEXU_*` API/worker credentials.
   - Returns structured `hexu.agent.proposal.v1` changes validated fail-closed for path bounds, target-path scoping, workflow/`.git` file protection, max file/diff byte bounds, and secret-prefix checks.

2. **Human approval gate**:
   - `POST /api/v1/agent-tasks/:id/approve` requires `admin` role AND `admin` API token scope (or interactive admin session).
   - API tokens holding `agent:write` can queue propose tasks or cancel active tasks (including via opt-in `HEXU_MCP_ENABLE_WRITE=true` in `hexu-mcp`), but can never self-approve proposals.
   - Promotion to `phase = "apply"` binds the exact 64-hex `proposal_digest`. Mismatches return `409 approval_conflict`.

3. **Apply phase (`phase = "apply"`)**:
   - Disabled by default (`HEXU_AGENT_WORKER_ALLOW_APPLY=false` fails closed).
   - Mints one short-lived, single-repository `brokered-pr-write` GitHub token (`contents: write`, `pull_requests: write`; workflows/actions/admin/secrets forbidden) scoped to the active run lease.
   - Immediately revokes (`DELETE /installation/token`) and wipes sealed ciphertext upon worker call, run completion, task cancellation, or lease expiry.
   - Secret values are redacted from error messages and `log_excerpt`.
