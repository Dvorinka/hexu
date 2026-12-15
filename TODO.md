# HEXU active backlog

Synced with [docs/product/roadmap.md](docs/product/roadmap.md). Shipped
history (Phases 0-6, schema `0001`..`0046`, build `0.3.0`) lives in the
roadmap and [CHANGELOG.md](CHANGELOG.md); the machine-readable ledger is
[docs/development/execution-state.json](docs/development/execution-state.json).
Update all three in the same commit when a milestone changes state.

Last updated: 2026-12-15 (Wave 4 docs/UI lane, `v0.4.0`).

## Operating rules

- No fake repository connections, scan results, dependency rows, intelligence
  data, or dead actions.
- No package-manager, repository, scanner, updater, or agent code executes
  inside `hexu-api`; execution belongs in the isolated external workers.
- KERN is a pattern source only, never a runtime dependency.
- Every schema change is a new goose migration; never edit applied migrations.
- Verification gate: `just test`; runtime-affecting milestones also require
  `./scripts/verify --runtime`.

## Active: Phase 7 (`v0.4.0`) - UI craft & control surfaces (Wave 4-5)

- [ ] Layered `paper`/`ink` form primitives in `ui.tsx`: `Field`,
  `FormGrid`, `CheckRow`, `Disclosure`, `Subpanel` (see
  [docs/product/visual-system.md](docs/product/visual-system.md) for the
  shipped-vs-planned split).
- [ ] Telemetry kit additions: `FleetCapacityMeter`, `ScanCadenceChart`,
  `LicenseBreakdownBar` (joining shipped `EcosystemSpectrum`, `EPSSMeter`,
  `BlastRadiusBar`, `RiskSpectrumBar`).
- [ ] `SlideDrawer` inspector rollout across projects/scans/settings routes.
- [ ] Browser-verify desktop (~1440px) and phone (~390px), light and ink,
  zero horizontal overflow.
- [ ] Bump `internal/buildinfo` version `0.3.0` -> `0.4.0` at release cut
  (docs lane deliberately does not touch Go).

## Next: Phase 8 (`v0.5.0`)

- [ ] Sandboxed MIT lockfile-regeneration remediation worker
  (`npm`/`pnpm`/`yarn`/`bun`/`go`/`cargo`/`uv`) for 1-click green Fix PRs
  without the AGPL Renovate dependency; lift the Phase 5 manifest-only PR
  restriction for lockfile-pinned ecosystems.
- [ ] Native GitHub Check Runs and GitLab/Gitea PR diff gating comments from
  Org Policy verdicts.
- [ ] Event-driven alerting: KEV matches, `MAL-*` advisories, expiring risk
  acceptances, SLA breaches, digest batches.
- [ ] Notification adapters: PagerDuty, Discord, Microsoft Teams, Linear,
  Jira (existing Slack/signed-webhook/SMTP email modes unchanged).

## Later: Phase 9 (`v0.6.0`)

- [ ] Reachability: Go `govulncheck` symbol reachability; JS/TS/Python
  import reachability tags.
- [ ] OCI container image scanning workers (Trivy/Grype/Syft over pinned
  digests from registry connections).
- [ ] `endoflife.date` EOL runtime/framework tracking in findings + policy.
- [ ] OpenSSF Scorecard adapter (revisit ADR 0003); npm/PyPI
  install-script/typosquat supply-chain signals.

## Later: Phase 10 (`v1.0.0`)

- [ ] SAML 2.0 and SCIM 2.0 provisioning alongside OIDC SSO.
- [ ] Historical posture snapshots; executive SLA/MTTR burndown trend packs.
- [ ] Signed offline air-gap scanner/intelligence bundles.
- [ ] SIEM audit streaming (Syslog/OTLP/Webhook).
- [ ] Multi-tenant isolation hardening; Helm chart.
