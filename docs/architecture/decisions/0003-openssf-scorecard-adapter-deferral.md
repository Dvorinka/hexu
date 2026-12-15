# ADR 0003: OpenSSF Scorecard adapter deferral

Status: superseded by opt-in supply-chain signal lane (migration 0049, `internal/supplychain/scorecard.go`).

> The `hexu.scan.v1` scanner stays offline/bounded as decided below — Scorecard is **not** a `hexu.scan.v1` adapter. Opt-in repository-health Scorecard queries now run via `POST /api/v1/projects/:id/supply-chain-signals/refresh` with `include_scorecard=true`, storing `scorecard` signals alongside EOL/install-script/typosquat signals. Originally accepted 2026-12-06; superseded for the opt-in lane in v1.0.0 (Phase 9).

## Context

The scanning roadmap required an explicit OpenSSF Scorecard evaluation/adapter decision. Scorecard is useful repository-health evidence, but it is not a dependency vulnerability scanner and does not fit HEXU's currently verified scanner input boundary. The implemented scan adapters consume immutable manifest/lockfile-only repository snapshot materialization. Scorecard's useful checks generally require a full repository checkout, repository-host API metadata, or a GitHub token; several checks also depend on live hosting-provider state rather than immutable source bytes alone.

Adding Scorecard now would either produce a weak partial check set mislabeled as repository health, or require broadening scanner input, credential, and egress policy before the credential broker and provider-abstraction lanes exist.

## Decision

Do not implement an OpenSSF Scorecard `hexu.scan.v1` adapter at this stage.

Re-evaluate Scorecard as a separate repository-health evidence lane after all of the following exist:

1. provider capability abstraction beyond GitHub repository inventory;
2. credential brokered, per-attempt read-only provider tokens;
3. a full-repository immutable checkout target distinct from manifest-only dependency materialization;
4. an explicit egress policy for the relevant provider API;
5. UI/API taxonomy that distinguishes repository-health evidence from vulnerability findings.

## Consequences

- HEXU does not fabricate partial Scorecard evidence from manifest-only input.
- Scanner sandbox egress and credential boundaries remain narrow.
- Scorecard remains a candidate adapter, not a rejected technology; the deferral is architectural rather than a judgement against the project.
- Grype and Trivy remain the correct next scanner adapters because they operate on the existing dependency-evidence model.
