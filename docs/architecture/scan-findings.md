# Scan findings persistence

Date: 2026-12-04. Status: implemented and runtime-verified for the `dependency-vulnerabilities` / OSV-Scanner slice (roadmap S3). Raw and normalized artifacts remain the immutable source of truth; the tables below are a queryable index of exactly one run's normalized output.

## Schema (migration `0006_scan_findings.sql`)

- `scan_evidence` — one row per succeeded scan run: `scan_type`, normalized `schema`, `normalized_sha256` (the artifact digest the rows were derived from), exact `package_count` / `finding_count`, `truncated`, `warnings`, `finished_at`.
- `scan_packages` — every package row in the normalized output, including zero-vulnerability packages (this is why the adapter uses `--all-packages`). Unique per `(run, purl, source_path)`.
- `scan_findings` — one row per `(run, package_purl, vulnerability_id, source_path)` with aliases, summary, severity string as reported, published/modified, fixed versions, group ids, the optional `called` analysis flag, compact affected-range evidence, and HEXU's independent `range_evaluation` verdict.

All three cascade from the scan run/org/project. Rows are never updated.

## Ingestion rules

Ingestion happens inside `CompleteScanRun`'s transaction, only for `succeeded` results. A succeeded result **cannot** be recorded without evidence.

1. Raw and normalized artifacts must already pass the existing digest/size/namespace verification.
2. The normalized artifact is read once, its SHA-256 is recomputed against the contract reference, and it is decoded strictly (unknown fields, trailing data, `null` arrays rejected).
3. Schema must be `hexu.scan.normalized.v1`, `scan_type` must equal the leased scan type, and package/finding/warning counts must equal the result summary.
4. Text fields are bounded and NUL-free; packages and findings must be unique; every finding must reference a package in the same document and source path.
5. Any violation is `422 invalid_normalized_output`. Nothing is repaired or guessed; the run stays active (the worker's lease eventually expires and the request is retried or fails per existing lease policy) and no rows are written.
6. Normalized output above 64 MiB or 200,000 rows per table is rejected rather than partially indexed.

Failed and cancelled runs persist no evidence (they have no trustworthy normalized output). Because the evidence insert and terminal status are one transaction, retries and duplicate completions cannot produce partial or double rows: a second completion hits the existing "already terminal" conflict.

## Commit, branch, and project posture (migration `migrations/0040_scan_evidence_branch.sql`)

Each `scan_evidence` row records the `commit_sha` it describes (a 40-hex git commit or empty), the `branch`, and `on_default_branch`.

- Snapshot scans take the commit and branch from the scanned default-branch inventory snapshot.
- CI uploads (`POST /api/v1/ci/ingest`) take them from the client-attested `commit_sha` and `branch`. A `commit_sha` that is not a 40-hex git commit is rejected with `400`. Archive digests and CI run ids are never stored as commits.
- An upload counts toward posture only when its branch equals the project's default branch and it has no `pr_number`.

Every "latest scan" rollup (portfolio report, project report, portfolio findings, intelligence matches, dependency index, SBOM catalog `latest_only`, automation freshness) reads only `on_default_branch` evidence. Pull-request and feature-branch uploads stay queryable per scan, and their diffs use the latest default-branch evidence as the base. Rows written before the migration default to `on_default_branch = true`.

## Merge semantics (resolved decision)

Findings are **not** merged across manifests. The same vulnerable `package@version` in two lockfiles produces two findings, one per `source_path`, so no source evidence is lost. Duplicate rows for the *same* source path (for example OSV emitting a manifest twice) merge: aliases, fixed versions, and group ids are unioned; scalar fields keep the first non-empty value.

This fixes a defect in the first S1 normalization: findings were deduplicated by `purl|vulnerability_id` only, so a package present in two manifests kept whichever source path was seen first. The key now includes the stable source path; `TestNormalizeKeepsOneFindingPerSourcePath` covers it. Normalized schema version is unchanged (no field added or removed); counts for multi-manifest inputs can increase.

No cross-run merging exists either. Each endpoint names the exact run that produced its rows. There is no "current vulnerability state" aggregate, no suppression, no deduplication across scans, and no severity normalization (the severity string is stored as the scanner reported it).


## Non-package observations (migration `0018_scan_observations.sql`)

Secret- and misconfiguration-detection evidence is intentionally **not** forced into `scan_findings`: it has rule and location identity but no package version, affected range, fixed version, or vulnerability assessment semantics. `hexu.scan.observations.v1` therefore carries `input_scope` plus `observations` rows. Secret scans use input scope `dependency-manifest-lockfiles-dockerfiles-terraform-kubernetes-cloudformation`; this is not whole-repository secret scanning. Misconfiguration scans use input scope `dockerfiles-terraform-kubernetes-cloudformation`; this is not arbitrary/full-IaC scanning; only confirmed config rows are materialized. File-level misconfiguration rows use line zero instead of inventing a line.

`scan_observations` stores rule id, kind, category, title, severity, source path, line range, scanner-native offset, and `redacted_match`. `scan_evidence.package_count` is zero and `finding_count` is the observation count because the terminal-result summary has no separate observation field. Rows are inserted atomically with the run's terminal evidence exactly like package findings. Ingestion validates schema, scan type, input scope, counts, uniqueness, bounded NUL-free text, sane lines/offsets, and explicit redaction evidence.

Redaction is defense in depth. The worker removes Trivy line-context objects and canonicalizes every match to `[redacted]` before upload; the raw artifact schema is `trivy-json/v2-secret-redacted`. The API additionally rejects observation matches with no explicit redaction marker. HEXU never indexes raw secret bytes. Location evidence is intended to support rotation/revocation; it is not a credential value store.

Read API: `GET /api/v1/scan-requests/:id/observations?limit&offset` returns the evidence record plus a deterministic observation page for the exact run. There is no cross-run aggregation, project-level secret state, suppression/triage, or scan-to-scan observation diff yet.

## Read API (authenticated, org-scoped)

- `GET /api/v1/scan-requests/:id/findings?limit&offset` — evidence record + findings page for that request. `404 evidence_not_found` if the request has no persisted evidence (not run, failed, cancelled, or still running).
- `GET /api/v1/scan-requests/:id/packages?limit&offset` — packages page.
- `GET /api/v1/projects/:id/findings?limit&offset` — findings of the most recently finished succeeded dependency-vulnerability scan of the project. When no scan has succeeded, `evidence` is `null` and `findings` is empty; that means *unscanned*, never *clean*. Callers must read `evidence.finished_at`, `scan_request_id`, and `truncated`; a result may be stale relative to the repository.

Pagination follows the inventory API (`limit` 1–500, default 200). Order is deterministic: vulnerability id, package purl, source path.

## Affected-range evidence

Migration `0013_scan_finding_range_evidence.sql` persists two queryable projections of normalized OSV evidence:

- `affected_ranges` preserves the compact range events (`introduced`, `fixed`, `last_affected`, `limit`) for affected entries matching the scanned package name and ecosystem. Potentially huge explicit `versions` lists stay in the immutable raw/normalized artifacts rather than being copied wholesale into relational rows.
- `range_evaluation` is HEXU's independent verdict. `confirmed_declared_version` means the exact scanned version was explicitly enumerated; `confirmed_semver_range` and `not_affected_semver_range` result from applying the OSV evaluation algorithm to SEMVER events with `golang.org/x/mod/semver` precedence. `confirmed_ecosystem_range` and `not_affected_ecosystem_range` apply the same algorithm to ECOSYSTEM events with the ecosystem's own version ordering: PEP 440 for PyPI, Maven's version order, and the RubyGems, Packagist, NuGet and other orderings implemented by `github.com/google/osv-scalibr/semantic`, the comparators osv-scanner uses. GIT ranges, ecosystems without a known ordering, and versions that ordering rejects produce explicit `unaudited_*` verdicts, never a fabricated clean/vulnerable answer.

The scanner adapter still decides which OSV entries it reports. This lane independently explains whether the scanned version lies inside the range evidence attached to those entries; it does not infer new vulnerabilities for packages OSV omitted.

The same evaluator (`evidence.EvaluateAffected`) runs on every path: worker OSV-Scanner adapters, control-plane quick scans, and the `hexu ci` client. When alias records disagree, the strongest verdict and its ranges are kept. CI uploads keep a client verdict only if it is one HEXU defines; anything else is stored as `unaudited_no_range_evidence`.

## Execution labels

Scans that did not run in an isolated worker say so in their isolation record instead of claiming the worker contract:

- Quick scans: `network_policy: control-plane-in-process`, `credential_mode: control-plane`, egress limited to the OSV API host. The engine digest covers the HEXU build, commit, OSV endpoint, and normalized schema.
- CI uploads: `network_policy: client-attested`, `credential_mode: client-attested`. HEXU enforces only the upload size; the scan itself ran on the client's runner.

Scan requests cannot select these labels: the worker contract validator rejects them.

## Not implemented

Suppression/triage state for observations, severity normalization, CVSS parsing, cross-ecosystem version ordering for non-SEMVER ranges, project-level secret posture aggregation, observation diffs, broader IaC observations beyond the confirmed input types, and full-repository secret scanning.

## Verification

- `internal/api/scan_evidence_test.go`: valid, empty, null-array, schema, scan-type, unknown-field, trailing-data, truncated JSON, duplicate, orphan, missing-identity, NUL-byte, and summary-mismatch cases.
- `scripts/verify_scan_artifacts.py` (via `./scripts/verify --runtime`): control-plane fixture rejects four malformed/inconsistent normalized artifacts with 422 and leaves the run `running` with no evidence; the accepted fixture persists its exact warning. The real-manifest matrix (Go/npm/Python/Cargo, both isolation backends) then compares every persisted package and finding set to the normalized artifact bytes, asserts the evidence digest equals the artifact digest, and asserts the project endpoint resolves to the latest succeeded scan.
