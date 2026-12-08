# CI/CD & Dual-Mode `hexu` CLI Integration

HEXU ships as a single static CLI binary (`cmd/hexu`) that operates cleanly in two modes:

1. **Standalone Serverless CI Mode** — runs in GitHub Actions, GitLab CI, KERN CI, or local workstations with **zero database or control-plane infrastructure**. Parses lockfiles/manifests (`package-lock.json`, `pnpm-lock.yaml`, `go.mod`/`go.sum`, `requirements.txt`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Cargo.lock`), queries OSV `/v1/querybatch` (or runs fully offline via `--offline`), detects leaked secrets (always `[redacted]`), checks Dockerfile / GitHub Actions / Kubernetes misconfigurations, filters via OpenVEX & baseline diffs, and emits JSON, SARIF 2.1.0, CycloneDX/SPDX SBOMs, and Markdown step summaries.
2. **Connected Control-Plane Mode** — authenticates once via browser device authorization (`hexu connect`) or scopes a CI token (`HEXU_TOKEN`) and streams normalized evidence + redacted observations to `POST /api/v1/ci/ingest`, where HEXU persists immutable artifacts, correlates KEV/EPSS intelligence mirrors, evaluates org-wide OpenVEX triage decisions, and enforces the server policy gate.

## Developer Authentication (`hexu connect`)

```sh
hexu connect --url https://hexu.example.invalid
```

`hexu connect` initiates an OAuth2-style device flow (`POST /api/v1/auth/device`), displays a one-time verification code (`XXXX-XXXX`) and approval URL (`/cli-auth?code=...`), waits for an interactive browser session to approve scopes at `/api/v1/auth/device/approve` (rejecting non-interactive API tokens), performs single-use AES-GCM token pickup at `/api/v1/auth/device/poll`, verifies `/api/v1/auth/me`, and saves the named profile under `~/.config/hexu/config.json` (mode `0600`).

For automated environments, authenticate with `HEXU_URL` and `HEXU_TOKEN` (or `hexu connect --url ... --token ...`).

## Standalone CI Scan

```sh
hexu ci scan . \
  --fail-on high \
  --sarif hexu.sarif \
  --sbom hexu.cdx.json \
  --vex hexu.vex.json \
  --baseline previous.sarif \
  --only-new
```

Exit codes:

- `0`: scan succeeded and policy gate passed (or no `--fail-on` configured)
- `2`: scan succeeded but findings/observations met or exceeded `--fail-on`
- `1`: invalid configuration, missing target, upload auth error, or runtime failure

When `$GITHUB_STEP_SUMMARY` or `$KERN_STEP_SUMMARY` is defined, `hexu ci scan` appends the Markdown report summary automatically unless `--step-summary=false`.

Go modules: `replace` directives in each `go.mod` are applied, so findings name the module code that is actually built. A replacement by a local directory has no published version, so it is reported as a warning instead of being matched. For every `go.mod` the scan also reports the Go standard library (`pkg:golang/stdlib@<version>`) at the toolchain the build uses: `go env GOVERSION` in the module directory, never below the module's `go` or `toolchain` minimum. Run the scan in the job that builds the module, with the same Go installed. Without a Go toolchain on `PATH` the scan warns instead of guessing from `go.mod`, whose lines are only minimums. `--offline` sets `GOTOOLCHAIN=local`, so no toolchain is downloaded.

## Connected CI Scan (`--upload`)

```sh
HEXU_URL=https://hexu.example.invalid \
HEXU_TOKEN=hexu_... \
hexu ci scan . \
  --upload \
  --fail-on high \
  --sarif hexu.sarif \
  --sbom hexu.cdx.json
```

When `--upload` is passed:

1. Normalized packages, OSV findings, and strictly `[redacted]` secret/misconfig observations are submitted to `POST /api/v1/ci/ingest`.
2. HEXU resolves the repository (or creates an org project when the token belongs to an admin/owner), stores immutable normalized evidence artifacts, persists the scan runs, triggers `RebuildIntelligenceMatches`, evaluates active org OpenVEX assessments and EPSS/KEV escalation policy, and returns `project_url` + the policy gate result.
3. Unredacted observation values (`redacted_match != "[redacted]"`) are rejected fail-closed with HTTP `400`.
4. `commit_sha` must be the 40-hex git commit of the scanned checkout (from `GITHUB_SHA`, `CI_COMMIT_SHA`, `git rev-parse HEAD`, or `--commit`); any other value is rejected with HTTP `400`.
5. The upload becomes the project's latest posture only when its branch is the project's default branch and it is not a pull-request run. Pull-request and feature-branch uploads are stored and gated, but dashboards keep showing the default branch.

## Configuration File (`.hexu.yml`)

Place `.hexu.yml` at repository root (CLI flags override file values):

```yaml
fail_on: high
scan_types:
  - dependency-vulnerabilities
  - secret-detection
  - misconfiguration-detection
ignore_paths:
  - "**/*_test.go"
  - "**/testdata/**"
ignore_rules:
  - HEXU-GHA-002
ignore_vulns:
  - GHSA-example-1234
vex: hexu.vex.json
baseline: baseline.sarif
offline: false
```

## GitHub Actions

```yaml
- uses: Dvorinka/hexu@main
  with:
    fail-on: "high"
    sarif: "hexu.sarif"
    sbom: "hexu.cdx.json"
    upload: "true"
    url: ${{ vars.HEXU_URL }}
    token: ${{ secrets.HEXU_TOKEN }}
```

## GitLab CI

```yaml
hexu_scan:
  image:
    name: hexu-ci:latest
    entrypoint: [""]
  script:
    - hexu ci scan . --fail-on high --json hexu-report.json --sbom hexu.cdx.json
  artifacts:
    when: always
    paths:
      - hexu-report.json
      - hexu.cdx.json
```

## KERN CI

Run the CLI directly in any KERN workflow step (the CLI writes Markdown to `$KERN_STEP_SUMMARY` automatically when exported):

```sh
hexu ci scan . --upload --url "$HEXU_URL" --token "$HEXU_TOKEN" --fail-on high --sarif hexu.sarif
```
