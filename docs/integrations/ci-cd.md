# CI/CD & Dual-Mode `hexu` CLI Integration

HEXU ships as a single static CLI binary (`cmd/hexu`) that operates cleanly
in two modes:

1. **Standalone Serverless CI Mode** - runs in GitHub Actions, GitLab CI,
   KERN CI, or local workstations with **zero database or control-plane
   infrastructure**. One single-pass directory scan parses every supported
   manifest/lockfile (`internal/deps`, `hexu-dependency-parser/5`), queries
   OSV `/v1/querybatch` (or runs fully offline via `--offline`), detects
   leaked secrets (always `[redacted]`), checks Dockerfile / GitHub
   Actions / Kubernetes misconfigurations, filters via OpenVEX & baseline
   diffs, and emits JSON, SARIF 2.1.0, CycloneDX/SPDX SBOMs, and Markdown
   step summaries.
2. **Connected Control-Plane Mode** - authenticates once via browser device
   authorization (`hexu connect`) or a CI token (`HEXU_TOKEN`) and streams
   normalized evidence + redacted observations to
   `POST /api/v1/ci/ingest`, where HEXU persists immutable artifacts,
   correlates KEV/EPSS/OSV-mirror intelligence, evaluates active OpenVEX
   assessments, and enforces the server gate.

## Parser matrix (`hexu-dependency-parser/5`)

`internal/deps/deps.go` (`Parse`) is the single source of truth; parsers are
pure file-format readers - no package-manager code executes and nothing
resolves against a network.

| Ecosystem | Files |
| --- | --- |
| npm | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v6/v9/v12, multi-document), `yarn.lock` (Classic & Berry), `bun.lock` |
| Go | `go.mod` (`replace` directives applied), `go.sum`; `hexu ci` also reports `pkg:golang/stdlib` at the build toolchain version |
| Python | `requirements*.txt`, `requirements.in`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock` |
| Cargo | `Cargo.toml` (incl. workspaces), `Cargo.lock` |
| Ruby | `Gemfile`, `Gemfile.lock` |
| PHP | `composer.json`, `composer.lock` |
| Maven/Gradle | `pom.xml`, `build.gradle`, `build.gradle.kts`, `libs.versions.toml`, `gradle.lockfile` |
| NuGet | `packages.lock.json`, `packages.config`, `Directory.Packages.props`, `*.csproj`, `*.fsproj`, `*.vbproj`, `*.nuspec` |
| Dart/Pub | `pubspec.yaml`, `pubspec.lock` |
| Terraform | `.terraform.lock.hcl` |
| GitHub Actions | workflow files under `.github/workflows/` (`IsGitHubActionsFile`) |
| Docker | `Dockerfile*` (`IsDockerfileFile`), Compose files (`IsDockerComposeFile`) image references |

Unknown formats return `Supported=false` with a warning - never a synthetic
empty inventory. Lockfile scope/exposure for `yarn.lock`/`Cargo.lock` (and
pnpm/bun graphs) is derived from graph reachability from the declaring
manifests (`internal/deps/lockscope.go`).

## Developer Authentication (`hexu connect`)

```sh
hexu connect --url https://hexu.example.invalid
```

`hexu connect` initiates an OAuth2-style device flow
(`POST /api/v1/auth/device`), displays a one-time verification code and
approval URL (`/cli-auth?code=...`), waits for an interactive browser
session to approve scopes at `/api/v1/auth/device/approve` (rejecting
non-interactive API tokens), performs single-use AES-GCM token pickup at
`/api/v1/auth/device/poll`, verifies `/api/v1/auth/me`, and saves the named
profile under `~/.config/hexu/config.json` (mode `0600`). For automated
environments use `HEXU_URL`/`HEXU_TOKEN` (or `--url`/`--token` flags).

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

Useful flags: `--offline`, `--osv-url`, `--json`, `--markdown`,
`--sbom-format cyclonedx|spdx`, `--no-vulns`, `--no-secrets`,
`--no-misconfig`, `--quiet`, `--step-summary=false`. The path argument may
appear before or after flags. When `$GITHUB_STEP_SUMMARY` or
`$KERN_STEP_SUMMARY` is set, the Markdown summary is appended automatically
unless `--step-summary=false`.

Exit codes:

- `0`: scan succeeded and policy gate passed (or no `--fail-on` configured)
- `2`: scan succeeded but findings/observations met or exceeded `--fail-on`
- `1`: invalid configuration, missing target, upload auth error, or runtime
  failure

Go modules: `replace` directives in each `go.mod` are applied, so findings
name the module actually built; local-directory replacements are reported as
warnings. The Go standard library is reported at `go env GOVERSION` in the
module directory, never below the module's `go`/`toolchain` minimum; without
a Go toolchain on `PATH` the scan warns instead of guessing. `--offline`
sets `GOTOOLCHAIN=local`.

## Connected CI Scan (`--upload`)

```sh
HEXU_URL=https://hexu.example.invalid \
HEXU_TOKEN=hexu_... \
hexu ci scan . --upload --fail-on high --sarif hexu.sarif --sbom hexu.cdx.json
```

1. Normalized packages, OSV findings, and strictly `[redacted]` secret/
   misconfig observations are submitted to `POST /api/v1/ci/ingest`.
2. HEXU resolves the repository (or creates an org project for admin/owner
   tokens), stores immutable normalized evidence artifacts, persists scan
   runs, rebuilds intelligence matches (including the local OSV mirror),
   evaluates OpenVEX assessments, and returns `project_url` + gate result.
3. Unredacted observation values are rejected fail-closed (HTTP `400`).
4. `commit_sha` must be the 40-hex git commit of the scanned checkout;
   any other value is rejected (HTTP `400`).
5. The upload becomes the project's latest posture only when its branch is
   the project's default branch and it is not a pull-request run
   (`0042_scan_evidence_branch.sql`).

## Configuration File (`.hexu.yml`)

Place `.hexu.yml` at the repository root (CLI flags override file values):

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

```sh
hexu ci scan . --upload --url "$HEXU_URL" --token "$HEXU_TOKEN" --fail-on high --sarif hexu.sarif
```

The CLI writes the Markdown summary to `$KERN_STEP_SUMMARY` automatically
when exported. See [docs/operations/performance.md](../operations/performance.md)
for offline/OSV-mirror tuning of CI scans.


## Reachability (`hexu ci scan`)

CI findings carry `reachability` (`reachable`/`imported`/`unreachable`/
`unknown`, migration `0049`) alongside exposure, computed locally in
`internal/ciscan/reachability.go`:

- **Go**: `govulncheck -json` call-graph evidence (`reachable` when the
  vulnerable symbol is called, `unreachable` when the call graph proves it is
  not); Go AST import/call scanning is the fallback when no govulncheck data
  is supplied.
- **JS/TS & Python**: static AST/import analysis — a package whose module is
  imported by scanned source is `imported`, otherwise `unknown` (never
  fabricated as unreachable from absence alone).

Reachability is filterable on the API and MCP (`?reachability=` on
`/findings` and `/findings/advisories`; see
[mcp.md](mcp.md)) and never changes severity — it prioritizes review.

## PR gate publishing (`publish-gate`)

With a connected server, publish the Org Policy verdict for a commit as a
native gate:

```sh
# API (write scope + maintain permission on the project)
POST /api/v1/projects/:id/policy/publish-gate
```

GitHub receives a native Check Run; GitLab/Gitea/Forgejo receive the
equivalent commit status + comment (`CheckRunWriter` mapping). Under
confidential disclosure (`effectiveDisclosure`, the default for public
repositories) the gate text omits advisory IDs, severities, and KEV/EPSS
detail. See [notifications.md](notifications.md).

## Signed air-gap bundles (`hexu airgap`)

```sh
hexu airgap keygen --out-dir <dir> [--force]
hexu airgap export --source <dir> --out <bundle.tar.gz> --private-key <key.pem>
hexu airgap verify --bundle <bundle.tar.gz> --public-key <key.pem>
hexu airgap import --bundle <bundle.tar.gz> --public-key <key.pem> --dest <dir>
```

`keygen` creates an Ed25519 key pair (`airgap-private.pem` /
`airgap-public.pem`, mode `0600`); `export` packs a source directory into a
`.tar.gz` bundle with a canonical `manifest.json` and an Ed25519 signature
over it (`internal/airgap`); `verify` checks signature and digests without
extracting; `import` verifies first, then extracts. Tampered bundles and
wrong public keys are refused.
