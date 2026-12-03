# Product opportunities

Access date: 2026-12-03.

## Priority 0

1. **Cross-provider self-hosted control plane** — GitHub/GHES, GitLab/self-managed, Bitbucket, Azure DevOps, Gitea/Forgejo and plain Git. Commercial platforms are usually GitHub/GitLab-centered.
2. **Continuous re-evaluation** — inventory ingestion and intelligence matching are separate. New advisories must trigger re-evaluation without forcing every repository through a full scan.
3. **License-aware local intelligence mirror** — air-gap bundles, source freshness, provenance, attribution and restricted-source opt-in.
4. **VEX/triage lifecycle** — issuer trust, evidence, scope, expiry, conflict detection, supersession and audit. Suppression must never silently erase evidence.
5. **Remediation orchestration** — Renovate executes; TORQ owns grouping, policy, evidence, scheduling, merge-confidence context and portfolio analytics.
6. **Regulated/offline deployment** — signed intelligence/scanner database bundles, no mandatory telemetry, explicit egress requirements.

## Priority 1

7. **Dependency knowledge graph and blast radius** — package URL, CPE, repository, artifact digest, image, deployment, owner and environment relationships.
8. **Monorepo/incremental scan planning** — scan only affected packages, shallow clones, cached resolution, baseline asynchronous scans.
9. **Agent-safe dependency operations** — read-only MCP by default, scoped write approvals, dry-run plans, signed audit. Never expose raw credentials.
10. **Evidence/compliance exports** — raw SBOM/scans/advisories, scanner config, intelligence snapshot IDs, VEX decisions, remediation timelines and license attribution.

## Non-goals for v1

Do not build a new Renovate, a new Trivy/Grype/Syft, multi-language call-graph reachability, a malware-analysis corpus, a new SBOM schema, legal-grade license detection, an artifact repository, or unrestricted write-capable MCP.
