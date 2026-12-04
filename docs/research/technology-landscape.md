# Technology landscape

Access date: 2026-12-03.

## Proven engines to integrate

- **Renovate** — update execution. Broad manager/provider support, powerful grouping/scheduling/presets/custom managers. AGPL-3.0-only. Source: https://github.com/renovatebot/renovate, https://docs.renovatebot.com/
- **Dependabot Core** — alternate update backend. MIT, but Docker/Ruby/native-helper architecture is operationally heavy. Source: https://github.com/dependabot/dependabot-core
- **OSV-Scanner** — language/package scanning, OSV/offline databases, CycloneDX/SPDX/SARIF output. Apache-2.0. Source: https://github.com/google/osv-scanner
- **Syft** — SBOM generation across images/filesystems/source. Apache-2.0. Source: https://github.com/anchore/syft
- **Grype** — SBOM/filesystem/image vulnerability matching with local DB, EPSS/KEV context and VEX input. Apache-2.0. Source: https://github.com/anchore/grype
- **Trivy** — broad vulnerability/misconfiguration/secret/license/SBOM scanner. Apache-2.0. Source: https://github.com/aquasecurity/trivy
- **OpenSSF Scorecard** — repository/package health heuristics. Apache-2.0. Source: https://github.com/ossf/scorecard
- **Dependency-Track** — continuous SBOM/component intelligence reference. Apache-2.0. Source: https://dependencytrack.org/

## Intelligence sources

- **OSV.dev** — primary distributed advisory substrate, API plus bulk exports. Data licenses are source-specific. https://google.github.io/osv.dev/
- **GitHub Advisory Database** — reviewed/unreviewed/malware advisories, CC-BY-4.0. https://github.com/github/advisory-database
- **NVD** — CVE/CPE backbone, rate-limited APIs, mirror incrementally. https://nvd.nist.gov/developers
- **CISA KEV** — actively exploited CVEs, CC0. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- **FIRST EPSS** — exploitation probability and percentile. Bulk daily export preferred over API synchronization. https://www.first.org/epss/
- **CycloneDX** — primary operational SBOM/VEX exchange format. https://cyclonedx.org/
- **SPDX** — required for license/provenance interoperability; more complex canonical model. https://spdx.dev/
- **VEX/OpenVEX/CSAF** — affectedness communication. Treat as a lifecycle with issuer, evidence, scope, expiry and revocation rather than an import-only file.

## Execution architecture lessons

Dependency resolution and update generation can execute untrusted package-manager code. Dependabot explicitly isolates updater execution behind Docker and a credential proxy; Endor performs sensitive resolution locally in CI and uploads derived metadata. HEXU must therefore treat scan/update workers as hostile-adjacent: disposable containers, scoped tokens, restricted egress, CPU/memory/time quotas, no direct database access.

## Operational archetypes

1. Stateless scan CLIs: run ephemerally, cache by input digest, preserve raw outputs.
2. Continuous intelligence platforms: separate inventory ingestion from advisory re-evaluation.
3. Artifact-indexing systems: powerful but heavyweight; only pursue if HEXU owns artifact lifecycle.
4. Registry firewalls/proxies: prevention layer, separate from intelligence control plane.
5. Standards exchange: normalize internally but preserve original documents and licenses.
