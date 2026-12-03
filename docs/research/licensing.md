# Licensing and data-governance constraints

Access date: 2026-12-03. This is engineering research, not legal advice.

## Tool licenses

- Renovate: AGPL-3.0-only. Process orchestration is materially different from copying/linking, but the exact boundary needs legal review before commercial distribution.
- Dependabot Core: MIT.
- OSV-Scanner, Syft, Grype, Trivy, Dependency-Track, Dependency-Check, Scorecard, OpenVEX tooling: Apache-2.0.
- FOSSA CLI: current repository license CPAL-1.0; verify before bundling because stale MPL references exist.
- Semgrep CE: LGPL-2.1; Semgrep-maintained rules use the non-OSI Semgrep Rules License and must not be bundled in TORQ.
- GitLab analyzer/PMDB: GitLab EE license, not permissive open source.
- Commercial platforms: integrate only through customer-authorized APIs.

## Data licenses

OSV.dev is mixed-source. Every record needs source and license metadata.

- GitHub Advisory Database: CC-BY-4.0; attribution required.
- PyPI/Go OSV sources: CC-BY-4.0.
- RustSec: CC0.
- Ubuntu/Alpine: CC-BY-SA-4.0; share-alike redistribution requires review.
- Chainguard/Wolfi: CC-BY-NC-ND-4.0 or separate commercial scanner license; do not bundle in TORQ without explicit clearance.
- CISA KEV: CC0.
- EPSS: free access with attribution requested; formal bulk redistribution rights unclear, review before packaging.
- NVD: public data under NVD use terms; preserve attribution, avoid implied endorsement, distinguish modified normalized data.

## Required TORQ model

Every intelligence record stores upstream source, identifier, raw hash, retrieval/modified timestamps, license URL/identifier, attribution, redistribution class, transformer and normalization version. Distribution classes:

| Class | Examples | Posture |
|---|---|---|
| Green | KEV, RustSec | Can mirror and bundle broadly. |
| Attribution | GHSA/OSV CC-BY, NVD | Bundle only with attribution and source preservation. |
| Restricted/review | Chainguard/Wolfi, Ubuntu/Alpine adaptations, EPSS bulk, commercial feeds | Customer-local sync or separate legal-approved packs; never silently redistribute. |
