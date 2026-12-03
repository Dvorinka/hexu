# Competitive analysis

Access date: 2026-12-03. Sources are official repositories, documentation and pricing pages listed in `technology-landscape.md`; commercial packaging is point-in-time.

| Product | Core role | Deployment/provider fit | License/economics | TORQ implication |
|---|---|---|---|---|
| Renovate | Broad dependency-update automation, 90+ managers | GitHub, GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo; user-operated workers | AGPL-3.0-only OSS; Mend CE/EE commercial packaging | Orchestrate as isolated execution engine. Do not copy or link AGPL code casually; process-boundary/legal review required. |
| Dependabot Core | Dependency updates and security updates | Best on GitHub; adapters for other providers; Docker-based execution | MIT core, hosted service proprietary | Candidate secondary backend. Its credential-proxy isolation model is an important security reference. |
| Socket | Malicious-package prevention, package risk, firewall, CVE/license context | SaaS, strong GitHub, GitLab beta, CI elsewhere | Proprietary; hosted MCP confirmed | Integrate optional customer credentials. Do not attempt malware-corpus parity initially. |
| Snyk | Broad AppSec/SCA platform | SaaS, broker for private networks | Proprietary; meaningful APIs often Enterprise-gated | Validate demand for remediation workflows; integrate only through licensed customer APIs. |
| Mend | SCA/SAST/container/AI plus Renovate | SaaS plus self-managed scan/remediate components | Proprietary; Renovate CE/EE separate terms | Architectural lesson: separate controller, scanner workers, remediation workers. |
| Endor Labs | Reachability, upgrade impact, phantom dependencies, posture | SaaS plus CI-local `endorctl`, Outpost | Proprietary; free local developer/MCP path | Reachability is expensive. Ingest first; do not claim call-graph parity. |
| JFrog Xray | Artifact-centric security and policy | SaaS/self-managed JFrog Platform; strongest with Artifactory | Proprietary; heavyweight PostgreSQL/RabbitMQ microservices | TORQ should correlate source and artifact evidence, not build an artifact repository. |
| GitLab Dependency Scanning | CycloneDX/SBOM dependency scanning and continuous re-evaluation | GitLab-only; Ultimate | EE-licensed analyzer/PMDB | Continuous re-matching is the correct product pattern. TORQ can provide it cross-provider without Ultimate lock-in. |
| GitHub Advanced Security | Native dependency graph, Dependabot, code/secret scanning | GitHub/GHES only | Proprietary active-committer pricing | High native baseline. TORQ must add cross-provider, independent retention, scanner plurality and offline operation. |
| Chainguard | Hardened images/libraries and remediation supply chain | Artifact consumption, provider-agnostic | Commercial platform; Wolfi tooling Apache-2.0; advisory data restricted | Optional provenance/remediation integration. Do not redistribute restricted advisory data. |
| FOSSA | License compliance, dependency analysis, SBOMs | SaaS or Enterprise on-prem | Proprietary platform; current CLI CPAL-1.0 | License compliance is deep. Start with evidence normalization and explicit policy, not legal-grade promises. |
| Semgrep Supply Chain | SAST plus supply-chain reachability/malware/license policy | SaaS platform; CE local engine | LGPL engine; restrictive rules license; contributor pricing | Copy MCP permissioning pattern, not rules. Do not bundle Semgrep rules. |
| Dependency-Track | API-first continuous SBOM/component analysis | Self-hosted; CycloneDX-centric | Apache-2.0 | Closest inventory-side product. TORQ must differentiate through provider ingestion, update orchestration, intelligence licensing/provenance, agents and operations. |
| Dependency-Check | Evidence/CPE vulnerability scanning | CLI/build plugins | Apache-2.0 | Useful compatibility input, not canonical graph foundation. |

## Product conclusion

TORQ's defensible position is a self-hosted, cross-provider, continuously re-evaluated dependency intelligence control plane. It should integrate proven engines, preserve immutable raw evidence, govern VEX/triage, and orchestrate remediation. Competing only as “another scanner UI” would lose to Dependency-Track and vendor platforms.
