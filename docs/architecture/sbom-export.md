# CycloneDX SBOM export

`GET /api/v1/scan-requests/:id/sbom` renders a deterministic CycloneDX 1.6 JSON document from persisted normalized scan package rows.

## Evidence boundary

The export contains only evidence already persisted from the digest-verified scanner output:

- package name, version, ecosystem, and exact Package URL;
- source manifest/lockfile path, source type, and dependency groups as HEXU namespaced properties;
- scan request/run ids, normalized-output digest, evidence schema, completion timestamp, and scanner engine/version in metadata.

It does not invent licenses, copyright holders, hashes, dependency graph edges, reachability, or vulnerability statements. Those require independent evidence and remain absent. Repeated downloads of the same scan evidence are byte-identical, including the deterministic `urn:uuid` serial number derived from the normalized evidence digest.

Truncated evidence, package-count mismatches, missing package identity, missing engine provenance, non-succeeded scans, and absent evidence are rejected. Export is authenticated and organization-scoped; scan evidence remains immutable.

## Current boundary

Implemented: CycloneDX 1.6 export for successful dependency-vulnerability scans and an operator download action on scan detail.

Syft `sbom-analysis` scans can also preserve a raw CycloneDX generation artifact. The project scan panel exposes a server-pinned Generate SBOM action for this scan type. Not yet implemented: SBOM import, scan-independent SBOM comparison, SPDX export, or Trivy generation adapters.
