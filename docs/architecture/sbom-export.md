# CycloneDX & SPDX SBOM export, catalog, and package diff

`GET /api/v1/scan-requests/:id/sbom?format=cyclonedx|spdx` renders deterministic CycloneDX 1.6 (`application/vnd.cyclonedx+json`, default) or SPDX 2.3 (`application/spdx+json`) JSON documents from persisted normalized scan package rows.

`GET /api/v1/sboms` returns the paginated organization-wide catalog of persisted `sbom-analysis` and `dependency-vulnerabilities` evidence eligible for export. `GET /api/v1/scan-requests/:id/sbom/diff` compares persisted package sets `(purl, source_path)` between two scan runs (`?base=<uuid>`, defaulting to the previous succeeded scan of the same project and type).

## Evidence boundary

Exports contain only evidence already persisted from digest-verified scanner output:

- package name, version, ecosystem, and exact Package URL;
- source manifest/lockfile path, source type, and dependency groups (as HEXU namespaced properties in CycloneDX, or structured `comment` metadata in SPDX);
- scan request/run IDs, normalized-output digest, evidence schema, completion timestamp, and scanner engine/version in metadata.

Neither format invents licenses, copyright holders, hashes, dependency graph edges, or vulnerability statements. In SPDX 2.3, unverified `downloadLocation`, `licenseConcluded`, `licenseDeclared`, and `copyrightText` remain `"NOASSERTION"`, and `filesAnalyzed` is `false`. Repeated exports of the same scan evidence are byte-identical (`urn:uuid` serial / namespace derived deterministically from `normalized_sha256`).

Truncated evidence, package-count mismatches, missing package identity, missing engine provenance, non-succeeded scans, and absent evidence are rejected. All endpoints are authenticated and organization-scoped; scan evidence remains immutable.

## Current boundary

Implemented: CycloneDX 1.6 and SPDX 2.3 export for successful `dependency-vulnerabilities` and `sbom-analysis` scans, `/api/v1/sboms` catalog, `/api/v1/scan-requests/:id/sbom/diff` cross-scan comparison, download actions on scan detail, and the live `/sbom` control-plane hub.

Not yet implemented: external SBOM upload/import or container-image scanning.
