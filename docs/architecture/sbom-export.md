# CycloneDX & SPDX SBOM export, catalog, and package diff

`GET /api/v1/scan-requests/:id/sbom?format=cyclonedx|spdx` renders deterministic CycloneDX 1.6 (`application/vnd.cyclonedx+json`, default) or SPDX 2.3 (`application/spdx+json`) JSON documents from persisted normalized scan package rows.

`GET /api/v1/sboms` returns the paginated organization-wide catalog of persisted `sbom-analysis` and `dependency-vulnerabilities` evidence eligible for export. `GET /api/v1/scan-requests/:id/sbom/diff` compares persisted package sets `(purl, source_path)` between two scan runs (`?base=<uuid>`, defaulting to the previous succeeded scan of the same project and type).

## Evidence boundary

Exports contain only evidence already persisted from digest-verified scanner output:

- package name, version, ecosystem, and exact Package URL;
- source manifest/lockfile path, source type, and dependency groups (as HEXU namespaced properties in CycloneDX, or structured `comment` metadata in SPDX);
- scan request/run IDs, normalized-output digest, evidence schema, completion timestamp, and scanner engine/version in metadata.

Neither format invents licenses, copyright holders, hashes, dependency graph edges, or vulnerability statements. In SPDX 2.3, unverified `downloadLocation`, `licenseConcluded`, `licenseDeclared`, and `copyrightText` remain `"NOASSERTION"`, and `filesAnalyzed` is `false`. Repeated exports of the same scan evidence are byte-identical (`urn:uuid` serial / namespace derived deterministically from `normalized_sha256`).

## NTIA minimum elements, CRA enrichment & build stamping

Exports carry NTIA minimum-element fields wherever persisted evidence
supports them (supplier/manufacturer where known, component name/version,
unique identifiers via PURL, dependency relationships from the same-ingestion
graph, author/timestamp of the scan, and document name/identifier), and CRA
supporting information (SBOM generation provenance, evidence timestamps, and
vulnerability-relevant metadata) without inventing values the evidence does
not contain: absent fields stay `NOASSERTION`/omitted rather than fabricated.
Creator strings stamp the dynamic build identity from
`internal/buildinfo.Current()` (ldflags `Version`/`Commit`/`BuildTime` with
Go VCS fallback), e.g. `Tool: HEXU-0.3.0`, so exports from different builds
are distinguishable and reproducible per evidence set.

Truncated evidence, package-count mismatches, missing package identity, missing engine provenance, non-succeeded scans, and absent evidence are rejected. All endpoints are authenticated and organization-scoped; scan evidence remains immutable.

## Current boundary

Implemented:

- CycloneDX 1.6 (`application/vnd.cyclonedx+json`) and SPDX 2.3 (`application/spdx+json`) export for successful `dependency-vulnerabilities`, `sbom-analysis`, and imported SBOM records;
- External SBOM upload (`POST /api/v1/projects/:id/sboms/import`) accepting CycloneDX 1.4-1.7 or SPDX 2.2-2.3 JSON (`<= 16 MiB`, `<= 50,000` packages), storing content-addressed raw and normalized evidence under `sbom-import` provenance with duplicate-digest idempotency (`409`) and no fabricated vulnerability claims;
- `/api/v1/sboms` catalog, `/api/v1/scan-requests/:id/sbom/diff` cross-scan package comparison, scan-detail exports, and live `/sbom` control-plane hub.

Not yet implemented: container-image scanning or arbitrary non-manifest binary inspection.
