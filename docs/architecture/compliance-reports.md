# Compliance, OpenVEX 0.2.0, and Portfolio Reports

HEXU exports machine-readable and spreadsheet-safe compliance bundles directly from immutable persisted scan evidence, customer-local threat intelligence matches, and governed VEX finding assessments.

## Endpoints

| Endpoint | Format | Header | Scope |
| --- | --- | --- | --- |
| `GET /api/v1/projects/:id/vex` | `application/vnd.openvex+json` | `X-Hexu-VEX-Schema: https://openvex.dev/ns/v0.2.0` | Governed `finding_assessments` for one project (`?include_expired=true` optional; default `false`) |
| `GET /api/v1/projects/:id/report?format=json` | `application/json` | `X-Hexu-Report-Schema: hexu.report.project.v1` | Project repository + snapshot + latest vuln/SBOM evidence + severity/intelligence/VEX findings (`?download=true` optional) |
| `GET /api/v1/projects/:id/report?format=csv` | `text/csv; charset=utf-8` | `X-Hexu-Report-Schema: hexu.report.project.v1` | UTF-8 CSV attachment of enriched project findings |
| `GET /api/v1/reports/portfolio` | `application/json` | `X-Hexu-Report-Schema: hexu.report.portfolio.v1` | Active-project portfolio rollup across latest vuln scans, SBOM coverage, CISA KEV flags, and active VEX assessments (`?download=true` optional) |

All endpoints require authentication (`read` scope or session cookie) and enforce organization isolation. Read-only MCP tools `hexu_list_sboms`, `hexu_get_portfolio_report`, and `hexu_get_project_report` expose the JSON views without direct database access or write capabilities.

## Evidence truthfulness & safety guarantees

1. **Unscanned is never clean**: if a project has no succeeded `dependency-vulnerabilities` scan, `dependency_scan` is `null` and `summary.scanned` is `false`. Empty findings in that state reflect absence of scan evidence, not absence of risk.
2. **No fabricated VEX statements**: OpenVEX 0.2.0 documents emit only governed assessments already persisted in `finding_assessments` and validated against HEXU's allowed OpenVEX states and justifications (`not_affected` requires an explicit justification). Exported JSON is deterministic across repeated fetches (`@id` derived from SHA-256 of project ID and canonical sorted statement fields).
3. **Zero join fan-out**: portfolio counts compute KEV exploitation and active VEX assessment coverage using existence predicates per persisted `scan_finding`, preventing inflated totals when multiple intelligence mirrors match the same CVE/alias.
4. **CSV formula neutralization**: free-text `summary` cells beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` are prefixed with `'` on export while structured identifiers (`package_name` such as `@types/node`, `package_purl`) remain verbatim.
