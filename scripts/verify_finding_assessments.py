#!/usr/bin/env python3
"""Focused live API verification for VEX finding assessments."""

import atexit
import csv
import hashlib
import io
import json
import os
import subprocess
import uuid
from urllib import error, parse, request

BASE = os.environ.get("HEXU_VERIFY_API_URL", "").rstrip("/")
# The database the API under test uses (HEXU_DATABASE_URL); direct SQL must hit the same one.
PSQL_DB = parse.urlparse(os.environ.get("HEXU_DATABASE_URL", "")).path.lstrip("/") or "hexu"
if not BASE:
    raise SystemExit("HEXU_VERIFY_API_URL is required")


def call_raw(method, path, token=None, expected=(200,)):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = request.Request(BASE + path, headers=headers, method=method)
    try:
        with request.urlopen(req, timeout=10) as resp:
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            payload = resp.read()
    except error.HTTPError as exc:
        status = exc.code
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
        payload = exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:500]!r}")
    return status, resp_headers, payload


def call(method, path, token=None, json_body=None, expected=(200,)):
    data = None
    headers = {}
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with request.urlopen(req, timeout=10) as resp:
            status, payload = resp.status, resp.read()
    except error.HTTPError as exc:
        status, payload = exc.code, exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:500]!r}")
    return status, json.loads(payload) if payload else {}


status, token_body = call("POST", "/api/v1/auth/token", json_body={
    "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
    "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
    "name": "finding-assessment-verify",
}, expected=(201,))
operator = token_body["token"]
cleanup = {"project": None, "worker": None, "token": token_body["record"]["id"]}


def cleanup_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    if cleanup["project"]:
        statements.append(f"DELETE FROM projects WHERE id='{cleanup['project']}';")
    if cleanup["worker"]:
        statements.append(f"DELETE FROM scan_workers WHERE id='{cleanup['worker']}';")
    if cleanup["token"]:
        statements.append(f"DELETE FROM api_tokens WHERE id='{cleanup['token']}';")
    subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
                   input="\n".join(statements) + "\n", text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


atexit.register(cleanup_fixture)
_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]
project_id = str(uuid.uuid4())
cleanup["project"] = project_id
slug = "assessment-verify-" + uuid.uuid4().hex[:10]
run_id = str(uuid.uuid4())
request_id = str(uuid.uuid4())
worker_id = str(uuid.uuid4())
vulnerability_id = "GHSA-VERIFY-" + uuid.uuid4().hex[:8].upper()
package_purl = "pkg:npm/assessment-fixture@1.0.0"
source_path = "package-lock.json"
commit_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
digest = hashlib.sha256(b"assessment verification").hexdigest()
token_hash = hashlib.sha256(b"assessment verification worker token").hexdigest()

sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{project_id}', '{org_id}', '{slug}', 'Assessment verification fixture', 'github', 'hexu/{slug}', '', 'main');
INSERT INTO scan_workers (id, org_id, name, token_hash, token_prefix, capabilities)
VALUES ('{worker_id}', '{org_id}', 'assessment-worker-{uuid.uuid4().hex[:8]}', '{token_hash}', 'hexu_test', '{{"scan_types":["dependency-vulnerabilities"]}}'::jsonb);
INSERT INTO scan_requests (id, org_id, project_id, scan_type, status, target, engine, isolation, input_digest, idempotency_key, priority, timeout_seconds)
VALUES ('{request_id}', '{org_id}', '{project_id}', 'dependency-vulnerabilities', 'succeeded',
 '{{"kind":"repository-snapshot","reference":"{commit_sha}"}}'::jsonb,
 '{{"name":"osv-scanner","version":"2.3.1","config_sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}}'::jsonb,
 '{{"disposable_workspace":true,"network_policy":"controlled-egress","credential_mode":"none","allowed_egress":["api.osv.dev"],"read_only_root_filesystem":true,"no_new_privileges":true,"max_output_bytes":1024,"max_artifact_bytes":1024,"max_memory_mib":64,"max_pids":16,"max_cpu_millicores":1000,"max_disk_mib":128}}'::jsonb,
 '{digest}', 'assessment-verify-{uuid.uuid4().hex}', 100, 300);
INSERT INTO scan_runs (id, org_id, scan_request_id, project_id, worker_id, attempt, status, input_digest, lease_id, lease_expires_at, work_envelope, finished_at)
VALUES ('{run_id}', '{org_id}', '{request_id}', '{project_id}', '{worker_id}', 1, 'succeeded', '{digest}', '{uuid.uuid4()}', now() + interval '1 minute', '{{}}'::jsonb, now());
INSERT INTO scan_evidence (scan_run_id, org_id, project_id, scan_request_id, scan_type, schema, normalized_sha256, package_count, finding_count, truncated, warnings, finished_at)
VALUES ('{run_id}', '{org_id}', '{project_id}', '{request_id}', 'dependency-vulnerabilities', 'hexu.scan.normalized.v1', '{digest}', 1, 1, false, '[]'::jsonb, now());
INSERT INTO scan_packages (scan_run_id, org_id, ecosystem, name, version, purl, source_path, source_type)
VALUES ('{run_id}', '{org_id}', 'npm', 'assessment-fixture', '1.0.0', '{package_purl}', '{source_path}', 'lockfile');
INSERT INTO scan_findings (scan_run_id, org_id, vulnerability_id, summary, severity, package_purl, package_name, package_version, ecosystem, source_path)
VALUES ('{run_id}', '{org_id}', '{vulnerability_id}', 'assessment verification finding', 'HIGH', '{package_purl}', 'assessment-fixture', '1.0.0', 'npm', '{source_path}');
"""
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
               input=sql, text=True, check=True, stdout=subprocess.DEVNULL)
cleanup["worker"] = worker_id

base = {
    "vulnerability_id": vulnerability_id,
    "package_purl": package_purl,
    "source_path": source_path,
    "detail": "verification detail",
    "impact_statement": "",
    "action_statement": "",
    "expires_at": None,
}
call("PUT", f"/api/v1/projects/{project_id}/finding-assessments", operator,
     json_body={**base, "state": "not_affected", "justification": ""}, expected=(400,))
call("PUT", f"/api/v1/projects/{project_id}/finding-assessments", operator,
     json_body={**base, "state": "affected", "justification": "component_not_present"}, expected=(400,))
call("PUT", f"/api/v1/projects/{project_id}/finding-assessments", operator,
     json_body={**base, "vulnerability_id": "GHSA-DOES-NOT-EXIST", "state": "affected", "justification": ""}, expected=(404,))
_, saved = call("PUT", f"/api/v1/projects/{project_id}/finding-assessments", operator,
                json_body={**base, "state": "not_affected", "justification": "component_not_present"})
assessment = saved["assessment"]
if assessment["state"] != "not_affected" or len(assessment["fingerprint"]) != 64:
    raise AssertionError("assessment was not persisted correctly: " + json.dumps(assessment))
_, findings = call("GET", f"/api/v1/projects/{project_id}/findings", operator)
attached = findings["findings"][0].get("assessment")
if not attached or attached["fingerprint"] != assessment["fingerprint"] or attached["state"] != "not_affected":
    raise AssertionError("finding response did not attach the active assessment: " + json.dumps(findings))
_, updated = call("PUT", f"/api/v1/projects/{project_id}/finding-assessments", operator,
                  json_body={**base, "state": "fixed", "justification": "", "detail": "fixed in verification"})
if updated["assessment"]["id"] != assessment["id"] or updated["assessment"]["state"] != "fixed":
    raise AssertionError("assessment did not update in place: " + json.dumps(updated))
_, listed = call("GET", f"/api/v1/projects/{project_id}/finding-assessments", operator)
if len(listed["assessments"]) != 1 or listed["assessments"][0]["state"] != "fixed":
    raise AssertionError("assessment list is wrong: " + json.dumps(listed))

# Compliance & VEX exports
_, vex_headers, vex_raw1 = call_raw("GET", f"/api/v1/projects/{project_id}/vex", operator)
_, _, vex_raw2 = call_raw("GET", f"/api/v1/projects/{project_id}/vex", operator)
if vex_raw1 != vex_raw2:
    raise AssertionError("OpenVEX export is not deterministic across repeated fetches")
if vex_headers.get("x-hexu-vex-schema") != "https://openvex.dev/ns/v0.2.0":
    raise AssertionError("unexpected X-Hexu-VEX-Schema: " + json.dumps(vex_headers))
if "application/vnd.openvex+json" not in vex_headers.get("content-type", ""):
    raise AssertionError("unexpected OpenVEX content-type: " + vex_headers.get("content-type", ""))
vex_doc = json.loads(vex_raw1)
if (
    vex_doc.get("@context") != "https://openvex.dev/ns/v0.2.0"
    or vex_doc.get("version") != 1
    or len(vex_doc.get("statements", [])) != 1
    or vex_doc["statements"][0].get("status") != "fixed"
    or vex_doc["statements"][0].get("vulnerability", {}).get("name") != vulnerability_id
    or vex_doc["statements"][0]["products"][0]["subcomponents"][0]["identifiers"]["purl"] != package_purl
):
    raise AssertionError("OpenVEX export payload invalid: " + json.dumps(vex_doc))
call_raw("GET", f"/api/v1/projects/{project_id}/vex?include_expired=maybe", operator, expected=(400,))

_, rep_headers, rep_raw = call_raw("GET", f"/api/v1/projects/{project_id}/report?format=json", operator)
if rep_headers.get("x-hexu-report-schema") != "hexu.report.project.v1":
    raise AssertionError("unexpected X-Hexu-Report-Schema: " + json.dumps(rep_headers))
rep_doc = json.loads(rep_raw)
if (
    rep_doc.get("schema") != "hexu.report.project.v1"
    or not rep_doc["summary"]["scanned"]
    or rep_doc["summary"]["total_findings"] != 1
    or rep_doc["summary"]["assessed_findings"] != 1
    or rep_doc["summary"]["severity"]["high"] != 1
    or rep_doc["dependency_scan"]["engine_name"] != "osv-scanner"
    or len(rep_doc["findings"]) != 1
    or rep_doc["findings"][0]["vulnerability_id"] != vulnerability_id
    or rep_doc["findings"][0]["assessment"]["state"] != "fixed"
):
    raise AssertionError("project JSON report invalid: " + json.dumps(rep_doc))

_, csv_headers, csv_raw = call_raw("GET", f"/api/v1/projects/{project_id}/report?format=csv", operator)
if "text/csv" not in csv_headers.get("content-type", "") or ".csv" not in csv_headers.get("content-disposition", ""):
    raise AssertionError("unexpected CSV response headers: " + json.dumps(csv_headers))
csv_rows = list(csv.reader(io.StringIO(csv_raw.decode("utf-8"))))
if len(csv_rows) != 2:
    raise AssertionError(f"expected 2 CSV rows, got {len(csv_rows)}: {csv_rows!r}")
col = {name: idx for idx, name in enumerate(csv_rows[0])}
if (
    csv_rows[1][col["vulnerability_id"]] != vulnerability_id
    or csv_rows[1][col["severity"]] != "HIGH"
    or csv_rows[1][col["vex_state"]] != "fixed"
):
    raise AssertionError(f"CSV finding row mismatch: {csv_rows[1]!r}")
call_raw("GET", f"/api/v1/projects/{project_id}/report?format=xml", operator, expected=(400,))

_, port_headers, port_raw = call_raw("GET", "/api/v1/reports/portfolio", operator)
if port_headers.get("x-hexu-report-schema") != "hexu.report.portfolio.v1":
    raise AssertionError("unexpected portfolio schema header: " + json.dumps(port_headers))
port_doc = json.loads(port_raw)
if port_doc.get("schema") != "hexu.report.portfolio.v1":
    raise AssertionError("unexpected portfolio schema: " + json.dumps(port_doc))
matching = [row for row in port_doc.get("projects", []) if row["project_id"] == project_id]
if (
    len(matching) != 1
    or not matching[0]["scanned"]
    or matching[0]["finding_count"] != 1
    or matching[0]["high"] != 1
    or matching[0]["assessed"] != 1
    or not matching[0]["has_sbom"]
):
    raise AssertionError("portfolio report missing or wrong fixture project row: " + json.dumps(port_doc))

print("finding assessment and compliance export API verification passed")

# Governed bulk risk-acceptance and suppression workflow verification
from datetime import datetime, timedelta, timezone

bulk_cleanup = {"project": None, "worker": None}


def cleanup_bulk_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    if bulk_cleanup["project"]:
        statements.append(f"DELETE FROM projects WHERE id='{bulk_cleanup['project']}';")
    if bulk_cleanup["worker"]:
        statements.append(f"DELETE FROM scan_workers WHERE id='{bulk_cleanup['worker']}';")
    if statements:
        subprocess.run(
            ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
            input="\n".join(statements) + "\n",
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


atexit.register(cleanup_bulk_fixture)

bulk_project_id = str(uuid.uuid4())
bulk_cleanup["project"] = bulk_project_id
bulk_slug = "bulk-ra-verify-" + uuid.uuid4().hex[:10]
bulk_run_id = str(uuid.uuid4())
bulk_request_id = str(uuid.uuid4())
bulk_worker_id = str(uuid.uuid4())
bulk_vuln_1 = "GHSA-BULK-1-" + uuid.uuid4().hex[:6].upper()
bulk_vuln_2 = "GHSA-BULK-2-" + uuid.uuid4().hex[:6].upper()
bulk_purl = "pkg:npm/bulk-fixture@1.0.0"
bulk_commit = uuid.uuid4().hex + uuid.uuid4().hex[:8]
bulk_digest = hashlib.sha256(b"bulk risk acceptance verification").hexdigest()
bulk_worker_hash = hashlib.sha256(b"bulk risk acceptance worker token").hexdigest()

bulk_sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{bulk_project_id}', '{org_id}', '{bulk_slug}', 'Bulk risk acceptance verification', 'github', 'hexu/{bulk_slug}', '', 'main');
INSERT INTO scan_workers (id, org_id, name, token_hash, token_prefix, capabilities)
VALUES ('{bulk_worker_id}', '{org_id}', 'bulk-ra-worker-{uuid.uuid4().hex[:8]}', '{bulk_worker_hash}', 'hexu_test', '{{"scan_types":["dependency-vulnerabilities"]}}'::jsonb);
INSERT INTO scan_requests (id, org_id, project_id, scan_type, status, target, engine, isolation, input_digest, idempotency_key, priority, timeout_seconds)
VALUES ('{bulk_request_id}', '{org_id}', '{bulk_project_id}', 'dependency-vulnerabilities', 'succeeded',
 '{{"kind":"repository-snapshot","reference":"{bulk_commit}"}}'::jsonb,
 '{{"name":"osv-scanner","version":"2.3.1","config_sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}}'::jsonb,
 '{{"disposable_workspace":true,"network_policy":"controlled-egress","credential_mode":"none","allowed_egress":["api.osv.dev"],"read_only_root_filesystem":true,"no_new_privileges":true,"max_output_bytes":1024,"max_artifact_bytes":1024,"max_memory_mib":64,"max_pids":16,"max_cpu_millicores":1000,"max_disk_mib":128}}'::jsonb,
 '{bulk_digest}', 'bulk-ra-verify-{uuid.uuid4().hex}', 100, 300);
INSERT INTO scan_runs (id, org_id, scan_request_id, project_id, worker_id, attempt, status, input_digest, lease_id, lease_expires_at, work_envelope, finished_at)
VALUES ('{bulk_run_id}', '{org_id}', '{bulk_request_id}', '{bulk_project_id}', '{bulk_worker_id}', 1, 'succeeded', '{bulk_digest}', '{uuid.uuid4()}', now() + interval '1 minute', '{{}}'::jsonb, now());
INSERT INTO scan_evidence (scan_run_id, org_id, project_id, scan_request_id, scan_type, schema, normalized_sha256, package_count, finding_count, truncated, warnings, finished_at)
VALUES ('{bulk_run_id}', '{org_id}', '{bulk_project_id}', '{bulk_request_id}', 'dependency-vulnerabilities', 'hexu.scan.normalized.v1', '{bulk_digest}', 1, 2, false, '[]'::jsonb, now());
INSERT INTO scan_packages (scan_run_id, org_id, ecosystem, name, version, purl, source_path, source_type)
VALUES ('{bulk_run_id}', '{org_id}', 'npm', 'bulk-fixture', '1.0.0', '{bulk_purl}', '{source_path}', 'lockfile');
INSERT INTO scan_findings (scan_run_id, org_id, vulnerability_id, summary, severity, package_purl, package_name, package_version, ecosystem, source_path)
VALUES
 ('{bulk_run_id}', '{org_id}', '{bulk_vuln_1}', 'bulk finding 1', 'HIGH', '{bulk_purl}', 'bulk-fixture', '1.0.0', 'npm', '{source_path}'),
 ('{bulk_run_id}', '{org_id}', '{bulk_vuln_2}', 'bulk finding 2', 'CRITICAL', '{bulk_purl}', 'bulk-fixture', '1.0.0', 'npm', '{source_path}');
"""
subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
    input=bulk_sql,
    text=True,
    check=True,
    stdout=subprocess.DEVNULL,
)
bulk_cleanup["worker"] = bulk_worker_id

item1 = {"vulnerability_id": bulk_vuln_1, "package_purl": bulk_purl, "source_path": source_path}
item2 = {"vulnerability_id": bulk_vuln_2, "package_purl": bulk_purl, "source_path": source_path}
future_14d = (datetime.now(timezone.utc) + timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")
future_400d = (datetime.now(timezone.utc) + timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%SZ")

call("POST", f"/api/v1/projects/{bulk_project_id}/risk-acceptances", operator,
     json_body={"title": "Missing expiry", "kind": "risk_acceptance", "state": "affected", "reason": "no expiry", "items": [item1]},
     expected=(400,))
call("POST", f"/api/v1/projects/{bulk_project_id}/risk-acceptances", operator,
     json_body={"title": "Too long expiry", "kind": "risk_acceptance", "state": "affected", "reason": "too long", "expires_at": future_400d, "items": [item1]},
     expected=(400,))
call("POST", f"/api/v1/projects/{bulk_project_id}/risk-acceptances", operator,
     json_body={"title": "Invalid FP state", "kind": "false_positive", "state": "affected", "reason": "bad state", "items": [item1]},
     expected=(400,))
call("POST", f"/api/v1/projects/{bulk_project_id}/risk-acceptances", operator,
     json_body={"title": "Nonexistent finding", "kind": "risk_acceptance", "state": "affected", "reason": "missing", "expires_at": future_14d,
                "items": [{"vulnerability_id": "GHSA-NOT-THERE", "package_purl": bulk_purl, "source_path": source_path}]},
     expected=(404,))

_, created_ra = call("POST", f"/api/v1/projects/{bulk_project_id}/risk-acceptances", operator,
                     json_body={
                         "title": "Temporary risk acceptance for runtime verify",
                         "kind": "risk_acceptance",
                         "state": "affected",
                         "justification": "",
                         "reason": "Mitigated behind gateway ACL while awaiting release",
                         "action_statement": "Upgrade bulk-fixture in next sprint",
                         "expires_at": future_14d,
                         "items": [item1, item2],
                     },
                     expected=(201,))
ra = created_ra["risk_acceptance"]
ra_id = ra["id"]
if ra["status"] != "pending" or ra["item_count"] != 2 or len(created_ra["items"]) != 2:
    raise AssertionError("unexpected created risk_acceptance: " + json.dumps(created_ra))

_, before_findings = call("GET", f"/api/v1/projects/{bulk_project_id}/findings", operator)
if any(row.get("assessment") is not None for row in before_findings["findings"]):
    raise AssertionError("pending risk acceptance prematurely mutated finding assessments")

_, listed_ra = call("GET", f"/api/v1/risk-acceptances?project_id={bulk_project_id}", operator)
if len(listed_ra["risk_acceptances"]) != 1 or listed_ra["risk_acceptances"][0]["id"] != ra_id:
    raise AssertionError("GET /risk-acceptances mismatch: " + json.dumps(listed_ra))
_, got_ra = call("GET", f"/api/v1/risk-acceptances/{ra_id}", operator)
if got_ra["risk_acceptance"]["request_digest"] != ra["request_digest"] or len(got_ra["items"]) != 2:
    raise AssertionError("GET /risk-acceptances/{id} mismatch: " + json.dumps(got_ra))

call("POST", f"/api/v1/risk-acceptances/{ra_id}/approve", operator,
     json_body={"request_digest": "0" * 64, "decision_note": "mismatch"}, expected=(409,))

_, approved_ra = call("POST", f"/api/v1/risk-acceptances/{ra_id}/approve", operator,
                      json_body={"request_digest": ra["request_digest"], "decision_note": "approved in verify"}, expected=(200,))
if approved_ra["risk_acceptance"]["status"] != "approved" or approved_ra["applied_assessments"] != 2:
    raise AssertionError("approve response mismatch: " + json.dumps(approved_ra))

_, approved_findings = call("GET", f"/api/v1/projects/{bulk_project_id}/findings", operator)
if len(approved_findings["findings"]) != 2 or not all(
    (row.get("assessment") or {}).get("risk_acceptance_id") == ra_id for row in approved_findings["findings"]
):
    raise AssertionError("findings did not attach linked risk acceptance: " + json.dumps(approved_findings))

_, _, bulk_vex_approved_raw = call_raw("GET", f"/api/v1/projects/{bulk_project_id}/vex", operator)
bulk_vex_approved = json.loads(bulk_vex_approved_raw)
if len(bulk_vex_approved.get("statements", [])) != 2:
    raise AssertionError("expected 2 OpenVEX statements after approval: " + json.dumps(bulk_vex_approved))

_, _, bulk_port_raw = call_raw("GET", "/api/v1/reports/portfolio", operator)
bulk_port = json.loads(bulk_port_raw)
bulk_match = [r for r in bulk_port.get("projects", []) if r["project_id"] == bulk_project_id]
if len(bulk_match) != 1 or bulk_match[0]["assessed"] != 2:
    raise AssertionError("portfolio assessed count mismatch after approval: " + json.dumps(bulk_match))

_, revoked_ra = call("POST", f"/api/v1/risk-acceptances/{ra_id}/revoke", operator,
                     json_body={"revocation_note": "patch released early"}, expected=(200,))
if revoked_ra["risk_acceptance"]["status"] != "revoked" or revoked_ra["revoked_assessments"] != 2:
    raise AssertionError("revoke response mismatch: " + json.dumps(revoked_ra))

_, after_findings = call("GET", f"/api/v1/projects/{bulk_project_id}/findings", operator)
if any(row.get("assessment") is not None for row in after_findings["findings"]):
    raise AssertionError("assessments remained active after revocation: " + json.dumps(after_findings))

_, _, bulk_vex_revoked_raw = call_raw("GET", f"/api/v1/projects/{bulk_project_id}/vex", operator)
if len(json.loads(bulk_vex_revoked_raw).get("statements", [])) != 0:
    raise AssertionError("expected 0 active OpenVEX statements after revocation")

_, _, bulk_vex_expired_raw = call_raw("GET", f"/api/v1/projects/{bulk_project_id}/vex?include_expired=true", operator)
if len(json.loads(bulk_vex_expired_raw).get("statements", [])) != 2:
    raise AssertionError("expected 2 historical OpenVEX statements with include_expired=true")

# Verify reject and cancel transitions on additional pending requests.
_, rej_created = call("POST", f"/api/v1/projects/{bulk_project_id}/risk-acceptances", operator,
                      json_body={"title": "Reject candidate", "kind": "false_positive", "state": "not_affected",
                                 "justification": "vulnerable_code_not_in_execute_path", "reason": "candidate", "items": [item1]},
                      expected=(201,))
_, rej_done = call("POST", f"/api/v1/risk-acceptances/{rej_created['risk_acceptance']['id']}/reject", operator,
                   json_body={"decision_note": "insufficient evidence"}, expected=(200,))
if rej_done["risk_acceptance"]["status"] != "rejected":
    raise AssertionError("reject transition failed: " + json.dumps(rej_done))

_, can_created = call("POST", f"/api/v1/projects/{bulk_project_id}/risk-acceptances", operator,
                      json_body={"title": "Cancel candidate", "kind": "bulk_triage", "state": "under_investigation",
                                 "reason": "checking", "items": [item2]},
                      expected=(201,))
_, can_done = call("POST", f"/api/v1/risk-acceptances/{can_created['risk_acceptance']['id']}/cancel", operator,
                   json_body={"decision_note": "withdrawn"}, expected=(200,))
if can_done["risk_acceptance"]["status"] != "cancelled":
    raise AssertionError("cancel transition failed: " + json.dumps(can_done))

print("bulk risk acceptance workflow API verification passed")
