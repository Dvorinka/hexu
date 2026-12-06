#!/usr/bin/env python3
"""Focused live API verification for VEX finding assessments."""

import atexit
import hashlib
import json
import os
import subprocess
import uuid
from urllib import error, request

BASE = os.environ.get("HEXU_VERIFY_API_URL", "").rstrip("/")
if not BASE:
    raise SystemExit("HEXU_VERIFY_API_URL is required")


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
    subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", "hexu", "-q"],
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
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", "hexu", "-v", "ON_ERROR_STOP=1", "-q"],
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
print("finding assessment API verification passed")
