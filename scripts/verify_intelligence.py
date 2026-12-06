#!/usr/bin/env python3
"""Focused live API verification for license-aware intelligence synchronization and deterministic matching."""
import atexit
import gzip
import hashlib
import json
import os
import subprocess
import time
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
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:600]!r}")
    return status, json.loads(payload) if payload else {}

status, token_body = call("POST", "/api/v1/auth/token", json_body={
    "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
    "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
    "name": "intelligence-verify",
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
    statements.append("DELETE FROM intelligence_sources WHERE upstream_url LIKE 'http://127.0.0.1:%/kev.json' OR upstream_url LIKE 'http://127.0.0.1:%/epss.csv.gz';")
    if cleanup["token"]:
        statements.append(f"DELETE FROM api_tokens WHERE id='{cleanup['token']}';")
    subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", "hexu", "-q"],
                   input="\n".join(statements) + "\n", text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
atexit.register(cleanup_fixture)

_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]
project_id = str(uuid.uuid4())
cleanup["project"] = project_id
slug = "intel-verify-" + uuid.uuid4().hex[:10]
run_id = str(uuid.uuid4())
request_id = str(uuid.uuid4())
worker_id = str(uuid.uuid4())
vulnerability_id = "GHSA-INTEL-" + uuid.uuid4().hex[:8].upper()
cve = "CVE-2026-12345"
package_purl = "pkg:npm/intel-fixture@1.0.0"
commit_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
digest = hashlib.sha256(b"intelligence verification").hexdigest()
token_hash = hashlib.sha256(b"intelligence verification worker token").hexdigest()
sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{project_id}', '{org_id}', '{slug}', 'Intelligence verification fixture', 'github', 'hexu/{slug}', '', 'main');
INSERT INTO scan_workers (id, org_id, name, token_hash, token_prefix, capabilities)
VALUES ('{worker_id}', '{org_id}', 'intel-worker-{uuid.uuid4().hex[:8]}', '{token_hash}', 'hexu_test', '{{"scan_types":["dependency-vulnerabilities"]}}'::jsonb);
INSERT INTO scan_requests (id, org_id, project_id, scan_type, status, target, engine, isolation, input_digest, idempotency_key, priority, timeout_seconds)
VALUES ('{request_id}', '{org_id}', '{project_id}', 'dependency-vulnerabilities', 'succeeded',
 '{{"kind":"repository-snapshot","reference":"{commit_sha}"}}'::jsonb,
 '{{"name":"osv-scanner","version":"2.3.1","config_sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}}'::jsonb,
 '{{"disposable_workspace":true,"network_policy":"controlled-egress","credential_mode":"none","allowed_egress":["api.osv.dev"],"read_only_root_filesystem":true,"no_new_privileges":true,"max_output_bytes":1024,"max_artifact_bytes":1024,"max_memory_mib":64,"max_pids":16,"max_cpu_millicores":1000,"max_disk_mib":128}}'::jsonb,
 '{digest}', 'intel-verify-{uuid.uuid4().hex}', 100, 300);
INSERT INTO scan_runs (id, org_id, scan_request_id, project_id, worker_id, attempt, status, input_digest, lease_id, lease_expires_at, work_envelope, finished_at)
VALUES ('{run_id}', '{org_id}', '{request_id}', '{project_id}', '{worker_id}', 1, 'succeeded', '{digest}', '{uuid.uuid4()}', now() + interval '1 minute', '{{}}'::jsonb, now());
INSERT INTO scan_evidence (scan_run_id, org_id, project_id, scan_request_id, scan_type, schema, normalized_sha256, package_count, finding_count, truncated, warnings, finished_at)
VALUES ('{run_id}', '{org_id}', '{project_id}', '{request_id}', 'dependency-vulnerabilities', 'hexu.scan.normalized.v1', '{digest}', 1, 1, false, '[]'::jsonb, now());
INSERT INTO scan_findings (scan_run_id, org_id, vulnerability_id, aliases, summary, severity, package_purl, package_name, package_version, ecosystem, source_path)
VALUES ('{run_id}', '{org_id}', '{vulnerability_id}', '{{{cve}}}', 'intelligence verification finding', 'CRITICAL', '{package_purl}', 'intel-fixture', '1.0.0', 'npm', 'package-lock.json');
"""
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", "hexu", "-v", "ON_ERROR_STOP=1", "-q"],
               input=sql, text=True, check=True, stdout=subprocess.DEVNULL)
cleanup["worker"] = worker_id

_, initial = call("GET", "/api/v1/intelligence/sources", operator)
if len(initial["sources"]) != 2:
    raise AssertionError("expected exactly KEV and EPSS source definitions: " + json.dumps(initial))
call("POST", "/api/v1/intelligence/sources/not-a-source/sync", operator, expected=(404,))
for key in ("cisa-kev", "first-epss"):
    call("POST", f"/api/v1/intelligence/sources/{key}/sync", operator, expected=(202,))
deadline = time.time() + 30
while time.time() < deadline:
    _, current = call("GET", "/api/v1/intelligence/sources", operator)
    states = {row["key"]: row for row in current["sources"]}
    if all(states[key]["status"] == "succeeded" and states[key]["item_count"] == 1 for key in states):
        break
    failures = [row["last_error"] for row in current["sources"] if row["status"] == "failed"]
    if failures:
        raise AssertionError("intelligence sync failed: " + json.dumps(failures))
    time.sleep(0.5)
else:
    raise AssertionError("timed out waiting for intelligence synchronization: " + json.dumps(current))

_, matches = call("GET", f"/api/v1/intelligence/matches?project_id={project_id}", operator)
if matches["page"]["total"] != 1 or len(matches["matches"]) != 1:
    raise AssertionError("wrong deterministic match page: " + json.dumps(matches))
match = matches["matches"][0]
if match["vulnerability_id"] != vulnerability_id or not match["kev_exploited"] or match["exploitation_likelihood"] != "observed_exploitation":
    raise AssertionError("match was not prioritized from KEV evidence: " + json.dumps(match))
if match["max_epss"] != 0.91 or len(match["signals"]) != 2:
    raise AssertionError("match did not aggregate KEV and EPSS signals: " + json.dumps(match))
confidence = {signal["confidence"] for signal in match["signals"]}
if confidence != {"exact_alias"}:
    raise AssertionError("alias evidence was not explicit: " + json.dumps(match))
source_meta = {row["key"]: row for row in current["sources"]}
if source_meta["cisa-kev"]["redistribution_class"] != "green" or source_meta["first-epss"]["redistribution_class"] != "restricted_review":
    raise AssertionError("license redistribution classes are wrong: " + json.dumps(current))
print("intelligence synchronization and matching verification passed")
