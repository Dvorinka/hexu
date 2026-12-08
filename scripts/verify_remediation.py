#!/usr/bin/env python3
"""Live API verification for remediation plans and automated verification scan reconciliation."""
import atexit
from datetime import datetime, timezone
import hashlib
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


def upload_artifact(path, token, headers_extra, raw_bytes):
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    headers.update(headers_extra)
    req = request.Request(BASE + path, data=raw_bytes, headers=headers, method="POST")
    try:
        with request.urlopen(req, timeout=10) as resp:
            status, payload = resp.status, resp.read()
    except error.HTTPError as exc:
        status, payload = exc.code, exc.read()
    if status != 200:
        raise AssertionError(f"POST {path}: status {status}: {payload[:600]!r}")
    return json.loads(payload)["artifact"]


def now_rfc3339():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


status, token_body = call(
    "POST",
    "/api/v1/auth/token",
    json_body={
        "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
        "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
        "name": "remediation-verify",
    },
    expected=(201,),
)
operator = token_body["token"]
cleanup = {"project": None, "worker": None, "blob": None, "token": token_body["record"]["id"]}


def cleanup_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    if cleanup["project"]:
        pid = cleanup["project"]
        statements.append(f"DELETE FROM remediation_plans WHERE project_id='{pid}';")
        statements.append(f"DELETE FROM update_runs WHERE project_id='{pid}';")
        statements.append(f"DELETE FROM update_requests WHERE project_id='{pid}';")
        statements.append(f"DELETE FROM scan_runs WHERE project_id='{pid}';")
        statements.append(f"DELETE FROM projects WHERE id='{pid}';")
    if cleanup["blob"]:
        statements.append(f"DELETE FROM repository_blobs WHERE id='{cleanup['blob']}';")
    if cleanup["worker"]:
        statements.append(f"DELETE FROM scan_workers WHERE id='{cleanup['worker']}';")
    if cleanup["token"]:
        statements.append(f"DELETE FROM api_tokens WHERE id='{cleanup['token']}';")
    subprocess.run(
        ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
        input="\n".join(statements) + "\n",
        text=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


atexit.register(cleanup_fixture)

_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]
project_id = str(uuid.uuid4())
snapshot_id = str(uuid.uuid4())
file_entry_id = str(uuid.uuid4())
blob_id = str(uuid.uuid4())
cleanup["project"] = project_id
cleanup["blob"] = blob_id
slug = "rem-verify-" + uuid.uuid4().hex[:10]
commit_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
tree_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
manifest_bytes = b'{"name":"rem-verify","version":"1.0.0"}'
git_blob_sha = hashlib.sha1(f"blob {len(manifest_bytes)}\x00".encode("utf-8") + manifest_bytes).hexdigest()
content_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{project_id}', '{org_id}', '{slug}', 'Remediation verification fixture', 'github', 'hexu/{slug}', '', 'main');
INSERT INTO repository_snapshots (id, org_id, project_id, provider, default_branch, commit_sha, tree_sha, entry_count, manifest_count, lockfile_count)
VALUES ('{snapshot_id}', '{org_id}', '{project_id}', 'github', 'main', '{commit_sha}', '{tree_sha}', 1, 1, 0);
INSERT INTO repository_file_entries (id, snapshot_id, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind, config_type)
VALUES ('{file_entry_id}', '{snapshot_id}', 'package.json', 'blob', '100644', {len(manifest_bytes)}, '{git_blob_sha}', 'npm', 'manifest', '');
INSERT INTO repository_blobs (id, org_id, provider, blob_sha, size_bytes, content, content_sha256, encoding, fetched_at)
VALUES ('{blob_id}', '{org_id}', 'github', '{git_blob_sha}', {len(manifest_bytes)}, decode('{manifest_bytes.hex()}', 'hex'), '{content_sha256}', 'base64', now());
INSERT INTO manifest_file_ingestions (org_id, snapshot_id, file_entry_id, repository_blob_id, status, max_bytes)
VALUES ('{org_id}', '{snapshot_id}', '{file_entry_id}', '{blob_id}', 'fetched', 1048576);
"""
subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
    input=sql,
    text=True,
    check=True,
    stdout=subprocess.DEVNULL,
)

# 1. Register dependency-vulnerabilities scan worker
_, reg = call(
    "POST",
    "/api/v1/scan-workers",
    operator,
    {"name": "rem-verify-" + uuid.uuid4().hex[:8], "capabilities": {"scan_types": ["dependency-vulnerabilities"]}},
    expected=(201,),
)
worker_token = reg["token"]
cleanup["worker"] = reg["worker"]["id"]


def complete_scan(expected_request_id, packages, findings):
    _, claimed = call("POST", "/api/v1/scan-worker/claim", worker_token)
    work = claimed["work"]
    assert work is not None and work["scan_request_id"] == expected_request_id, f"unexpected claimed scan: {claimed}"
    run_id = work["scan_run_id"]
    prefix = f"orgs/{org_id}/scan-runs/{run_id}/"
    raw_bytes = json.dumps({"results": []}).encode()
    norm_bytes = json.dumps({
        "schema": "hexu.scan.normalized.v1",
        "scan_type": "dependency-vulnerabilities",
        "packages": packages,
        "findings": findings,
        "truncated": False,
    }).encode()
    raw_ref = upload_artifact(
        f"/api/v1/scan-worker/runs/{run_id}/artifacts",
        worker_token,
        {
            "X-Hexu-Artifact-Kind": "raw-output",
            "X-Hexu-Artifact-Key": prefix + "raw.json",
            "X-Hexu-Artifact-SHA256": hashlib.sha256(raw_bytes).hexdigest(),
            "X-Hexu-Artifact-Size-Bytes": str(len(raw_bytes)),
        },
        raw_bytes,
    )
    norm_ref = upload_artifact(
        f"/api/v1/scan-worker/runs/{run_id}/artifacts",
        worker_token,
        {
            "X-Hexu-Artifact-Kind": "normalized-output",
            "X-Hexu-Artifact-Key": prefix + "norm.json",
            "X-Hexu-Artifact-SHA256": hashlib.sha256(norm_bytes).hexdigest(),
            "X-Hexu-Artifact-Size-Bytes": str(len(norm_bytes)),
            "X-Hexu-Artifact-Schema": "hexu.scan.normalized.v1",
        },
        norm_bytes,
    )
    finished = now_rfc3339()
    call(
        "POST",
        f"/api/v1/scan-worker/runs/{run_id}/result",
        worker_token,
        {
            "contract": "hexu.scan.v1",
            "scan_request_id": expected_request_id,
            "scan_run_id": run_id,
            "org_id": org_id,
            "input_digest": work["input_digest"],
            "status": "succeeded",
            "engine": {
                "name": work["engine"]["name"],
                "version": work["engine"]["version"],
                "config_sha256": work["engine"]["config_sha256"],
            },
            "started_at": finished,
            "finished_at": finished,
            "summary": {
                "package_count": len(packages),
                "finding_count": len(findings),
                "warning_count": 0,
                "truncated": False,
            },
            "raw_output": raw_ref,
            "normalized_output": norm_ref,
        },
    )


# 2. Run baseline dependency scan with two findings (GHSA-rem-1, GHSA-rem-2)
_, base_started = call(
    "POST",
    f"/api/v1/projects/{project_id}/scans?scan_type=dependency-vulnerabilities",
    operator,
    expected=(201,),
)
base_scan_req_id = base_started["scan_request"]["id"]
complete_scan(
    base_scan_req_id,
    [
        {"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json", "source_type": "manifest"},
        {"ecosystem": "npm", "name": "minimist", "version": "1.2.5", "purl": "pkg:npm/minimist@1.2.5", "source_path": "package.json", "source_type": "manifest"},
    ],
    [
        {"id": "GHSA-rem-1", "summary": "Lodash issue", "severity": "HIGH", "fixed_versions": ["4.17.21"], "package_purl": "pkg:npm/lodash@4.17.20", "package_name": "lodash", "package_version": "4.17.20", "ecosystem": "npm", "source_path": "package.json"},
        {"id": "GHSA-rem-2", "summary": "Minimist issue", "severity": "MEDIUM", "fixed_versions": ["1.2.8"], "package_purl": "pkg:npm/minimist@1.2.5", "package_name": "minimist", "package_version": "1.2.5", "ecosystem": "npm", "source_path": "package.json"},
    ],
)

# 3. Create remediation plan targeting both baseline findings and verify GET list/detail
_, created = call(
    "POST",
    f"/api/v1/projects/{project_id}/remediation-plans",
    operator,
    {
        "title": "Fix lodash and minimist",
        "summary": "Live remediation verification plan",
        "items": [
            {"vulnerability_id": "GHSA-rem-1", "package_purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json"},
            {"vulnerability_id": "GHSA-rem-2", "package_purl": "pkg:npm/minimist@1.2.5", "source_path": "package.json"},
        ],
    },
    expected=(201,),
)
plan = created["remediation_plan"]
plan_id = plan["id"]
assert plan["status"] == "draft" and plan["item_count"] == 2
assert len(created["items"]) == 2

_, listed = call("GET", f"/api/v1/remediation-plans?project_id={project_id}", operator)
assert any(p["id"] == plan_id for p in listed["remediation_plans"])
_, detail = call("GET", f"/api/v1/remediation-plans/{plan_id}", operator)
assert detail["remediation_plan"]["id"] == plan_id and len(detail["items"]) == 2

# 4. Link update orchestration via queue-update
_, upd_linked = call(
    "POST",
    f"/api/v1/remediation-plans/{plan_id}/queue-update",
    operator,
    {"grouping": "ecosystem"},
    expected=(201,),
)
assert upd_linked["remediation_plan"]["status"] == "in_progress"
assert upd_linked["remediation_plan"]["update_request_id"] == upd_linked["update_request"]["id"]

# 5. Verification scan #1 with GHSA-rem-1 still persisted -> plan fails with 1 resolved, 1 persisted
_, ver1 = call("POST", f"/api/v1/remediation-plans/{plan_id}/verify", operator, {}, expected=(202,))
ver1_scan_id = ver1["scan_request"]["id"]
complete_scan(
    ver1_scan_id,
    [
        {"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json", "source_type": "manifest"},
        {"ecosystem": "npm", "name": "minimist", "version": "1.2.8", "purl": "pkg:npm/minimist@1.2.8", "source_path": "package.json", "source_type": "manifest"},
    ],
    [
        {"id": "GHSA-rem-1", "summary": "Lodash issue", "severity": "HIGH", "fixed_versions": ["4.17.21"], "package_purl": "pkg:npm/lodash@4.17.20", "package_name": "lodash", "package_version": "4.17.20", "ecosystem": "npm", "source_path": "package.json"},
    ],
)
_, after_partial = call("GET", f"/api/v1/remediation-plans/{plan_id}", operator)
p_partial = after_partial["remediation_plan"]
assert p_partial["status"] == "failed" and p_partial["verification_status"] == "failed", f"expected failed partial plan: {p_partial}"
assert p_partial["resolved_count"] == 1 and p_partial["persisted_count"] == 1, f"unexpected counts: {p_partial}"

# 6. Verification scan #2 with zero matching findings -> plan reconciles automatically to verified/passed
_, ver2 = call("POST", f"/api/v1/remediation-plans/{plan_id}/verify", operator, {}, expected=(202,))
ver2_scan_id = ver2["scan_request"]["id"]
complete_scan(
    ver2_scan_id,
    [
        {"ecosystem": "npm", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21", "source_path": "package.json", "source_type": "manifest"},
        {"ecosystem": "npm", "name": "minimist", "version": "1.2.8", "purl": "pkg:npm/minimist@1.2.8", "source_path": "package.json", "source_type": "manifest"},
    ],
    [],
)
_, after_clean = call("GET", f"/api/v1/remediation-plans/{plan_id}", operator)
p_clean = after_clean["remediation_plan"]
assert p_clean["status"] == "verified" and p_clean["verification_status"] == "passed", f"expected verified plan: {p_clean}"
assert p_clean["resolved_count"] == 2 and p_clean["persisted_count"] == 0, f"unexpected clean counts: {p_clean}"
assert p_clean.get("verified_at"), f"expected verified_at set: {p_clean}"

print("remediation verification ok")
