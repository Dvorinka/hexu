#!/usr/bin/env python3
"""Live scan artifact byte-plane verification against a running torq-api."""

import atexit
import hashlib
import io
import json
import tarfile
import tempfile
import os
from pathlib import Path
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from urllib import error, request

BASE = os.environ.get("TORQ_VERIFY_API_URL", "").rstrip("/")
ARTIFACT_ROOT = os.environ.get("TORQ_VERIFY_ARTIFACT_DIR", "")
if not BASE or not ARTIFACT_ROOT:
    raise SystemExit("TORQ_VERIFY_API_URL and TORQ_VERIFY_ARTIFACT_DIR are required")
ROOT = Path(ARTIFACT_ROOT)


def call(method, path, token=None, json_body=None, data=None, headers=None, expected=(200,)):
    body = data
    all_headers = dict(headers or {})
    if json_body is not None:
        body = json.dumps(json_body).encode()
        all_headers["Content-Type"] = "application/json"
    if token:
        all_headers["Authorization"] = "Bearer " + token
    req = request.Request(BASE + path, data=body, headers=all_headers, method=method)
    try:
        with request.urlopen(req, timeout=10) as resp:
            status, payload = resp.status, resp.read()
    except error.HTTPError as exc:
        status, payload = exc.code, exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:500]!r}")
    if all_headers.get("X-Raw") == "1":
        return status, payload
    if not payload:
        return status, {}
    return status, json.loads(payload)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def git_blob_sha(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def artifact_ref(kind, key, data, media="application/json", schema=""):
    ref = {
        "kind": kind,
        "storage": "control-plane",
        "key": key,
        "sha256": sha256(data),
        "size_bytes": len(data),
        "media_type": media,
    }
    if schema:
        ref["schema"] = schema
    return ref


def upload(run_id, token, ref, data, content_length_delta=0):
    headers = {
        "X-Torq-Artifact-Kind": ref["kind"],
        "X-Torq-Artifact-Key": ref["key"],
        "X-Torq-Artifact-SHA256": ref["sha256"],
        "X-Torq-Artifact-Size-Bytes": str(ref["size_bytes"] + content_length_delta),
        "Content-Type": ref["media_type"],
    }
    if ref.get("schema"):
        headers["X-Torq-Artifact-Schema"] = ref["schema"]
    return call("POST", f"/api/v1/scan-worker/runs/{run_id}/artifacts", token, data=data, headers=headers, expected=(200,))


def expect_upload_rejected(run_id, token, ref, data, statuses):
    headers = {
        "X-Torq-Artifact-Kind": ref["kind"],
        "X-Torq-Artifact-Key": ref["key"],
        "X-Torq-Artifact-SHA256": ref["sha256"],
        "X-Torq-Artifact-Size-Bytes": str(ref["size_bytes"]),
        "Content-Type": ref["media_type"],
    }
    call("POST", f"/api/v1/scan-worker/runs/{run_id}/artifacts", token, data=data, headers=headers, expected=statuses)


# Operator identity and a unique project fixture. Scan targets are shape-valid;
# repository snapshot materialization is deliberately a later slice.
status, token_body = call("POST", "/api/v1/auth/token", json_body={
    "email": os.environ.get("TORQ_BOOTSTRAP_EMAIL", "admin@torq.local"),
    "password": os.environ.get("TORQ_BOOTSTRAP_PASSWORD", "torq-admin-password"),
    "name": "scan-artifact-verify",
}, expected=(201,))
operator = token_body["token"]
cleanup_ids = {"project": None, "workers": [], "token": token_body["record"]["id"], "blobs": []}


def cleanup_fixture():
    statements = []
    if cleanup_ids["project"]:
        statements.append(f"DELETE FROM projects WHERE id='{cleanup_ids['project']}';")
    if cleanup_ids["workers"]:
        workers = ",".join(f"'{worker}'" for worker in cleanup_ids["workers"])
        statements.append(f"DELETE FROM scan_workers WHERE id IN ({workers});")
    if cleanup_ids["blobs"]:
        blobs = ",".join(f"'{blob}'" for blob in cleanup_ids["blobs"])
        statements.append(f"DELETE FROM repository_blobs WHERE id IN ({blobs});")
    if cleanup_ids["token"]:
        statements.append(f"DELETE FROM api_tokens WHERE id='{cleanup_ids['token']}';")
    if statements:
        subprocess.run(["docker", "exec", "-i", "torq-postgres", "psql", "-U", "torq", "-d", "torq", "-q"],
                       input="\n".join(statements) + "\n", text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


atexit.register(cleanup_fixture)
_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]
project_id = str(uuid.uuid4())
cleanup_ids["project"] = project_id
slug = "artifact-verify-" + uuid.uuid4().hex[:12]
sql = f"""INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{project_id}', '{org_id}', '{slug}', 'Artifact verification fixture', 'github', 'torq/{slug}', '', 'main');\n"""
subprocess.run(["docker", "exec", "-i", "torq-postgres", "psql", "-U", "torq", "-d", "torq", "-v", "ON_ERROR_STOP=1", "-q"],
               input=sql, text=True, check=True, stdout=subprocess.DEVNULL)

caps = {"scan_types": ["dependency-vulnerabilities"]}
_, worker_one = call("POST", "/api/v1/scan-workers", operator, json_body={
    "name": "artifact-worker-" + uuid.uuid4().hex[:10], "capabilities": caps}, expected=(201,))
_, worker_two = call("POST", "/api/v1/scan-workers", operator, json_body={
    "name": "artifact-worker-" + uuid.uuid4().hex[:10], "capabilities": caps}, expected=(201,))
worker_token = worker_one["token"]
other_worker_token = worker_two["token"]
cleanup_ids["workers"] = [worker_one["worker"]["id"], worker_two["worker"]["id"]]

# Test-created immutable input bytes. This exercises the byte plane without
# pretending repository materialization already exists.
input_bytes = json.dumps({"lockfileVersion": 3, "packages": {}}).encode()
input_key = f"orgs/{org_id}/test-inputs/{uuid.uuid4()}/package-lock.json"
input_path = ROOT / input_key
input_path.parent.mkdir(parents=True, exist_ok=True)
input_path.write_bytes(input_bytes)
input_ref = artifact_ref("input", input_key, input_bytes)

# Immutable manifest-only snapshot fixture. The control plane must reconstruct
# these exact files for the leased worker without contacting the provider.
snapshot_id = str(uuid.uuid4())
run_nonce = uuid.uuid4().hex[:8]
commit_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
tree_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
manifest_files = {
    "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "fixture-" + run_nonce}}}).encode(),
    "services/api/go.mod": ("module example.invalid/fixture\n\ngo 1.27\n\nrequire github.com/gogo/protobuf v1.3.1\n\n// fixture-" + run_nonce + "\n").encode(),
}
statements = [f"""INSERT INTO repository_snapshots (id, org_id, project_id, provider, default_branch, commit_sha, tree_sha, truncated, error, entry_count, manifest_count, lockfile_count)
VALUES ('{snapshot_id}', '{org_id}', '{project_id}', 'github', 'main', '{commit_sha}', '{tree_sha}', false, '', {len(manifest_files)}, 1, 1);"""]
for path, content in manifest_files.items():
    entry_id = str(uuid.uuid4())
    blob_id = str(uuid.uuid4())
    cleanup_ids["blobs"].append(blob_id)
    blob_sha = git_blob_sha(content)
    hexbytes = "\\x" + content.hex()
    statements.append(f"""INSERT INTO repository_blobs (id, org_id, provider, blob_sha, size_bytes, content, content_sha256, encoding, fetched_at)
VALUES ('{blob_id}', '{org_id}', 'github', '{blob_sha}', {len(content)}, '{hexbytes}'::bytea, '{sha256(content)}', 'utf-8', now());""")
    kind = "lockfile" if path == "package-lock.json" else "manifest"
    ecosystem = "npm" if path == "package-lock.json" else "golang"
    statements.append(f"""INSERT INTO repository_file_entries (id, snapshot_id, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind)
VALUES ('{entry_id}', '{snapshot_id}', '{path}', 'blob', '100644', {len(content)}, '{blob_sha}', '{ecosystem}', '{kind}');""")
    statements.append(f"""INSERT INTO manifest_file_ingestions (org_id, snapshot_id, file_entry_id, repository_blob_id, status, error, max_bytes)
VALUES ('{org_id}', '{snapshot_id}', '{entry_id}', '{blob_id}', 'fetched', '', 4194304);""")
subprocess.run(["docker", "exec", "-i", "torq-postgres", "psql", "-U", "torq", "-d", "torq", "-v", "ON_ERROR_STOP=1", "-q"],
               input="\n".join(statements) + "\n", text=True, check=True, stdout=subprocess.DEVNULL)

scan_body = {
    "project_id": project_id,
    "scan_type": "dependency-vulnerabilities",
    "target": {"kind": "repository-snapshot", "snapshot_id": snapshot_id, "reference": commit_sha},
    "engine": {"name": "osv-scanner", "version": "2.3.1", "config_sha256": sha256(b"{}")},
    "input_artifacts": [input_ref],
    "isolation": {
        "disposable_workspace": True,
        "network_policy": "controlled-egress",
        "credential_mode": "none",
        "allowed_egress": ["api.osv.dev"],
        "read_only_root_filesystem": True,
        "no_new_privileges": True,
        "max_output_bytes": 1024 * 1024,
        "max_artifact_bytes": 8 * 1024 * 1024,
        "max_memory_mib": 256,
        "max_pids": 64,
    },
    "timeout_seconds": 300,
    "priority": 100,
    "idempotency_key": "artifact-verify-" + uuid.uuid4().hex,
}
_, scan_created = call("POST", "/api/v1/scan-requests", operator, json_body=scan_body, expected=(201,))
scan_request_id = scan_created["scan_request"]["id"]

_, claim = call("POST", "/api/v1/scan-worker/claim", worker_token)
work = claim["work"]
if not work or work["scan_request_id"] != scan_request_id:
    raise AssertionError("scan worker did not claim the artifact verification scan")
run_id = work["scan_run_id"]
input_digest = work["input_digest"]

# Manifest-only materialization is deterministic, regular-file-only tar output
# reconstructed from immutable repository blobs.
_, materialized = call("GET", f"/api/v1/scan-worker/runs/{run_id}/materialize", worker_token, headers={"X-Raw": "1"})
_, materialized_again = call("GET", f"/api/v1/scan-worker/runs/{run_id}/materialize", worker_token, headers={"X-Raw": "1"})
if materialized != materialized_again:
    raise AssertionError("manifest materialization is not deterministic")
call("GET", f"/api/v1/scan-worker/runs/{run_id}/materialize", other_worker_token, expected=(409,))
with tarfile.open(fileobj=io.BytesIO(materialized), mode="r:") as archive:
    members = archive.getmembers()
    names = [member.name for member in members]
    if names != sorted(manifest_files):
        raise AssertionError(f"materialized paths {names!r} do not match fixture paths")
    for member in members:
        if not member.isreg() or member.issym() or member.islnk() or member.isdev():
            raise AssertionError(f"materialized member {member.name!r} is not a regular file")
        extracted = archive.extractfile(member).read()
        if extracted != manifest_files[member.name]:
            raise AssertionError(f"materialized content differs for {member.name}")

# Leased input download is exact-byte and exact-reference scoped.
_, downloaded = call("GET", f"/api/v1/scan-worker/runs/{run_id}/artifacts/input?key={input_key}&sha256={input_ref['sha256']}",
                     worker_token, headers={"X-Raw": "1"})
if downloaded != input_bytes:
    raise AssertionError("downloaded input bytes differ from uploaded fixture bytes")
bad_digest = "0" * 64
call("GET", f"/api/v1/scan-worker/runs/{run_id}/artifacts/input?key={input_key}&sha256={bad_digest}",
     worker_token, expected=(403,))
call("GET", f"/api/v1/scan-worker/runs/{run_id}/artifacts/input?key={input_key}&sha256={input_ref['sha256']}",
     other_worker_token, expected=(409,))

raw_bytes = b'{"results":[],"experimental_analysis":{}}\n'
normalized_bytes = b'{"schema":"torq.scan.normalized.v1","packages":[],"findings":[]}\n'
raw_ref = artifact_ref("raw-output", f"orgs/{org_id}/scan-runs/{run_id}/raw/osv.json", raw_bytes, schema="osv-scanner-json/v2")
normalized_ref = artifact_ref("normalized-output", f"orgs/{org_id}/scan-runs/{run_id}/normalized/osv-normalized.json", normalized_bytes, schema="torq.scan.normalized.v1")

# Integrity and namespace rejections.
bad_integrity = dict(raw_ref)
bad_integrity["key"] = f"orgs/{org_id}/scan-runs/{run_id}/raw/wrong-digest.json"
bad_integrity["sha256"] = "0" * 64
expect_upload_rejected(run_id, worker_token, bad_integrity, raw_bytes, (400,))
wrong_size = artifact_ref("execution-log", f"orgs/{org_id}/scan-runs/{run_id}/log/wrong-size.log", b"log", "text/plain")
wrong_size["size_bytes"] += 1
expect_upload_rejected(run_id, worker_token, wrong_size, b"log", (400,))
traversal = artifact_ref("execution-log", f"orgs/{org_id}/scan-runs/{run_id}/../escape.log", b"log", "text/plain")
expect_upload_rejected(run_id, worker_token, traversal, b"log", (400,))
foreign_org = artifact_ref("execution-log", f"orgs/{uuid.uuid4()}/scan-runs/{run_id}/log/foreign.log", b"log", "text/plain")
expect_upload_rejected(run_id, worker_token, foreign_org, b"log", (403,))
log_ref = artifact_ref("execution-log", f"orgs/{org_id}/scan-runs/{run_id}/log/execution.log", b"worker log\n", "text/plain")
expect_upload_rejected(run_id, other_worker_token, log_ref, b"worker log\n", (409,))

# Valid output upload.
upload(run_id, worker_token, raw_ref, raw_bytes)

now = datetime.now(timezone.utc)
result = {
    "contract": "torq.scan.v1",
    "scan_request_id": scan_request_id,
    "scan_run_id": run_id,
    "org_id": org_id,
    "input_digest": input_digest,
    "status": "succeeded",
    "engine": {"name": "osv-scanner", "version": "2.3.1", "config_sha256": scan_body["engine"]["config_sha256"]},
    "started_at": now.isoformat().replace("+00:00", "Z"),
    "finished_at": now.isoformat().replace("+00:00", "Z"),
    "raw_output": raw_ref,
    "normalized_output": normalized_ref,
    "summary": {"package_count": 0, "finding_count": 0, "warning_count": 1, "truncated": False,
                "warnings": ["artifact-plane verification fixture; no scanner execution performed"]},
}

# Success cannot persist while normalized bytes are missing.
call("POST", f"/api/v1/scan-worker/runs/{run_id}/result", worker_token, json_body=result, expected=(404,))
call("POST", f"/api/v1/scan-worker/runs/{run_id}/heartbeat", worker_token)

upload(run_id, worker_token, normalized_ref, normalized_bytes)
call("POST", f"/api/v1/scan-worker/runs/{run_id}/result", worker_token, json_body=result)

_, final = call("GET", f"/api/v1/scan-requests/{scan_request_id}", operator)
if final["scan_request"]["status"] != "succeeded":
    raise AssertionError("scan request did not reach succeeded state")
keys = {artifact["key"] for artifact in final["artifacts"]}
for expected in (input_ref["key"], raw_ref["key"], normalized_ref["key"]):
    if expected not in keys:
        raise AssertionError(f"persisted artifact metadata missing {expected}")

# End-to-end worker proof using the real pinned OSV-Scanner binary. This is
# deliberately separate from the control-plane negative tests above: the worker
# must claim a second scan, materialize the same immutable snapshot, execute the
# engine, upload evidence, and complete successfully.
worker_scan_body = dict(scan_body)
worker_scan_body["input_artifacts"] = []
worker_scan_body["idempotency_key"] = "worker-verify-" + uuid.uuid4().hex
_, worker_scan = call("POST", "/api/v1/scan-requests", operator, json_body=worker_scan_body, expected=(201,))
worker_scan_request_id = worker_scan["scan_request"]["id"]
engine_path = os.environ.get("TORQ_VERIFY_OSV_SCANNER", str(Path.cwd() / ".cache" / "tools" / "osv-scanner"))
if not Path(engine_path).exists():
    raise AssertionError(f"pinned osv-scanner binary is missing at {engine_path}")
with tempfile.TemporaryDirectory(prefix="torq-worker-verify-", dir=Path.cwd() / ".cache") as worker_home:
    env = dict(os.environ)
    env.update({
        "TORQ_SCAN_WORKER_SERVER": BASE,
        "TORQ_SCAN_WORKER_TOKEN": worker_token,
        "TORQ_SCAN_WORKER_OSV_SCANNER": engine_path,
        "TORQ_SCAN_WORKER_WORK_DIR": worker_home,
        "TORQ_SCAN_WORKER_ONCE": "1",
    })
    completed = subprocess.run([str(Path.cwd() / "bin" / "torq-scan-worker")], env=env, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
    if completed.returncode != 0:
        raise AssertionError("torq-scan-worker failed:\nstdout:\n" + completed.stdout + "\nstderr:\n" + completed.stderr)
_, worker_final = call("GET", f"/api/v1/scan-requests/{worker_scan_request_id}", operator)
if worker_final["scan_request"]["status"] != "succeeded":
    raise AssertionError("real osv worker scan did not succeed: " + json.dumps(worker_final["scan_request"]))
normalized_keys = [artifact["key"] for artifact in worker_final["artifacts"] if artifact["kind"] == "normalized-output"]
if len(normalized_keys) != 1:
    raise AssertionError("real osv worker scan did not persist exactly one normalized artifact")
normalized = json.loads((ROOT / normalized_keys[0]).read_bytes())
if normalized.get("schema") != "torq.scan.normalized.v1":
    raise AssertionError("normalized scanner evidence has wrong schema")
if not any(finding.get("package_name") == "github.com/gogo/protobuf" for finding in normalized.get("findings", [])):
    raise AssertionError("real osv scan did not report the fixture vulnerability evidence")

print("scan artifact, materialization, and osv worker verification passed")
