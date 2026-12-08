#!/usr/bin/env python3
"""Live scan artifact byte-plane verification against a running hexu-api."""

import atexit
import hashlib
import io
import json
import tarfile
import tempfile
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from urllib import error, parse, request

BASE = os.environ.get("HEXU_VERIFY_API_URL", "").rstrip("/")
# The database the API under test uses (HEXU_DATABASE_URL); direct SQL must hit the same one.
PSQL_DB = parse.urlparse(os.environ.get("HEXU_DATABASE_URL", "")).path.lstrip("/") or "hexu"
ARTIFACT_ROOT = os.environ.get("HEXU_VERIFY_ARTIFACT_DIR", "")
if not BASE or not ARTIFACT_ROOT:
    raise SystemExit("HEXU_VERIFY_API_URL and HEXU_VERIFY_ARTIFACT_DIR are required")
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
        "X-Hexu-Artifact-Kind": ref["kind"],
        "X-Hexu-Artifact-Key": ref["key"],
        "X-Hexu-Artifact-SHA256": ref["sha256"],
        "X-Hexu-Artifact-Size-Bytes": str(ref["size_bytes"] + content_length_delta),
        "Content-Type": ref["media_type"],
    }
    if ref.get("schema"):
        headers["X-Hexu-Artifact-Schema"] = ref["schema"]
    return call("POST", f"/api/v1/scan-worker/runs/{run_id}/artifacts", token, data=data, headers=headers, expected=(200,))


def expect_upload_rejected(run_id, token, ref, data, statuses):
    headers = {
        "X-Hexu-Artifact-Kind": ref["kind"],
        "X-Hexu-Artifact-Key": ref["key"],
        "X-Hexu-Artifact-SHA256": ref["sha256"],
        "X-Hexu-Artifact-Size-Bytes": str(ref["size_bytes"]),
        "Content-Type": ref["media_type"],
    }
    call("POST", f"/api/v1/scan-worker/runs/{run_id}/artifacts", token, data=data, headers=headers, expected=statuses)


# Operator identity and a unique project fixture. Scan targets are shape-valid;
# repository snapshot materialization is deliberately a later slice.
status, token_body = call("POST", "/api/v1/auth/token", json_body={
    "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
    "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
    "name": "scan-artifact-verify",
}, expected=(201,))
operator = token_body["token"]
cleanup_ids = {"project": None, "workers": [], "tokens": [token_body["record"]["id"]], "blobs": [], "packages": []}


def cleanup_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return  # UI inspection: leave the fixture project, workers, and evidence in place
    statements = []
    if cleanup_ids["project"]:
        statements.append(f"DELETE FROM projects WHERE id='{cleanup_ids['project']}';")
    if cleanup_ids["workers"]:
        workers = ",".join(f"'{worker}'" for worker in cleanup_ids["workers"])
        statements.append(f"DELETE FROM scan_workers WHERE id IN ({workers});")
    if cleanup_ids["blobs"]:
        blobs = ",".join(f"'{blob}'" for blob in cleanup_ids["blobs"])
        statements.append(f"DELETE FROM repository_blobs WHERE id IN ({blobs});")
    if cleanup_ids["packages"]:
        packages = ",".join(f"'{package}'" for package in cleanup_ids["packages"])
        statements.append(f"DELETE FROM dependency_packages WHERE id IN ({packages});")
    if cleanup_ids["tokens"]:
        tokens = ",".join(f"'{token}'" for token in cleanup_ids["tokens"])
        statements.append(f"DELETE FROM api_tokens WHERE id IN ({tokens});")
    if statements:
        subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
                       input="\n".join(statements) + "\n", text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


atexit.register(cleanup_fixture)

# API token scopes are enforced server-side. MCP/read-only tokens may read but
# cannot mutate or mint further tokens; write-only tokens cannot read; scanner
# worker administration requires the admin scope.
_, read_grant = call("POST", "/api/v1/auth/tokens", operator, json_body={"name": "scope-read-verify", "scopes": ["read"]}, expected=(201,))
_, write_grant = call("POST", "/api/v1/auth/tokens", operator, json_body={"name": "scope-write-verify", "scopes": ["write"]}, expected=(201,))
read_token = read_grant["token"]
write_token = write_grant["token"]
cleanup_ids["tokens"] += [read_grant["record"]["id"], write_grant["record"]["id"]]
call("GET", "/api/v1/projects", read_token)
call("POST", "/api/v1/auth/tokens", read_token, json_body={"name": "must-not-mint", "scopes": ["read", "write", "admin"]}, expected=(403,))
call("POST", "/api/v1/scan-workers", read_token, json_body={"name": "must-not-create", "capabilities": {"scan_types": ["dependency-vulnerabilities"]}}, expected=(403,))
call("GET", "/api/v1/projects", write_token, expected=(403,))
call("POST", "/api/v1/scan-workers", write_token, json_body={"name": "must-not-create", "capabilities": {"scan_types": ["dependency-vulnerabilities"]}}, expected=(403,))

_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]
project_id = str(uuid.uuid4())
cleanup_ids["project"] = project_id
slug = "artifact-verify-" + uuid.uuid4().hex[:12]
sql = f"""INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{project_id}', '{org_id}', '{slug}', 'Artifact verification fixture', 'github', 'hexu/{slug}', '', 'main');\n"""
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
               input=sql, text=True, check=True, stdout=subprocess.DEVNULL)

caps = {"scan_types": ["dependency-vulnerabilities", "sbom-analysis", "secret-detection", "misconfiguration-detection"]}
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
entry_ids = {}
ingestion_ids = {}
blob_ids = {}
blob_shas = {}
statements = [f"""INSERT INTO repository_snapshots (id, org_id, project_id, provider, default_branch, commit_sha, tree_sha, truncated, error, entry_count, manifest_count, lockfile_count)
VALUES ('{snapshot_id}', '{org_id}', '{project_id}', 'github', 'main', '{commit_sha}', '{tree_sha}', false, '', {len(manifest_files)}, 1, 1);"""]
for path, content in manifest_files.items():
    entry_id = str(uuid.uuid4())
    entry_ids[path] = entry_id
    blob_id = str(uuid.uuid4())
    cleanup_ids["blobs"].append(blob_id)
    blob_ids[path] = blob_id
    blob_sha = git_blob_sha(content)
    blob_shas[path] = blob_sha
    hexbytes = "\\x" + content.hex()
    statements.append(f"""INSERT INTO repository_blobs (id, org_id, provider, blob_sha, size_bytes, content, content_sha256, encoding, fetched_at)
VALUES ('{blob_id}', '{org_id}', 'github', '{blob_sha}', {len(content)}, '{hexbytes}'::bytea, '{sha256(content)}', 'utf-8', now());""")
    kind = "lockfile" if path == "package-lock.json" else "manifest"
    ecosystem = "npm" if path == "package-lock.json" else "golang"
    statements.append(f"""INSERT INTO repository_file_entries (id, snapshot_id, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind)
VALUES ('{entry_id}', '{snapshot_id}', '{path}', 'blob', '100644', {len(content)}, '{blob_sha}', '{ecosystem}', '{kind}');""")
    ingestion_id = str(uuid.uuid4())
    ingestion_ids[path] = ingestion_id
    statements.append(f"""INSERT INTO manifest_file_ingestions (id, org_id, snapshot_id, file_entry_id, repository_blob_id, status, error, max_bytes)
VALUES ('{ingestion_id}', '{org_id}', '{snapshot_id}', '{entry_id}', '{blob_id}', 'fetched', '', 4194304);""")
    package_id = str(uuid.uuid4())
    cleanup_ids["packages"].append(package_id)
    occurrence_id = str(uuid.uuid4())
    if ecosystem == "npm":
        dep = ("", "fixture-lodash-" + run_nonce, "1.0.0", "pkg:npm/fixture-lodash-" + run_nonce + "@1.0.0")
    else:
        dep = ("github.com/gogo", "protobuf-fixture-" + run_nonce, "v1.3.1", "pkg:golang/github.com/gogo/protobuf-fixture-" + run_nonce + "@v1.3.1")
    namespace, dep_name, dep_version, purl = dep
    statements.append(f"""INSERT INTO dependency_packages (id, org_id, ecosystem, namespace, name, version, purl)
VALUES ('{package_id}', '{org_id}', '{ecosystem}', '{namespace}', '{dep_name}', '{dep_version}', '{purl}');""")
    statements.append(f"""INSERT INTO dependency_occurrences (id, org_id, project_id, snapshot_id, file_entry_id, manifest_ingestion_id, dependency_package_id, relationship, scope, requirement, resolved_version, locator, parser)
VALUES ('{occurrence_id}', '{org_id}', '{project_id}', '{snapshot_id}', '{entry_id}', '{ingestion_id}', '{package_id}', 'direct', 'runtime', '{dep_version}', '{dep_version}', '{dep_name}', 'fixture');""")
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
               input="\n".join(statements) + "\n", text=True, check=True, stdout=subprocess.DEVNULL)

# Cross-repository dependency index proof. Fixture rows are tied to immutable
# snapshot evidence; the API must expose blast radius without stale project data.
_, dep_index = call("GET", "/api/v1/dependency-index?q=" + run_nonce + "&limit=20", operator)
if dep_index["page"]["total"] != 2 or len(dep_index["entries"]) != 2:
    raise AssertionError("dependency index fixture count wrong: " + json.dumps(dep_index))
_, search_index = call("GET", "/api/v1/dependency-index?q=fixture-lodash-" + run_nonce + "&limit=20", operator)
if search_index["page"]["total"] != 1 or search_index["entries"][0]["package"]["name"] != "fixture-lodash-" + run_nonce:
    raise AssertionError("dependency index text search wrong: " + json.dumps(search_index))
for entry in dep_index["entries"]:
    if entry["project_count"] != 1 or entry["occurrences"] != 1 or entry["project_names"] != [f"hexu/{slug}"]:
        raise AssertionError("dependency index blast radius wrong: " + json.dumps(entry))
_, golang_index = call("GET", "/api/v1/dependency-index?ecosystem=golang&q=protobuf-fixture-" + run_nonce, operator)
if golang_index["page"]["total"] != 1 or golang_index["entries"][0]["package"]["name"] != "protobuf-fixture-" + run_nonce:
    raise AssertionError("dependency index ecosystem/query filter wrong")
call("GET", "/api/v1/dependency-index?ecosystem=rubygems", operator, expected=(400,))

# Dependency comparison fixture. The head snapshot reuses immutable blob bytes
# but has separate file/ingestion rows and changed package evidence: lodash is
# removed, protobuf changes version, and fixture-add is added.
snapshot2_id = str(uuid.uuid4())
commit_sha2 = uuid.uuid4().hex + uuid.uuid4().hex[:8]
tree_sha2 = uuid.uuid4().hex + uuid.uuid4().hex[:8]
diff_statements = [f"""INSERT INTO repository_snapshots (id, org_id, project_id, provider, default_branch, commit_sha, tree_sha, truncated, error, entry_count, manifest_count, lockfile_count)
VALUES ('{snapshot2_id}', '{org_id}', '{project_id}', 'github', 'main', '{commit_sha2}', '{tree_sha2}', false, '', {len(manifest_files)}, 1, 1);""",
f"UPDATE repository_snapshots SET updated_at=now()+interval '1 second' WHERE id='{snapshot2_id}';"]
head_entries = {}
head_ingestions = {}
for path, content in manifest_files.items():
    entry_id = str(uuid.uuid4())
    ingestion_id = str(uuid.uuid4())
    head_entries[path] = entry_id
    head_ingestions[path] = ingestion_id
    kind = "lockfile" if path == "package-lock.json" else "manifest"
    ecosystem = "npm" if path == "package-lock.json" else "golang"
    diff_statements.append(f"""INSERT INTO repository_file_entries (id, snapshot_id, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind)
VALUES ('{entry_id}', '{snapshot2_id}', '{path}', 'blob', '100644', {len(content)}, '{blob_shas[path]}', '{ecosystem}', '{kind}');""")
    diff_statements.append(f"""INSERT INTO manifest_file_ingestions (id, org_id, snapshot_id, file_entry_id, repository_blob_id, status, error, max_bytes)
VALUES ('{ingestion_id}', '{org_id}', '{snapshot2_id}', '{entry_id}', '{blob_ids[path]}', 'fetched', '', 4194304);""")

def insert_diff_package(ecosystem, namespace, name, version, path):
    package_id = str(uuid.uuid4())
    cleanup_ids["packages"].append(package_id)
    purl = "pkg:" + ecosystem + "/" + ((namespace + "/") if namespace else "") + name + "@" + version
    occurrence_id = str(uuid.uuid4())
    diff_statements.append(f"""INSERT INTO dependency_packages (id, org_id, ecosystem, namespace, name, version, purl)
VALUES ('{package_id}', '{org_id}', '{ecosystem}', '{namespace}', '{name}', '{version}', '{purl}');""")
    diff_statements.append(f"""INSERT INTO dependency_occurrences (id, org_id, project_id, snapshot_id, file_entry_id, manifest_ingestion_id, dependency_package_id, relationship, scope, requirement, resolved_version, locator, parser)
VALUES ('{occurrence_id}', '{org_id}', '{project_id}', '{snapshot2_id}', '{head_entries[path]}', '{head_ingestions[path]}', '{package_id}', 'direct', 'runtime', '{version}', '{version}', '{name}', 'fixture');""")

insert_diff_package("golang", "github.com/gogo", "protobuf-fixture-" + run_nonce, "v1.3.2", "services/api/go.mod")
insert_diff_package("npm", "", "fixture-add-" + run_nonce, "2.0.0", "package-lock.json")
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
               input="\n".join(diff_statements) + "\n", text=True, check=True, stdout=subprocess.DEVNULL)

_, snapshots_payload = call("GET", f"/api/v1/projects/{project_id}/inventory/snapshots?limit=10", operator)
if len(snapshots_payload["snapshots"]) != 2 or snapshots_payload["snapshots"][0]["id"] != snapshot2_id:
    raise AssertionError("inventory snapshot history wrong: " + json.dumps(snapshots_payload))
_, diff_payload = call("GET", f"/api/v1/projects/{project_id}/dependency-diff", operator)
diff = diff_payload["diff"]
if diff_payload["base"]["id"] != snapshot_id or diff_payload["head"]["id"] != snapshot2_id:
    raise AssertionError("automatic dependency diff did not select latest pair: " + json.dumps(diff_payload))
if (diff["added_total"], diff["removed_total"], diff["changed_total"], diff["unchanged_total"]) != (1, 1, 1, 0):
    raise AssertionError("dependency diff totals wrong: " + json.dumps(diff))
if diff["added"][0]["name"] != "fixture-add-" + run_nonce or diff["removed"][0]["name"] != "fixture-lodash-" + run_nonce:
    raise AssertionError("dependency diff add/remove rows wrong: " + json.dumps(diff))
changed = diff["changed"][0]
if changed["name"] != "protobuf-fixture-" + run_nonce or changed["base_versions"] != ["v1.3.1"] or changed["head_versions"] != ["v1.3.2"]:
    raise AssertionError("dependency diff version change wrong: " + json.dumps(changed))
_, explicit_diff = call("GET", f"/api/v1/projects/{project_id}/dependency-diff?base={snapshot_id}&head={snapshot2_id}", operator)
if explicit_diff["diff"]["changed_total"] != 1:
    raise AssertionError("explicit dependency diff wrong")
call("GET", f"/api/v1/projects/{project_id}/dependency-diff?base={snapshot_id}", operator, expected=(400,))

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
        "max_cpu_millicores": 1000,
        "max_disk_mib": 256,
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
FIXTURE_WARNING = "artifact-plane verification fixture; no scanner execution performed"
normalized_bytes = json.dumps({"schema": "hexu.scan.normalized.v1", "scan_type": "dependency-vulnerabilities", "packages": [], "findings": [],
                               "warnings": [FIXTURE_WARNING], "truncated": False}).encode() + b"\n"
raw_ref = artifact_ref("raw-output", f"orgs/{org_id}/scan-runs/{run_id}/raw/osv.json", raw_bytes, schema="osv-scanner-json/v2")
normalized_ref = artifact_ref("normalized-output", f"orgs/{org_id}/scan-runs/{run_id}/normalized/osv-normalized.json", normalized_bytes, schema="hexu.scan.normalized.v1")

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
    "contract": "hexu.scan.v1",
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
                "warnings": [FIXTURE_WARNING]},
}

# Success cannot persist while normalized bytes are missing.
call("POST", f"/api/v1/scan-worker/runs/{run_id}/result", worker_token, json_body=result, expected=(404,))
call("POST", f"/api/v1/scan-worker/runs/{run_id}/heartbeat", worker_token)

# Normalized evidence that disagrees with the result summary, references a
# package that does not exist, or has another shape must be rejected with 422
# and must leave the run active and no findings persisted.
def expect_normalized_rejected(name, doc_bytes, summary=None):
    ref = artifact_ref("normalized-output", f"orgs/{org_id}/scan-runs/{run_id}/normalized/bad-{name}.json", doc_bytes, schema="hexu.scan.normalized.v1")
    upload(run_id, worker_token, ref, doc_bytes)
    bad = dict(result)
    bad["normalized_output"] = ref
    if summary is not None:
        bad["summary"] = summary
    call("POST", f"/api/v1/scan-worker/runs/{run_id}/result", worker_token, json_body=bad, expected=(422,))


orphan = {"schema": "hexu.scan.normalized.v1", "scan_type": "dependency-vulnerabilities", "packages": [], "warnings": [FIXTURE_WARNING], "truncated": False,
          "findings": [{"id": "GHSA-orphan", "summary": "", "package_purl": "pkg:npm/x@1", "package_name": "x", "package_version": "1", "ecosystem": "npm", "source_path": "package-lock.json"}]}
expect_normalized_rejected("orphan", json.dumps(orphan).encode(), {**result["summary"], "finding_count": 1})
expect_normalized_rejected("count-mismatch", normalized_bytes, {**result["summary"], "package_count": 3})
expect_normalized_rejected("not-json", b"not json\n")
expect_normalized_rejected("unknown-field", json.dumps({**json.loads(normalized_bytes), "surprise": True}).encode())
_, still_running = call("GET", f"/api/v1/scan-requests/{scan_request_id}", operator)
if still_running["scan_request"]["status"] != "running":
    raise AssertionError("rejected normalized evidence must leave the scan running, got " + still_running["scan_request"]["status"])
call("GET", f"/api/v1/scan-requests/{scan_request_id}/findings", operator, expected=(404,))

upload(run_id, worker_token, normalized_ref, normalized_bytes)
call("POST", f"/api/v1/scan-worker/runs/{run_id}/result", worker_token, json_body=result)
_, fixture_findings = call("GET", f"/api/v1/scan-requests/{scan_request_id}/findings", operator)
if fixture_findings["evidence"]["scan_run_id"] != run_id or fixture_findings["evidence"]["finding_count"] != 0 or fixture_findings["findings"] != []:
    raise AssertionError("fixture evidence was not persisted exactly: " + json.dumps(fixture_findings))
if fixture_findings["evidence"]["warnings"] != [FIXTURE_WARNING]:
    raise AssertionError("fixture warnings were not persisted")

_, final = call("GET", f"/api/v1/scan-requests/{scan_request_id}", operator)
if final["scan_request"]["status"] != "succeeded":
    raise AssertionError("scan request did not reach succeeded state")
keys = {artifact["key"] for artifact in final["artifacts"]}
for expected in (input_ref["key"], raw_ref["key"], normalized_ref["key"]):
    if expected not in keys:
        raise AssertionError(f"persisted artifact metadata missing {expected}")

# Retry orchestration proof through the real worker API. Failed attempts remain
# immutable evidence; retryable terminal errors requeue the request with bounded
# backoff, while non-retryable errors exhaust honestly without hidden mutation.
retry_scan_body = dict(scan_body)
retry_scan_body["input_artifacts"] = []
retry_scan_body["max_attempts"] = 2
retry_scan_body["idempotency_key"] = "retry-verify-" + uuid.uuid4().hex
_, retry_scan = call("POST", "/api/v1/scan-requests", operator, json_body=retry_scan_body, expected=(201,))
retry_request_id = retry_scan["scan_request"]["id"]
if retry_scan["scan_request"]["max_attempts"] != 2 or "next_attempt_at" not in retry_scan["scan_request"]:
    raise AssertionError("scan retry policy was not exposed on creation: " + json.dumps(retry_scan["scan_request"]))
_, retry_claim = call("POST", "/api/v1/scan-worker/claim", worker_token)
retry_work = retry_claim["work"]
if retry_work["scan_request_id"] != retry_request_id or retry_work["attempt"] != 1:
    raise AssertionError("retry verification scan was not claimed as attempt 1")
now = datetime.now(timezone.utc)
retry_result = {
    "contract": "hexu.scan.v1",
    "scan_request_id": retry_request_id,
    "scan_run_id": retry_work["scan_run_id"],
    "org_id": org_id,
    "input_digest": retry_work["input_digest"],
    "status": "failed",
    "engine": {"name": "osv-scanner", "version": "2.3.1", "config_sha256": scan_body["engine"]["config_sha256"]},
    "started_at": now.isoformat().replace("+00:00", "Z"),
    "finished_at": now.isoformat().replace("+00:00", "Z"),
    "summary": {"package_count": 0, "finding_count": 0, "warning_count": 0, "truncated": False},
    "errors": [{"code": "transient_network", "message": "controlled retryable verification failure", "retryable": True}],
}
call("POST", f"/api/v1/scan-worker/runs/{retry_work['scan_run_id']}/result", worker_token, json_body=retry_result)
_, retry_state = call("GET", f"/api/v1/scan-requests/{retry_request_id}", operator)
if retry_state["scan_request"]["status"] != "queued":
    raise AssertionError("retryable scan failure did not requeue request: " + json.dumps(retry_state["scan_request"]))
next_attempt = datetime.fromisoformat(retry_state["scan_request"]["next_attempt_at"].replace("Z", "+00:00"))
updated_at = datetime.fromisoformat(retry_state["scan_request"]["updated_at"].replace("Z", "+00:00"))
if next_attempt <= updated_at:
    raise AssertionError("retry requeue does not carry future backoff metadata")
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
               input=f"UPDATE scan_requests SET next_attempt_at=now() WHERE id='{retry_request_id}';\n", text=True, check=True, stdout=subprocess.DEVNULL)
_, second_claim = call("POST", "/api/v1/scan-worker/claim", worker_token)
second_work = second_claim["work"]
if second_work["scan_request_id"] != retry_request_id or second_work["attempt"] != 2:
    raise AssertionError("backoff elapsed retry was not claimed as attempt 2: " + json.dumps(second_work))
second_result = dict(retry_result)
second_result["scan_run_id"] = second_work["scan_run_id"]
second_result["input_digest"] = second_work["input_digest"]
second_result["errors"] = [{"code": "terminal_input", "message": "controlled non-retryable verification failure", "retryable": False}]
call("POST", f"/api/v1/scan-worker/runs/{second_work['scan_run_id']}/result", worker_token, json_body=second_result)
_, retry_final = call("GET", f"/api/v1/scan-requests/{retry_request_id}", operator)
if retry_final["scan_request"]["status"] != "failed":
    raise AssertionError("non-retryable failure did not terminate scan request")
if [run["attempt"] for run in retry_final["runs"]] != [1, 2] or any(run["status"] != "failed" for run in retry_final["runs"]):
    raise AssertionError("retry attempts were not preserved as immutable run evidence: " + json.dumps(retry_final["runs"]))

# Recurring scan schedule proof through the real API and job-loop scheduler.
# The schedule is forced due in the database only to avoid a five-minute wall-clock
# wait; creation, idempotency, policy advancement, cancellation, and disablement
# all go through production code paths.
_, schedule_created = call("PUT", f"/api/v1/projects/{project_id}/scan-schedules/dependency-vulnerabilities", operator,
                           json_body={"enabled": True, "scan_on_push": True, "interval_seconds": 300})
schedule_id = schedule_created["scan_schedule"]["id"]
if not schedule_created["scan_schedule"]["enabled"] or not schedule_created["scan_schedule"]["scan_on_push"] or schedule_created["scan_schedule"]["interval_seconds"] != 300:
    raise AssertionError("scan automation policy was not persisted as requested")
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
               input=f"UPDATE scan_schedules SET next_run_at=now() - interval '1 second' WHERE id='{schedule_id}';\n", text=True, check=True, stdout=subprocess.DEVNULL)
scheduled_scan_id = None
for _ in range(12):
    _, schedule_state = call("GET", f"/api/v1/projects/{project_id}/scan-schedules", operator)
    schedule_row = schedule_state["scan_schedules"][0]
    scheduled_scan_id = schedule_row.get("last_scan_request_id")
    if scheduled_scan_id:
        break
    time.sleep(0.5)
if not scheduled_scan_id:
    raise AssertionError("job-loop scheduler did not enqueue the due scan schedule: " + json.dumps(schedule_state))
_, scheduled_scan = call("GET", f"/api/v1/scan-requests/{scheduled_scan_id}", operator)
scheduled_request = scheduled_scan["scan_request"]
if scheduled_request["status"] not in ("queued", "running") or scheduled_request["priority"] != 150 or scheduled_request["max_attempts"] != 3:
    raise AssertionError("scheduled scan request has wrong state or policy: " + json.dumps(scheduled_request))
if not scheduled_request["idempotency_key"].startswith("schedule-") or scheduled_request["target"]["snapshot_id"] != snapshot2_id:
    raise AssertionError("scheduled scan does not use deterministic schedule idempotency and latest snapshot target")
_, schedule_state = call("GET", f"/api/v1/projects/{project_id}/scan-schedules", operator)
schedule_row = schedule_state["scan_schedules"][0]
if schedule_row["last_error"] or not schedule_row.get("last_enqueued_at"):
    raise AssertionError("schedule enqueue outcome was not recorded cleanly: " + json.dumps(schedule_row))
call("POST", f"/api/v1/scan-requests/{scheduled_scan_id}/cancel", operator, json_body={"reason": "schedule verification complete"})
_, schedule_disabled = call("PUT", f"/api/v1/projects/{project_id}/scan-schedules/dependency-vulnerabilities", operator,
                            json_body={"enabled": False, "scan_on_push": True, "interval_seconds": 300})
if schedule_disabled["scan_schedule"]["enabled"]:
    raise AssertionError("scan schedule did not disable")
if not schedule_disabled["scan_schedule"]["scan_on_push"]:
    raise AssertionError("scan-on-push policy must remain independent from recurring enablement")

# Push-scan orchestration proof through the trusted control-plane job type.
# The third fixture snapshot copies immutable fetched blob evidence but has a
# distinct commit identity, so production code must enqueue exactly one scan for
# its exact post-push snapshot without invoking GitHub or scanner code in the API.
snapshot3_id = str(uuid.uuid4())
copy_snapshot_sql = f"""
INSERT INTO repository_snapshots (id, org_id, project_id, provider, default_branch, commit_sha, tree_sha, truncated, error, entry_count, manifest_count, lockfile_count, created_at, updated_at)
SELECT '{snapshot3_id}'::uuid, org_id, project_id, provider, default_branch, commit_sha, tree_sha || '-push', truncated, error, entry_count, manifest_count, lockfile_count, now(), now() + interval '1 second'
FROM repository_snapshots WHERE id='{snapshot2_id}';
INSERT INTO repository_file_entries (id, snapshot_id, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind, config_type)
SELECT gen_random_uuid(), '{snapshot3_id}'::uuid, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind, config_type
FROM repository_file_entries WHERE snapshot_id='{snapshot2_id}';
INSERT INTO manifest_file_ingestions (id, org_id, snapshot_id, file_entry_id, repository_blob_id, status, error, max_bytes, parser_status, parser_error, parser_completed_at)
SELECT gen_random_uuid(), old_i.org_id, '{snapshot3_id}'::uuid, new_e.id, old_i.repository_blob_id, old_i.status, old_i.error, old_i.max_bytes, old_i.parser_status, old_i.parser_error, old_i.parser_completed_at
FROM manifest_file_ingestions old_i
JOIN repository_file_entries old_e ON old_e.id = old_i.file_entry_id
JOIN repository_file_entries new_e ON new_e.snapshot_id='{snapshot3_id}'::uuid AND new_e.path = old_e.path
WHERE old_i.snapshot_id='{snapshot2_id}';
INSERT INTO jobs (org_id, project_id, type, payload, priority)
VALUES ('{org_id}', '{project_id}', 'project.scan.push', '{{"project_id":"{project_id}","snapshot_id":"{snapshot3_id}"}}'::jsonb, 80);
"""
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
               input=copy_snapshot_sql, text=True, check=True, stdout=subprocess.DEVNULL)
push_key = f"push-{project_id}-{snapshot3_id}"
push_scan_id = None
for _ in range(16):
    rows = subprocess.run(["docker", "exec", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-Atc",
                           f"SELECT id FROM scan_requests WHERE org_id='{org_id}' AND idempotency_key='{push_key}'"],
                          text=True, check=True, capture_output=True).stdout.strip().splitlines()
    if rows:
        push_scan_id = rows[0]
        break
    time.sleep(0.5)
if not push_scan_id:
    raise AssertionError("push-scan control-plane job did not enqueue exact-snapshot scan intent")
_, push_scan = call("GET", f"/api/v1/scan-requests/{push_scan_id}", operator)
push_request = push_scan["scan_request"]
if push_request["target"]["snapshot_id"] != snapshot3_id or push_request["priority"] != 120 or push_request["max_attempts"] != 3:
    raise AssertionError("push scan does not target the exact completed snapshot with server policy: " + json.dumps(push_request))
count_rows = subprocess.run(["docker", "exec", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-Atc",
                             f"SELECT count(*) FROM scan_requests WHERE org_id='{org_id}' AND project_id='{project_id}' AND target->>'snapshot_id'='{snapshot3_id}'"],
                            text=True, check=True, capture_output=True).stdout.strip()
if count_rows != "1":
    raise AssertionError("push scan snapshot evidence was duplicated")
call("POST", f"/api/v1/scan-requests/{push_scan_id}/cancel", operator, json_body={"reason": "push automation verification complete"})

# End-to-end worker proof using the real pinned OSV-Scanner binary. This is
# deliberately separate from the control-plane negative tests above: the worker
# must claim a second scan, materialize the same immutable snapshot, execute the
# engine, upload evidence, and complete successfully.
worker_scan_body = dict(scan_body)
worker_scan_body["input_artifacts"] = []
worker_scan_body["idempotency_key"] = "worker-verify-" + uuid.uuid4().hex
_, worker_scan = call("POST", "/api/v1/scan-requests", operator, json_body=worker_scan_body, expected=(201,))
worker_scan_request_id = worker_scan["scan_request"]["id"]
engine_path = os.environ.get("HEXU_VERIFY_OSV_SCANNER", str(Path.cwd() / ".cache" / "tools" / "osv-scanner"))
if not Path(engine_path).exists():
    raise AssertionError(f"pinned osv-scanner binary is missing at {engine_path}")
with tempfile.TemporaryDirectory(prefix="hexu-worker-verify-", dir=Path.cwd() / ".cache") as worker_home:
    env = dict(os.environ)
    env.update({
        "HEXU_SCAN_WORKER_SERVER": BASE,
        "HEXU_SCAN_WORKER_TOKEN": worker_token,
        "HEXU_SCAN_WORKER_OSV_SCANNER": engine_path,
        "HEXU_SCAN_WORKER_WORK_DIR": worker_home,
        "HEXU_SCAN_WORKER_ONCE": "1",
    })
    completed = subprocess.run([str(Path.cwd() / "bin" / "hexu-scan-worker")], env=env, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
    if completed.returncode != 0:
        raise AssertionError("hexu-scan-worker failed:\nstdout:\n" + completed.stdout + "\nstderr:\n" + completed.stderr)
_, worker_final = call("GET", f"/api/v1/scan-requests/{worker_scan_request_id}", operator)
if worker_final["scan_request"]["status"] != "succeeded":
    raise AssertionError("real osv worker scan did not succeed: " + json.dumps(worker_final["scan_request"]))
normalized_keys = [artifact["key"] for artifact in worker_final["artifacts"] if artifact["kind"] == "normalized-output"]
if len(normalized_keys) != 1:
    raise AssertionError("real osv worker scan did not persist exactly one normalized artifact")
normalized = json.loads((ROOT / normalized_keys[0]).read_bytes())
if normalized.get("schema") != "hexu.scan.normalized.v1":
    raise AssertionError("normalized scanner evidence has wrong schema")
if not any(finding.get("package_name") == "github.com/gogo/protobuf" for finding in normalized.get("findings", [])):
    raise AssertionError("real osv scan did not report the fixture vulnerability evidence")



def matrix_config_type(path, content):
    name = PurePosixPath(path).name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "dockerfile"
    if name.endswith(".tf") or name.endswith(".tf.json"):
        return "terraform"
    if b"apiVersion:" in content and b"kind:" in content:
        return "kubernetes"
    if b"AWSTemplateFormatVersion" in content or b"AWS::" in content:
        return "cloudformation"
    return ""


def matrix_file_kind(path, content=b""):
    if matrix_config_type(path, content):
        return "config"
    name = PurePosixPath(path).name.lower()
    if name in {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock", "cargo.lock"} or name.endswith(".lock"):
        return "lockfile"
    return "manifest"


def valid_matrix_path(path):
    parsed = PurePosixPath(path)
    return path == str(parsed) and not parsed.is_absolute() and ".." not in parsed.parts and "\x00" not in path


def fetch_matrix_case_files(case):
    cache_dir = Path.cwd() / ".cache" / "real-manifest-matrix" / case["id"]
    fetched = {}
    for spec in case["files"]:
        path = spec["path"]
        expected_sha = spec["sha256"]
        if not valid_matrix_path(path):
            raise AssertionError(f"matrix case {case['id']} has unsafe path {path!r}")
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            raise AssertionError(f"matrix case {case['id']} path {path} has invalid sha256")
        target = cache_dir.joinpath(*PurePosixPath(path).parts)
        data = None
        if target.exists():
            existing = target.read_bytes()
            if sha256(existing) == expected_sha:
                data = existing
        if data is None:
            url = f"https://raw.githubusercontent.com/{case['repository']}/{case['revision']}/{path}"
            try:
                with request.urlopen(url, timeout=30) as resp:
                    data = resp.read(8 * 1024 * 1024 + 1)
            except Exception as exc:
                if target.exists():
                    raise AssertionError(f"cached matrix file {target} failed integrity and refresh failed: {exc}") from exc
                raise AssertionError(f"fetch immutable upstream manifest {url} failed: {exc}") from exc
            if len(data) > 8 * 1024 * 1024:
                raise AssertionError(f"matrix manifest {path} exceeds the 8 MiB verification bound")
            if sha256(data) != expected_sha:
                raise AssertionError(f"matrix manifest {case['repository']}@{case['revision']}:{path} sha256 mismatch")
            target.parent.mkdir(parents=True, exist_ok=True)
            temporary = target.with_name(target.name + ".tmp")
            temporary.write_bytes(data)
            temporary.replace(target)
        fetched[path] = data
    return fetched


def insert_matrix_snapshot(case, files):
    snapshot_id = str(uuid.uuid4())
    lockfiles = sum(1 for path in files if matrix_file_kind(path, files[path]) == "lockfile")
    configs = sum(1 for path in files if matrix_file_kind(path, files[path]) == "config")
    statements = [f"""INSERT INTO repository_snapshots (id, org_id, project_id, provider, default_branch, commit_sha, tree_sha, truncated, error, entry_count, manifest_count, lockfile_count)
VALUES ('{snapshot_id}', '{org_id}', '{project_id}', 'github', 'matrix', '{case['revision']}', '{case['tree_sha']}', false, '', {len(files)}, {len(files) - lockfiles - configs}, {lockfiles});"""]
    for path in sorted(files):
        content = files[path]
        entry_id = str(uuid.uuid4())
        blob_id = str(uuid.uuid4())
        cleanup_ids["blobs"].append(blob_id)
        blob_sha = git_blob_sha(content)
        hexbytes = "\\x" + content.hex()
        kind = matrix_file_kind(path, content)
        config_type = matrix_config_type(path, content) if kind == "config" else ""
        statements.append(f"""INSERT INTO repository_blobs (id, org_id, provider, blob_sha, size_bytes, content, content_sha256, encoding, fetched_at)
VALUES ('{blob_id}', '{org_id}', 'github', '{blob_sha}', {len(content)}, '{hexbytes}'::bytea, '{sha256(content)}', 'utf-8', now())
ON CONFLICT (org_id, provider, blob_sha) DO NOTHING;""")
        statements.append(f"""INSERT INTO repository_file_entries (id, snapshot_id, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind, config_type)
VALUES ('{entry_id}', '{snapshot_id}', '{path}', 'blob', '100644', {len(content)}, '{blob_sha}', '{case['ecosystem']}', '{kind}', '{config_type}');""")
        statements.append(f"""INSERT INTO manifest_file_ingestions (org_id, snapshot_id, file_entry_id, repository_blob_id, status, error, max_bytes)
SELECT '{org_id}', '{snapshot_id}', '{entry_id}', id, 'fetched', '', 8388608 FROM repository_blobs WHERE org_id='{org_id}' AND provider='github' AND blob_sha='{blob_sha}';""")
    subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
                   input="\n".join(statements) + "\n", text=True, check=True, stdout=subprocess.DEVNULL)
    return snapshot_id


def run_worker_once(worker_home, backend="development"):
    engine_path = os.environ.get("HEXU_VERIFY_OSV_SCANNER", str(Path.cwd() / ".cache" / "tools" / "osv-scanner"))
    syft_path = os.environ.get("HEXU_VERIFY_SYFT", str(Path.cwd() / ".cache" / "tools" / "syft"))
    grype_path = os.environ.get("HEXU_VERIFY_GRYPE", str(Path.cwd() / ".cache" / "tools" / "grype"))
    grype_db = os.environ.get("HEXU_VERIFY_GRYPE_DB_DIR", str(Path.cwd() / ".cache" / "tools" / "grype-db"))
    trivy_path = os.environ.get("HEXU_VERIFY_TRIVY", str(Path.cwd() / ".cache" / "tools" / "trivy"))
    trivy_db = os.environ.get("HEXU_VERIFY_TRIVY_DB_DIR", str(Path.cwd() / ".cache" / "tools" / "trivy-db"))
    env = dict(os.environ)
    env.update({
        "HEXU_SCAN_WORKER_SERVER": BASE,
        "HEXU_SCAN_WORKER_TOKEN": worker_token,
        "HEXU_SCAN_WORKER_OSV_SCANNER": engine_path,
        "HEXU_SCAN_WORKER_SYFT": syft_path,
        "HEXU_SCAN_WORKER_GRYPE": grype_path,
        "HEXU_SCAN_WORKER_GRYPE_DB_DIR": grype_db,
        "HEXU_SCAN_WORKER_TRIVY": trivy_path,
        "HEXU_SCAN_WORKER_TRIVY_DB_DIR": trivy_db,
        "HEXU_SCAN_WORKER_ONCE": "1",
        "HEXU_SCAN_WORKER_WORK_DIR": worker_home,
        "HEXU_SCAN_WORKER_ISOLATION_BACKEND": backend,
    })
    if backend == "bubblewrap":
        env["HEXU_SCAN_WORKER_SANDBOX"] = str(Path.cwd() / "bin" / "hexu-sandbox")
    return subprocess.run([str(Path.cwd() / "bin" / "hexu-scan-worker")], env=env, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=240)


def run_worker_for_scan(scan_request_id, worker_home, backend="development"):
    """Run one-shot workers until the target leaves queued state. Production
    workers are daemons; HEXU_SCAN_WORKER_ONCE is only a verification harness,
    and it may legitimately exit before a just-committed request becomes
    claimable. Bounded retries test the same real claim/execute path without
    hiding persistent claim failures."""
    completed = None
    for attempt in range(3):
        completed = run_worker_once(worker_home, backend)
        if completed.returncode != 0:
            return completed
        _, state = call("GET", f"/api/v1/scan-requests/{scan_request_id}", operator)
        if state["scan_request"]["status"] != "queued":
            return completed
        time.sleep(0.25 * (attempt + 1))
    return completed


matrix_snapshot_ids = {}


def run_real_manifest_matrix(backend="development"):
    matrix_path = Path.cwd() / "scripts" / "real-manifest-matrix.json"
    matrix = json.loads(matrix_path.read_text())
    if matrix.get("schema") != "hexu.real-manifest-matrix.v1":
        raise AssertionError("real manifest matrix schema mismatch")
    report = {"schema": "hexu.real-manifest-matrix-report.v1", "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "isolation_backend": backend, "cases": []}
    with tempfile.TemporaryDirectory(prefix="hexu-matrix-worker-", dir=Path.cwd() / ".cache") as worker_home:
        for case in matrix["cases"]:
            files = fetch_matrix_case_files(case)
            # Both backends scan the identical immutable snapshot rows.
            if case["id"] not in matrix_snapshot_ids:
                matrix_snapshot_ids[case["id"]] = insert_matrix_snapshot(case, files)
            snapshot_id = matrix_snapshot_ids[case["id"]]
            body = {
                "project_id": project_id,
                "scan_type": "dependency-vulnerabilities",
                "target": {"kind": "repository-snapshot", "snapshot_id": snapshot_id, "reference": case["revision"]},
                "engine": matrix["engine"],
                "input_artifacts": [],
                "isolation": matrix["isolation"],
                "timeout_seconds": 300,
                "priority": 100,
                "idempotency_key": "matrix-" + case["id"] + "-" + uuid.uuid4().hex,
            }
            _, created = call("POST", "/api/v1/scan-requests", operator, json_body=body, expected=(201,))
            scan_request_id = created["scan_request"]["id"]
            completed = run_worker_for_scan(scan_request_id, worker_home, backend)
            if completed.returncode != 0:
                raise AssertionError(f"matrix worker failed for {case['id']}:\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}")
            _, final = call("GET", f"/api/v1/scan-requests/{scan_request_id}", operator)
            if final["scan_request"]["status"] != "succeeded":
                raise AssertionError(f"matrix scan {case['id']} did not succeed: " + json.dumps(final["scan_request"]))
            artifacts_by_kind = {}
            for artifact in final["artifacts"]:
                artifacts_by_kind.setdefault(artifact["kind"], []).append(artifact)
            for kind in ("raw-output", "normalized-output", "execution-log"):
                if len(artifacts_by_kind.get(kind, [])) != 1:
                    raise AssertionError(f"matrix scan {case['id']} does not have exactly one {kind} artifact")
            raw_ref = artifacts_by_kind["raw-output"][0]
            normalized_ref = artifacts_by_kind["normalized-output"][0]
            log_ref = artifacts_by_kind["execution-log"][0]
            raw_bytes = (ROOT / raw_ref["key"]).read_bytes()
            normalized_bytes = (ROOT / normalized_ref["key"]).read_bytes()
            log_bytes = (ROOT / log_ref["key"]).read_bytes()
            raw = json.loads(raw_bytes)
            normalized = json.loads(normalized_bytes)
            if "results" not in raw or normalized.get("schema") != "hexu.scan.normalized.v1":
                raise AssertionError(f"matrix scan {case['id']} produced invalid scanner evidence")
            package_count = len(normalized.get("packages", []))
            finding_count = len(normalized.get("findings", []))
            if package_count < case["min_packages"]:
                raise AssertionError(f"matrix scan {case['id']} package count {package_count} below expected minimum {case['min_packages']}")
            if finding_count < case["min_findings"]:
                raise AssertionError(f"matrix scan {case['id']} finding count {finding_count} below expected minimum {case['min_findings']}")
            source_paths = {pkg.get("source_path", "") for pkg in normalized.get("packages", [])}
            for path in files:
                if path not in source_paths:
                    raise AssertionError(f"matrix scan {case['id']} lacks normalized package evidence for {path}: {sorted(source_paths)[:8]}")
            for path in source_paths:
                parsed = PurePosixPath(path)
                if parsed.is_absolute() or ".." in parsed.parts:
                    raise AssertionError(f"matrix scan {case['id']} has unstable normalized source path {path!r}")
            def fetch_all(kind):
                rows, offset = [], 0
                while True:
                    _, page = call("GET", f"/api/v1/scan-requests/{scan_request_id}/{kind}?limit=500&offset={offset}", operator)
                    rows.extend(page[kind])
                    offset += len(page[kind])
                    if not page[kind] or offset >= page["page"]["total"]:
                        return page["evidence"], rows
            evidence, persisted_findings = fetch_all("findings")
            _, persisted_packages = fetch_all("packages")
            if evidence["package_count"] != package_count or evidence["finding_count"] != finding_count:
                raise AssertionError(f"matrix scan {case['id']} persisted counts differ from normalized artifact: {evidence}")
            if evidence["normalized_sha256"] != normalized_ref["sha256"]:
                raise AssertionError(f"matrix scan {case['id']} evidence does not reference the normalized artifact digest")
            expected_findings = {(f["package_purl"], f["id"], f["source_path"]) for f in normalized["findings"]}
            got_findings = {(f["package_purl"], f["vulnerability_id"], f["source_path"]) for f in persisted_findings}
            if len(persisted_findings) != finding_count or got_findings != expected_findings:
                raise AssertionError(f"matrix scan {case['id']} persisted findings differ from the normalized artifact")
            expected_packages = {(p["purl"], p["source_path"]) for p in normalized["packages"]}
            got_packages = {(p["purl"], p["source_path"]) for p in persisted_packages}
            if len(persisted_packages) != package_count or got_packages != expected_packages:
                raise AssertionError(f"matrix scan {case['id']} persisted packages differ from the normalized artifact")
            _, project_view = call("GET", f"/api/v1/projects/{project_id}/findings?limit=1", operator)
            if project_view["evidence"]["scan_request_id"] != scan_request_id:
                raise AssertionError(f"project findings do not point at the latest succeeded scan for {case['id']}")
            _, diff = call("GET", f"/api/v1/scan-requests/{scan_request_id}/diff", operator)
            if diff["head"]["scan_request_id"] != scan_request_id or diff["base"] is None:
                raise AssertionError(f"matrix scan {case['id']} diff has wrong head/base: {diff['head']['scan_request_id']}")
            if diff["added_total"] + diff["unchanged_total"] != finding_count or diff["resolved_total"] + diff["unchanged_total"] != diff["base"]["finding_count"]:
                raise AssertionError(f"matrix scan {case['id']} diff totals are inconsistent: " + json.dumps({k: diff[k] for k in ('added_total', 'resolved_total', 'unchanged_total')}))
            if report["cases"]:
                # Consecutive cases span different ecosystems, so their finding
                # keys are disjoint: everything is added, everything previous is resolved.
                prev = report["cases"][-1]
                if diff["base"]["scan_request_id"] != prev["scan_request_id"] or diff["added_total"] != finding_count or diff["resolved_total"] != prev["finding_count"] or diff["unchanged_total"] != 0:
                    raise AssertionError(f"matrix scan {case['id']} diff against {prev['id']} is wrong: " + json.dumps({k: diff[k] for k in ('added_total', 'resolved_total', 'unchanged_total')}))
                if len(diff["added"]) != min(finding_count, diff["list_limit"]):
                    raise AssertionError(f"matrix scan {case['id']} diff list is not capped consistently")
            log_text = log_bytes.decode("utf-8", "replace")
            if f"isolation_backend={backend}" not in log_text:
                raise AssertionError(f"matrix scan {case['id']} execution log does not record isolation_backend={backend}")
            exit_match = re.search(r"exit_code=(\d+)", log_text)
            exit_code = int(exit_match.group(1)) if exit_match else None
            if exit_code not in (0, 1):
                raise AssertionError(f"matrix scan {case['id']} unexpected osv exit code {exit_code}")
            entry = {
                "id": case["id"], "ecosystem": case["ecosystem"], "repository": case["repository"], "revision": case["revision"],
                "scan_request_id": scan_request_id, "status": final["scan_request"]["status"], "osv_exit_code": exit_code,
                "raw_bytes": len(raw_bytes), "normalized_bytes": len(normalized_bytes), "log_bytes": len(log_bytes),
                "package_count": package_count, "finding_count": finding_count, "warning_count": len(normalized.get("warnings", [])),
                "persisted_findings": len(persisted_findings), "persisted_packages": len(persisted_packages),
                "files": case["files"],
            }
            report["cases"].append(entry)
            print(f"real-manifest[{backend}] {case['id']}: exit={exit_code} packages={package_count} findings={finding_count} raw={len(raw_bytes)} normalized={len(normalized_bytes)}")
    report_path = Path.cwd() / ".cache" / f"real-manifest-matrix-report-{backend}.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"real-manifest matrix report written to {report_path}")
    return report


def run_syft_manifest_proof(backend="development"):
    matrix = json.loads((Path.cwd() / "scripts" / "real-manifest-matrix.json").read_text())
    case = next(item for item in matrix["cases"] if item["id"] == "go-gin-v1.7.7")
    files = fetch_matrix_case_files(case)
    if case["id"] not in matrix_snapshot_ids:
        matrix_snapshot_ids[case["id"]] = insert_matrix_snapshot(case, files)
    snapshot_id = matrix_snapshot_ids[case["id"]]
    body = {
        "project_id": project_id,
        "scan_type": "sbom-analysis",
        "target": {"kind": "repository-snapshot", "snapshot_id": snapshot_id, "reference": case["revision"]},
        "engine": {"name": "syft", "version": "1.57.2", "config_sha256": sha256(b"{}")},
        "input_artifacts": [],
        "isolation": {
            "disposable_workspace": True,
            "network_policy": "artifact-only",
            "credential_mode": "none",
            "read_only_root_filesystem": True,
            "no_new_privileges": True,
            "max_output_bytes": 32 * 1024 * 1024,
            "max_artifact_bytes": 32 * 1024 * 1024,
            "max_memory_mib": 512,
            "max_pids": 128,
            "max_cpu_millicores": 1000,
            "max_disk_mib": 256,
        },
        "timeout_seconds": 300,
        "priority": 100,
        "idempotency_key": "syft-verify-" + backend + "-" + uuid.uuid4().hex,
    }
    _, created = call("POST", "/api/v1/scan-requests", operator, json_body=body, expected=(201,))
    scan_request_id = created["scan_request"]["id"]
    with tempfile.TemporaryDirectory(prefix="hexu-syft-worker-", dir=Path.cwd() / ".cache") as worker_home:
        completed = run_worker_for_scan(scan_request_id, worker_home, backend)
    if completed.returncode != 0:
        raise AssertionError(f"syft worker failed for {backend}:\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}")
    _, final = call("GET", f"/api/v1/scan-requests/{scan_request_id}", operator)
    if final["scan_request"]["status"] != "succeeded":
        raise AssertionError(f"syft scan did not succeed under {backend}: " + json.dumps(final["scan_request"]))
    artifacts_by_kind = {}
    for artifact in final["artifacts"]:
        artifacts_by_kind.setdefault(artifact["kind"], []).append(artifact)
    for kind in ("raw-output", "normalized-output", "execution-log"):
        if len(artifacts_by_kind.get(kind, [])) != 1:
            raise AssertionError(f"syft scan does not have exactly one {kind} artifact")
    raw_ref = artifacts_by_kind["raw-output"][0]
    normalized_ref = artifacts_by_kind["normalized-output"][0]
    log_ref = artifacts_by_kind["execution-log"][0]
    if not raw_ref["key"].endswith("/raw/syft-sbom.cdx.json") or raw_ref.get("schema") != "cyclonedx-json/v1.7":
        raise AssertionError("syft raw artifact identity is wrong: " + json.dumps(raw_ref))
    raw = json.loads((ROOT / raw_ref["key"]).read_bytes())
    normalized = json.loads((ROOT / normalized_ref["key"]).read_bytes())
    log_text = (ROOT / log_ref["key"]).read_text(errors="replace")
    if raw.get("bomFormat") != "CycloneDX" or raw.get("specVersion") != "1.7":
        raise AssertionError("syft raw output is not the verified CycloneDX 1.7 document")
    if normalized.get("schema") != "hexu.scan.normalized.v1" or normalized.get("scan_type") != "sbom-analysis":
        raise AssertionError("syft normalized evidence identity is wrong")
    if normalized.get("findings") != []:
        raise AssertionError("sbom generation invented vulnerability findings")
    packages = normalized.get("packages", [])
    # Pinned Syft 1.57.2 catalogs exactly the eight direct requirements in the
    # immutable Gin v1.7.7 go.mod. It does not use go.sum as a transitive
    # package closure; that distinction is part of the manifest-evidence proof.
    if len(packages) != 8 or not any(pkg.get("name") == "github.com/gin-contrib/sse" for pkg in packages):
        raise AssertionError(f"real syft scan package evidence changed unexpectedly: {len(packages)}")
    source_paths = {pkg.get("source_path", "") for pkg in packages}
    if "go.mod" not in source_paths:
        raise AssertionError("syft normalized evidence lacks the real go.mod source path: " + json.dumps(sorted(source_paths)[:20]))
    for path in source_paths:
        parsed = PurePosixPath(path)
        if parsed.is_absolute() or ".." in parsed.parts:
            raise AssertionError(f"syft normalized source path is unstable: {path!r}")
    _, persisted = call("GET", f"/api/v1/scan-requests/{scan_request_id}/packages?limit=500", operator)
    if persisted["evidence"]["scan_type"] != "sbom-analysis" or len(persisted["packages"]) != len(packages):
        raise AssertionError("syft normalized package rows were not persisted exactly")
    _, findings = call("GET", f"/api/v1/scan-requests/{scan_request_id}/findings?limit=10", operator)
    if findings["evidence"]["finding_count"] != 0 or findings["findings"] != []:
        raise AssertionError("sbom scan evidence does not have exactly zero findings")
    if f"isolation_backend={backend}" not in log_text or "engine_version_verified=syft version=1.57.2" not in log_text:
        raise AssertionError("syft execution log lacks backend or exact-version proof")
    print(f"syft-manifest[{backend}] packages={len(packages)} raw={raw_ref['size_bytes']} normalized={normalized_ref['size_bytes']}")
    return {(pkg["purl"], pkg["source_path"]) for pkg in packages}


development_report = run_real_manifest_matrix("development")
sandbox_report = run_real_manifest_matrix("bubblewrap")
# The enforced backend must see exactly the same package evidence as the
# development backend for identical immutable inputs.
for dev_case, sandbox_case in zip(development_report["cases"], sandbox_report["cases"]):
    if dev_case["id"] != sandbox_case["id"] or dev_case["package_count"] != sandbox_case["package_count"]:
        raise AssertionError(f"bubblewrap and development package evidence diverged for {dev_case['id']}: {dev_case['package_count']} vs {sandbox_case['package_count']}")

syft_development_packages = run_syft_manifest_proof("development")
syft_bubblewrap_packages = run_syft_manifest_proof("bubblewrap")
if syft_development_packages != syft_bubblewrap_packages:
    raise AssertionError("bubblewrap and development syft package evidence diverged")



def insert_grype_fixture_snapshot():
    """Self-contained immutable fixture for the Grype proof: a lockfile with a
    full pinned lodash 4.17.20 entry plus the Go manifest. The main shared
    fixture lockfile intentionally carries no dependencies, so the Grype proof
    must not reuse it."""
    files = {
        "package-lock.json": json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "grype-fixture"},
                "node_modules/lodash": {
                    "version": "4.17.20",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
                    "integrity": "sha512-PlhdYFspc0o4s5vP4f5Lk5h5u5i5m5l5k5j5h5g5f5d5s5a5p5o5i5u5y5t5r5e5w5q5",
                },
            },
        }).encode(),
        "package.json": b"""{
  "name": "hexu-secret-fixture",
  "private": true,
  "scripts": {
    "release": "NODE_AUTH_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz node publish.js"
  },
  "publishConfig": {
    "backupAuthorization": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  }
}
""",
        "services/api/go.mod": b"module example.invalid/grypefixture\n\ngo 1.27\n\nrequire github.com/gogo/protobuf v1.3.1\n",
        "Dockerfile": b"""FROM ubuntu:22.04
RUN apt-get update && apt-get install -y curl
USER root
""",
        "services/java/pom.xml": b"""<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example.invalid</groupId>
  <artifactId>fixture</artifactId>
  <version>1.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.0</version>
    </dependency>
  </dependencies>
</project>
""",
        "deploy/app.yaml": b"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  selector:
    matchLabels:
      app: app
  template:
    metadata:
      labels:
        app: app
    spec:
      containers:
        - name: app
          image: nginx:1.25
          securityContext:
            privileged: true
            runAsUser: 0
            allowPrivilegeEscalation: true
            capabilities:
              add: ["SYS_ADMIN"]
""",
        "terraform/main.tf": b"""resource "aws_security_group" "bad" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket" "bad" {
  bucket = "hexu-fixture-bucket"
}
""",
        "cloudformation/template.yaml": b"""AWSTemplateFormatVersion: '2010-09-09'
Resources:
  BadSecurityGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: fixture
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
""",
    }
    case = {"id": "grype-fixture", "revision": "0000000000000000000000000000000000000001", "tree_sha": "0000000000000000000000000000000000000002", "ecosystem": "npm"}
    return insert_matrix_snapshot(case, files)


def run_grype_fixture_proof(backend="development"):
    """End-to-end offline Grype proof over the handcrafted immutable fixture
    snapshot. The fixture pins lodash 4.17.20 and gogo/protobuf v1.3.1, whose
    historical advisories (GHSA-35jh-r3h4-6jhm command injection, the protobuf
    advisory family) are permanent vulnerability-database entries, so presence
    assertions are deterministic while total counts may grow as new advisories
    are published. Assertions prove exact persistence, stable paths, backend
    parity, and honest absence of invented range evaluation."""
    body = {
        "project_id": project_id,
        "scan_type": "dependency-vulnerabilities",
        "target": {"kind": "repository-snapshot", "snapshot_id": grype_snapshot_id, "reference": "0000000000000000000000000000000000000001"},
        "engine": {"name": "grype", "version": "0.122.1", "config_sha256": sha256(b"{}")},
        "input_artifacts": [],
        "isolation": {
            "disposable_workspace": True,
            "network_policy": "artifact-only",
            "credential_mode": "none",
            "read_only_root_filesystem": True,
            "no_new_privileges": True,
            "max_output_bytes": 32 * 1024 * 1024,
            "max_artifact_bytes": 32 * 1024 * 1024,
            "max_memory_mib": 1024,
            "max_pids": 128,
            "max_cpu_millicores": 1000,
            "max_disk_mib": 256,
        },
        "timeout_seconds": 300,
        "priority": 100,
        "idempotency_key": "grype-verify-" + backend + "-" + uuid.uuid4().hex,
    }
    _, created = call("POST", "/api/v1/scan-requests", operator, json_body=body, expected=(201,))
    scan_request_id = created["scan_request"]["id"]
    with tempfile.TemporaryDirectory(prefix="hexu-grype-worker-", dir=Path.cwd() / ".cache") as worker_home:
        completed = run_worker_for_scan(scan_request_id, worker_home, backend)
    if completed.returncode != 0:
        raise AssertionError(f"grype worker failed for {backend}:\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}")
    _, final = call("GET", f"/api/v1/scan-requests/{scan_request_id}", operator)
    if final["scan_request"]["status"] != "succeeded":
        raise AssertionError(f"grype scan did not succeed under {backend}: " + json.dumps(final["scan_request"]))
    artifacts_by_kind = {}
    for artifact in final["artifacts"]:
        artifacts_by_kind.setdefault(artifact["kind"], []).append(artifact)
    for kind in ("raw-output", "normalized-output", "execution-log"):
        if len(artifacts_by_kind.get(kind, [])) != 1:
            raise AssertionError(f"grype scan does not have exactly one {kind} artifact")
    raw_ref = artifacts_by_kind["raw-output"][0]
    normalized_ref = artifacts_by_kind["normalized-output"][0]
    log_ref = artifacts_by_kind["execution-log"][0]
    if not raw_ref["key"].endswith("/raw/grype-raw.json") or raw_ref.get("schema") != "grype-json/v0":
        raise AssertionError("grype raw artifact identity is wrong: " + json.dumps(raw_ref))
    raw = json.loads((ROOT / raw_ref["key"]).read_bytes())
    normalized = json.loads((ROOT / normalized_ref["key"]).read_bytes())
    log_text = (ROOT / log_ref["key"]).read_text(errors="replace")
    if "matches" not in raw or "descriptor" not in raw:
        raise AssertionError("grype raw output is not the scanner's JSON document")
    if raw.get("descriptor", {}).get("version") != "0.122.1":
        raise AssertionError("grype raw output does not carry the pinned engine version: " + str(raw.get("descriptor", {}).get("version")))
    if normalized.get("schema") != "hexu.scan.normalized.v1" or normalized.get("scan_type") != "dependency-vulnerabilities":
        raise AssertionError("grype normalized evidence identity is wrong")
    packages = normalized.get("packages", [])
    findings = normalized.get("findings", [])
    lodash = [pkg for pkg in packages if pkg.get("purl") == "pkg:npm/lodash@4.17.20"]
    gogo = [pkg for pkg in packages if pkg.get("purl") == "pkg:golang/github.com/gogo/protobuf@v1.3.1"]
    if len(lodash) != 1 or lodash[0].get("source_path") != "package-lock.json" or lodash[0].get("ecosystem") != "npm":
        raise AssertionError("grype normalized evidence lacks the vulnerable lodash package row: " + json.dumps(packages))
    if len(gogo) != 1 or gogo[0].get("source_path") != "services/api/go.mod" or gogo[0].get("ecosystem") != "golang":
        raise AssertionError("grype normalized evidence lacks the vulnerable gogo/protobuf package row: " + json.dumps(packages))
    command_injection = [f for f in findings if f.get("id") == "GHSA-35jh-r3h4-6jhm"]
    if len(command_injection) != 1:
        raise AssertionError("grype normalized evidence lacks the permanent lodash command-injection advisory: " + json.dumps(sorted(f.get("id") for f in findings)))
    if command_injection[0].get("package_purl") != "pkg:npm/lodash@4.17.20" or "4.17.21" not in command_injection[0].get("fixed_versions", []):
        raise AssertionError("lodash finding lacks honest fixed-version evidence: " + json.dumps(command_injection[0]))
    if "CVE-2021-23337" not in command_injection[0].get("aliases", []):
        raise AssertionError("lodash finding dropped the related CVE alias: " + json.dumps(command_injection[0]))
    for path in {pkg.get("source_path", "") for pkg in packages}:
        parsed = PurePosixPath(path)
        if parsed.is_absolute() or ".." in parsed.parts or not path:
            raise AssertionError(f"grype normalized source path is unstable: {path!r}")
    for finding in findings:
        if finding.get("range_evaluation"):
            raise AssertionError("grype findings must not invent independent range evaluation")
    _, persisted_findings = call("GET", f"/api/v1/scan-requests/{scan_request_id}/findings?limit=500", operator)
    if persisted_findings["evidence"]["finding_count"] != len(findings) or len(persisted_findings["findings"]) != len(findings):
        raise AssertionError("grype normalized finding rows were not persisted exactly")
    if f"isolation_backend={backend}" not in log_text or "engine_version_verified=grype version=0.122.1" not in log_text:
        raise AssertionError("grype execution log lacks backend or exact-version proof")
    print(f"grype-fixture[{backend}] packages={len(packages)} findings={len(findings)} raw={raw_ref['size_bytes']} normalized={normalized_ref['size_bytes']}")
    return {(pkg["purl"], pkg["source_path"]) for pkg in packages}


grype_snapshot_id = insert_grype_fixture_snapshot()


grype_development_packages = run_grype_fixture_proof("development")
grype_bubblewrap_packages = run_grype_fixture_proof("bubblewrap")
if grype_development_packages != grype_bubblewrap_packages:
    raise AssertionError("bubblewrap and development grype package evidence diverged")


def run_trivy_fixture_proof(backend="development"):
    """End-to-end offline Trivy proof over the same handcrafted immutable
    fixture snapshot the Grype proof uses. The pinned historical advisories
    (CVE-2021-23337 lodash command injection fixed in 4.17.21, CVE-2021-3121
    gogo/protobuf fixed in 1.3.2) are permanent vulnerability-database entries,
    so presence assertions are deterministic while total counts may grow as new
    advisories are published."""
    body = {
        "project_id": project_id,
        "scan_type": "dependency-vulnerabilities",
        "target": {"kind": "repository-snapshot", "snapshot_id": grype_snapshot_id, "reference": "0000000000000000000000000000000000000001"},
        "engine": {"name": "trivy", "version": "0.76.2", "config_sha256": sha256(b"{}")},
        "input_artifacts": [],
        "isolation": {
            "disposable_workspace": True,
            "network_policy": "artifact-only",
            "credential_mode": "none",
            "read_only_root_filesystem": True,
            "no_new_privileges": True,
            "max_output_bytes": 32 * 1024 * 1024,
            "max_artifact_bytes": 32 * 1024 * 1024,
            "max_memory_mib": 1024,
            "max_pids": 128,
            "max_cpu_millicores": 1000,
            "max_disk_mib": 256,
        },
        "timeout_seconds": 300,
        "priority": 100,
        "idempotency_key": "trivy-verify-" + backend + "-" + uuid.uuid4().hex,
    }
    _, created = call("POST", "/api/v1/scan-requests", operator, json_body=body, expected=(201,))
    scan_request_id = created["scan_request"]["id"]
    with tempfile.TemporaryDirectory(prefix="hexu-trivy-worker-", dir=Path.cwd() / ".cache") as worker_home:
        completed = run_worker_for_scan(scan_request_id, worker_home, backend)
    if completed.returncode != 0:
        raise AssertionError(f"trivy worker failed for {backend}:\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}")
    _, final = call("GET", f"/api/v1/scan-requests/{scan_request_id}", operator)
    if final["scan_request"]["status"] != "succeeded":
        raise AssertionError("trivy scan did not succeed under " + backend + ": " + json.dumps(final["scan_request"]))
    artifacts_by_kind = {}
    for artifact in final["artifacts"]:
        artifacts_by_kind.setdefault(artifact["kind"], []).append(artifact)
    for kind in ("raw-output", "normalized-output", "execution-log"):
        if len(artifacts_by_kind.get(kind, [])) != 1:
            raise AssertionError(f"trivy scan does not have exactly one {kind} artifact")
    raw_ref = artifacts_by_kind["raw-output"][0]
    normalized_ref = artifacts_by_kind["normalized-output"][0]
    log_ref = artifacts_by_kind["execution-log"][0]
    if not raw_ref["key"].endswith("/raw/trivy-raw.json") or raw_ref.get("schema") != "trivy-json/v2":
        raise AssertionError("trivy raw artifact identity is wrong: " + json.dumps(raw_ref))
    raw = json.loads((ROOT / raw_ref["key"]).read_bytes())
    normalized = json.loads((ROOT / normalized_ref["key"]).read_bytes())
    log_text = (ROOT / log_ref["key"]).read_text(errors="replace")
    if raw.get("SchemaVersion") != 2 or "Results" not in raw:
        raise AssertionError("trivy raw output is not the scanner's JSON document")
    if raw.get("Trivy", {}).get("Version") != "0.76.2":
        raise AssertionError("trivy raw output does not carry the pinned engine version: " + str(raw.get("Trivy", {}).get("Version")))
    if normalized.get("schema") != "hexu.scan.normalized.v1" or normalized.get("scan_type") != "dependency-vulnerabilities":
        raise AssertionError("trivy normalized evidence identity is wrong")
    packages = normalized.get("packages", [])
    findings = normalized.get("findings", [])
    lodash = [pkg for pkg in packages if pkg.get("purl") == "pkg:npm/lodash@4.17.20"]
    gogo = [pkg for pkg in packages if pkg.get("purl") == "pkg:golang/github.com/gogo/protobuf@v1.3.1"]
    if len(lodash) != 1 or lodash[0].get("source_path") != "package-lock.json" or lodash[0].get("ecosystem") != "npm":
        raise AssertionError("trivy normalized evidence lacks the vulnerable lodash package row: " + json.dumps(packages))
    if len(gogo) != 1 or gogo[0].get("source_path") != "services/api/go.mod" or gogo[0].get("ecosystem") != "golang":
        raise AssertionError("trivy normalized evidence lacks the vulnerable gogo/protobuf package row: " + json.dumps(packages))
    command_injection = [f for f in findings if f.get("id") == "CVE-2021-23337"]
    if len(command_injection) != 1:
        raise AssertionError("trivy normalized evidence lacks the permanent lodash command-injection advisory: " + json.dumps(sorted(f.get("id") for f in findings)))
    if command_injection[0].get("package_purl") != "pkg:npm/lodash@4.17.20" or "4.17.21" not in command_injection[0].get("fixed_versions", []):
        raise AssertionError("lodash finding lacks honest fixed-version evidence: " + json.dumps(command_injection[0]))
    protobuf = [f for f in findings if f.get("id") == "CVE-2021-3121"]
    if len(protobuf) != 1 or "1.3.2" not in protobuf[0].get("fixed_versions", []):
        raise AssertionError("trivy normalized evidence lacks the permanent gogo/protobuf advisory: " + json.dumps(sorted(f.get("id") for f in findings)))
    log4j = [pkg for pkg in packages if pkg.get("purl") == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0"]
    if len(log4j) != 1 or log4j[0].get("source_path") != "services/java/pom.xml" or log4j[0].get("ecosystem") != "maven":
        raise AssertionError("trivy normalized evidence lacks the vulnerable log4j-core package row: " + json.dumps(packages))
    log4shell = [f for f in findings if f.get("id") == "CVE-2021-44228"]
    if len(log4shell) != 1 or "2.15.0" not in log4shell[0].get("fixed_versions", []):
        raise AssertionError("trivy normalized evidence lacks the permanent log4shell advisory, proving Java manifest scanning without the java index database: " + json.dumps(sorted(f.get("id") for f in findings)))
    for path in {pkg.get("source_path", "") for pkg in packages}:
        parsed = PurePosixPath(path)
        if parsed.is_absolute() or ".." in parsed.parts or not path:
            raise AssertionError(f"trivy normalized source path is unstable: {path!r}")
    for finding in findings:
        if finding.get("range_evaluation"):
            raise AssertionError("trivy findings must not invent independent range evaluation")
    _, persisted_findings = call("GET", f"/api/v1/scan-requests/{scan_request_id}/findings?limit=500", operator)
    if persisted_findings["evidence"]["finding_count"] != len(findings) or len(persisted_findings["findings"]) != len(findings):
        raise AssertionError("trivy normalized finding rows were not persisted exactly")
    if f"isolation_backend={backend}" not in log_text or "engine_version_verified=trivy version=0.76.2" not in log_text:
        raise AssertionError("trivy execution log lacks backend or exact-version proof")
    print(f"trivy-fixture[{backend}] packages={len(packages)} findings={len(findings)} raw={raw_ref['size_bytes']} normalized={normalized_ref['size_bytes']}")
    return {(pkg["purl"], pkg["source_path"]) for pkg in packages}


trivy_development_packages = run_trivy_fixture_proof("development")
trivy_bubblewrap_packages = run_trivy_fixture_proof("bubblewrap")
if trivy_development_packages != trivy_bubblewrap_packages:
    raise AssertionError("bubblewrap and development trivy package evidence diverged")


def run_trivy_secret_fixture_proof(backend="development"):
    """End-to-end offline Trivy secret-detection proof over the handcrafted
    fixture snapshot. The GitHub-token-shaped fixture is deterministic scanner
    test data, not a credential. Assertions prove real engine execution,
    non-package observation ingestion, exact persistence, backend parity, and
    most importantly that neither persisted artifact nor indexed evidence carries
    the raw fixture token or adjacent authorization string."""
    body = {
        "project_id": project_id,
        "scan_type": "secret-detection",
        "target": {"kind": "repository-snapshot", "snapshot_id": grype_snapshot_id, "reference": "0000000000000000000000000000000000000001"},
        "engine": {"name": "trivy", "version": "0.76.2", "config_sha256": sha256(b"{}")},
        "input_artifacts": [],
        "isolation": {
            "disposable_workspace": True,
            "network_policy": "artifact-only",
            "credential_mode": "none",
            "read_only_root_filesystem": True,
            "no_new_privileges": True,
            "max_output_bytes": 32 * 1024 * 1024,
            "max_artifact_bytes": 32 * 1024 * 1024,
            "max_memory_mib": 1024,
            "max_pids": 128,
            "max_cpu_millicores": 1000,
            "max_disk_mib": 256,
        },
        "timeout_seconds": 300,
        "priority": 100,
        "idempotency_key": "trivy-secret-verify-" + backend + "-" + uuid.uuid4().hex,
    }
    _, created = call("POST", "/api/v1/scan-requests", operator, json_body=body, expected=(201,))
    scan_request_id = created["scan_request"]["id"]
    with tempfile.TemporaryDirectory(prefix="hexu-trivy-secret-worker-", dir=Path.cwd() / ".cache") as worker_home:
        completed = run_worker_for_scan(scan_request_id, worker_home, backend)
    if completed.returncode != 0:
        raise AssertionError(f"trivy secret worker failed for {backend}:\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}")
    _, final = call("GET", f"/api/v1/scan-requests/{scan_request_id}", operator)
    if final["scan_request"]["status"] != "succeeded":
        raise AssertionError("trivy secret scan did not succeed under " + backend + ": " + json.dumps(final["scan_request"]))
    artifacts_by_kind = {}
    for artifact in final["artifacts"]:
        artifacts_by_kind.setdefault(artifact["kind"], []).append(artifact)
    for kind in ("raw-output", "normalized-output", "execution-log"):
        if len(artifacts_by_kind.get(kind, [])) != 1:
            raise AssertionError(f"trivy secret scan does not have exactly one {kind} artifact")
    raw_ref = artifacts_by_kind["raw-output"][0]
    normalized_ref = artifacts_by_kind["normalized-output"][0]
    log_ref = artifacts_by_kind["execution-log"][0]
    if not raw_ref["key"].endswith("/raw/trivy-raw.json") or raw_ref.get("schema") != "trivy-json/v2-secret-redacted":
        raise AssertionError("trivy secret raw artifact identity is wrong: " + json.dumps(raw_ref))
    raw_text = (ROOT / raw_ref["key"]).read_text(errors="replace")
    normalized_text = (ROOT / normalized_ref["key"]).read_text(errors="replace")
    log_text = (ROOT / log_ref["key"]).read_text(errors="replace")
    forbidden = ["ghp_1234567890abcdefghijklmnopqrstuvwxyz", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"]
    for text_name, text in (("raw", raw_text), ("normalized", normalized_text), ("log", log_text)):
        for secret in forbidden:
            if secret in text:
                raise AssertionError(f"{text_name} artifact discloses fixture secret bytes")
    raw = json.loads(raw_text)
    normalized = json.loads(normalized_text)
    if raw.get("SchemaVersion") != 2 or "Results" not in raw or raw.get("Trivy", {}).get("Version") != "0.76.2":
        raise AssertionError("trivy secret raw output lost engine evidence")
    secret_rows = [secret for result in raw.get("Results", []) for secret in result.get("Secrets", [])]
    if not secret_rows or any(secret.get("Code", {}).get("redacted") is not True for secret in secret_rows):
        raise AssertionError("trivy secret raw output did not redact every line-context object")
    if normalized.get("schema") != "hexu.scan.observations.v1" or normalized.get("scan_type") != "secret-detection":
        raise AssertionError("trivy secret normalized evidence identity is wrong")
    if normalized.get("input_scope") != "dependency-manifest-lockfiles-dockerfiles-terraform-kubernetes-cloudformation" or not any("not a whole-repository" in warning for warning in normalized.get("warnings", [])):
        raise AssertionError("trivy secret evidence does not state its limited input scope")
    observations = normalized.get("observations", [])
    github_pat = [row for row in observations if row.get("id") == "github-pat" and row.get("source_path") == "package.json"]
    if len(github_pat) != 1:
        raise AssertionError("trivy secret evidence lacks the deterministic github-pat observation: " + json.dumps(observations))
    row = github_pat[0]
    if row.get("kind") != "secret" or row.get("start_line") != 5 or row.get("end_line") != 5 or row.get("redacted_match") != "[redacted]":
        raise AssertionError("github-pat observation row is wrong: " + json.dumps(row))
    _, persisted = call("GET", f"/api/v1/scan-requests/{scan_request_id}/observations?limit=500", operator)
    if persisted["evidence"]["package_count"] != 0 or persisted["evidence"]["finding_count"] != len(observations) or len(persisted["observations"]) != len(observations):
        raise AssertionError("trivy secret observation rows were not persisted exactly")
    persisted_pat = [item for item in persisted["observations"] if item.get("observation_id") == "github-pat"]
    if len(persisted_pat) != 1 or persisted_pat[0].get("source_path") != "package.json" or persisted_pat[0].get("redacted_match") != "[redacted]":
        raise AssertionError("persisted github-pat observation is wrong: " + json.dumps(persisted["observations"]))
    if any(secret in json.dumps(persisted) for secret in forbidden):
        raise AssertionError("observation API discloses fixture secret bytes")
    if f"isolation_backend={backend}" not in log_text or "engine_version_verified=trivy version=0.76.2" not in log_text or "--scanners secret" not in log_text:
        raise AssertionError("trivy secret execution log lacks backend, exact-version, or scanner-selection proof")
    print(f"trivy-secret[{backend}] observations={len(observations)} raw={raw_ref['size_bytes']} normalized={normalized_ref['size_bytes']}")
    return {(row["id"], row["source_path"], row["start_line"], row["offset"]) for row in observations}


trivy_secret_development_rows = run_trivy_secret_fixture_proof("development")
trivy_secret_bubblewrap_rows = run_trivy_secret_fixture_proof("bubblewrap")
if trivy_secret_development_rows != trivy_secret_bubblewrap_rows:
    raise AssertionError("bubblewrap and development trivy secret observation evidence diverged")


def run_trivy_misconfig_fixture_proof(backend="development"):
    """Offline Trivy Dockerfile misconfiguration proof. The deterministic
    fixture violates DS-0002 (root user), DS-0026 (missing HEALTHCHECK), and
    DS-0029 (missing --no-install-recommends). Evidence is observation-shaped,
    file-level rows use line zero, and verbatim Dockerfile lines are redacted
    before artifact persistence because config content can carry credentials."""
    body = {
        "project_id": project_id,
        "scan_type": "misconfiguration-detection",
        "target": {"kind": "repository-snapshot", "snapshot_id": grype_snapshot_id, "reference": "0000000000000000000000000000000000000001"},
        "engine": {"name": "trivy", "version": "0.76.2", "config_sha256": sha256(b"{}")},
        "input_artifacts": [],
        "isolation": {
            "disposable_workspace": True,
            "network_policy": "artifact-only",
            "credential_mode": "none",
            "read_only_root_filesystem": True,
            "no_new_privileges": True,
            "max_output_bytes": 32 * 1024 * 1024,
            "max_artifact_bytes": 32 * 1024 * 1024,
            "max_memory_mib": 1024,
            "max_pids": 128,
            "max_cpu_millicores": 1000,
            "max_disk_mib": 256,
        },
        "timeout_seconds": 300,
        "priority": 100,
        "idempotency_key": "trivy-misconfig-verify-" + backend + "-" + uuid.uuid4().hex,
    }
    _, created = call("POST", "/api/v1/scan-requests", operator, json_body=body, expected=(201,))
    scan_request_id = created["scan_request"]["id"]
    with tempfile.TemporaryDirectory(prefix="hexu-trivy-misconfig-worker-", dir=Path.cwd() / ".cache") as worker_home:
        completed = run_worker_for_scan(scan_request_id, worker_home, backend)
    if completed.returncode != 0:
        raise AssertionError(f"trivy misconfig worker failed for {backend}:\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}")
    _, final = call("GET", f"/api/v1/scan-requests/{scan_request_id}", operator)
    if final["scan_request"]["status"] != "succeeded":
        raise AssertionError("trivy misconfig scan did not succeed under " + backend + ": " + json.dumps(final["scan_request"]))
    artifacts_by_kind = {}
    for artifact in final["artifacts"]:
        artifacts_by_kind.setdefault(artifact["kind"], []).append(artifact)
    for kind in ("raw-output", "normalized-output", "execution-log"):
        if len(artifacts_by_kind.get(kind, [])) != 1:
            raise AssertionError(f"trivy misconfig scan does not have exactly one {kind} artifact")
    raw_ref = artifacts_by_kind["raw-output"][0]
    normalized_ref = artifacts_by_kind["normalized-output"][0]
    log_ref = artifacts_by_kind["execution-log"][0]
    if not raw_ref["key"].endswith("/raw/trivy-raw.json") or raw_ref.get("schema") != "trivy-json/v2-misconfig-redacted":
        raise AssertionError("trivy misconfig raw artifact identity is wrong: " + json.dumps(raw_ref))
    raw_text = (ROOT / raw_ref["key"]).read_text(errors="replace")
    normalized_text = (ROOT / normalized_ref["key"]).read_text(errors="replace")
    log_text = (ROOT / log_ref["key"]).read_text(errors="replace")
    forbidden = ["USER root", "apt-get update && apt-get install -y curl"]
    for text_name, text in (("raw", raw_text), ("normalized", normalized_text), ("log", log_text)):
        for fragment in forbidden:
            if fragment in text:
                raise AssertionError(f"{text_name} artifact discloses verbatim Dockerfile line evidence")
    raw = json.loads(raw_text)
    normalized = json.loads(normalized_text)
    if raw.get("SchemaVersion") != 2 or raw.get("Trivy", {}).get("Version") != "0.76.2":
        raise AssertionError("trivy misconfig raw output lost engine evidence")
    rows = [row for result in raw.get("Results", []) for row in result.get("Misconfigurations", [])]
    if not rows or any(row.get("Message") != "[redacted]" for row in rows):
        raise AssertionError("trivy misconfig raw output did not redact message evidence")
    if any(row.get("CauseMetadata", {}).get("Code", {}).get("redacted") is not True for row in rows if "Code" in row.get("CauseMetadata", {})):
        raise AssertionError("trivy misconfig raw output did not redact cause lines")
    if normalized.get("schema") != "hexu.scan.observations.v1" or normalized.get("scan_type") != "misconfiguration-detection" or normalized.get("input_scope") != "dockerfiles-terraform-kubernetes-cloudformation":
        raise AssertionError("trivy misconfig normalized evidence identity is wrong: " + normalized_text[:800])
    observations = normalized.get("observations", [])
    by_id = {row.get("id"): row for row in observations if row.get("source_path") == "Dockerfile"}
    if sorted(by_id) != ["DS-0002", "DS-0026", "DS-0029"]:
        raise AssertionError("deterministic Dockerfile observations changed: " + json.dumps(observations))
    if by_id["DS-0002"].get("start_line") != 3 or by_id["DS-0029"].get("start_line") != 2 or by_id["DS-0026"].get("start_line") != 0:
        raise AssertionError("Dockerfile observation line evidence is wrong: " + json.dumps(by_id))
    if any(row.get("kind") != "misconfiguration" or row.get("redacted_match") != "[redacted]" for row in observations):
        raise AssertionError("misconfiguration observation kind/redaction evidence is wrong")
    iac_ids = {
        "deploy/app.yaml": {"KSV-0001", "KSV-0011", "KSV-0014"},
        "terraform/main.tf": {"AWS-0107", "AWS-0124"},
        "cloudformation/template.yaml": {"AWS-0107", "AWS-0124"},
    }
    for source_path, required_ids in iac_ids.items():
        got_ids = {row.get("id") for row in observations if row.get("source_path") == source_path}
        if not required_ids.issubset(got_ids):
            raise AssertionError(f"misconfiguration proof lacks {source_path} observations {sorted(required_ids)}: " + json.dumps(sorted(got_ids)))
    _, persisted = call("GET", f"/api/v1/scan-requests/{scan_request_id}/observations?limit=500", operator)
    if persisted["evidence"]["package_count"] != 0 or persisted["evidence"]["finding_count"] != len(observations) or len(persisted["observations"]) != len(observations):
        raise AssertionError("trivy misconfig observation rows were not persisted exactly")
    if any(fragment in json.dumps(persisted) for fragment in forbidden):
        raise AssertionError("misconfig observation API discloses verbatim Dockerfile line evidence")
    if f"isolation_backend={backend}" not in log_text or "engine_version_verified=trivy version=0.76.2" not in log_text or "--scanners misconfig" not in log_text:
        raise AssertionError("trivy misconfig execution log lacks backend, exact-version, or scanner-selection proof")
    print(f"trivy-misconfig[{backend}] observations={len(observations)} raw={raw_ref['size_bytes']} normalized={normalized_ref['size_bytes']}")
    return {(row["id"], row["source_path"], row["start_line"], row["end_line"]) for row in observations}


trivy_misconfig_development_rows = run_trivy_misconfig_fixture_proof("development")
trivy_misconfig_bubblewrap_rows = run_trivy_misconfig_fixture_proof("bubblewrap")
if trivy_misconfig_development_rows != trivy_misconfig_bubblewrap_rows:
    raise AssertionError("bubblewrap and development trivy misconfiguration observation evidence diverged")


# Operator start path (the UI's "Start dependency scan"): server-owned engine
# and isolation, one active scan per project, and a visible attempt list.
call("POST", f"/api/v1/projects/{uuid.uuid4()}/scans", operator, expected=(404,))
_, started = call("POST", f"/api/v1/projects/{project_id}/scans", operator, expected=(201,))
started_id = started["scan_request"]["id"]
if started["scan_request"]["engine"].get("version") != "2.3.1" or started["scan_request"]["target"].get("kind") != "repository-snapshot":
    raise AssertionError("operator-started scan did not use the server-owned pinned engine/target: " + json.dumps(started["scan_request"]))
_, dup_body = call("POST", f"/api/v1/projects/{project_id}/scans", operator, expected=(409,))
if dup_body.get("scan_request_id") != started_id:
    raise AssertionError("duplicate operator scan did not point at the active scan")
with tempfile.TemporaryDirectory(prefix="hexu-start-worker-", dir=Path.cwd() / ".cache") as worker_home:
    completed = run_worker_for_scan(started_id, worker_home, "bubblewrap")
    if completed.returncode != 0:
        raise AssertionError("operator-started scan worker failed:\nstdout:\n" + completed.stdout + "\nstderr:\n" + completed.stderr)
_, started_final = call("GET", f"/api/v1/scan-requests/{started_id}", operator)
if started_final["scan_request"]["status"] != "succeeded":
    raise AssertionError("operator-started scan did not succeed: " + json.dumps(started_final["scan_request"]))
runs = started_final.get("runs", [])
if len(runs) != 1 or runs[0]["status"] != "succeeded" or runs[0]["summary"] is None or "lease_id" in runs[0]:
    raise AssertionError("scan detail runs projection is wrong: " + json.dumps(runs))
print("operator start path verified:", started_id)

# The operator secret-scan path uses the same server-owned Trivy provenance and
# executes successfully even when the latest ordinary fixture snapshot has no
# secret observations. This proves the product action is wired end-to-end
# without relying on seeded scanner output.
_, secret_started = call("POST", f"/api/v1/projects/{project_id}/scans?scan_type=secret-detection", operator, expected=(201,))
secret_started_id = secret_started["scan_request"]["id"]
if secret_started["scan_request"]["scan_type"] != "secret-detection" or secret_started["scan_request"]["engine"].get("name") != "trivy" or secret_started["scan_request"]["engine"].get("version") != "0.76.2":
    raise AssertionError("operator-started secret scan did not use server-owned Trivy provenance: " + json.dumps(secret_started["scan_request"]))
_, secret_dup_body = call("POST", f"/api/v1/projects/{project_id}/scans?scan_type=secret-detection", operator, expected=(409,))
if secret_dup_body.get("scan_request_id") != secret_started_id:
    raise AssertionError("duplicate operator secret scan did not point at the active scan")
with tempfile.TemporaryDirectory(prefix="hexu-secret-start-worker-", dir=Path.cwd() / ".cache") as worker_home:
    completed = run_worker_for_scan(secret_started_id, worker_home, "bubblewrap")
    if completed.returncode != 0:
        raise AssertionError("operator-started secret scan worker failed:\nstdout:\n" + completed.stdout + "\nstderr:\n" + completed.stderr)
_, secret_started_final = call("GET", f"/api/v1/scan-requests/{secret_started_id}", operator)
if secret_started_final["scan_request"]["status"] != "succeeded":
    raise AssertionError("operator-started secret scan did not succeed: " + json.dumps(secret_started_final["scan_request"]))
_, secret_started_observations = call("GET", f"/api/v1/scan-requests/{secret_started_id}/observations", operator)
if secret_started_observations["evidence"]["scan_type"] != "secret-detection" or secret_started_observations["evidence"]["package_count"] != 0:
    raise AssertionError("operator-started secret observations evidence shape is wrong: " + json.dumps(secret_started_observations["evidence"]))
print("operator secret start path verified:", secret_started_id)

# Operator IaC configuration scan path. Copying the immutable Dockerfile row
# preserves compatibility with older fixture orderings, while the current
# handcrafted snapshot already carries Dockerfile/Terraform/Kubernetes/
# CloudFormation input; the scan itself runs through production server-owned
# provenance and the real worker path.
config_copy_sql = f"""
INSERT INTO repository_file_entries (id, snapshot_id, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind, config_type)
SELECT gen_random_uuid(), '{snapshot3_id}'::uuid, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind, config_type
FROM repository_file_entries WHERE snapshot_id='{grype_snapshot_id}' AND path='Dockerfile';
INSERT INTO manifest_file_ingestions (org_id, snapshot_id, file_entry_id, repository_blob_id, status, error, max_bytes)
SELECT '{org_id}', '{snapshot3_id}'::uuid, new_e.id, old_i.repository_blob_id, 'fetched', '', 8388608
FROM manifest_file_ingestions old_i
JOIN repository_file_entries old_e ON old_e.id=old_i.file_entry_id AND old_e.snapshot_id='{grype_snapshot_id}' AND old_e.path='Dockerfile'
JOIN repository_file_entries new_e ON new_e.snapshot_id='{snapshot3_id}'::uuid AND new_e.path='Dockerfile';
"""
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
               input=config_copy_sql, text=True, check=True, stdout=subprocess.DEVNULL)
_, misconfig_started = call("POST", f"/api/v1/projects/{project_id}/scans?scan_type=misconfiguration-detection", operator, expected=(201,))
misconfig_started_id = misconfig_started["scan_request"]["id"]
if misconfig_started["scan_request"]["engine"].get("name") != "trivy" or misconfig_started["scan_request"]["engine"].get("version") != "0.76.2":
    raise AssertionError("operator-started misconfig scan did not use server-owned Trivy provenance")
with tempfile.TemporaryDirectory(prefix="hexu-misconfig-start-worker-", dir=Path.cwd() / ".cache") as worker_home:
    completed = run_worker_for_scan(misconfig_started_id, worker_home, "bubblewrap")
    if completed.returncode != 0:
        raise AssertionError("operator-started misconfig scan worker failed:\nstdout:\n" + completed.stdout + "\nstderr:\n" + completed.stderr)
_, misconfig_started_final = call("GET", f"/api/v1/scan-requests/{misconfig_started_id}", operator)
if misconfig_started_final["scan_request"]["status"] != "succeeded":
    raise AssertionError("operator-started misconfig scan did not succeed: " + json.dumps(misconfig_started_final["scan_request"]))
_, misconfig_started_observations = call("GET", f"/api/v1/scan-requests/{misconfig_started_id}/observations", operator)
operator_paths = {row.get("source_path") for row in misconfig_started_observations["observations"]}
if not {"Dockerfile", "deploy/app.yaml", "terraform/main.tf", "cloudformation/template.yaml"}.issubset(operator_paths):
    raise AssertionError("operator-started misconfig observations lack the expected IaC inputs: " + json.dumps(misconfig_started_observations))
print("operator misconfiguration start path verified:", misconfig_started_id)

# The same server-owned operator path can start offline Syft SBOM generation.
# It is per-scan-type concurrency, exact pinned engine provenance, and then a
# real successful bubblewrap worker execution rather than a UI-only promise.
_, sbom_started = call("POST", f"/api/v1/projects/{project_id}/scans?scan_type=sbom-analysis", operator, expected=(201,))
sbom_started_id = sbom_started["scan_request"]["id"]
if sbom_started["scan_request"]["scan_type"] != "sbom-analysis" or sbom_started["scan_request"]["engine"].get("name") != "syft" or sbom_started["scan_request"]["engine"].get("version") != "1.57.2":
    raise AssertionError("operator-started SBOM scan did not use server-owned Syft provenance: " + json.dumps(sbom_started["scan_request"]))
if sbom_started["scan_request"]["isolation"].get("network_policy") != "artifact-only":
    raise AssertionError("operator-started SBOM scan is not offline artifact-only: " + json.dumps(sbom_started["scan_request"]))
call("POST", f"/api/v1/projects/{project_id}/scans?scan_type=sbom-analysis", operator, expected=(409,))
call("POST", f"/api/v1/projects/{project_id}/scans?scan_type=license-risks", operator, expected=(400,))
with tempfile.TemporaryDirectory(prefix="hexu-sbom-start-worker-", dir=Path.cwd() / ".cache") as worker_home:
    completed = run_worker_for_scan(sbom_started_id, worker_home, "bubblewrap")
    if completed.returncode != 0:
        raise AssertionError("operator-started SBOM worker failed:\nstdout:\n" + completed.stdout + "\nstderr:\n" + completed.stderr)
_, sbom_started_final = call("GET", f"/api/v1/scan-requests/{sbom_started_id}", operator)
if sbom_started_final["scan_request"]["status"] != "succeeded" or sbom_started_final["scan_request"]["scan_type"] != "sbom-analysis":
    raise AssertionError("operator-started SBOM scan did not succeed: " + json.dumps(sbom_started_final["scan_request"]))
print("operator SBOM start path verified:", sbom_started_id)
# Operator start path with the explicit grype engine selection the UI offers.
# Engine provenance is server-owned and pinned; an unimplemented engine name is
# rejected rather than silently mapped.
call("POST", f"/api/v1/projects/{project_id}/scans?scan_type=dependency-vulnerabilities&engine=clair", operator, expected=(400,))
call("POST", f"/api/v1/projects/{project_id}/scans?scan_type=sbom-analysis&engine=grype", operator, expected=(400,))
_, grype_started = call("POST", f"/api/v1/projects/{project_id}/scans?scan_type=dependency-vulnerabilities&engine=grype", operator, expected=(201,))
grype_started_id = grype_started["scan_request"]["id"]
if grype_started["scan_request"]["engine"].get("name") != "grype" or grype_started["scan_request"]["engine"].get("version") != "0.122.1":
    raise AssertionError("operator-started grype scan did not use server-owned pinned provenance: " + json.dumps(grype_started["scan_request"]))
if grype_started["scan_request"]["isolation"].get("network_policy") != "artifact-only":
    raise AssertionError("operator-started grype scan is not offline artifact-only: " + json.dumps(grype_started["scan_request"]))
with tempfile.TemporaryDirectory(prefix="hexu-grype-start-worker-", dir=Path.cwd() / ".cache") as worker_home:
    completed = run_worker_for_scan(grype_started_id, worker_home, "bubblewrap")
    if completed.returncode != 0:
        raise AssertionError("operator-started grype worker failed:\nstdout:\n" + completed.stdout + "\nstderr:\n" + completed.stderr)
_, grype_started_final = call("GET", f"/api/v1/scan-requests/{grype_started_id}", operator)
if grype_started_final["scan_request"]["status"] != "succeeded":
    raise AssertionError("operator-started grype scan did not succeed: " + json.dumps(grype_started_final["scan_request"]))
print("operator grype start path verified:", grype_started_id)

# Authenticated artifact download: bytes must match the recorded digest/size,
# unknown or malformed ids are refused, and anonymous access is rejected.
for artifact in started_final["artifacts"]:
    if artifact["storage"] != "control-plane":
        continue
    path = f"/api/v1/scan-requests/{started_id}/artifacts/{artifact['id']}/content"
    _, body = call("GET", path, operator, headers={"X-Raw": "1"})
    if sha256(body) != artifact["sha256"] or len(body) != artifact["size_bytes"]:
        raise AssertionError(f"downloaded {artifact['kind']} differs from recorded digest/size")
    call("GET", path, None, expected=(401,))
call("GET", f"/api/v1/scan-requests/{started_id}/artifacts/{uuid.uuid4()}/content", operator, expected=(404,))
call("GET", f"/api/v1/scan-requests/{started_id}/artifacts/not-a-uuid/content", operator, expected=(400,))
print("artifact download verified")

# CycloneDX export is deterministic and contains exactly the persisted package
# identities plus scan provenance. It must not invent licenses or dependency edges.
_, sbom_first = call("GET", f"/api/v1/scan-requests/{started_id}/sbom", operator, headers={"X-Raw": "1"})
_, sbom_second = call("GET", f"/api/v1/scan-requests/{started_id}/sbom", operator, headers={"X-Raw": "1"})
if sbom_first != sbom_second:
    raise AssertionError("CycloneDX export is not deterministic")
sbom_doc = json.loads(sbom_first)
if sbom_doc.get("bomFormat") != "CycloneDX" or sbom_doc.get("specVersion") != "1.6" or not sbom_doc.get("serialNumber", "").startswith("urn:uuid:"):
    raise AssertionError("CycloneDX document identity is invalid")
_, evidence_page = call("GET", f"/api/v1/scan-requests/{started_id}/packages?limit=500", operator)
persisted_purls = {row["purl"] for row in evidence_page["packages"]}
export_purls = {row.get("purl") for row in sbom_doc.get("components", [])}
if not persisted_purls or export_purls != persisted_purls:
    raise AssertionError("CycloneDX package identities differ from persisted scan evidence")
if any("licenses" in row for row in sbom_doc.get("components", [])):
    raise AssertionError("CycloneDX export fabricated license evidence")
metadata_properties = {row.get("name"): row.get("value") for row in sbom_doc.get("metadata", {}).get("properties", [])}
if metadata_properties.get("hexu:scan_request_id") != started_id or len(metadata_properties.get("hexu:normalized_sha256", "")) != 64:
    raise AssertionError("CycloneDX scan provenance is missing")
call("GET", f"/api/v1/scan-requests/{started_id}/sbom", None, expected=(401,))
print("CycloneDX SBOM export verified")

# SPDX 2.3 export is equally deterministic, exposes NOASSERTION rather than fabricated
# license/copyright claims, and serves X-Hexu-SBOM-Schema: SPDX-2.3.
spdx_req = request.Request(
    BASE + f"/api/v1/scan-requests/{started_id}/sbom?format=spdx",
    headers={"Authorization": "Bearer " + operator},
    method="GET",
)
with request.urlopen(spdx_req, timeout=10) as spdx_resp:
    if spdx_resp.headers.get("X-Hexu-SBOM-Schema") != "SPDX-2.3":
        raise AssertionError("missing SPDX-2.3 schema header")
    spdx_first = spdx_resp.read()
_, spdx_second = call("GET", f"/api/v1/scan-requests/{started_id}/sbom?format=spdx", operator, headers={"X-Raw": "1"})
if spdx_first != spdx_second:
    raise AssertionError("SPDX export is not deterministic")
spdx_doc = json.loads(spdx_first)
if spdx_doc.get("spdxVersion") != "SPDX-2.3" or spdx_doc.get("dataLicense") != "CC0-1.0" or spdx_doc.get("SPDXID") != "SPDXRef-DOCUMENT":
    raise AssertionError("SPDX document identity is invalid")
spdx_purls = {
    ext.get("referenceLocator")
    for pkg in spdx_doc.get("packages", [])
    for ext in pkg.get("externalRefs", [])
    if ext.get("referenceType") == "purl"
}
if spdx_purls != persisted_purls:
    raise AssertionError("SPDX package identities differ from persisted scan evidence")
for pkg in spdx_doc.get("packages", []):
    if (
        pkg.get("licenseConcluded") != "NOASSERTION"
        or pkg.get("licenseDeclared") != "NOASSERTION"
        or pkg.get("copyrightText") != "NOASSERTION"
        or pkg.get("downloadLocation") != "NOASSERTION"
    ):
        raise AssertionError("SPDX export fabricated license/copyright/download assertion")
call("GET", f"/api/v1/scan-requests/{started_id}/sbom?format=invalid", operator, expected=(400,))

_, sbom_catalog = call("GET", "/api/v1/sboms", operator)
catalog_ids = {row["scan_request_id"] for row in sbom_catalog.get("sboms", [])}
if started_id not in catalog_ids or sbom_started_id not in catalog_ids:
    raise AssertionError("SBOM catalog missing persisted scan exports: " + json.dumps(catalog_ids))

_, sbom_diff = call("GET", f"/api/v1/scan-requests/{started_id}/sbom/diff", operator)
if sbom_diff.get("head", {}).get("scan_request_id") != started_id or "added_total" not in sbom_diff or "removed_total" not in sbom_diff or "unchanged_total" not in sbom_diff:
    raise AssertionError("SBOM diff response malformed: " + json.dumps(sbom_diff))
print("SPDX 2.3 SBOM export, catalog, and diff verified")

# External SBOM import accepts exported SPDX 2.3 JSON, rejects malformed/duplicate uploads,
# surfaces the imported SBOM in /api/v1/sboms, re-exports CycloneDX 1.6, and diffs cleanly.
_, imported_resp = call(
    "POST",
    f"/api/v1/projects/{project_id}/sboms/import",
    operator,
    data=spdx_first,
    headers={"Content-Type": "application/json"},
    expected=(201,),
)
imported_id = imported_resp["scan_request"]["id"]
if imported_resp["scan_request"]["engine"].get("name") != "sbom-import" or imported_resp["evidence"]["package_count"] != len(evidence_page["packages"]):
    raise AssertionError("imported SBOM metadata mismatch: " + json.dumps(imported_resp))
call(
    "POST",
    f"/api/v1/projects/{project_id}/sboms/import",
    operator,
    data=spdx_first,
    headers={"Content-Type": "application/json"},
    expected=(409,),
)
call(
    "POST",
    f"/api/v1/projects/{project_id}/sboms/import",
    operator,
    data=b"{not-valid-sbom}",
    headers={"Content-Type": "application/json"},
    expected=(400,),
)
_, imported_detail = call("GET", f"/api/v1/scan-requests/{imported_id}", operator)
if len(imported_detail.get("runs", [])) != 1 or imported_detail["runs"][0]["worker_id"] is not None:
    raise AssertionError("imported SBOM run should have worker_id=null: " + json.dumps(imported_detail))
_, imported_cdx_raw = call("GET", f"/api/v1/scan-requests/{imported_id}/sbom?format=cyclonedx", operator, headers={"X-Raw": "1"})
imported_cdx = json.loads(imported_cdx_raw)
if imported_cdx.get("bomFormat") != "CycloneDX" or not imported_cdx.get("components"):
    raise AssertionError("imported SBOM failed CycloneDX re-export")
_, imported_diff = call("GET", f"/api/v1/scan-requests/{imported_id}/sbom/diff?base={started_id}", operator)
if imported_diff.get("added_total") != 0 or imported_diff.get("removed_total") != 0:
    raise AssertionError("imported SPDX diff against source scan is non-zero: " + json.dumps(imported_diff))
print("external SBOM import verified:", imported_id)

print("scan artifact, materialization, and osv worker verification passed")
