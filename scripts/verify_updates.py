#!/usr/bin/env python3
"""Live API verification for hexu.update.v1 approval-gated Renovate orchestration."""
import atexit
from datetime import datetime, timezone
import hashlib
import io
import json
import os
import subprocess
import tarfile
import tempfile
import time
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


def call_raw(method, path, token=None, expected=(200,)):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = request.Request(BASE + path, headers=headers, method=method)
    try:
        with request.urlopen(req, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except error.HTTPError as exc:
        status, headers, payload = exc.code, dict(exc.headers), exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:600]!r}")
    return status, headers, payload


def now_rfc3339():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_plan_digest(candidates, warnings=None):
    ordered_candidates = sorted(
        candidates,
        key=lambda c: (
            c["source_path"],
            c["ecosystem"],
            c["package_name"],
            c["from_version"],
            c["to_version"],
            c["branch"],
            c.get("group_name", ""),
        ),
    )
    canonical_candidates = []
    for c in ordered_candidates:
        entry = {
            "package_name": c["package_name"],
            "ecosystem": c["ecosystem"],
            "from_version": c["from_version"],
            "to_version": c["to_version"],
            "update_type": c["update_type"],
            "branch": c["branch"],
            "source_path": c["source_path"],
        }
        if c.get("risk_notes"):
            entry["risk_notes"] = c["risk_notes"]
        if c.get("group_name"):
            entry["group_name"] = c["group_name"]
        canonical_candidates.append(entry)
    payload = {
        "schema": "hexu.update.plan.v1",
        "candidates": canonical_candidates,
    }
    if warnings:
        payload["warnings"] = sorted(warnings)
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


status, token_body = call(
    "POST",
    "/api/v1/auth/token",
    json_body={
        "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
        "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
        "name": "updates-verify",
    },
    expected=(201,),
)
operator = token_body["token"]
cleanup = {"project": None, "mono_project": None, "worker": None, "blob": None, "mono_blobs": [], "campaigns": [], "token": token_body["record"]["id"]}


def cleanup_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    for cid in cleanup["campaigns"]:
        statements.append(f"DELETE FROM portfolio_update_campaigns WHERE id='{cid}';")
    for pid in [cleanup["project"], cleanup["mono_project"]]:
        if pid:
            statements.append(f"DELETE FROM update_runs WHERE project_id='{pid}';")
            statements.append(f"DELETE FROM update_requests WHERE project_id='{pid}';")
            statements.append(f"DELETE FROM update_schedules WHERE project_id='{pid}';")
            statements.append(f"DELETE FROM projects WHERE id='{pid}';")
    for bid in ([cleanup["blob"]] if cleanup["blob"] else []) + cleanup["mono_blobs"]:
        statements.append(f"DELETE FROM repository_blobs WHERE id='{bid}';")
    if cleanup["worker"]:
        statements.append(f"DELETE FROM update_workers WHERE id='{cleanup['worker']}';")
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
slug = "upd-verify-" + uuid.uuid4().hex[:10]
commit_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
tree_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
manifest_bytes = b'{"name":"upd-verify","version":"1.0.0"}'
git_blob_sha = hashlib.sha1(f"blob {len(manifest_bytes)}\x00".encode("utf-8") + manifest_bytes).hexdigest()
content_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{project_id}', '{org_id}', '{slug}', 'Updates verification fixture', 'github', 'hexu/{slug}', '', 'main');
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

# 1. Register isolated update worker
worker_name = "verify-renovate-" + uuid.uuid4().hex[:8]
_, reg = call(
    "POST",
    "/api/v1/update-workers",
    operator,
    {"name": worker_name, "capabilities": {"phases": ["plan", "apply"]}},
    expected=(201,),
)
worker_token = reg["token"]
cleanup["worker"] = reg["worker"]["id"]
assert worker_token.startswith("hexu_updateworker_"), f"unexpected worker token prefix: {worker_token[:24]}"

# 2. Queue dry-run plan with forbidden policy options -> verify sanitization
_, queued = call(
    "POST",
    f"/api/v1/projects/{project_id}/updates/plan",
    operator,
    {"policy": {"automerge": True, "postUpgradeTasks": {"commands": ["id"]}}},
    expected=(201,),
)
req1 = queued["update_request"]
warnings = queued["sanitization_warnings"]
assert len(warnings) >= 2, f"expected sanitization warnings, got {warnings}"
assert req1["policy"].get("automerge") is False, f"expected automerge false: {req1['policy']}"
assert req1["policy"].get("platformAutomerge") is False, f"expected platformAutomerge false: {req1['policy']}"
assert "postUpgradeTasks" not in req1["policy"], f"expected postUpgradeTasks stripped: {req1['policy']}"
assert req1["phase"] == "plan" and req1["status"] == "queued"

# 3. Worker claims plan -> verify credential_mode == "none" & no approved_plan_digest
_, claim1 = call("POST", "/api/v1/update-worker/claim", worker_token)
work1 = claim1["work"]
assert work1 is not None and work1["update_request_id"] == req1["id"], f"unexpected claimed work: {claim1}"
assert work1["phase"] == "plan"
assert work1["isolation"]["credential_mode"] == "none"
assert work1["isolation"]["automerge_forbidden"] is True
assert work1["isolation"]["hooks_disabled"] is True
assert not work1.get("approved_plan_digest"), "plan work must omit approved_plan_digest"

# 3b. Materialize snapshot for plan phase -> deterministic tar containing exact package.json
_, mat_headers, mat_bytes = call_raw("GET", f"/api/v1/update-worker/runs/{work1['update_run_id']}/materialize", worker_token, expected=(200,))
norm_headers = {k.lower(): v for k, v in mat_headers.items()}
assert norm_headers.get("content-type", "").startswith("application/x-tar"), f"unexpected content-type: {mat_headers}"
assert norm_headers.get("x-hexu-materialization-files") == "1", f"unexpected file count: {mat_headers}"
assert norm_headers.get("x-hexu-materialization-sha256") == hashlib.sha256(mat_bytes).hexdigest()
with tarfile.open(fileobj=io.BytesIO(mat_bytes), mode="r:*") as tf:
    names = tf.getnames()
    assert names == ["package.json"], f"unexpected tar entries: {names}"
    extracted = tf.extractfile("package.json").read()
    assert extracted == manifest_bytes, f"materialized content mismatch: {extracted!r}"

# 3c. Plan phase must strictly reject brokered credential minting
_, plan_cred_err = call("POST", f"/api/v1/update-worker/runs/{work1['update_run_id']}/credentials", worker_token, expected=(403,))
assert plan_cred_err["error"]["code"] == "plan_credentials_forbidden", f"unexpected error: {plan_cred_err}"

# 4. Worker heartbeats active run
_, hb1 = call("POST", f"/api/v1/update-worker/runs/{work1['update_run_id']}/heartbeat", worker_token)
assert hb1["cancel"] is False

# 5. Complete plan with canonical digest -> status becomes "proposed"
plan_candidates = [
    {
        "package_name": "lodash",
        "ecosystem": "npm",
        "from_version": "4.17.20",
        "to_version": "4.17.21",
        "update_type": "patch",
        "branch": "renovate/lodash-4.x",
        "source_path": "package-lock.json",
    }
]
plan_digest = compute_plan_digest(plan_candidates)
started = now_rfc3339()
finished = now_rfc3339()
call(
    "POST",
    f"/api/v1/update-worker/runs/{work1['update_run_id']}/result",
    worker_token,
    {
        "contract": "hexu.update.v1",
        "update_request_id": req1["id"],
        "update_run_id": work1["update_run_id"],
        "org_id": org_id,
        "phase": "plan",
        "input_digest": work1["input_digest"],
        "status": "succeeded",
        "engine": work1["engine"],
        "started_at": started,
        "finished_at": finished,
        "plan_digest": plan_digest,
        "plan": {"schema": "hexu.update.plan.v1", "candidates": plan_candidates},
    },
)
_, detail1 = call("GET", f"/api/v1/update-requests/{req1['id']}", operator)
assert detail1["update_request"]["status"] == "proposed"
assert detail1["update_request"]["plan_digest"] == plan_digest

# 6. Unapproved apply cannot be claimed
_, empty_claim = call("POST", "/api/v1/update-worker/claim", worker_token)
assert empty_claim["work"] is None, f"unapproved proposal must not be leased: {empty_claim}"

# 7. Approval enforces exact plan_digest
call(
    "POST",
    f"/api/v1/update-requests/{req1['id']}/approve",
    operator,
    {"plan_digest": "0" * 64, "note": "wrong digest"},
    expected=(409,),
)
_, approved = call(
    "POST",
    f"/api/v1/update-requests/{req1['id']}/approve",
    operator,
    {"plan_digest": plan_digest, "note": "approved by live verifier"},
)
assert approved["update_request"]["phase"] == "apply"
assert approved["update_request"]["status"] == "approved"
assert approved["update_request"]["approved_plan_digest"] == plan_digest

# 8. Claim approved apply -> verify brokered-pr-write & complete with PR evidence
_, claim2 = call("POST", "/api/v1/update-worker/claim", worker_token)
work2 = claim2["work"]
assert work2 is not None and work2["update_request_id"] == req1["id"]
assert work2["phase"] == "apply"
assert work2["isolation"]["credential_mode"] == "brokered-pr-write"
assert work2["approved_plan_digest"] == plan_digest
pr_head_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
call(
    "POST",
    f"/api/v1/update-worker/runs/{work2['update_run_id']}/result",
    worker_token,
    {
        "contract": "hexu.update.v1",
        "update_request_id": req1["id"],
        "update_run_id": work2["update_run_id"],
        "org_id": org_id,
        "phase": "apply",
        "input_digest": work2["input_digest"],
        "status": "succeeded",
        "engine": work2["engine"],
        "started_at": now_rfc3339(),
        "finished_at": now_rfc3339(),
        "plan_digest": plan_digest,
        "pull_request": {
            "number": 42,
            "url": f"https://github.com/hexu/{slug}/pull/42",
            "head_sha": pr_head_sha,
            "branch": "renovate/lodash-4.x",
        },
    },
)
_, detail2 = call("GET", f"/api/v1/update-requests/{req1['id']}", operator)
assert detail2["update_request"]["status"] == "pr_opened"
assert detail2["update_request"]["pr_number"] == 42
assert len(detail2["runs"]) == 2

# 9. Reject path blocks subsequent approve & claim
_, queued2 = call("POST", f"/api/v1/projects/{project_id}/updates/plan", operator, {}, expected=(201,))
req2_id = queued2["update_request"]["id"]
_, claim_r2 = call("POST", "/api/v1/update-worker/claim", worker_token)
work_r2 = claim_r2["work"]
assert work_r2 is not None and work_r2["update_request_id"] == req2_id
call(
    "POST",
    f"/api/v1/update-worker/runs/{work_r2['update_run_id']}/result",
    worker_token,
    {
        "contract": "hexu.update.v1",
        "update_request_id": req2_id,
        "update_run_id": work_r2["update_run_id"],
        "org_id": org_id,
        "phase": "plan",
        "input_digest": work_r2["input_digest"],
        "status": "succeeded",
        "engine": work_r2["engine"],
        "started_at": now_rfc3339(),
        "finished_at": now_rfc3339(),
        "plan_digest": plan_digest,
        "plan": {"schema": "hexu.update.plan.v1", "candidates": plan_candidates},
    },
)
_, rejected = call("POST", f"/api/v1/update-requests/{req2_id}/reject", operator, {"note": "not now"})
assert rejected["update_request"]["status"] == "rejected"
call(
    "POST",
    f"/api/v1/update-requests/{req2_id}/approve",
    operator,
    {"plan_digest": plan_digest},
    expected=(409,),
)
_, no_claim_after_reject = call("POST", "/api/v1/update-worker/claim", worker_token)
assert no_claim_after_reject["work"] is None

# 10. Cancel queued plan -> status becomes "cancelled"
_, queued3 = call("POST", f"/api/v1/projects/{project_id}/updates/plan", operator, {}, expected=(201,))
req3_id = queued3["update_request"]["id"]
_, cancelled = call(
    "POST",
    f"/api/v1/update-requests/{req3_id}/cancel",
    operator,
    {"reason": "operator cancelled"},
)
assert cancelled["update_request"]["status"] == "cancelled"
_, no_claim_after_cancel = call("POST", "/api/v1/update-worker/claim", worker_token)
assert no_claim_after_cancel["work"] is None

# 11. Grouped update plan (ecosystem) with policy evidence and fail-closed grouping enforcement
_, queued_g = call(
    "POST",
    f"/api/v1/projects/{project_id}/updates/plan",
    operator,
    {
        "grouping": "ecosystem",
        "policy": {"minimumReleaseAge": "7 days", "automerge": True},
    },
    expected=(201,),
)
req_g = queued_g["update_request"]
assert queued_g["sanitization_warnings"], "expected sanitization warning for automerge"
assert req_g["grouping"] == "ecosystem"
assert req_g["policy"].get("automerge") is False
assert req_g["policy"].get("minimumReleaseAge") == "7 days"

_, claim_g = call("POST", "/api/v1/update-worker/claim", worker_token)
work_g = claim_g["work"]
assert work_g is not None and work_g["update_request_id"] == req_g["id"]
assert work_g["grouping"] == "ecosystem"
assert work_g["policy"].get("minimumReleaseAge") == "7 days"
assert work_g["policy"].get("automerge") is False

# Ungrouped plan under ecosystem policy must fail closed with 409
call(
    "POST",
    f"/api/v1/update-worker/runs/{work_g['update_run_id']}/result",
    worker_token,
    {
        "contract": "hexu.update.v1",
        "update_request_id": req_g["id"],
        "update_run_id": work_g["update_run_id"],
        "org_id": org_id,
        "phase": "plan",
        "input_digest": work_g["input_digest"],
        "status": "succeeded",
        "engine": work_g["engine"],
        "started_at": now_rfc3339(),
        "finished_at": now_rfc3339(),
        "plan_digest": plan_digest,
        "plan": {"schema": "hexu.update.plan.v1", "candidates": plan_candidates},
    },
    expected=(409,),
)

grouped_candidates = [
    {
        "package_name": "lodash",
        "ecosystem": "npm",
        "from_version": "4.17.20",
        "to_version": "4.17.21",
        "update_type": "patch",
        "branch": "renovate/npm-dependencies",
        "source_path": "package-lock.json",
        "group_name": "npm-dependencies",
    },
    {
        "package_name": "golang.org/x/net",
        "ecosystem": "golang",
        "from_version": "0.20.0",
        "to_version": "0.33.0",
        "update_type": "minor",
        "branch": "renovate/go-dependencies",
        "source_path": "go.mod",
        "group_name": "go-dependencies",
    },
]
grouped_digest = compute_plan_digest(grouped_candidates)
call(
    "POST",
    f"/api/v1/update-worker/runs/{work_g['update_run_id']}/result",
    worker_token,
    {
        "contract": "hexu.update.v1",
        "update_request_id": req_g["id"],
        "update_run_id": work_g["update_run_id"],
        "org_id": org_id,
        "phase": "plan",
        "input_digest": work_g["input_digest"],
        "status": "succeeded",
        "engine": work_g["engine"],
        "started_at": now_rfc3339(),
        "finished_at": now_rfc3339(),
        "plan_digest": grouped_digest,
        "plan": {"schema": "hexu.update.plan.v1", "candidates": grouped_candidates},
    },
)
_, detail_g = call("GET", f"/api/v1/update-requests/{req_g['id']}", operator)
assert detail_g["update_request"]["status"] == "proposed"
assert [c.get("group_name") for c in detail_g["update_request"]["plan_payload"]["candidates"]] == [
    "npm-dependencies",
    "go-dependencies",
]

_, approved_g = call(
    "POST",
    f"/api/v1/update-requests/{req_g['id']}/approve",
    operator,
    {"plan_digest": grouped_digest, "note": "grouped plan approved"},
)
assert approved_g["update_request"]["status"] == "approved"
_, claim_g_apply = call("POST", "/api/v1/update-worker/claim", worker_token)
work_g_apply = claim_g_apply["work"]
assert work_g_apply is not None and work_g_apply["update_request_id"] == req_g["id"]
assert work_g_apply["phase"] == "apply"
assert work_g_apply["grouping"] == "ecosystem"
call(
    "POST",
    f"/api/v1/update-worker/runs/{work_g_apply['update_run_id']}/result",
    worker_token,
    {
        "contract": "hexu.update.v1",
        "update_request_id": req_g["id"],
        "update_run_id": work_g_apply["update_run_id"],
        "org_id": org_id,
        "phase": "apply",
        "input_digest": work_g_apply["input_digest"],
        "status": "succeeded",
        "engine": work_g_apply["engine"],
        "started_at": now_rfc3339(),
        "finished_at": now_rfc3339(),
        "plan_digest": grouped_digest,
        "pull_request": {
            "number": 43,
            "url": f"https://github.com/hexu/{slug}/pull/43",
            "head_sha": pr_head_sha,
            "branch": "renovate/npm-dependencies",
        },
    },
)
_, detail_g2 = call("GET", f"/api/v1/update-requests/{req_g['id']}", operator)
assert detail_g2["update_request"]["status"] == "pr_opened"

# 12. Recurring update schedule validation, due scheduler enqueue, and disablement
_, initial_sched = call("GET", f"/api/v1/projects/{project_id}/update-schedule", operator)
assert initial_sched["update_schedule"] is None

call(
    "PUT",
    f"/api/v1/projects/{project_id}/update-schedule",
    operator,
    {"interval_seconds": 300, "grouping": "package"},
    expected=(400,),
)
call(
    "PUT",
    f"/api/v1/projects/{project_id}/update-schedule",
    operator,
    {
        "interval_seconds": 300,
        "grouping": "all",
        "policy": {"HostRules": [{"hostType": "npm", "token": "secret"}]},
    },
    expected=(400,),
)

_, sched_upserted = call(
    "PUT",
    f"/api/v1/projects/{project_id}/update-schedule",
    operator,
    {
        "enabled": True,
        "interval_seconds": 300,
        "engine_version": "39.0.0",
        "grouping": "all",
        "policy": {"automerge": True, "minimumReleaseAge": "7 days"},
    },
)
sched = sched_upserted["update_schedule"]
assert sched_upserted["sanitization_warnings"], "expected sanitization warning on schedule"
assert sched["enabled"] is True and sched["grouping"] == "all"
assert sched["policy"].get("automerge") is False
assert sched["policy"].get("minimumReleaseAge") == "7 days"

subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
    input=f"UPDATE update_schedules SET next_run_at=now() - interval '1 second' WHERE id='{sched['id']}';\n",
    text=True,
    check=True,
    stdout=subprocess.DEVNULL,
)

scheduled_req_id = None
sched_after = None
for _ in range(20):
    _, sched_state = call("GET", f"/api/v1/projects/{project_id}/update-schedule", operator)
    sched_after = sched_state["update_schedule"]
    scheduled_req_id = sched_after.get("last_update_request_id")
    if scheduled_req_id:
        break
    time.sleep(0.5)

assert scheduled_req_id, f"job-loop scheduler did not enqueue due update schedule: {sched_after}"
assert not sched_after["last_error"] and sched_after.get("last_enqueued_at")

_, sched_req_detail = call("GET", f"/api/v1/update-requests/{scheduled_req_id}", operator)
sched_req = sched_req_detail["update_request"]
assert sched_req["grouping"] == "all"
assert sched_req["update_schedule_id"] == sched["id"]
assert sched_req["idempotency_key"].startswith("update-schedule-")
assert sched_req["policy"].get("automerge") is False
assert sched_req["policy"].get("minimumReleaseAge") == "7 days"

call(
    "POST",
    f"/api/v1/update-requests/{scheduled_req_id}/cancel",
    operator,
    {"reason": "update schedule verification complete"},
)
_, sched_disabled = call(
    "PUT",
    f"/api/v1/projects/{project_id}/update-schedule",
    operator,
    {
        "enabled": False,
        "interval_seconds": 300,
        "engine_version": "39.0.0",
        "grouping": "all",
        "policy": {"minimumReleaseAge": "7 days"},
    },
)
assert sched_disabled["update_schedule"]["enabled"] is False
assert sched_disabled["update_schedule"]["last_update_request_id"] == scheduled_req_id

_, grants_resp = call("GET", "/api/v1/credential-grants?limit=20", operator)
assert isinstance(grants_resp.get("credential_grants"), list)

# 13. End-to-end execution of external hexu-update-worker runtime (plan phase + mock Renovate binary)
worker_bin = os.environ.get("HEXU_VERIFY_UPDATE_WORKER", "").strip()
if worker_bin:
    assert os.path.isfile(worker_bin), f"HEXU_VERIFY_UPDATE_WORKER not found: {worker_bin}"
    _, queued_rt = call(
        "POST",
        f"/api/v1/projects/{project_id}/updates/plan",
        operator,
        {
            "grouping": "ecosystem",
            "policy": {"automerge": True, "postUpgradeTasks": {"commands": ["id"]}},
        },
        expected=(201,),
    )
    req_rt = queued_rt["update_request"]
    assert queued_rt["sanitization_warnings"], "expected sanitization warnings on runtime worker plan"
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    with tempfile.TemporaryDirectory() as tmpdir:
        work_dir = os.path.join(tmpdir, "work")
        os.makedirs(work_dir, mode=0o700)
        mock_renovate = os.path.join(tmpdir, "mock-renovate.py")
        with open(mock_renovate, "w", encoding="utf-8") as fh:
            fh.write(
                "#!/usr/bin/env python3\n"
                "import hashlib, json, os\n"
                "assert 'RENOVATE_TOKEN' not in os.environ, 'plan phase must never pass RENOVATE_TOKEN'\n"
                "leaked = [k for k in os.environ if k.startswith('HEXU_')]\n"
                "assert not leaked, f'HEXU_* env leaked into Renovate child: {leaked}'\n"
                "assert os.path.isfile('package.json'), 'materialized package.json missing in cwd'\n"
                f"assert hashlib.sha256(open('package.json', 'rb').read()).hexdigest() == '{manifest_sha}'\n"
                "cfg = json.load(open(os.environ['RENOVATE_CONFIG_FILE']))\n"
                "assert cfg['automerge'] is False\n"
                "assert cfg['platformAutomerge'] is False\n"
                "assert cfg['allowScripts'] is False\n"
                "assert cfg['allowPostUpgradeCommandTemplating'] is False\n"
                "assert cfg['dryRun'] == 'lookup'\n"
                "assert cfg['platform'] == 'local'\n"
                "assert cfg['reportType'] == 'file'\n"
                "assert 'repositories' not in cfg, 'local platform must not set repositories'\n"
                "assert any(r.get('groupName') == 'npm-dependencies' for r in cfg.get('packageRules', []))\n"
                "report = {\n"
                "    'repositories': {\n"
                "        os.getcwd(): {\n"
                "            'branches': [{\n"
                "                'branchName': 'renovate/npm-dependencies',\n"
                "                'groupName': 'npm-dependencies',\n"
                "                'upgrades': [{\n"
                "                    'depName': 'express',\n"
                "                    'datasource': 'npm',\n"
                "                    'currentVersion': '4.18.0',\n"
                "                    'newVersion': '4.21.0',\n"
                "                    'updateType': 'minor',\n"
                "                    'packageFile': 'package.json',\n"
                "                }],\n"
                "            }]\n"
                "        }\n"
                "    }\n"
                "}\n"
                "json.dump(report, open(cfg['reportPath'], 'w'))\n"
            )
        os.chmod(mock_renovate, 0o755)

        worker_env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HEXU_UPDATE_WORKER_SERVER": BASE,
            "HEXU_UPDATE_WORKER_TOKEN": worker_token,
            "HEXU_UPDATE_WORKER_RENOVATE": mock_renovate,
            "HEXU_UPDATE_WORKER_WORK_DIR": work_dir,
            "HEXU_UPDATE_WORKER_ONCE": "1",
            "HEXU_UPDATE_WORKER_ALLOW_APPLY": "false",
        }
        completed = subprocess.run([worker_bin], env=worker_env, text=True, capture_output=True, timeout=30)
        if completed.returncode != 0:
            raise AssertionError(
                f"hexu-update-worker failed (rc={completed.returncode}):\n"
                f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
            )
        assert os.listdir(work_dir) == [], f"disposable worker dir not cleaned up: {os.listdir(work_dir)}"

    _, detail_rt = call("GET", f"/api/v1/update-requests/{req_rt['id']}", operator)
    rt_req = detail_rt["update_request"]
    assert rt_req["status"] == "proposed", f"expected proposed status, got {rt_req}"
    assert rt_req["grouping"] == "ecosystem"
    rt_plan = rt_req["plan_payload"]
    assert len(rt_plan["candidates"]) == 1
    assert rt_plan["candidates"][0]["group_name"] == "npm-dependencies"
    expected_rt_digest = compute_plan_digest(rt_plan["candidates"], rt_plan.get("warnings"))
    assert rt_req["plan_digest"] == expected_rt_digest, f"digest mismatch: {rt_req['plan_digest']} != {expected_rt_digest}"

# 14. Portfolio-scale incremental monorepo planning & target_paths scoping
mono_project_id = str(uuid.uuid4())
mono_snap_id = str(uuid.uuid4())
mono_slug = "mono-verify-" + uuid.uuid4().hex[:10]
cleanup["mono_project"] = mono_project_id
web_bytes = b'{"name":"@mono/web","version":"1.0.0"}'
api_bytes = b"module example.com/api\n\ngo 1.25\n"
web_entry_id = str(uuid.uuid4())
api_entry_id = str(uuid.uuid4())
web_blob_id = str(uuid.uuid4())
api_blob_id = str(uuid.uuid4())
cleanup["mono_blobs"].extend([web_blob_id, api_blob_id])
web_git_sha = hashlib.sha1(f"blob {len(web_bytes)}\x00".encode("utf-8") + web_bytes).hexdigest()
api_git_sha = hashlib.sha1(f"blob {len(api_bytes)}\x00".encode("utf-8") + api_bytes).hexdigest()
web_sha256 = hashlib.sha256(web_bytes).hexdigest()
api_sha256 = hashlib.sha256(api_bytes).hexdigest()

mono_sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{mono_project_id}', '{org_id}', '{mono_slug}', 'Monorepo fixture', 'github', 'hexu/{mono_slug}', '', 'main');
INSERT INTO repository_snapshots (id, org_id, project_id, provider, default_branch, commit_sha, tree_sha, entry_count, manifest_count, lockfile_count)
VALUES ('{mono_snap_id}', '{org_id}', '{mono_project_id}', 'github', 'main', '{commit_sha}', '{tree_sha}', 2, 2, 0);
INSERT INTO repository_file_entries (id, snapshot_id, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind, config_type) VALUES
('{web_entry_id}', '{mono_snap_id}', 'apps/web/package.json', 'blob', '100644', {len(web_bytes)}, '{web_git_sha}', 'npm', 'manifest', ''),
('{api_entry_id}', '{mono_snap_id}', 'services/api/go.mod', 'blob', '100644', {len(api_bytes)}, '{api_git_sha}', 'go', 'manifest', '');
INSERT INTO repository_blobs (id, org_id, provider, blob_sha, size_bytes, content, content_sha256, encoding, fetched_at) VALUES
('{web_blob_id}', '{org_id}', 'github', '{web_git_sha}', {len(web_bytes)}, decode('{web_bytes.hex()}', 'hex'), '{web_sha256}', 'base64', now()),
('{api_blob_id}', '{org_id}', 'github', '{api_git_sha}', {len(api_bytes)}, decode('{api_bytes.hex()}', 'hex'), '{api_sha256}', 'base64', now());
INSERT INTO manifest_file_ingestions (org_id, snapshot_id, file_entry_id, repository_blob_id, status, max_bytes) VALUES
('{org_id}', '{mono_snap_id}', '{web_entry_id}', '{web_blob_id}', 'fetched', 1048576),
('{org_id}', '{mono_snap_id}', '{api_entry_id}', '{api_blob_id}', 'fetched', 1048576);
"""
subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
    input=mono_sql,
    text=True,
    check=True,
    stdout=subprocess.DEVNULL,
)

_, ws_resp = call("GET", f"/api/v1/projects/{mono_project_id}/workspaces", operator)
assert [w["path"] for w in ws_resp["workspaces"]] == ["apps/web", "services/api"], f"unexpected workspaces: {ws_resp}"
assert all(w["changed_since_last_plan"] is True for w in ws_resp["workspaces"])

# Scoped single-workspace plan + materialized tar filtering
_, scoped_q = call(
    "POST",
    f"/api/v1/projects/{mono_project_id}/updates/plan",
    operator,
    {"target_paths": ["apps/web"], "grouping": "ecosystem"},
    expected=(201,),
)
assert scoped_q["update_request"]["target_paths"] == ["apps/web"]
_, claim_s = call("POST", "/api/v1/update-worker/claim", worker_token)
work_s = claim_s["work"]
assert work_s is not None and work_s["target_paths"] == ["apps/web"], f"expected [apps/web], got {work_s}"
_, _, tar_s = call_raw("GET", f"/api/v1/update-worker/runs/{work_s['update_run_id']}/materialize", worker_token)
with tarfile.open(fileobj=io.BytesIO(tar_s), mode="r:") as tf:
    assert tf.getnames() == ["apps/web/package.json"], f"unexpected scoped tar names: {tf.getnames()}"

call(
    "POST",
    f"/api/v1/update-requests/{scoped_q['update_request']['id']}/cancel",
    operator,
    {"reason": "scoped test finished"},
)
call(
    "POST",
    f"/api/v1/update-worker/runs/{work_s['update_run_id']}/result",
    worker_token,
    {
        "contract": "hexu.update.v1",
        "update_request_id": scoped_q["update_request"]["id"],
        "update_run_id": work_s["update_run_id"],
        "org_id": org_id,
        "phase": "plan",
        "input_digest": work_s["input_digest"],
        "status": "cancelled",
        "engine": work_s["engine"],
        "started_at": now_rfc3339(),
        "finished_at": now_rfc3339(),
        "cancellation_reason": "scoped test finished",
    },
)

# Portfolio sweep across mono_project_id (now terminal cancelled -> both workspaces changed)
_, sweep_resp = call(
    "POST",
    "/api/v1/updates/portfolio/plan",
    operator,
    {"name": "verify-sweep", "project_ids": [mono_project_id], "incremental": True, "grouping": "ecosystem"},
    expected=(201,),
)
cleanup["campaigns"].append(sweep_resp["campaign"]["id"])
assert sweep_resp["campaign"]["queued_count"] == 1, f"unexpected campaign response: {sweep_resp}"
assert sweep_resp["decisions"][0]["target_paths"] == ["apps/web", "services/api"]
_, camp_list = call("GET", "/api/v1/updates/portfolio/campaigns?limit=10", operator)
assert any(c["id"] == sweep_resp["campaign"]["id"] for c in camp_list["campaigns"])

print("updates live verification ok")
