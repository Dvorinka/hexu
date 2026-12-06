#!/usr/bin/env python3
"""Live API verification for hexu.update.v1 approval-gated Renovate orchestration."""
import atexit
from datetime import datetime, timezone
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
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:600]!r}")
    return status, json.loads(payload) if payload else {}


def now_rfc3339():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_plan_digest(candidates):
    ordered_candidates = sorted(
        candidates,
        key=lambda c: (
            c["source_path"],
            c["ecosystem"],
            c["package_name"],
            c["from_version"],
            c["to_version"],
            c["branch"],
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
        canonical_candidates.append(entry)
    payload = {
        "schema": "hexu.update.plan.v1",
        "candidates": canonical_candidates,
    }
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
cleanup = {"project": None, "worker": None, "token": token_body["record"]["id"]}


def cleanup_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    if cleanup["project"]:
        statements.append(f"DELETE FROM update_runs WHERE project_id='{cleanup['project']}';")
        statements.append(f"DELETE FROM update_requests WHERE project_id='{cleanup['project']}';")
        statements.append(f"DELETE FROM projects WHERE id='{cleanup['project']}';")
    if cleanup["worker"]:
        statements.append(f"DELETE FROM update_workers WHERE id='{cleanup['worker']}';")
    if cleanup["token"]:
        statements.append(f"DELETE FROM api_tokens WHERE id='{cleanup['token']}';")
    subprocess.run(
        ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", "hexu", "-q"],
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
cleanup["project"] = project_id
slug = "upd-verify-" + uuid.uuid4().hex[:10]
commit_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
tree_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]

sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{project_id}', '{org_id}', '{slug}', 'Updates verification fixture', 'github', 'hexu/{slug}', '', 'main');
INSERT INTO repository_snapshots (id, org_id, project_id, provider, default_branch, commit_sha, tree_sha, entry_count, manifest_count, lockfile_count)
VALUES ('{snapshot_id}', '{org_id}', '{project_id}', 'github', 'main', '{commit_sha}', '{tree_sha}', 1, 1, 1);
"""
subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", "hexu", "-v", "ON_ERROR_STOP=1", "-q"],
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

print("updates live verification ok")
