#!/usr/bin/env python3
"""Live end-to-end verification for HEXU HA scheduler leadership, worker pools,
multi-slot concurrency, drain/enable controls, Prometheus pool gauges, and MCP fleet status."""

import atexit
import hashlib
import json
import os
import subprocess
import uuid
from urllib import error, parse, request

BASE = os.environ.get("HEXU_VERIFY_API_URL", "").rstrip("/")
# The database the API under test uses (HEXU_DATABASE_URL); direct SQL must hit the same one.
PSQL_DB = parse.urlparse(os.environ.get("HEXU_DATABASE_URL", "")).path.lstrip("/") or "hexu"
MCP_BIN = os.environ.get("HEXU_VERIFY_MCP", "").strip()
if not BASE:
    raise SystemExit("HEXU_VERIFY_API_URL is required")


def call(method, path, token=None, json_body=None, expected=(200,), raw_response=False):
    data = None
    headers = {}
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with request.urlopen(req, timeout=15) as resp:
            status, payload = resp.status, resp.read()
    except error.HTTPError as exc:
        status, payload = exc.code, exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:600]!r}")
    if raw_response:
        return status, payload
    return status, json.loads(payload) if payload else {}


def run_mcp(mcp_bin, token, requests):
    env = dict(os.environ)
    env["HEXU_SERVER"] = BASE
    env["HEXU_API_TOKEN"] = token
    env["HEXU_MCP_ENABLE_WRITE"] = "false"
    payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    proc = subprocess.run(
        [mcp_bin],
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
        check=True,
    )
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


_, token_body = call(
    "POST",
    "/api/v1/auth/token",
    json_body={
        "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
        "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
        "name": "ha-verify",
    },
    expected=(201,),
)
operator = token_body["token"]
cleanup = {"projects": [], "blobs": [], "workers": [], "tokens": [token_body["record"]["id"]]}


def cleanup_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    for pid in cleanup["projects"]:
        statements.append(f"DELETE FROM scan_runs WHERE project_id='{pid}';")
        statements.append(f"DELETE FROM scan_requests WHERE project_id='{pid}';")
        statements.append(f"DELETE FROM projects WHERE id='{pid}';")
    if cleanup["blobs"]:
        blobs = ",".join(f"'{b}'" for b in cleanup["blobs"])
        statements.append(f"DELETE FROM repository_blobs WHERE id IN ({blobs});")
    if cleanup["workers"]:
        workers = ",".join(f"'{w}'" for w in cleanup["workers"])
        statements.append(f"DELETE FROM scan_workers WHERE id IN ({workers});")
    if cleanup["tokens"]:
        tokens = ",".join(f"'{t}'" for t in cleanup["tokens"])
        statements.append(f"DELETE FROM api_tokens WHERE id IN ({tokens});")
    if statements:
        subprocess.run(
            ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
            input="\n".join(statements) + "\n",
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


atexit.register(cleanup_fixture)

# 1. Verify HA control-plane leadership on /fleet/status, /observability/status, and /metrics.
_, fleet0 = call("GET", "/api/v1/fleet/status", operator)
fleet = fleet0["fleet"]
instance = fleet["instance"]
leader = fleet["scheduler_leader"]
assert instance["instance_id"], fleet
assert instance["job_concurrency"] >= 1, fleet
assert instance["is_scheduler_leader"] is True, fleet
assert leader["holder_id"] == instance["instance_id"], leader
assert leader["is_current_replica"] is True, leader

_, obs0 = call("GET", "/api/v1/observability/status", operator)
obs = obs0["observability"]
assert obs["instance_id"] == instance["instance_id"], obs
assert obs["job_concurrency"] == instance["job_concurrency"], obs
assert obs["is_scheduler_leader"] is True, obs
assert obs["scheduler_leader_holder"] == leader["holder_id"], obs

_, metrics0 = call("GET", "/metrics", raw_response=True)
assert "hexu_scheduler_is_leader 1" in metrics0.decode("utf-8"), "missing hexu_scheduler_is_leader 1"

# 2. Validate invalid worker pool/concurrency rejection and register dual-pool workers.
call(
    "POST",
    "/api/v1/scan-workers",
    operator,
    {"name": "ha-bad-pool-" + uuid.uuid4().hex[:6], "capabilities": {"scan_types": ["dependency-vulnerabilities"]}, "pool": "INVALID_POOL!"},
    expected=(400,),
)
call(
    "POST",
    "/api/v1/scan-workers",
    operator,
    {"name": "ha-bad-conc-" + uuid.uuid4().hex[:6], "capabilities": {"scan_types": ["dependency-vulnerabilities"]}, "max_concurrency": 17},
    expected=(400,),
)

_, reg_eu = call(
    "POST",
    "/api/v1/scan-workers",
    operator,
    {
        "name": "ha-verify-eu-" + uuid.uuid4().hex[:8],
        "capabilities": {"scan_types": ["dependency-vulnerabilities", "sbom-analysis"]},
        "pool": "ha-verify-eu",
        "region": "eu-west-1",
        "max_concurrency": 2,
    },
    expected=(201,),
)
eu_worker_id = reg_eu["worker"]["id"]
eu_worker_token = reg_eu["token"]
cleanup["workers"].append(eu_worker_id)
assert reg_eu["worker"]["pool"] == "ha-verify-eu", reg_eu
assert reg_eu["worker"]["region"] == "eu-west-1", reg_eu
assert reg_eu["worker"]["max_concurrency"] == 2, reg_eu

_, reg_def = call(
    "POST",
    "/api/v1/scan-workers",
    operator,
    {
        "name": "ha-verify-default-" + uuid.uuid4().hex[:8],
        "capabilities": {"scan_types": ["dependency-vulnerabilities", "sbom-analysis"]},
        "pool": "default",
        "region": "us-east-1",
        "max_concurrency": 1,
    },
    expected=(201,),
)
def_worker_id = reg_def["worker"]["id"]
def_worker_token = reg_def["token"]
cleanup["workers"].append(def_worker_id)

# 3. Insert two minimal fixture projects with complete snapshots/manifests for scan queueing.
_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]


def insert_fixture_project(label):
    pid = str(uuid.uuid4())
    sid = str(uuid.uuid4())
    fid = str(uuid.uuid4())
    bid = str(uuid.uuid4())
    cleanup["projects"].append(pid)
    cleanup["blobs"].append(bid)
    slug = f"ha-verify-{label}-{uuid.uuid4().hex[:8]}"
    commit_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
    tree_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
    manifest_bytes = json.dumps({"name": slug, "version": "1.0.0"}).encode("utf-8")
    git_blob_sha = hashlib.sha1(f"blob {len(manifest_bytes)}\x00".encode("utf-8") + manifest_bytes).hexdigest()
    content_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{pid}', '{org_id}', '{slug}', 'HA verify {label}', 'github', 'hexu/{slug}', '', 'main');
INSERT INTO repository_snapshots (id, org_id, project_id, provider, default_branch, commit_sha, tree_sha, entry_count, manifest_count, lockfile_count)
VALUES ('{sid}', '{org_id}', '{pid}', 'github', 'main', '{commit_sha}', '{tree_sha}', 1, 1, 0);
INSERT INTO repository_file_entries (id, snapshot_id, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind, config_type)
VALUES ('{fid}', '{sid}', 'package.json', 'blob', '100644', {len(manifest_bytes)}, '{git_blob_sha}', 'npm', 'manifest', '');
INSERT INTO repository_blobs (id, org_id, provider, blob_sha, size_bytes, content, content_sha256, encoding, fetched_at)
VALUES ('{bid}', '{org_id}', 'github', '{git_blob_sha}', {len(manifest_bytes)}, decode('{manifest_bytes.hex()}', 'hex'), '{content_sha256}', 'base64', now());
INSERT INTO manifest_file_ingestions (org_id, snapshot_id, file_entry_id, repository_blob_id, status, max_bytes)
VALUES ('{org_id}', '{sid}', '{fid}', '{bid}', 'fetched', 1048576);
"""
    subprocess.run(
        ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
        input=sql,
        text=True,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    return pid


proj_a = insert_fixture_project("a")
proj_b = insert_fixture_project("b")

# Queue 2 scans on ha-verify-eu and 1 scan on default.
_, eu_scan_1 = call(
    "POST",
    f"/api/v1/projects/{proj_a}/scans?scan_type=dependency-vulnerabilities&worker_pool=ha-verify-eu",
    operator,
    expected=(201,),
)
_, eu_scan_2 = call(
    "POST",
    f"/api/v1/projects/{proj_b}/scans?scan_type=dependency-vulnerabilities&worker_pool=ha-verify-eu",
    operator,
    expected=(201,),
)
_, def_scan_1 = call(
    "POST",
    f"/api/v1/projects/{proj_a}/scans?scan_type=sbom-analysis&worker_pool=default",
    operator,
    expected=(201,),
)
eu_req_1 = eu_scan_1["scan_request"]["id"]
eu_req_2 = eu_scan_2["scan_request"]["id"]
def_req_1 = def_scan_1["scan_request"]["id"]
assert eu_scan_1["scan_request"]["worker_pool"] == "ha-verify-eu", eu_scan_1
assert def_scan_1["scan_request"]["worker_pool"] == "default", def_scan_1

# 4. Verify pool isolation and multi-slot concurrency (POST /claim returns 200 {"work": null} when empty).
_, claim_def = call("POST", "/api/v1/scan-worker/claim", def_worker_token)
assert claim_def["work"] and claim_def["work"]["scan_request_id"] == def_req_1, claim_def
_, claim_def_empty = call("POST", "/api/v1/scan-worker/claim", def_worker_token)
assert claim_def_empty["work"] is None, f"default worker should not claim ha-verify-eu scan: {claim_def_empty}"

_, claim_eu_1 = call("POST", "/api/v1/scan-worker/claim", eu_worker_token)
_, claim_eu_2 = call("POST", "/api/v1/scan-worker/claim", eu_worker_token)
assert claim_eu_1["work"] and claim_eu_2["work"], (claim_eu_1, claim_eu_2)
claimed_eu_reqs = {claim_eu_1["work"]["scan_request_id"], claim_eu_2["work"]["scan_request_id"]}
assert claimed_eu_reqs == {eu_req_1, eu_req_2}, claimed_eu_reqs
_, claim_eu_3 = call("POST", "/api/v1/scan-worker/claim", eu_worker_token)
assert claim_eu_3["work"] is None, f"expected 3rd concurrent claim to be blocked at max_concurrency=2: {claim_eu_3}"

# 5. Verify fleet status and Prometheus pool gauges while eu worker holds 2 active runs.
_, fleet1 = call("GET", "/api/v1/fleet/status", operator)
eu_pool = next((p for p in fleet1["fleet"]["pools"] if p["pool"] == "ha-verify-eu"), None)
assert eu_pool and eu_pool["total_capacity"] == 2 and eu_pool["active_runs"] == 2, fleet1["fleet"]["pools"]

_, metrics1 = call("GET", "/metrics", raw_response=True)
metrics1_text = metrics1.decode("utf-8")
assert 'hexu_worker_pool_capacity{pool="ha-verify-eu"} 2' in metrics1_text, metrics1_text
assert 'hexu_worker_pool_active_runs{pool="ha-verify-eu"} 2' in metrics1_text, metrics1_text

# 6. Verify drain preserves heartbeat on active run and blocks new claims, then enable restores claimability.
_, drain_resp = call("POST", f"/api/v1/scan-workers/{eu_worker_id}/drain", operator)
assert drain_resp["status"] == "draining", drain_resp

eu_run_1 = claim_eu_1["work"]["scan_run_id"]
_, hb_resp = call("POST", f"/api/v1/scan-worker/runs/{eu_run_1}/heartbeat", eu_worker_token)
assert hb_resp["scan_run_id"] == eu_run_1, hb_resp

_, eu_scan_3 = call(
    "POST",
    f"/api/v1/projects/{proj_b}/scans?scan_type=sbom-analysis&worker_pool=ha-verify-eu",
    operator,
    expected=(201,),
)
eu_req_3 = eu_scan_3["scan_request"]["id"]
_, claim_while_draining = call("POST", "/api/v1/scan-worker/claim", eu_worker_token)
assert claim_while_draining["work"] is None, claim_while_draining

_, enable_resp = call("POST", f"/api/v1/scan-workers/{eu_worker_id}/enable", operator)
assert enable_resp["status"] in ("offline", "online"), enable_resp

# Cancel the claimed run's own scan request to prove re-enabled worker claims eu_req_3 cleanly.
w1 = claim_eu_1["work"]
call("POST", f"/api/v1/scan-requests/{w1['scan_request_id']}/cancel", operator, json_body={"reason": "ha verify free slot"})
_, hb_cancel = call("POST", f"/api/v1/scan-worker/runs/{eu_run_1}/heartbeat", eu_worker_token)
assert hb_cancel["cancel"] is True, hb_cancel
# Mark cancelled terminal result so active slot clears cleanly, then re-claim eu_req_3.
now_ts = "2026-12-06T00:00:00Z"
call(
    "POST",
    f"/api/v1/scan-worker/runs/{eu_run_1}/result",
    eu_worker_token,
    json_body={
        "contract": "hexu.scan.v1",
        "scan_request_id": w1["scan_request_id"],
        "scan_run_id": w1["scan_run_id"],
        "org_id": org_id,
        "input_digest": w1["input_digest"],
        "status": "cancelled",
        "engine": {"name": w1["engine"]["name"], "version": w1["engine"]["version"], "config_sha256": w1["engine"]["config_sha256"]},
        "started_at": now_ts,
        "finished_at": now_ts,
        "cancellation_reason": "ha verify free slot",
    },
)
_, claim_after_enable = call("POST", "/api/v1/scan-worker/claim", eu_worker_token)
assert claim_after_enable["work"] and claim_after_enable["work"]["scan_request_id"] == eu_req_3, claim_after_enable

# 7. Verify hexu_get_fleet_status via hexu-mcp when binary is provided.
if MCP_BIN:
    assert os.path.isfile(MCP_BIN), f"HEXU_VERIFY_MCP not found: {MCP_BIN}"
    resps = run_mcp(
        MCP_BIN,
        operator,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "ha-verify", "version": "1.0"}},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "hexu_get_fleet_status", "arguments": {}}},
        ],
    )
    tools = resps[1]["result"]["tools"]
    assert len(tools) == 44, f"expected 44 read-only MCP tools, got {len(tools)}"
    assert any(t["name"] == "hexu_get_fleet_status" for t in tools)
    fleet_call = resps[2]["result"]
    assert fleet_call["isError"] is False, fleet_call
    assert "leader=" in fleet_call["content"][0]["text"], fleet_call

print("ha scheduling verification passed")
