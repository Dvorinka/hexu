#!/usr/bin/env python3
"""Live end-to-end verification for hexu.agent.v1 isolated remediation agents and scoped MCP writes."""
import atexit
import hashlib
import json
import os
import subprocess
import tempfile
import uuid
from http import cookiejar
from urllib import error, parse, request

BASE = os.environ.get("HEXU_VERIFY_API_URL", "").rstrip("/")
# The database the API under test uses (HEXU_DATABASE_URL); direct SQL must hit the same one.
PSQL_DB = parse.urlparse(os.environ.get("HEXU_DATABASE_URL", "")).path.lstrip("/") or "hexu"
WORKER_BIN = os.environ.get("HEXU_VERIFY_AGENT_WORKER", "").strip()
MCP_BIN = os.environ.get("HEXU_VERIFY_MCP", "").strip()
if not BASE:
    raise SystemExit("HEXU_VERIFY_API_URL is required")


def call(method, path, token=None, json_body=None, expected=(200,), opener=None):
    data = None
    headers = {}
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = request.Request(BASE + path, data=data, headers=headers, method=method)
    do_open = opener.open if opener is not None else request.urlopen
    try:
        with do_open(req, timeout=10) as resp:
            status, payload = resp.status, resp.read()
    except error.HTTPError as exc:
        status, payload = exc.code, exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:600]!r}")
    return status, json.loads(payload) if payload else {}


def run_mcp(bin_path, token, enable_write, frames):
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HEXU_SERVER": BASE,
        "HEXU_API_TOKEN": token,
        "HEXU_MCP_ENABLE_WRITE": "true" if enable_write else "false",
    }
    payload = "\n".join(json.dumps(f) for f in frames) + "\n"
    proc = subprocess.run([bin_path], input=payload, env=env, text=True, capture_output=True, timeout=20)
    if proc.returncode != 0:
        raise AssertionError(f"hexu-mcp exited {proc.returncode}: {proc.stderr}")
    out = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
    return out


admin_email = os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local")
admin_password = os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password")
status, tok_admin_body = call(
    "POST",
    "/api/v1/auth/token",
    json_body={
        "email": admin_email,
        "password": admin_password,
        "name": "agents-verify-admin",
    },
    expected=(201,),
)
operator = tok_admin_body["token"]
cleanup = {"project": None, "worker": None, "blob": None, "tokens": [tok_admin_body["record"]["id"]]}


def cleanup_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    if cleanup["project"]:
        statements.append(f"DELETE FROM credential_grants WHERE project_id='{cleanup['project']}';")
        statements.append(f"DELETE FROM agent_runs WHERE project_id='{cleanup['project']}';")
        statements.append(f"DELETE FROM agent_tasks WHERE project_id='{cleanup['project']}';")
        statements.append(f"DELETE FROM projects WHERE id='{cleanup['project']}';")
    if cleanup["blob"]:
        statements.append(f"DELETE FROM repository_blobs WHERE id='{cleanup['blob']}';")
    if cleanup["worker"]:
        statements.append(f"DELETE FROM agent_workers WHERE id='{cleanup['worker']}';")
    for tid in cleanup["tokens"]:
        statements.append(f"DELETE FROM api_tokens WHERE id='{tid}';")
    subprocess.run(
        ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
        input="\n".join(statements) + "\n",
        text=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


atexit.register(cleanup_fixture)

# Mint scoped read-only and read+agent:write tokens via cookie session (API tokens cannot self-escalate to agent:write).
call(
    "POST",
    "/api/v1/auth/tokens",
    operator,
    {"name": "agents-verify-escalate", "scopes": ["read", "agent:write"]},
    expected=(403,),
)
jar = cookiejar.CookieJar()
session_opener = request.build_opener(request.HTTPCookieProcessor(jar))
call(
    "POST",
    "/api/v1/auth/login",
    json_body={"email": admin_email, "password": admin_password},
    expected=(200,),
    opener=session_opener,
)
try:
    _, ro_tok_body = call(
        "POST",
        "/api/v1/auth/tokens",
        None,
        {"name": "agents-verify-ro", "scopes": ["read"]},
        expected=(201,),
        opener=session_opener,
    )
    cleanup["tokens"].append(ro_tok_body["record"]["id"])
    ro_token = ro_tok_body["token"]

    _, aw_tok_body = call(
        "POST",
        "/api/v1/auth/tokens",
        None,
        {"name": "agents-verify-aw", "scopes": ["read", "agent:write"]},
        expected=(201,),
        opener=session_opener,
    )
    cleanup["tokens"].append(aw_tok_body["record"]["id"])
    agent_write_token = aw_tok_body["token"]
finally:
    call("POST", "/api/v1/auth/logout", None, expected=(204,), opener=session_opener)

_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]
project_id = str(uuid.uuid4())
snapshot_id = str(uuid.uuid4())
file_entry_id = str(uuid.uuid4())
blob_id = str(uuid.uuid4())
cleanup["project"] = project_id
cleanup["blob"] = blob_id
slug = "agent-verify-" + uuid.uuid4().hex[:10]
commit_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
tree_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
manifest_bytes = b'{"name":"agent-verify","version":"1.0.0","dependencies":{"express":"4.18.0"}}'
git_blob_sha = hashlib.sha1(f"blob {len(manifest_bytes)}\x00".encode("utf-8") + manifest_bytes).hexdigest()
content_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{project_id}', '{org_id}', '{slug}', 'Agents verification fixture', 'github', 'hexu/{slug}', '', 'main');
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

# 1. Register isolated agent worker
_, reg = call(
    "POST",
    "/api/v1/agent-workers",
    operator,
    {"name": "verify-agent-" + uuid.uuid4().hex[:8], "capabilities": {"phases": ["propose", "apply"], "providers": ["command"]}},
    expected=(201,),
)
worker_token = reg["token"]
cleanup["worker"] = reg["worker"]["id"]
assert worker_token.startswith("hexu_agentworker_"), worker_token[:24]

init_frame = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "verify", "version": "1.0"}},
}
ready_frame = {"jsonrpc": "2.0", "method": "notifications/initialized"}

task_id = None
if MCP_BIN:
    assert os.path.isfile(MCP_BIN), f"HEXU_VERIFY_MCP not found: {MCP_BIN}"
    # 2a. Default read-only MCP lists 40 tools and rejects hexu_queue_agent_task
    ro_resps = run_mcp(
        MCP_BIN,
        ro_token,
        False,
        [
            init_frame,
            ready_frame,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "hexu_queue_agent_task", "arguments": {"project_id": project_id, "title": "Blocked", "objective": "Blocked in default read-only mode"}},
            },
        ],
    )
    assert len(ro_resps[1]["result"]["tools"]) == 44, len(ro_resps[1]["result"]["tools"])
    assert ro_resps[2].get("error", {}).get("code") == -32602, ro_resps[2]

    # 2b. Opt-in write MCP with read-only token fails 403 server-side
    denied_write = run_mcp(
        MCP_BIN,
        ro_token,
        True,
        [
            init_frame,
            ready_frame,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "hexu_queue_agent_task", "arguments": {"project_id": project_id, "title": "Need agent:write", "objective": "Server must enforce agent:write scope cleanly."}},
            },
        ],
    )
    assert len(denied_write[1]["result"]["tools"]) == 51
    assert denied_write[2]["result"]["isError"] is True and "403" in denied_write[2]["result"]["content"][0]["text"]

    # 2c. Opt-in write MCP with read+agent:write queues task, reads it, and cancels throwaway task
    ok_write = run_mcp(
        MCP_BIN,
        agent_write_token,
        True,
        [
            init_frame,
            ready_frame,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "hexu_queue_agent_task",
                    "arguments": {
                        "project_id": project_id,
                        "title": "Upgrade express via MCP",
                        "objective": "Bump express to 4.21.0 in package.json with tests.",
                        "provider": "command",
                        "target_paths": "package.json",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "hexu_queue_agent_task",
                    "arguments": {
                        "project_id": project_id,
                        "title": "Throwaway cancel task",
                        "objective": "Queue then immediately cancel via hexu_cancel_agent_task.",
                        "provider": "command",
                    },
                },
            },
        ],
    )
    task_id = ok_write[1]["result"]["structuredContent"]["agent_task"]["id"]
    throwaway_id = ok_write[2]["result"]["structuredContent"]["agent_task"]["id"]
    cancel_mcp = run_mcp(
        MCP_BIN,
        agent_write_token,
        True,
        [
            init_frame,
            ready_frame,
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "hexu_cancel_agent_task", "arguments": {"agent_task_id": throwaway_id, "reason": "mcp verify cancel"}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "hexu_get_agent_task", "arguments": {"agent_task_id": throwaway_id}}},
        ],
    )
    assert cancel_mcp[1]["result"]["structuredContent"]["agent_task"]["status"] == "cancelled"
    assert cancel_mcp[2]["result"]["structuredContent"]["agent_task"]["status"] == "cancelled"
else:
    _, created = call(
        "POST",
        f"/api/v1/projects/{project_id}/agent-tasks",
        agent_write_token,
        {"provider": "command", "title": "Upgrade express", "objective": "Bump express to 4.21.0 in package.json safely.", "target_paths": ["package.json"]},
        expected=(201,),
    )
    task_id = created["agent_task"]["id"]

# 3. Execute isolated hexu-agent-worker in propose phase and verify zero secrets + exact proposal
assert WORKER_BIN and os.path.isfile(WORKER_BIN), f"HEXU_VERIFY_AGENT_WORKER missing: {WORKER_BIN}"
manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
with tempfile.TemporaryDirectory() as tmpdir:
    work_dir = os.path.join(tmpdir, "work")
    os.makedirs(work_dir, mode=0o700)
    mock_cmd = os.path.join(tmpdir, "mock-agent.py")
    with open(mock_cmd, "w", encoding="utf-8") as fh:
        fh.write(
            "#!/usr/bin/env python3\n"
            "import hashlib, json, os\n"
            "assert not os.environ.get('HEXU_AGENT_WORKER_TOKEN'), 'worker token leaked'\n"
            "assert not os.environ.get('GITHUB_TOKEN'), 'GITHUB_TOKEN leaked into propose'\n"
            "assert os.environ.get('HEXU_AGENT_PHASE') == 'propose'\n"
            f"assert hashlib.sha256(open('package.json', 'rb').read()).hexdigest() == '{manifest_sha}'\n"
            "print(json.dumps({\n"
            "  'schema': 'hexu.agent.proposal.v1',\n"
            "  'summary': 'Upgrade express 4.18.0 -> 4.21.0',\n"
            "  'rationale': 'Remediate advisory in package.json',\n"
            "  'provider': 'command',\n"
            "  'changes': [{\n"
            "    'path': 'package.json',\n"
            "    'change_type': 'modify',\n"
            "    'summary': 'Update express dependency',\n"
            "    'diff': '--- a/package.json\\n+++ b/package.json\\n-  \"express\": \"4.18.0\"\\n+  \"express\": \"4.21.0\"\\n'\n"
            "  }],\n"
            "  'validation_commands': ['npm test']\n"
            "}))\n"
        )
    os.chmod(mock_cmd, 0o755)
    worker_env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HEXU_AGENT_WORKER_SERVER": BASE,
        "HEXU_AGENT_WORKER_TOKEN": worker_token,
        "HEXU_AGENT_PROVIDER": "command",
        "HEXU_AGENT_PROVIDER_COMMAND": mock_cmd,
        "HEXU_AGENT_WORKER_WORK_DIR": work_dir,
        "HEXU_AGENT_WORKER_ONCE": "1",
        "HEXU_AGENT_WORKER_ALLOW_APPLY": "false",
    }
    res = subprocess.run([WORKER_BIN], env=worker_env, text=True, capture_output=True, timeout=30)
    assert res.returncode == 0, f"worker propose failed: {res.stdout}\n{res.stderr}"
    assert os.listdir(work_dir) == [], f"disposable workdir not cleaned: {os.listdir(work_dir)}"

    _, detail = call("GET", f"/api/v1/agent-tasks/{task_id}", operator)
    task = detail["agent_task"]
    assert task["status"] == "proposed" and task["proposal_digest"], task
    assert len(detail["runs"]) == 1 and detail["runs"][0]["status"] == "succeeded"
    assert len(detail["credential_grants"]) == 0

    # 4. agent:write token must NOT self-approve (403); wrong digest -> 409; admin exact digest -> 200
    call("POST", f"/api/v1/agent-tasks/{task_id}/approve", agent_write_token, {"proposal_digest": task["proposal_digest"]}, expected=(403,))
    call("POST", f"/api/v1/agent-tasks/{task_id}/approve", operator, {"proposal_digest": "0" * 64}, expected=(409,))
    _, approved = call("POST", f"/api/v1/agent-tasks/{task_id}/approve", operator, {"proposal_digest": task["proposal_digest"], "note": "verified ok"})
    assert approved["agent_task"]["phase"] == "apply" and approved["agent_task"]["status"] == "approved"

    # 5. Apply fails closed cleanly when HEXU_AGENT_WORKER_ALLOW_APPLY=false
    res_apply = subprocess.run([WORKER_BIN], env=worker_env, text=True, capture_output=True, timeout=30)
    assert res_apply.returncode == 0, f"worker allow_apply=false exited non-zero: {res_apply.stderr}"
    _, after_denied = call("GET", f"/api/v1/agent-tasks/{task_id}", operator)
    assert after_denied["agent_task"]["status"] == "failed", after_denied
    assert any(r["phase"] == "apply" and "ALLOW_APPLY=false" in (r.get("result_envelope") or {}).get("error", "") for r in after_denied["runs"])

print("agents live verification ok")
