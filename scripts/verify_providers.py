#!/usr/bin/env python3
"""Focused live API verification for GitLab, Gitea, and Forgejo adapters."""

import atexit
import base64
import hashlib
import hmac
import json
import os
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import error, parse, request

BASE = os.environ.get("HEXU_VERIFY_API_URL", "").rstrip("/")
# The database the API under test uses (HEXU_DATABASE_URL); direct SQL must hit the same one.
PSQL_DB = parse.urlparse(os.environ.get("HEXU_DATABASE_URL", "")).path.lstrip("/") or "hexu"
if not BASE:
    raise SystemExit("HEXU_VERIFY_API_URL is required")


def git_blob_sha(content: bytes) -> str:
    h = hashlib.sha1()
    h.update(f"blob {len(content)}\x00".encode())
    h.update(content)
    return h.hexdigest()


suffix = uuid.uuid4().hex[:8]
COMMIT_GL_1 = ("11" * 20)
COMMIT_GL_2 = ("22" * 20)
COMMIT_FJ_1 = ("33" * 20)
TREE_FJ_1 = ("44" * 20)

GO_MOD = b"module example.com/verify\n\ngo 1.24.0\n\nrequire github.com/google/uuid v1.6.0\n"
GO_MOD_SHA = git_blob_sha(GO_MOD)
PKG_JSON = b'{"name":"forgejo-demo","version":"1.0.0","dependencies":{"lodash":"^4.17.21"}}\n'
PKG_JSON_SHA = git_blob_sha(PKG_JSON)

state_lock = threading.Lock()
gl_state = {"head": COMMIT_GL_1}


class GitLabMock(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Authorization") != f"Bearer gl-pat-secret-{suffix}":
            self.send_response(401)
            self.end_headers()
            return
        path = self.path.split("?")[0]
        if path == "/api/v4/user":
            payload = {"username": f"gl-verify-{suffix}"}
        elif path in ("/api/v4/groups/acme%2Fsub/projects", "/api/v4/projects"):
            payload = [{
                "id": 901,
                "path": "svc",
                "path_with_namespace": f"acme/sub/svc-{suffix}",
                "web_url": f"https://gitlab.example.invalid/acme/sub/svc-{suffix}",
                "default_branch": "main",
                "visibility": "private",
                "archived": False,
            }]
        elif path == f"/api/v4/projects/acme%2Fsub%2Fsvc-{suffix}":
            payload = {
                "id": 901,
                "path": "svc",
                "path_with_namespace": f"acme/sub/svc-{suffix}",
                "web_url": f"https://gitlab.example.invalid/acme/sub/svc-{suffix}",
                "default_branch": "main",
                "visibility": "private",
                "archived": False,
            }
        elif path == f"/api/v4/projects/acme%2Fsub%2Fsvc-{suffix}/repository/branches/main":
            with state_lock:
                head = gl_state["head"]
            payload = {"name": "main", "commit": {"id": head}}
        elif path == f"/api/v4/projects/acme%2Fsub%2Fsvc-{suffix}/repository/commits/{COMMIT_GL_2}":
            payload = {"id": COMMIT_GL_2}
        elif path == f"/api/v4/projects/acme%2Fsub%2Fsvc-{suffix}/repository/commits/{COMMIT_GL_1}":
            payload = {"id": COMMIT_GL_1}
        elif path == f"/api/v4/projects/acme%2Fsub%2Fsvc-{suffix}/repository/tree":
            payload = [{"id": GO_MOD_SHA, "name": "go.mod", "type": "blob", "path": "go.mod", "mode": "100644"}]
        elif path == f"/api/v4/projects/acme%2Fsub%2Fsvc-{suffix}/repository/blobs/{GO_MOD_SHA}":
            payload = {
                "sha": GO_MOD_SHA,
                "size": len(GO_MOD),
                "encoding": "base64",
                "content": base64.b64encode(GO_MOD).decode(),
            }
        else:
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class ForgejoMock(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Authorization") != f"token fj-pat-secret-{suffix}":
            self.send_response(401)
            self.end_headers()
            return
        path = self.path.split("?")[0]
        if path == "/api/v1/user":
            payload = {"login": f"fj-verify-{suffix}"}
        elif path == "/api/v1/user/repos":
            payload = [{
                "id": 902,
                "name": f"web-{suffix}",
                "full_name": f"fj-verify-{suffix}/web-{suffix}",
                "html_url": f"https://codeberg.example.invalid/fj-verify-{suffix}/web-{suffix}",
                "default_branch": "main",
                "private": False,
                "archived": False,
            }]
        elif path == f"/api/v1/repos/fj-verify-{suffix}/web-{suffix}":
            payload = {
                "id": 902,
                "name": f"web-{suffix}",
                "full_name": f"fj-verify-{suffix}/web-{suffix}",
                "html_url": f"https://codeberg.example.invalid/fj-verify-{suffix}/web-{suffix}",
                "default_branch": "main",
                "private": False,
                "archived": False,
            }
        elif path == f"/api/v1/repos/fj-verify-{suffix}/web-{suffix}/branches/main":
            payload = {"name": "main", "commit": {"id": COMMIT_FJ_1}}
        elif path in (
            f"/api/v1/repos/fj-verify-{suffix}/web-{suffix}/git/trees/{COMMIT_FJ_1}",
            f"/api/v1/repos/fj-verify-{suffix}/web-{suffix}/git/trees/{TREE_FJ_1}",
        ):
            payload = {
                "sha": TREE_FJ_1,
                "truncated": False,
                "total_count": 1,
                "tree": [{"path": "package.json", "mode": "100644", "type": "blob", "sha": PKG_JSON_SHA, "size": len(PKG_JSON)}],
            }
        elif path == f"/api/v1/repos/fj-verify-{suffix}/web-{suffix}/git/blobs/{PKG_JSON_SHA}":
            payload = {
                "sha": PKG_JSON_SHA,
                "size": len(PKG_JSON),
                "encoding": "base64",
                "content": base64.b64encode(PKG_JSON).decode(),
            }
        else:
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


gl_srv = ThreadingHTTPServer(("127.0.0.1", 0), GitLabMock)
fj_srv = ThreadingHTTPServer(("127.0.0.1", 0), ForgejoMock)
threading.Thread(target=gl_srv.serve_forever, daemon=True).start()
threading.Thread(target=fj_srv.serve_forever, daemon=True).start()
GL_URL = f"http://127.0.0.1:{gl_srv.server_address[1]}"
FJ_URL = f"http://127.0.0.1:{fj_srv.server_address[1]}"


def call(method, path, token=None, json_body=None, headers=None, expected=(200,)):
    hdrs = dict(headers or {})
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    if token:
        hdrs["Authorization"] = "Bearer " + token
    req = request.Request(BASE + path, data=data, headers=hdrs, method=method)
    try:
        with request.urlopen(req, timeout=10) as resp:
            status, payload = resp.status, resp.read()
    except error.HTTPError as exc:
        status, payload = exc.code, exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:500]!r}")
    return status, json.loads(payload) if payload else {}


def wait_for(description, predicate, timeout=45):
    deadline = time.time() + timeout
    while time.time() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(0.5)
    raise AssertionError("timed out waiting for " + description)


_, tok_resp = call("POST", "/api/v1/auth/token", json_body={
    "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
    "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
    "name": f"provider-verify-{suffix}",
}, expected=(201,))
operator = tok_resp["token"]
_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]

created_conn_ids = []


def cleanup():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    sql = [
        f"DELETE FROM api_tokens WHERE id='{tok_resp['record']['id']}';",
        f"DELETE FROM projects WHERE org_id='{org_id}' AND repo_full_name IN ('acme/sub/svc-{suffix}','fj-verify-{suffix}/web-{suffix}');",
        f"DELETE FROM webhook_deliveries WHERE org_id='{org_id}' AND delivery_id LIKE 'verify-%-{suffix}';",
    ]
    for cid in created_conn_ids:
        sql.append(f"DELETE FROM jobs WHERE org_id='{org_id}' AND type='connection.sync' AND payload->>'connection_id'='{cid}';")
        sql.append(f"DELETE FROM connections WHERE id='{cid}';")
    subprocess.run(
        ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
        input="\n".join(sql) + "\n",
        text=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


atexit.register(cleanup)

_, oauth_body = call("GET", "/api/v1/oauth/providers", operator)
assert len(oauth_body.get("providers", [])) == 3, oauth_body

# SSRF rejection check.
call("POST", "/api/v1/connections/provider", operator, json_body={
    "provider": "gitea",
    "base_url": "http://169.254.169.254",
    "token": "bad",
}, expected=(400,))

# Connect GitLab subgroup & Forgejo.
_, gl_conn = call("POST", "/api/v1/connections/provider", operator, json_body={
    "provider": "gitlab",
    "base_url": GL_URL,
    "token": f"gl-pat-secret-{suffix}",
    "external_namespace": "acme/sub",
}, expected=(201,))
created_conn_ids.append(gl_conn["connection"]["id"])
gl_hook_secret = gl_conn["webhook_secret"]
assert gl_hook_secret and gl_conn["connection"]["has_webhook_secret"]

_, fj_conn = call("POST", "/api/v1/connections/provider", operator, json_body={
    "provider": "forgejo",
    "base_url": FJ_URL,
    "token": f"fj-pat-secret-{suffix}",
}, expected=(201,))
created_conn_ids.append(fj_conn["connection"]["id"])
fj_hook_secret = fj_conn["webhook_secret"]

# Confirm GET /connections never exposes secrets or tokens.
_, conns = call("GET", "/api/v1/connections", operator)
conns_dump = json.dumps(conns)
assert gl_hook_secret not in conns_dump and fj_hook_secret not in conns_dump
assert f"gl-pat-secret-{suffix}" not in conns_dump and f"fj-pat-secret-{suffix}" not in conns_dump


def both_projects_ready():
    _, plist = call("GET", "/api/v1/projects", operator)
    by_repo = {p["repo_full_name"]: p for p in plist.get("projects", [])}
    gl_p = by_repo.get(f"acme/sub/svc-{suffix}")
    fj_p = by_repo.get(f"fj-verify-{suffix}/web-{suffix}")
    if not gl_p or not fj_p:
        return None
    _, gl_inv = call("GET", f"/api/v1/projects/{gl_p['id']}/inventory", operator)
    _, fj_inv = call("GET", f"/api/v1/projects/{fj_p['id']}/inventory", operator)
    gl_occs = gl_inv.get("dependency_counts", {}).get("total", 0)
    fj_occs = fj_inv.get("dependency_counts", {}).get("total", 0)
    if gl_occs > 0 and fj_occs > 0:
        return gl_p, fj_p
    return None


gl_proj, fj_proj = wait_for("gitlab and forgejo inventory + dependency parse", both_projects_ready)

# Forged GitLab webhook rejected before DB storage.
gl_push_payload = {
    "object_kind": "push",
    "ref": "refs/heads/main",
    "after": COMMIT_GL_2,
    "project": {"path_with_namespace": f"acme/sub/svc-{suffix}", "default_branch": "main"},
}
gl_push_body = json.dumps(gl_push_payload)
gl_evt_id = f"verify-gl-{suffix}"
call("POST", "/api/v1/webhooks/gitlab", json_body=gl_push_payload, headers={
    "X-Gitlab-Event": "Push Hook",
    "X-Gitlab-Event-UUID": gl_evt_id,
    "X-Gitlab-Token": "wrong-token",
}, expected=(401,))

# Signed GitLab push -> processed & triggers commitGL2 inventory.
with state_lock:
    gl_state["head"] = COMMIT_GL_2
req_forged = request.Request(
    BASE + "/api/v1/webhooks/gitlab",
    data=gl_push_body.encode(),
    headers={
        "Content-Type": "application/json",
        "X-Gitlab-Event": "Push Hook",
        "X-Gitlab-Event-UUID": gl_evt_id,
        "X-Gitlab-Token": gl_hook_secret,
    },
    method="POST",
)
with request.urlopen(req_forged, timeout=10) as resp:
    assert resp.status == 202

# Duplicate GitLab delivery -> duplicate: true
with request.urlopen(req_forged, timeout=10) as resp:
    assert json.loads(resp.read()).get("duplicate") is True

# Valid Forgejo HMAC push delivery.
fj_push_bytes = json.dumps({
    "ref": "refs/heads/main",
    "after": COMMIT_FJ_1,
    "repository": {"full_name": f"fj-verify-{suffix}/web-{suffix}", "default_branch": "main"},
}).encode()
fj_sig = hmac.new(fj_hook_secret.encode(), fj_push_bytes, hashlib.sha256).hexdigest()
fj_req = request.Request(
    BASE + "/api/v1/webhooks/forgejo",
    data=fj_push_bytes,
    headers={
        "Content-Type": "application/json",
        "X-Forgejo-Event": "push",
        "X-Forgejo-Delivery": f"verify-fj-{suffix}",
        "X-Forgejo-Signature": fj_sig,
    },
    method="POST",
)
with request.urlopen(fj_req, timeout=10) as resp:
    assert resp.status == 202


def webhooks_and_commit_processed():
    _, deliv = call("GET", "/api/v1/webhook-deliveries?limit=20", operator)
    by_id = {d["delivery_id"]: d for d in deliv.get("deliveries", [])}
    d1 = by_id.get(gl_evt_id)
    d2 = by_id.get(f"verify-fj-{suffix}")
    if not d1 or not d2 or d1["status"] != "processed" or d2["status"] != "processed":
        return None
    _, inv = call("GET", f"/api/v1/projects/{gl_proj['id']}/inventory", operator)
    if (inv.get("snapshot") or {}).get("commit_sha") == COMMIT_GL_2:
        return True
    return None


wait_for("provider webhooks processed and commit inventory updated", webhooks_and_commit_processed)

# Disconnect wipes secrets and subsequent webhook fails 401.
for cid in created_conn_ids:
    call("DELETE", f"/api/v1/connections/{cid}", operator, expected=(204,))

wiped = subprocess.run(
    [
        "docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-Atc",
        f"SELECT count(*) FROM connections WHERE id IN ('{created_conn_ids[0]}','{created_conn_ids[1]}') "
        "AND octet_length(token_ciphertext)=0 AND octet_length(webhook_secret_ciphertext)=0;",
    ],
    check=True,
    capture_output=True,
    text=True,
).stdout.strip()
assert wiped == "2", f"expected 2 wiped connections, got {wiped!r}"

after_req = request.Request(
    BASE + "/api/v1/webhooks/gitlab",
    data=gl_push_body.encode(),
    headers={
        "Content-Type": "application/json",
        "X-Gitlab-Event": "Push Hook",
        "X-Gitlab-Event-UUID": f"verify-gl-after-{suffix}",
        "X-Gitlab-Token": gl_hook_secret,
    },
    method="POST",
)
try:
    request.urlopen(after_req, timeout=10)
    raise AssertionError("expected 401 after disconnect")
except error.HTTPError as exc:
    assert exc.code == 401

print("provider integration verification passed")
