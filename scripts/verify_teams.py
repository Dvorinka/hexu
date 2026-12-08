#!/usr/bin/env python3
"""Live API verification for organization members, teams, and repository ACLs."""
import atexit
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


_, token_body = call(
    "POST",
    "/api/v1/auth/token",
    json_body={
        "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
        "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
        "name": "teams-verify",
    },
    expected=(201,),
)
operator = token_body["token"]
cleanup = {"projects": [], "teams": [], "users": [], "tokens": [token_body["record"]["id"]]}


def cleanup_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    for tid in cleanup["teams"]:
        statements.append(f"DELETE FROM teams WHERE id='{tid}';")
    for pid in cleanup["projects"]:
        statements.append(f"DELETE FROM projects WHERE id='{pid}';")
    for uid in cleanup["users"]:
        statements.append(f"DELETE FROM users WHERE id='{uid}';")
    for tok in cleanup["tokens"]:
        statements.append(f"DELETE FROM api_tokens WHERE id='{tok}';")
    if not statements:
        return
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
open_project_id = str(uuid.uuid4())
sec_project_id = str(uuid.uuid4())
cleanup["projects"].extend([open_project_id, sec_project_id])

open_slug = "acl-open-" + uuid.uuid4().hex[:8]
sec_slug = "acl-sec-" + uuid.uuid4().hex[:8]
sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES
  ('{open_project_id}', '{org_id}', '{open_slug}', 'ACL Open Fixture', 'github', 'hexu/{open_slug}', '', 'main'),
  ('{sec_project_id}', '{org_id}', '{sec_slug}', 'ACL Restricted Fixture', 'github', 'hexu/{sec_slug}', '', 'main');
"""
subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
    input=sql,
    text=True,
    check=True,
    stdout=subprocess.DEVNULL,
)

member_password = "hexu-acl-verify-pass-123"
alice_email = f"alice-{uuid.uuid4().hex[:8]}@example.invalid"
bob_email = f"bob-{uuid.uuid4().hex[:8]}@example.invalid"

_, alice_created = call(
    "POST",
    "/api/v1/org/members",
    operator,
    {"email": alice_email, "name": "Alice ACL", "password": member_password, "role": "member"},
    expected=(201,),
)
alice_id = alice_created["member"]["user_id"]
cleanup["users"].append(alice_id)

_, bob_created = call(
    "POST",
    "/api/v1/org/members",
    operator,
    {"email": bob_email, "name": "Bob ACL", "password": member_password, "role": "member"},
    expected=(201,),
)
bob_id = bob_created["member"]["user_id"]
cleanup["users"].append(bob_id)

_, alice_tok_body = call(
    "POST",
    "/api/v1/auth/token",
    json_body={"email": alice_email, "password": member_password, "name": "alice-acl"},
    expected=(201,),
)
alice_token = alice_tok_body["token"]
cleanup["tokens"].append(alice_tok_body["record"]["id"])

_, bob_tok_body = call(
    "POST",
    "/api/v1/auth/token",
    json_body={"email": bob_email, "password": member_password, "name": "bob-acl"},
    expected=(201,),
)
bob_token = bob_tok_body["token"]
cleanup["tokens"].append(bob_tok_body["record"]["id"])

# Create teams and assign Alice to read + maintain on sec_project_id.
_, team_read_body = call(
    "POST",
    "/api/v1/teams",
    operator,
    {"name": "ACL Readers " + uuid.uuid4().hex[:6], "description": "Read ACL verification"},
    expected=(201,),
)
team_read_id = team_read_body["team"]["id"]
cleanup["teams"].append(team_read_id)

_, team_maint_body = call(
    "POST",
    "/api/v1/teams",
    operator,
    {"name": "ACL Maintainers " + uuid.uuid4().hex[:6], "description": "Maintain ACL verification"},
    expected=(201,),
)
team_maint_id = team_maint_body["team"]["id"]
cleanup["teams"].append(team_maint_id)

call("PUT", f"/api/v1/teams/{team_read_id}/members/{alice_id}", operator, {"role": "member"})
call("PUT", f"/api/v1/teams/{team_read_id}/projects/{sec_project_id}", operator, {"permission": "read"})

# Bob sees open_project_id only and gets 403 project_access_denied on sec_project_id.
_, bob_projects = call("GET", "/api/v1/projects", bob_token)
bob_project_ids = {p["id"] for p in bob_projects["projects"]}
assert open_project_id in bob_project_ids, f"bob missing open project: {bob_project_ids}"
assert sec_project_id not in bob_project_ids, f"bob unexpectedly saw restricted project: {bob_project_ids}"

_, denied_inv = call("GET", f"/api/v1/projects/{sec_project_id}/inventory", bob_token, expected=(403,))
assert denied_inv["error"]["code"] == "project_access_denied", denied_inv
_, denied_find = call("GET", f"/api/v1/projects/{sec_project_id}/findings", bob_token, expected=(403,))
assert denied_find["error"]["code"] == "project_access_denied", denied_find

# Alice sees both projects and reads sec_project_id, but cannot maintain (start scan -> 403).
_, alice_projects = call("GET", "/api/v1/projects", alice_token)
alice_project_ids = {p["id"] for p in alice_projects["projects"]}
assert {open_project_id, sec_project_id}.issubset(alice_project_ids), alice_project_ids
call("GET", f"/api/v1/projects/{sec_project_id}/findings", alice_token, expected=(200,))
call("POST", f"/api/v1/projects/{sec_project_id}/scans", alice_token, expected=(403,))

# Add Alice to maintainer team with maintain on sec_project_id: passes ACL (409 no_snapshot), org admin stays 403.
call("PUT", f"/api/v1/teams/{team_maint_id}/members/{alice_id}", operator, {"role": "maintainer"})
call("PUT", f"/api/v1/teams/{team_maint_id}/projects/{sec_project_id}", operator, {"permission": "maintain"})
_, scan_acl_pass = call("POST", f"/api/v1/projects/{sec_project_id}/scans", alice_token, expected=(409,))
assert scan_acl_pass["error"]["code"] == "no_snapshot", scan_acl_pass
call("POST", "/api/v1/teams", alice_token, {"name": "Blocked Team"}, expected=(403,))

# Promote Bob to admin -> sees restricted project; demote back to member -> restricted again.
call("PATCH", f"/api/v1/org/members/{bob_id}", operator, {"role": "admin"})
_, bob_admin_projects = call("GET", "/api/v1/projects", bob_token)
assert sec_project_id in {p["id"] for p in bob_admin_projects["projects"]}, bob_admin_projects
call("PATCH", f"/api/v1/org/members/{bob_id}", operator, {"role": "member"})
_, bob_member_projects = call("GET", "/api/v1/projects", bob_token)
assert sec_project_id not in {p["id"] for p in bob_member_projects["projects"]}, bob_member_projects

# Clean teardown via API.
call("DELETE", f"/api/v1/teams/{team_maint_id}/projects/{sec_project_id}", operator)
call("DELETE", f"/api/v1/teams/{team_read_id}/members/{alice_id}", operator)
call("DELETE", f"/api/v1/teams/{team_maint_id}", operator)
call("DELETE", f"/api/v1/teams/{team_read_id}", operator)
cleanup["teams"].clear()

print("team and repository ACL verification passed")
