#!/usr/bin/env python3
"""End-to-end verification for HEXU's dual-mode CI/CD CLI, standalone OSV/secrets/
misconfig/SARIF/SBOM/VEX/baseline execution, browser device auth, and /api/v1/ci/ingest."""

import atexit
import json
import os
import shutil
import subprocess
import tempfile
import threading
import uuid
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import error, parse, request

BASE = os.environ.get("HEXU_VERIFY_API_URL", "").rstrip("/")
# The database the API under test uses (HEXU_DATABASE_URL); direct SQL must hit the same one.
PSQL_DB = parse.urlparse(os.environ.get("HEXU_DATABASE_URL", "")).path.lstrip("/") or "hexu"
CLI_BIN = os.environ.get("HEXU_VERIFY_CLI", "").strip()
if not BASE or not CLI_BIN:
    raise SystemExit("HEXU_VERIFY_API_URL and HEXU_VERIFY_CLI are required")

WORK_ROOT = tempfile.mkdtemp(prefix="hexu-ci-verify.")
CLEANUP = {"projects": [], "tokens": []}


def cleanup_all():
    shutil.rmtree(WORK_ROOT, ignore_errors=True)
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    for pid in CLEANUP["projects"]:
        statements.append(f"DELETE FROM scan_runs WHERE project_id='{pid}';")
        statements.append(f"DELETE FROM scan_requests WHERE project_id='{pid}';")
        statements.append(f"DELETE FROM finding_assessments WHERE project_id='{pid}';")
        statements.append(f"DELETE FROM projects WHERE id='{pid}';")
    if CLEANUP["tokens"]:
        toks = ",".join(f"'{t}'" for t in CLEANUP["tokens"])
        statements.append(f"DELETE FROM api_tokens WHERE id IN ({toks});")
    if statements:
        subprocess.run(
            ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
            input="\n".join(statements) + "\n",
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


atexit.register(cleanup_all)


def call(method, path, token=None, opener=None, json_body=None, expected=(200,)):
    data = None
    headers = {}
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = request.Request(BASE + path, data=data, headers=headers, method=method)
    do_open = opener.open if opener is not None else request.urlopen
    try:
        with do_open(req, timeout=15) as resp:
            status, payload = resp.status, resp.read()
    except error.HTTPError as exc:
        status, payload = exc.code, exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:600]!r}")
    return status, json.loads(payload) if payload else {}


def run_cli(args, env=None, expected=(0,)):
    merged_env = dict(os.environ)
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        [CLI_BIN, *args],
        text=True,
        capture_output=True,
        env=merged_env,
        timeout=30,
    )
    if proc.returncode not in expected:
        raise AssertionError(
            f"CLI {' '.join(args)} exited {proc.returncode}, want {expected}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


# 1. Seed fixture repository with pnpm v9 lockfile, Dockerfile, GHA workflow, K8s manifest, synthetic secret, and VEX.
repo_dir = os.path.join(WORK_ROOT, "repo")
os.makedirs(os.path.join(repo_dir, ".github", "workflows"), exist_ok=True)
RAW_SECRET = "ghp_" + ("AbC912XyZ345" * 3)

with open(os.path.join(repo_dir, "pnpm-lock.yaml"), "w", encoding="utf-8") as fh:
    fh.write(
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      lodash:\n"
        "        specifier: 4.17.20\n"
        "        version: 4.17.20\n"
        "packages:\n"
        "  lodash@4.17.20:\n"
        "    resolution: {integrity: sha512-verify}\n"
        "  minimist@1.2.5:\n"
        "    resolution: {integrity: sha512-verify2}\n"
    )
with open(os.path.join(repo_dir, "Dockerfile"), "w", encoding="utf-8") as fh:
    fh.write("FROM alpine:latest\nRUN curl -fsSL https://example.invalid/x.sh | sh\n")
with open(os.path.join(repo_dir, ".github", "workflows", "ci.yml"), "w", encoding="utf-8") as fh:
    fh.write("on: push\npermissions: write-all\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n")
with open(os.path.join(repo_dir, "deploy.yaml"), "w", encoding="utf-8") as fh:
    fh.write(
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n"
        "        - name: app\n          securityContext:\n            privileged: true\n"
    )
with open(os.path.join(repo_dir, ".env"), "w", encoding="utf-8") as fh:
    fh.write(f"GITHUB_TOKEN={RAW_SECRET}\n")
with open(os.path.join(repo_dir, "hexu.vex.json"), "w", encoding="utf-8") as fh:
    json.dump(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_in_execute_path",
                    "vulnerability": {"name": "GHSA-xvch-5gv4-984h"},
                    "products": [{"identifiers": {"purl": "pkg:npm/minimist@1.2.5"}}],
                }
            ],
        },
        fh,
    )


# 2. Local deterministic OSV API mock server.
class MockOSVHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/v1/querybatch":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length))
        results = []
        for q in body.get("queries", []):
            purl = q.get("package", {}).get("purl", "")
            vulns = []
            if "lodash@4.17.20" in purl:
                vulns.append({"id": "GHSA-35jh-r3h4-6jhm"})
            if "minimist@1.2.5" in purl:
                vulns.append({"id": "GHSA-xvch-5gv4-984h"})
            results.append({"vulns": vulns})
        payload = json.dumps({"results": results}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        vulns = {
            "/v1/vulns/GHSA-35jh-r3h4-6jhm": {
                "id": "GHSA-35jh-r3h4-6jhm",
                "summary": "Command Injection in lodash",
                "aliases": ["CVE-2021-23337"],
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"name": "lodash", "ecosystem": "npm"},
                        "ranges": [{"type": "SEMVER", "events": [{"fixed": "4.17.21"}]}],
                    }
                ],
            },
            "/v1/vulns/GHSA-xvch-5gv4-984h": {
                "id": "GHSA-xvch-5gv4-984h",
                "summary": "Prototype Pollution in minimist",
                "database_specific": {"severity": "CRITICAL"},
                "affected": [
                    {
                        "package": {"name": "minimist", "ecosystem": "npm"},
                        "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.2.6"}]}],
                    }
                ],
            },
        }
        data = vulns.get(self.path)
        if not data:
            self.send_response(404)
            self.end_headers()
            return
        payload = json.dumps(data).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return


osv_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockOSVHandler)
osv_port = osv_srv.server_address[1]
threading.Thread(target=osv_srv.serve_forever, daemon=True).start()
osv_url = f"http://127.0.0.1:{osv_port}"

# 3. Standalone offline scan -> exit code 2 on fail-on=high + strict secret redaction.
off_json = os.path.join(WORK_ROOT, "offline.json")
off_sarif = os.path.join(WORK_ROOT, "offline.sarif")
run_cli(
    ["ci", "scan", repo_dir, "--offline", "--fail-on", "high", "--json", off_json, "--sarif", off_sarif],
    expected=(2,),
)
with open(off_json, "r", encoding="utf-8") as fh:
    off_text = fh.read()
with open(off_sarif, "r", encoding="utf-8") as fh:
    sarif_text = fh.read()
assert RAW_SECRET not in off_text and RAW_SECRET not in sarif_text, "standalone output leaked raw secret!"
off_doc = json.loads(off_text)
assert off_doc["summary"]["packages_count"] == 4  # lodash, minimist, alpine (Dockerfile), actions/checkout (GHA)
assert off_doc["summary"]["secrets_count"] == 1
assert off_doc["secrets"][0]["redacted_match"] == "[redacted]"
assert off_doc["summary"]["misconfigs_count"] >= 4

# 4. Standalone mock-OSV scan -> SARIF 2.1.0 + CycloneDX SBOM + $GITHUB_STEP_SUMMARY + OpenVEX + baseline gate.
live_json = os.path.join(WORK_ROOT, "live.json")
live_sarif = os.path.join(WORK_ROOT, "live.sarif")
live_sbom = os.path.join(WORK_ROOT, "live.cdx.json")
step_summary = os.path.join(WORK_ROOT, "summary.md")
run_cli(
    [
        "ci",
        "scan",
        repo_dir,
        "--osv-url",
        osv_url,
        "--fail-on",
        "critical",
        "--json",
        live_json,
        "--sarif",
        live_sarif,
        "--sbom",
        live_sbom,
    ],
    env={"GITHUB_STEP_SUMMARY": step_summary},
    expected=(2,),
)
with open(live_sbom, "r", encoding="utf-8") as fh:
    cdx = json.load(fh)
assert cdx["bomFormat"] == "CycloneDX"
assert any(c.get("purl") == "pkg:npm/lodash@4.17.20" for c in cdx["components"])
with open(step_summary, "r", encoding="utf-8") as fh:
    md_text = fh.read()
assert "HEXU Security Scan" in md_text and RAW_SECRET not in md_text

# VEX + baseline diff passes cleanly with exit code 0!
run_cli(
    [
        "ci",
        "scan",
        repo_dir,
        "--osv-url",
        osv_url,
        "--vex",
        os.path.join(repo_dir, "hexu.vex.json"),
        "--baseline",
        live_json,
        "--only-new",
        "--fail-on",
        "low",
    ],
    expected=(0,),
)

# 5. Browser session + device authorization lifecycle (RFC 8628 style).
jar = CookieJar()
browser = request.build_opener(request.HTTPCookieProcessor(jar))
call(
    "POST",
    "/api/v1/auth/login",
    opener=browser,
    json_body={
        "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
        "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
    },
    expected=(200,),
)
_, pat_resp = call(
    "POST",
    "/api/v1/auth/token",
    json_body={
        "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
        "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
        "name": "verify-ci-direct",
    },
    expected=(201,),
)
admin_token = pat_resp["token"]
CLEANUP["tokens"].append(pat_resp["record"]["id"])

_, dev_start = call(
    "POST",
    "/api/v1/auth/device",
    json_body={"client_name": "verify-ci-cli", "scopes": ["read", "write"]},
    expected=(201,),
)
_, poll_pend = call("POST", "/api/v1/auth/device/poll", json_body={"device_code": dev_start["device_code"]}, expected=(202,))
assert poll_pend["status"] == "pending"

# Approve must fail for API token (session required).
call(
    "POST",
    "/api/v1/auth/device/approve",
    token=admin_token,
    json_body={"user_code": dev_start["user_code"], "approve": True},
    expected=(403,),
)

# Browser info + approve -> single-use poll + replay 410.
_, info = call("GET", f"/api/v1/auth/device/info?code={dev_start['user_code']}", opener=browser, expected=(200,))
assert info["device_code"]["status"] == "pending"
_, approved = call(
    "POST",
    "/api/v1/auth/device/approve",
    opener=browser,
    json_body={"user_code": dev_start["user_code"], "approve": True, "token_name": "device-verify", "days": 30},
    expected=(200,),
)
_, polled = call("POST", "/api/v1/auth/device/poll", json_body={"device_code": dev_start["device_code"]}, expected=(200,))
device_token = polled["token"]
assert device_token.startswith("hexu_")
CLEANUP["tokens"].append(polled["token_id"])
call("POST", "/api/v1/auth/device/poll", json_body={"device_code": dev_start["device_code"]}, expected=(410,))

# Unredacted CI ingest MUST fail closed with 400.
call(
    "POST",
    "/api/v1/ci/ingest",
    token=device_token,
    json_body={
        "provider": "github",
        "repo_full_name": f"dvorinka/unredacted-{uuid.uuid4().hex[:6]}",
        "secrets": [
            {
                "observation_id": "secret-github-pat",
                "kind": "secret",
                "title": "PAT",
                "severity": "CRITICAL",
                "source_path": ".env",
                "start_line": 1,
                "end_line": 1,
                "redacted_match": RAW_SECRET,
            }
        ],
    },
    expected=(400,),
)

# 6. Connected CLI `hexu connect --token` + `whoami` + `projects` + `hexu ci scan --upload`.
xdg_cfg = os.path.join(WORK_ROOT, "xdg")
cli_env = {"XDG_CONFIG_HOME": xdg_cfg, "HEXU_PROFILE": "verify-ci"}
run_cli(["connect", "--url", BASE, "--token", device_token, "--profile", "verify-ci"], env=cli_env, expected=(0,))
whoami_out = run_cli(["whoami"], env=cli_env, expected=(0,))
assert "admin@hexu.local" in whoami_out.stdout
run_cli(["projects"], env=cli_env, expected=(0,))

slug = f"dvorinka/ci-verify-{uuid.uuid4().hex[:6]}"
sha40 = "a" * 40
upload_proc = run_cli(
    [
        "ci",
        "scan",
        repo_dir,
        "--upload",
        "--osv-url",
        osv_url,
        "--fail-on",
        "high",
        "--repo",
        slug,
        "--commit",
        sha40,
        "--branch",
        "main",
    ],
    env=cli_env,
    expected=(2,),
)
assert "HEXU dashboard:" in upload_proc.stderr and RAW_SECRET not in upload_proc.stdout and RAW_SECRET not in upload_proc.stderr

# Verify persisted project, findings, and redacted secret observations via control-plane API.
_, projs = call("GET", "/api/v1/projects", admin_token, expected=(200,))
matched = [p for p in projs.get("projects", []) if p.get("repo_full_name") == slug]
assert len(matched) == 1, f"uploaded CI project missing: {slug}"
proj_id = matched[0]["id"]
CLEANUP["projects"].append(proj_id)

_, pf = call("GET", f"/api/v1/projects/{proj_id}/findings", admin_token, expected=(200,))
vuln_ids = {f["vulnerability_id"] for f in pf.get("findings", [])}
assert "GHSA-35jh-r3h4-6jhm" in vuln_ids and "GHSA-xvch-5gv4-984h" in vuln_ids, vuln_ids

_, scan_list = call("GET", f"/api/v1/scan-requests?project_id={proj_id}&limit=10", admin_token, expected=(200,))
by_type = {s["scan_type"]: s for s in scan_list.get("scan_requests", [])}
assert {"dependency-vulnerabilities", "secret-detection", "misconfiguration-detection"}.issubset(by_type.keys()), by_type.keys()

sec_req_id = by_type["secret-detection"]["id"]
_, obs_resp = call("GET", f"/api/v1/scan-requests/{sec_req_id}/observations", admin_token, expected=(200,))
obs_rows = obs_resp.get("observations", [])
assert len(obs_rows) == 1 and obs_rows[0]["redacted_match"] == "[redacted]", obs_rows
assert RAW_SECRET not in json.dumps(obs_resp), "persisted API observations leaked raw secret!"

osv_srv.shutdown()
print("ci/cd dual-mode cli verification passed")
