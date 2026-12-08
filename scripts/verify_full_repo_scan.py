#!/usr/bin/env python3
"""Live end-to-end verification for HEXU's sanitized full-repository archive
scanning (Trivy secret detection and arbitrary-path IaC misconfiguration detection
inside bubblewrap isolation)."""

import atexit
import gzip
import io
import json
import os
import subprocess
import tarfile
import tempfile
import time
import uuid
from pathlib import Path
from urllib import error, parse, request

BASE = os.environ.get("HEXU_VERIFY_API_URL", "").rstrip("/")
# The database the API under test uses (HEXU_DATABASE_URL); direct SQL must hit the same one.
PSQL_DB = parse.urlparse(os.environ.get("HEXU_DATABASE_URL", "")).path.lstrip("/") or "hexu"
if not BASE:
    raise SystemExit("HEXU_VERIFY_API_URL is required")


def call(method, path, token=None, json_body=None, raw_body=None, headers=None, expected=(200,), raw_response=False):
    hdrs = dict(headers or {})
    data = raw_body
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if token:
        hdrs["Authorization"] = "Bearer " + token
    req = request.Request(BASE + path, data=data, headers=hdrs, method=method)
    try:
        with request.urlopen(req, timeout=30) as resp:
            status, payload = resp.status, resp.read()
    except error.HTTPError as exc:
        status, payload = exc.code, exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:800]!r}")
    if raw_response:
        return status, payload
    return status, json.loads(payload) if payload else {}


_, token_body = call(
    "POST",
    "/api/v1/auth/token",
    json_body={
        "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
        "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
        "name": "full-repo-verify",
    },
    expected=(201,),
)
operator = token_body["token"]
cleanup = {"project": None, "workers": [], "tokens": [token_body["record"]["id"]]}


def cleanup_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    if cleanup["project"]:
        statements.append(f"DELETE FROM projects WHERE id='{cleanup['project']}';")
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

_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]
project_id = str(uuid.uuid4())
cleanup["project"] = project_id
slug = "full-repo-verify-" + uuid.uuid4().hex[:10]
sql = (
    f"INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch) "
    f"VALUES ('{project_id}', '{org_id}', '{slug}', 'Full-repo verify fixture', 'github', 'hexu/{slug}', '', 'main');\n"
)
subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
    input=sql,
    text=True,
    check=True,
    stdout=subprocess.DEVNULL,
)

_, worker_reg = call(
    "POST",
    "/api/v1/scan-workers",
    operator,
    json_body={
        "name": "full-repo-worker-" + uuid.uuid4().hex[:8],
        "capabilities": {"scan_types": ["secret-detection", "misconfiguration-detection"]},
    },
    expected=(201,),
)
worker_token = worker_reg["token"]
cleanup["workers"].append(worker_reg["worker"]["id"])


def make_tar(entries, gzipped=False):
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, content, typeflag, linkname in entries:
            info = tarfile.TarInfo(name)
            info.type = typeflag
            info.mode = 0o777 if typeflag == tarfile.SYMTYPE else 0o644
            if linkname is not None:
                info.linkname = linkname
            if content is not None:
                info.size = len(content)
                tf.addfile(info, io.BytesIO(content))
            else:
                info.size = 0
                tf.addfile(info)
    raw_tar = tar_buf.getvalue()
    if not gzipped:
        return raw_tar
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
        gz.write(raw_tar)
    return gz_buf.getvalue()


def run_worker_once(worker_home, backend="bubblewrap"):
    env = dict(os.environ)
    env.update({
        "HEXU_SCAN_WORKER_SERVER": BASE,
        "HEXU_SCAN_WORKER_TOKEN": worker_token,
        "HEXU_SCAN_WORKER_OSV_SCANNER": os.environ.get("HEXU_VERIFY_OSV_SCANNER", str(Path.cwd() / ".cache" / "tools" / "osv-scanner")),
        "HEXU_SCAN_WORKER_SYFT": os.environ.get("HEXU_VERIFY_SYFT", str(Path.cwd() / ".cache" / "tools" / "syft")),
        "HEXU_SCAN_WORKER_GRYPE": os.environ.get("HEXU_VERIFY_GRYPE", str(Path.cwd() / ".cache" / "tools" / "grype")),
        "HEXU_SCAN_WORKER_GRYPE_DB_DIR": os.environ.get("HEXU_VERIFY_GRYPE_DB_DIR", str(Path.cwd() / ".cache" / "tools" / "grype-db")),
        "HEXU_SCAN_WORKER_TRIVY": os.environ.get("HEXU_VERIFY_TRIVY", str(Path.cwd() / ".cache" / "tools" / "trivy")),
        "HEXU_SCAN_WORKER_TRIVY_DB_DIR": os.environ.get("HEXU_VERIFY_TRIVY_DB_DIR", str(Path.cwd() / ".cache" / "tools" / "trivy-db")),
        "HEXU_SCAN_WORKER_ONCE": "1",
        "HEXU_SCAN_WORKER_WORK_DIR": worker_home,
        "HEXU_SCAN_WORKER_ISOLATION_BACKEND": backend,
    })
    if backend == "bubblewrap":
        env["HEXU_SCAN_WORKER_SANDBOX"] = str(Path.cwd() / "bin" / "hexu-sandbox")
    return subprocess.run(
        [str(Path.cwd() / "bin" / "hexu-scan-worker")],
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=240,
    )


def run_worker_for_scan(scan_request_id, worker_home, backend="bubblewrap"):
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


def fetch_artifacts(scan_request_id, detail):
    out = {}
    for art in detail.get("artifacts", []):
        kind = art["kind"]
        if kind in ("raw-output", "normalized-output", "execution-log"):
            _, raw_bytes = call(
                "GET",
                f"/api/v1/scan-requests/{scan_request_id}/artifacts/{art['id']}/content",
                operator,
                raw_response=True,
            )
            out[kind] = raw_bytes.decode("utf-8", errors="replace")
    return out


# 1. Path-traversal archives must fail closed on upload.
bad_tar = make_tar([("../escape.txt", b"bad", tarfile.REGTYPE, None)])
_, bad_err = call(
    "POST",
    f"/api/v1/projects/{project_id}/scans/archive?scan_type=secret-detection",
    operator,
    raw_body=bad_tar,
    headers={"Content-Type": "application/x-tar"},
    expected=(400,),
)
assert bad_err["error"]["code"] == "invalid_archive", bad_err

# 2. Full-repository secret scan on non-manifest file in arbitrary path.
secret_token = "".join(["ghp_", "9876543210", "zyxwvutsrqponmlkjihgfedcba"])
repo_archive = make_tar([
    ("src/config/bootstrap.env", f"API_ENV=production\nGITHUB_TOKEN={secret_token}\n".encode(), tarfile.REGTYPE, None),
    ("infra/docker/Dockerfile", b"FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y curl\nUSER root\n", tarfile.REGTYPE, None),
    ("infra/terraform/sg.tf", b'resource "aws_security_group" "bad" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\nresource "aws_s3_bucket" "bad" {\n  bucket = "hexu-full-repo-verify-bucket"\n}\n', tarfile.REGTYPE, None),
    ("clusters/prod/pod.yaml", b'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  selector:\n    matchLabels:\n      app: app\n  template:\n    metadata:\n      labels:\n        app: app\n    spec:\n      containers:\n        - name: app\n          image: nginx:1.25\n          securityContext:\n            privileged: true\n            runAsUser: 0\n            allowPrivilegeEscalation: true\n            capabilities:\n              add: ["SYS_ADMIN"]\n', tarfile.REGTYPE, None),
    (".git/HEAD", b"ref: refs/heads/main\n", tarfile.REGTYPE, None),
    ("docs/latest", None, tarfile.SYMTYPE, "README.md"),
    ("README.md", b"# full-repo verify fixture\n", tarfile.REGTYPE, None),
], gzipped=True)

_, sec_started = call(
    "POST",
    f"/api/v1/projects/{project_id}/scans/archive?scan_type=secret-detection",
    operator,
    raw_body=repo_archive,
    headers={"Content-Type": "application/gzip"},
    expected=(201,),
)
assert sec_started["archive"]["skipped_special"] >= 1, sec_started
assert sec_started["archive"]["skipped_metadata"] >= 1, sec_started
assert sec_started["scan_request"]["target"]["kind"] == "filesystem-archive", sec_started
sec_scan_id = sec_started["scan_request"]["id"]

with tempfile.TemporaryDirectory(prefix="hexu-full-repo-sec-", dir=Path.cwd() / ".cache") as worker_home:
    sec_res = run_worker_for_scan(sec_scan_id, worker_home, "bubblewrap")
assert sec_res.returncode == 0, f"secret worker failed:\n{sec_res.stdout}\n{sec_res.stderr}"

_, sec_detail = call("GET", f"/api/v1/scan-requests/{sec_scan_id}", operator)
assert sec_detail["scan_request"]["status"] == "succeeded", sec_detail["scan_request"]
sec_arts = fetch_artifacts(sec_scan_id, sec_detail)
for kind in ("raw-output", "normalized-output", "execution-log"):
    assert kind in sec_arts, f"missing {kind} artifact"
    assert secret_token not in sec_arts[kind], f"{kind} leaked synthetic token"
assert "isolation_backend=bubblewrap" in sec_arts["execution-log"], sec_arts["execution-log"]

sec_norm = json.loads(sec_arts["normalized-output"])
assert sec_norm.get("input_scope") == "full-repository", sec_norm
assert not any("not a whole-repository" in w for w in sec_norm.get("warnings", [])), sec_norm.get("warnings")

_, sec_obs = call("GET", f"/api/v1/scan-requests/{sec_scan_id}/observations?limit=500", operator)
assert sec_obs["evidence"]["input_scope"] == "full-repository", sec_obs["evidence"]
assert secret_token not in json.dumps(sec_obs), "observations API leaked synthetic token"
pat_rows = [r for r in sec_obs["observations"] if r.get("observation_id") == "github-pat" and r.get("source_path") == "src/config/bootstrap.env"]
assert len(pat_rows) == 1 and pat_rows[0].get("redacted_match") == "[redacted]", sec_obs["observations"]

# 3. Full-repository IaC misconfiguration scan across arbitrary directory layouts.
_, iac_started = call(
    "POST",
    f"/api/v1/projects/{project_id}/scans/archive?scan_type=misconfiguration-detection",
    operator,
    raw_body=repo_archive,
    headers={"Content-Type": "application/gzip"},
    expected=(201,),
)
iac_scan_id = iac_started["scan_request"]["id"]

with tempfile.TemporaryDirectory(prefix="hexu-full-repo-iac-", dir=Path.cwd() / ".cache") as worker_home:
    iac_res = run_worker_for_scan(iac_scan_id, worker_home, "bubblewrap")
assert iac_res.returncode == 0, f"misconfig worker failed:\n{iac_res.stdout}\n{iac_res.stderr}"

_, iac_detail = call("GET", f"/api/v1/scan-requests/{iac_scan_id}", operator)
assert iac_detail["scan_request"]["status"] == "succeeded", iac_detail["scan_request"]
iac_arts = fetch_artifacts(iac_scan_id, iac_detail)
for kind in ("raw-output", "normalized-output", "execution-log"):
    assert kind in iac_arts, f"missing {kind} artifact"
    assert "USER root" not in iac_arts[kind], f"{kind} leaked Dockerfile cause line"
    assert "apt-get install -y curl" not in iac_arts[kind], f"{kind} leaked Dockerfile command line"
assert "isolation_backend=bubblewrap" in iac_arts["execution-log"], iac_arts["execution-log"]

iac_norm = json.loads(iac_arts["normalized-output"])
assert iac_norm.get("input_scope") == "full-repository", iac_norm
assert not any("not a whole-repository" in w for w in iac_norm.get("warnings", [])), iac_norm.get("warnings")

_, iac_obs = call("GET", f"/api/v1/scan-requests/{iac_scan_id}/observations?limit=500", operator)
assert iac_obs["evidence"]["input_scope"] == "full-repository", iac_obs["evidence"]
obs_pairs = {(r.get("source_path"), r.get("observation_id"), r.get("redacted_match")) for r in iac_obs["observations"]}
for expected_pair in (
    ("infra/docker/Dockerfile", "DS-0002", "[redacted]"),
    ("infra/terraform/sg.tf", "AWS-0107", "[redacted]"),
    ("clusters/prod/pod.yaml", "KSV-0001", "[redacted]"),
):
    assert expected_pair in obs_pairs, f"missing {expected_pair} in {obs_pairs}"

print("full-repository scanning verification ok")
