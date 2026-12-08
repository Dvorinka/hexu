#!/usr/bin/env python3
"""Live end-to-end verification for HEXU's S3-compatible object-store artifact backend."""

import atexit
import hashlib
import hmac
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import error, parse, request

API_BIN = os.environ.get("HEXU_VERIFY_API_BIN", "./bin/hexu-api").strip()
DB_URL = os.environ.get("HEXU_DATABASE_URL", "postgres://hexu:hexu@localhost:15432/hexu?sslmode=disable")
PSQL_DB = parse.urlparse(DB_URL).path.lstrip("/") or "hexu"
BUCKET = "hexu-verify-bucket"
REGION = "us-east-1"
ACCESS_KEY = "HEXUVERIFYKEY"
SECRET_KEY = "hexu-verify-s3-secret-key-1234"
KEY_PREFIX = "verify/objects"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def s3_encode_path(path: str) -> str:
    return parse.quote(path or "/", safe="/-_.~")


def derive_signing_key(secret: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = hmac.new(("AWS4" + secret).encode("utf-8"), date_stamp.encode("utf-8"), hashlib.sha256).digest()
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()


def collapse_ws(val: str) -> str:
    return re.sub(r"[ \t]+", " ", val.strip())


def make_s3_handler(state):
    class S3Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            return

        def _send(self, code: int, body: bytes = b""):
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _verify_sigv4(self, body: bytes) -> bool:
            auth = self.headers.get("Authorization", "")
            amz_date = self.headers.get("X-Amz-Date", "")
            payload_sha = self.headers.get("X-Amz-Content-Sha256", "")
            if not auth.startswith("AWS4-HMAC-SHA256 ") or not amz_date or not payload_sha:
                return False
            if payload_sha != sha256_hex(body):
                return False
            parts = {}
            for item in auth[len("AWS4-HMAC-SHA256 "):].split(","):
                k, _, v = item.strip().partition("=")
                parts[k] = v
            cred = parts.get("Credential", "")
            signed_hdrs = parts.get("SignedHeaders", "")
            sig = parts.get("Signature", "")
            cred_parts = cred.split("/")
            if len(cred_parts) != 5 or cred_parts[0] != ACCESS_KEY or cred_parts[2] != REGION or cred_parts[3] != "s3" or cred_parts[4] != "aws4_request":
                return False
            date_stamp = cred_parts[1]
            if not amz_date.startswith(date_stamp + "T"):
                return False
            hdr_names = signed_hdrs.split(";")
            canon_lines = []
            for h in hdr_names:
                vals = self.headers.get_all(h)
                if vals is None:
                    return False
                canon_lines.append(f"{h}:{','.join(collapse_ws(v) for v in vals)}\n")
            parsed = parse.urlsplit(self.path)
            canon_req = "\n".join([
                self.command,
                s3_encode_path(parsed.path),
                "",
                "".join(canon_lines),
                signed_hdrs,
                payload_sha,
            ])
            scope = f"{date_stamp}/{REGION}/s3/aws4_request"
            string_to_sign = "\n".join([
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                sha256_hex(canon_req.encode("utf-8")),
            ])
            key = derive_signing_key(SECRET_KEY, date_stamp, REGION, "s3")
            expected = hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected, sig)

        def _extract_key(self):
            parsed = parse.urlsplit(self.path)
            prefix = f"/{BUCKET}/"
            if not parsed.path.startswith(prefix):
                return None
            return parsed.path[len(prefix):]

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def do_HEAD(self):
            if not self._verify_sigv4(b""):
                self._send(403, b"SignatureDoesNotMatch")
                return
            key = self._extract_key()
            if key is None:
                self._send(404)
                return
            with state["lock"]:
                state["ops"].append(("HEAD", key))
                data = state["objects"].get(key)
            if data is None:
                self._send(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()

        def do_GET(self):
            if not self._verify_sigv4(b""):
                self._send(403, b"SignatureDoesNotMatch")
                return
            key = self._extract_key()
            if key is None:
                self._send(404)
                return
            with state["lock"]:
                state["ops"].append(("GET", key))
                data = state["objects"].get(key)
            if data is None:
                self._send(404)
                return
            self._send(200, data)

        def do_PUT(self):
            body = self._read_body()
            if not self._verify_sigv4(body):
                self._send(403, b"SignatureDoesNotMatch")
                return
            key = self._extract_key()
            if key is None:
                self._send(404)
                return
            with state["lock"]:
                state["ops"].append(("PUT", key))
                if self.headers.get("If-None-Match") == "*" and key in state["objects"]:
                    self._send(412, b"PreconditionFailed")
                    return
                state["objects"][key] = body
            self._send(200)

    return S3Handler


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def call(base: str, method: str, path: str, token=None, json_body=None, data=None, headers=None, expected=(200,), raw_response=False):
    all_headers = dict(headers or {})
    body = data
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        all_headers["Content-Type"] = "application/json"
    if token:
        all_headers["Authorization"] = "Bearer " + token
    req = request.Request(base + path, data=body, headers=all_headers, method=method)
    try:
        with request.urlopen(req, timeout=15) as resp:
            status, resp_headers, payload = resp.status, resp.headers, resp.read()
    except error.HTTPError as exc:
        status, resp_headers, payload = exc.code, exc.headers, exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:600]!r}")
    if raw_response:
        return status, resp_headers, payload
    return status, json.loads(payload) if payload else {}


s3_state = {"lock": threading.Lock(), "objects": {}, "ops": []}
s3_port = free_port()
s3_server = ThreadingHTTPServer(("127.0.0.1", s3_port), make_s3_handler(s3_state))
threading.Thread(target=s3_server.serve_forever, daemon=True).start()

api_port = free_port()
api_base = f"http://127.0.0.1:{api_port}"
log_file = tempfile.NamedTemporaryFile(prefix="hexu-s3-verify-", suffix=".log", delete=False)
api_env = dict(os.environ)
api_env.pop("HEXU_ARTIFACT_DIR", None)
api_env.update({
    "HEXU_ENV": "development",
    "HEXU_HTTP_ADDR": f"127.0.0.1:{api_port}",
    "HEXU_DATABASE_URL": DB_URL,
    "HEXU_JOB_POLL_INTERVAL": "30s",
    "HEXU_ARTIFACT_STORAGE": "object-store",
    "HEXU_ARTIFACT_S3_ENDPOINT": f"http://127.0.0.1:{s3_port}",
    "HEXU_ARTIFACT_S3_BUCKET": BUCKET,
    "HEXU_ARTIFACT_S3_REGION": REGION,
    "HEXU_ARTIFACT_S3_ACCESS_KEY_ID": ACCESS_KEY,
    "HEXU_ARTIFACT_S3_SECRET_ACCESS_KEY": SECRET_KEY,
    "HEXU_ARTIFACT_S3_KEY_PREFIX": KEY_PREFIX,
    "HEXU_ARTIFACT_S3_PATH_STYLE": "true",
})
api_proc = subprocess.Popen([API_BIN], env=api_env, stdout=log_file, stderr=subprocess.STDOUT)

cleanup = {"project": None, "worker": None, "token_id": None}


def shutdown_and_clean():
    if api_proc.poll() is None:
        api_proc.terminate()
        try:
            api_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            api_proc.kill()
            api_proc.wait(timeout=5)
    log_file.close()
    try:
        os.unlink(log_file.name)
    except OSError:
        pass
    s3_server.shutdown()
    s3_server.server_close()

    stmts = []
    if cleanup["project"]:
        stmts.append(f"DELETE FROM scan_runs WHERE project_id='{cleanup['project']}' OR scan_request_id IN (SELECT id FROM scan_requests WHERE project_id='{cleanup['project']}');")
        stmts.append(f"DELETE FROM projects WHERE id='{cleanup['project']}';")
    if cleanup["worker"]:
        stmts.append(f"DELETE FROM scan_workers WHERE id='{cleanup['worker']}';")
    if cleanup["token_id"]:
        stmts.append(f"DELETE FROM api_tokens WHERE id='{cleanup['token_id']}';")
    if stmts:
        subprocess.run(
            ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
            input="\n".join(stmts) + "\n",
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


atexit.register(shutdown_and_clean)

ready = False
for _ in range(80):
    if api_proc.poll() is not None:
        raise SystemExit(f"hexu-api exited early ({api_proc.returncode}); check {log_file.name}")
    try:
        call(api_base, "GET", "/readyz")
        ready = True
        break
    except Exception:
        time.sleep(0.25)
if not ready:
    raise SystemExit("object-store hexu-api did not become ready")

_, tok_body = call(
    api_base,
    "POST",
    "/api/v1/auth/token",
    json_body={
        "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
        "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
        "name": "object-store-verify",
    },
    expected=(201,),
)
operator = tok_body["token"]
cleanup["token_id"] = tok_body["record"]["id"]

# 1. Verify observability/status and Prometheus /metrics report object-store cleanly without secrets.
_, obs_resp = call(api_base, "GET", "/api/v1/observability/status", operator)
obs = obs_resp["observability"]
assert obs["artifact_storage_backend"] == "object-store", obs
assert obs["artifact_control_plane_enabled"] is False, obs
assert obs["artifact_object_store_enabled"] is True, obs
assert obs["artifact_object_store_bucket"] == BUCKET, obs
obs_raw = json.dumps(obs_resp)
assert ACCESS_KEY not in obs_raw and SECRET_KEY not in obs_raw, "S3 credentials leaked in observability/status"

_, _, metrics_raw = call(api_base, "GET", "/metrics", raw_response=True)
metrics_txt = metrics_raw.decode("utf-8")
assert 'hexu_artifact_storage_info{backend="object-store",control_plane_enabled="false",object_store_enabled="true"} 1' in metrics_txt, metrics_txt
assert ACCESS_KEY not in metrics_txt and SECRET_KEY not in metrics_txt, "S3 credentials leaked in /metrics"

# 2. Seed fixture project directly in Postgres and register a scan worker.
_, me = call(api_base, "GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]
project_id = str(uuid.uuid4())
cleanup["project"] = project_id
slug = "objstore-verify-" + uuid.uuid4().hex[:10]
subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
    input=(
        f"INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch) "
        f"VALUES ('{project_id}', '{org_id}', '{slug}', 'Object store verification fixture', 'github', 'hexu/{slug}', '', 'main');\n"
    ),
    text=True,
    check=True,
    stdout=subprocess.DEVNULL,
)

_, reg = call(
    api_base,
    "POST",
    "/api/v1/scan-workers",
    operator,
    {"name": "objstore-worker-" + uuid.uuid4().hex[:6], "capabilities": {"scan_types": ["dependency-vulnerabilities", "sbom-analysis"]}},
    expected=(201,),
)
worker_token = reg["token"]
cleanup["worker"] = reg["worker"]["id"]

# 3. Validate object-store input refs, negative fail-closed cases, worker input download & uploads.
input_bytes = b'{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}'
input_rel = f"orgs/{org_id}/inputs/{uuid.uuid4().hex}-sbom.cdx.json"
input_s3_key = f"{KEY_PREFIX}/{input_rel}"
with s3_state["lock"]:
    s3_state["objects"][input_s3_key] = input_bytes

input_ref = {
    "kind": "input-sbom",
    "storage": "object-store",
    "key": input_rel,
    "sha256": sha256_hex(input_bytes),
    "size_bytes": len(input_bytes),
    "media_type": "application/json",
}
engine = {"name": "osv-scanner", "version": "2.3.1", "config_sha256": "a" * 64}
isolation = {
    "disposable_workspace": True, "network_policy": "artifact-only", "credential_mode": "none",
    "read_only_root_filesystem": True, "no_new_privileges": True,
    "max_output_bytes": 1 << 20, "max_artifact_bytes": 2 << 20,
    "max_memory_mib": 256, "max_pids": 32, "max_cpu_millicores": 1000, "max_disk_mib": 128,
}

# Unconfigured control-plane fails 400; missing S3 key fails 404; digest mismatch fails 400.
call(api_base, "POST", "/api/v1/scan-requests", operator, {
    "project_id": project_id, "scan_type": "dependency-vulnerabilities",
    "target": {"kind": "sbom-artifact", "reference": input_ref["sha256"]},
    "engine": engine, "isolation": isolation,
    "input_artifacts": [{**input_ref, "storage": "control-plane"}],
    "idempotency_key": "obj-cp-" + uuid.uuid4().hex, "priority": 100, "timeout_seconds": 120,
}, expected=(400,))

call(api_base, "POST", "/api/v1/scan-requests", operator, {
    "project_id": project_id, "scan_type": "dependency-vulnerabilities",
    "target": {"kind": "sbom-artifact", "reference": input_ref["sha256"]},
    "engine": engine, "isolation": isolation,
    "input_artifacts": [{**input_ref, "key": f"orgs/{org_id}/inputs/missing.json"}],
    "idempotency_key": "obj-miss-" + uuid.uuid4().hex, "priority": 100, "timeout_seconds": 120,
}, expected=(404,))

call(api_base, "POST", "/api/v1/scan-requests", operator, {
    "project_id": project_id, "scan_type": "dependency-vulnerabilities",
    "target": {"kind": "sbom-artifact", "reference": input_ref["sha256"]},
    "engine": engine, "isolation": isolation,
    "input_artifacts": [{**input_ref, "sha256": "0" * 64}],
    "idempotency_key": "obj-bad-" + uuid.uuid4().hex, "priority": 100, "timeout_seconds": 120,
}, expected=(400,))

_, scan_created = call(api_base, "POST", "/api/v1/scan-requests", operator, {
    "project_id": project_id, "scan_type": "dependency-vulnerabilities",
    "target": {"kind": "sbom-artifact", "reference": input_ref["sha256"]},
    "engine": engine, "isolation": isolation,
    "input_artifacts": [input_ref],
    "idempotency_key": "obj-ok-" + uuid.uuid4().hex, "priority": 100, "timeout_seconds": 120,
}, expected=(201,))
scan_req_id = scan_created["scan_request"]["id"]

_, claimed = call(api_base, "POST", "/api/v1/scan-worker/claim", worker_token)
work = claimed["work"]
run_id = work["scan_run_id"]

_, _, dl_input = call(
    api_base, "GET",
    f"/api/v1/scan-worker/runs/{run_id}/artifacts/input?key={parse.quote(input_rel)}&sha256={input_ref['sha256']}",
    worker_token, raw_response=True,
)
assert dl_input == input_bytes, "leased worker input download mismatch"

run_prefix = f"orgs/{org_id}/scan-runs/{run_id}/"
raw_bytes = b'{"results":[]}'
norm_bytes = json.dumps({
    "schema": "hexu.scan.normalized.v1",
    "scan_type": "dependency-vulnerabilities",
    "packages": [{"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json", "source_type": "lockfile"}],
    "findings": [],
    "truncated": False,
}).encode("utf-8")
log_bytes = b"object-store scan verification log\n"


def upload_output(kind: str, rel: str, data: bytes, media: str, schema: str = "", extra_headers=None, expected=(200,)):
    hdrs = {
        "Content-Type": media,
        "X-Hexu-Artifact-Kind": kind,
        "X-Hexu-Artifact-Key": run_prefix + rel,
        "X-Hexu-Artifact-SHA256": sha256_hex(data),
        "X-Hexu-Artifact-Size-Bytes": str(len(data)),
    }
    if schema:
        hdrs["X-Hexu-Artifact-Schema"] = schema
    if extra_headers:
        hdrs.update(extra_headers)
    return call(api_base, "POST", f"/api/v1/scan-worker/runs/{run_id}/artifacts", worker_token, data=data, headers=hdrs, expected=expected)


_, raw_up = upload_output("raw-output", "raw/osv.json", raw_bytes, "application/json")
raw_art = raw_up["artifact"]
assert raw_art["storage"] == "object-store", raw_art

# Idempotent re-upload succeeds (200); differing bytes at same key conflict (409); unconfigured control-plane fails (501).
upload_output("raw-output", "raw/osv.json", raw_bytes, "application/json", expected=(200,))
upload_output("raw-output", "raw/osv.json", b'{"results":[1]}', "application/json", expected=(409,))
upload_output("execution-log", "log/cp.log", log_bytes, "text/plain", extra_headers={"X-Hexu-Artifact-Storage": "control-plane"}, expected=(501,))

_, norm_up = upload_output("normalized-output", "normalized/osv.json", norm_bytes, "application/json", schema="hexu.scan.normalized.v1")
_, log_up = upload_output("execution-log", "log/execution.log", log_bytes, "text/plain")

with s3_state["lock"]:
    assert s3_state["objects"].get(f"{KEY_PREFIX}/{raw_art['key']}") == raw_bytes
    assert s3_state["objects"].get(f"{KEY_PREFIX}/{norm_up['artifact']['key']}") == norm_bytes
    assert s3_state["objects"].get(f"{KEY_PREFIX}/{log_up['artifact']['key']}") == log_bytes
    assert any(op == "PUT" and k == f"{KEY_PREFIX}/{raw_art['key']}" for op, k in s3_state["ops"])

now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
call(api_base, "POST", f"/api/v1/scan-worker/runs/{run_id}/result", worker_token, {
    "contract": "hexu.scan.v1",
    "scan_request_id": scan_req_id,
    "scan_run_id": run_id,
    "org_id": org_id,
    "input_digest": work["input_digest"],
    "status": "succeeded",
    "engine": {"name": "osv-scanner", "version": "2.3.1", "config_sha256": "a" * 64},
    "started_at": now_iso,
    "finished_at": now_iso,
    "raw_output": raw_art,
    "normalized_output": norm_up["artifact"],
    "log": log_up["artifact"],
    "summary": {"package_count": 1, "finding_count": 0, "warning_count": 0, "truncated": False},
})

# 4. External CycloneDX SBOM import stores objects under object-store.
sbom_doc = json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "metadata": {"component": {"type": "application", "name": "objstore-app", "version": "1.0.0", "purl": "pkg:generic/objstore-app@1.0.0"}},
    "components": [{"type": "library", "name": "express", "version": "4.21.0", "purl": "pkg:npm/express@4.21.0"}],
}).encode("utf-8")
_, imported = call(api_base, "POST", f"/api/v1/projects/{project_id}/sboms/import", operator, data=sbom_doc, headers={"Content-Type": "application/json"}, expected=(201,))
_, imp_detail = call(api_base, "GET", f"/api/v1/scan-requests/{imported['scan_request']['id']}", operator)
assert len(imp_detail["artifacts"]) >= 2 and all(a["storage"] == "object-store" for a in imp_detail["artifacts"]), imp_detail

# 5. Operator artifact download + S3 tamper detection fails closed (400 artifact_integrity).
_, scan_detail = call(api_base, "GET", f"/api/v1/scan-requests/{scan_req_id}", operator)
raw_row = next(a for a in scan_detail["artifacts"] if a["kind"] == "raw-output")
dl_path = f"/api/v1/scan-requests/{scan_req_id}/artifacts/{raw_row['id']}/content"
_, dl_headers, dl_bytes = call(api_base, "GET", dl_path, operator, raw_response=True)
assert dl_bytes == raw_bytes
assert "attachment" in dl_headers.get("Content-Disposition", "")
assert dl_headers.get("X-HEXU-Artifact-SHA256") == raw_art["sha256"]

with s3_state["lock"]:
    s3_state["objects"][f"{KEY_PREFIX}/{raw_art['key']}"] = b"{" + b"!" * (len(raw_bytes) - 1)
_, tamper_err = call(api_base, "GET", dl_path, operator, expected=(400,))
assert tamper_err["error"]["code"] == "artifact_integrity", tamper_err

print("object-store artifact backend verification ok")
