#!/usr/bin/env python3
"""Live API verification for Prometheus /metrics, W3C traceparent, and OTLP/HTTP trace export."""
import atexit
import json
import os
import subprocess
import time
from urllib import error, parse, request

BASE = os.environ.get("HEXU_VERIFY_API_URL", "").rstrip("/")
# The database the API under test uses (HEXU_DATABASE_URL); direct SQL must hit the same one.
PSQL_DB = parse.urlparse(os.environ.get("HEXU_DATABASE_URL", "")).path.lstrip("/") or "hexu"
OTEL_PORT = os.environ.get("HEXU_VERIFY_OTEL_PORT", "").strip()
if not BASE or not OTEL_PORT:
    raise SystemExit("HEXU_VERIFY_API_URL and HEXU_VERIFY_OTEL_PORT are required")


def call(method, path, token=None, json_body=None, headers_extra=None, expected=(200,)):
    data = None
    headers = {}
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    if headers_extra:
        headers.update(headers_extra)
    req = request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with request.urlopen(req, timeout=10) as resp:
            status, resp_headers, payload = resp.status, resp.headers, resp.read()
    except error.HTTPError as exc:
        status, resp_headers, payload = exc.code, exc.headers, exc.read()
    if status not in expected:
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:600]!r}")
    return status, resp_headers, payload


_, _, tok_raw = call(
    "POST",
    "/api/v1/auth/token",
    json_body={
        "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
        "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
        "name": "observability-verify",
    },
    expected=(201,),
)
tok_body = json.loads(tok_raw)
operator = tok_body["token"]
tok_id = tok_body["record"]["id"]


def cleanup_token():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    subprocess.run(
        ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
        input=f"DELETE FROM api_tokens WHERE id='{tok_id}';\n",
        text=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


atexit.register(cleanup_token)

# 1. Verify Prometheus /metrics exposition with live DB gauges and HTTP histograms.
_, metrics_headers, metrics_raw = call("GET", "/metrics")
ct = metrics_headers.get("Content-Type", "")
assert ct.startswith("text/plain; version=0.0.4"), f"unexpected /metrics Content-Type: {ct!r}"
metrics_text = metrics_raw.decode("utf-8")
for want in (
    "hexu_http_requests_total",
    "hexu_http_request_duration_seconds_bucket",
    "hexu_jobs_by_status",
    "hexu_telemetry_spans_recorded_total",
    "hexu_process_uptime_seconds",
    "hexu_metrics_db_scrape_ok 1",
):
    assert want in metrics_text, f"/metrics missing {want!r}"

# 2. Verify W3C traceparent preservation and secret-free /api/v1/observability/status.
trace_id = "0af7651916cd43dd8448eb211c80319c"
span_id = "b7ad6b7169203331"
_, obs_headers, obs_raw = call(
    "GET",
    "/api/v1/observability/status",
    operator,
    headers_extra={"traceparent": f"00-{trace_id}-{span_id}-01"},
)
echoed = obs_headers.get("traceparent", "")
assert trace_id in echoed, f"response traceparent {echoed!r} missing incoming trace ID {trace_id}"
obs_text = obs_raw.decode("utf-8")
assert "verify-otel-key" not in obs_text, "OTLP Authorization secret leaked in /observability/status"
obs = json.loads(obs_text)["observability"]
assert obs["otlp_enabled"] is True, obs
assert obs["otlp_protocol"] == "http/protobuf", obs
assert obs["spans_recorded"] > 0, obs

# 3. Poll local OTLP collector fixture until at least one protobuf batch arrives.
otel_url = f"http://127.0.0.1:{OTEL_PORT}/_otel_status"
deadline = time.time() + 8.0
otel_status = None
while time.time() < deadline:
    with request.urlopen(otel_url, timeout=5) as resp:
        otel_status = json.loads(resp.read())
    if otel_status.get("batches", 0) >= 1:
        break
    time.sleep(0.25)

assert otel_status and otel_status.get("batches", 0) >= 1, f"no OTLP batches received: {otel_status}"
assert otel_status.get("total_bytes", 0) > 0, otel_status
assert otel_status.get("last_content_type") == "application/x-protobuf", otel_status
assert otel_status.get("auth_header_matched") is True, otel_status

print("observability verification passed")
