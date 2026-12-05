#!/usr/bin/env python3
"""Focused live API verification for the scan-event notification lane.

Starts a local webhook receiver, exercises destination/rule validation, signed
generic delivery with retry, permanent-failure classification, and the
scan-terminal-transition fan-out (database trigger -> job -> delivery).
"""

import atexit
import hashlib
import hmac
import json
import os
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import error, request

BASE = os.environ.get("HEXU_VERIFY_API_URL", "").rstrip("/")
if not BASE:
    raise SystemExit("HEXU_VERIFY_API_URL is required")

received = []
flaky_failures = {"left": 1}
lock = threading.Lock()


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        with lock:
            received.append({"path": self.path, "headers": dict(self.headers), "body": body})
            if self.path == "/flaky" and flaky_failures["left"] > 0:
                flaky_failures["left"] -= 1
                status = 503
            elif self.path == "/reject":
                status = 400
            else:
                status = 204
        self.send_response(status)
        self.end_headers()

    def log_message(self, *_):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
threading.Thread(target=server.serve_forever, daemon=True).start()
RECEIVER = f"http://127.0.0.1:{server.server_address[1]}"


def call(method, path, token=None, json_body=None, expected=(200,)):
    data, headers = None, {}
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
        raise AssertionError(f"{method} {path}: status {status}, want {expected}: {payload[:500]!r}")
    return status, json.loads(payload) if payload else {}


def psql(sql):
    subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", "hexu", "-v", "ON_ERROR_STOP=1", "-q"],
                   input=sql, text=True, check=True, stdout=subprocess.DEVNULL)


def wait_for(description, predicate, timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.5)
    raise AssertionError("timed out waiting for " + description)


_, token_body = call("POST", "/api/v1/auth/token", json_body={
    "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
    "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
    "name": "notification-verify",
}, expected=(201,))
operator = token_body["token"]
_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]
project_id = str(uuid.uuid4())
suffix = uuid.uuid4().hex[:8]
destination_ids = []


def cleanup():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = [f"DELETE FROM projects WHERE id='{project_id}';",
                  f"DELETE FROM api_tokens WHERE id='{token_body['record']['id']}';",
                  f"DELETE FROM notification_destinations WHERE org_id='{org_id}' AND name LIKE 'verify-%-{suffix}';"]
    subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", "hexu", "-q"],
                   input="\n".join(statements) + "\n", text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


atexit.register(cleanup)

# Destination policy: SSRF-prone and malformed endpoints are refused up front.
for bad in ("http://169.254.169.254/latest/meta-data", "http://example.com/hook", "https://user:pw@example.com/x", "ftp://x/y"):
    call("POST", "/api/v1/notifications/destinations", operator,
         json_body={"name": f"verify-bad-{suffix}", "url": bad, "payload_mode": "generic"}, expected=(400,))

# Generic destination returns its signing secret exactly once and never lists it.
_, created = call("POST", "/api/v1/notifications/destinations", operator,
                  json_body={"name": f"verify-flaky-{suffix}", "url": RECEIVER + "/flaky", "payload_mode": "generic"}, expected=(201,))
secret = created["signing_secret"]
flaky = created["destination"]
destination_ids.append(flaky["id"])
assert secret.startswith("whsec_") and flaky["has_signing_secret"], created
call("POST", "/api/v1/notifications/destinations", operator,
     json_body={"name": f"verify-flaky-{suffix}", "url": RECEIVER + "/flaky", "payload_mode": "generic"}, expected=(409,))
_, listing = call("GET", "/api/v1/notifications/destinations", operator)
listed = next(d for d in listing["destinations"] if d["id"] == flaky["id"])
assert "signing_secret" not in listed and "url" not in listed and "/flaky" not in json.dumps(listed), listed

# The endpoint is sealed at rest: the url column holds only scheme and host.
stored = subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", "hexu", "-Atc",
     f"SELECT url, url_ciphertext IS NOT NULL FROM notification_destinations WHERE id='{flaky['id']}'"],
    check=True, capture_output=True, text=True).stdout.strip()
assert stored.endswith("/...|t") and "/flaky" not in stored, stored

# Test delivery: first attempt gets 503, the retry succeeds with a valid signature.
_, queued = call("POST", f"/api/v1/notifications/destinations/{flaky['id']}/test", operator, expected=(202,))


def delivery_state():
    _, body = call("GET", f"/api/v1/notifications/deliveries?destination_id={flaky['id']}", operator)
    match = [d for d in body["deliveries"] if d["id"] == queued["delivery_id"]]
    return match[0] if match and match[0]["status"] in ("succeeded", "failed") else None


done = wait_for("flaky delivery to settle", delivery_state)
assert done["status"] == "succeeded" and done["attempts"] == 2 and done["response_status"] == 204, done
hits = [r for r in received if r["path"] == "/flaky"]
assert len(hits) == 2, len(hits)
final = hits[-1]
headers = {k.lower(): v for k, v in final["headers"].items()}
digest = hashlib.sha256(final["body"]).hexdigest()
assert headers["x-hexu-body-sha256"] == digest
message = f"v1\n{headers['x-hexu-timestamp']}\n{digest}\n".encode() + final["body"]
expected_sig = "v1=" + hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
assert hmac.compare_digest(headers["x-hexu-signature"], expected_sig), "signature mismatch"
assert headers["x-hexu-event"] == "notification.test"

# Permanent failure (4xx) is not retried.
_, rejecting = call("POST", "/api/v1/notifications/destinations", operator,
                    json_body={"name": f"verify-reject-{suffix}", "url": RECEIVER + "/reject", "payload_mode": "slack"}, expected=(201,))
assert "signing_secret" not in rejecting
destination_ids.append(rejecting["destination"]["id"])
_, q2 = call("POST", f"/api/v1/notifications/destinations/{rejecting['destination']['id']}/test", operator, expected=(202,))


def rejected():
    _, body = call("GET", f"/api/v1/notifications/deliveries?destination_id={rejecting['destination']['id']}", operator)
    match = [d for d in body["deliveries"] if d["id"] == q2["delivery_id"]]
    return match[0] if match and match[0]["status"] == "failed" else None


failed = wait_for("rejected delivery", rejected)
assert failed["attempts"] == 1 and failed["response_status"] == 400, failed

# Rule validation, then fan-out from a real scan status transition.
rule_body = {"destination_id": flaky["id"], "name": f"verify-rule-{suffix}", "events": ["scan.failed"], "min_severity": "error"}
call("POST", "/api/v1/notifications/rules", operator, json_body={**rule_body, "min_severity": "loud"}, expected=(400,))
call("POST", "/api/v1/notifications/rules", operator, json_body={**rule_body, "events": ["scan.exploded"]}, expected=(400,))
call("POST", "/api/v1/notifications/rules", operator, json_body={**rule_body, "destination_id": str(uuid.uuid4())}, expected=(400,))
_, rule = call("POST", "/api/v1/notifications/rules", operator, json_body=rule_body, expected=(201,))

request_id = str(uuid.uuid4())
slug = "notify-verify-" + suffix
psql(f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name)
VALUES ('{project_id}', '{org_id}', '{slug}', 'Notification verification', 'github', 'hexu/{slug}');
INSERT INTO scan_requests (id, org_id, project_id, scan_type, status, target, engine, isolation, input_digest, idempotency_key, priority, timeout_seconds)
VALUES ('{request_id}', '{org_id}', '{project_id}', 'dependency-vulnerabilities', 'running', '{{}}', '{{}}', '{{}}',
 '{hashlib.sha256(request_id.encode()).hexdigest()}', 'notify-verify-{suffix}', 100, 300);
UPDATE scan_requests SET status='failed', updated_at=now() WHERE id='{request_id}';
""")


def fanout():
    _, body = call("GET", f"/api/v1/notifications/deliveries?destination_id={flaky['id']}", operator)
    match = [d for d in body["deliveries"] if d["scan_request_id"] == request_id and d["status"] == "succeeded"]
    return match[0] if match else None


event = wait_for("scan-failure fan-out delivery", fanout)
assert event["event_type"] == "scan.failed" and event["severity"] == "error" and event["rule_id"] == rule["rule"]["id"], event
payload = json.loads(event["payload"]) if isinstance(event["payload"], str) else event["payload"]
assert payload["scan"]["repo_full_name"] == f"hexu/{slug}" and payload["specversion"] == "hexu.notification.v1", payload

# A succeeded scan is below the rule's severity floor and must not notify.
second_request = str(uuid.uuid4())
psql(f"""
INSERT INTO scan_requests (id, org_id, project_id, scan_type, status, target, engine, isolation, input_digest, idempotency_key, priority, timeout_seconds)
VALUES ('{second_request}', '{org_id}', '{project_id}', 'dependency-vulnerabilities', 'running', '{{}}', '{{}}', '{{}}',
 '{hashlib.sha256(second_request.encode()).hexdigest()}', 'notify-verify-ok-{suffix}', 100, 300);
UPDATE scan_requests SET status='succeeded', updated_at=now() WHERE id='{second_request}';
""")
wait_for("success event job to be processed", lambda: subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", "hexu", "-Atc",
     f"SELECT 1 FROM jobs WHERE type='notification.scan_event' AND payload->>'scan_request_id'='{second_request}' AND status='succeeded'"],
    capture_output=True, text=True).stdout.strip() == "1")
_, after = call("GET", f"/api/v1/notifications/deliveries?destination_id={flaky['id']}", operator)
assert not [d for d in after["deliveries"] if d["scan_request_id"] == second_request], "below-floor event was delivered"

for destination_id in destination_ids:
    call("DELETE", f"/api/v1/notifications/destinations/{destination_id}", operator, expected=(204,))
print("notification lane verified")
