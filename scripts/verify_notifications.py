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
import socketserver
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

smtp_received = []
smtp_flaky = {"left": 1}


class ThreadingSMTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class MockSMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 hexu-verify-smtp ESMTP\r\n")
        self.wfile.flush()
        rcpts = []
        while True:
            raw = self.rfile.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            upper = line.upper()
            if upper.startswith("EHLO") or upper.startswith("HELO"):
                self.wfile.write(b"250-hexu-verify-smtp\r\n250-AUTH PLAIN\r\n250 SIZE 10485760\r\n")
            elif upper.startswith("AUTH "):
                self.wfile.write(b"235 2.7.0 Authentication successful\r\n")
            elif upper.startswith("MAIL FROM:"):
                rcpts = []
                self.wfile.write(b"250 2.1.0 OK\r\n")
            elif upper.startswith("RCPT TO:"):
                rcpts.append(line)
                with lock:
                    if "retry@" in line.lower() and smtp_flaky["left"] > 0:
                        smtp_flaky["left"] -= 1
                        resp = b"451 4.3.0 temporary busy\r\n"
                    elif "reject@" in line.lower():
                        resp = b"550 5.1.1 mailbox unavailable\r\n"
                    else:
                        resp = b"250 2.1.5 OK\r\n"
                self.wfile.write(resp)
            elif upper == "DATA":
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                self.wfile.flush()
                lines = []
                while True:
                    dline = self.rfile.readline()
                    if not dline:
                        break
                    txt = dline.decode("utf-8", errors="replace").rstrip("\r\n")
                    if txt == ".":
                        break
                    lines.append(txt)
                with lock:
                    smtp_received.append({"rcpts": list(rcpts), "raw": "\n".join(lines)})
                self.wfile.write(b"250 2.0.0 queued\r\n")
            elif upper == "QUIT":
                self.wfile.write(b"221 2.0.0 bye\r\n")
                self.wfile.flush()
                break
            else:
                self.wfile.write(b"250 OK\r\n")
            self.wfile.flush()


smtp_server = ThreadingSMTPServer(("127.0.0.1", 0), MockSMTPHandler)
threading.Thread(target=smtp_server.serve_forever, daemon=True).start()
SMTP_PORT = smtp_server.server_address[1]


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
    subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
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
    subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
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
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-Atc",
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
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-Atc",
     f"SELECT 1 FROM jobs WHERE type='notification.scan_event' AND payload->>'scan_request_id'='{second_request}' AND status='succeeded'"],
    capture_output=True, text=True).stdout.strip() == "1")
_, after = call("GET", f"/api/v1/notifications/deliveries?destination_id={flaky['id']}", operator)
assert not [d for d in after["deliveries"] if d["scan_request_id"] == second_request], "below-floor event was delivered"

# Email notification policy + retry (451 -> 250) + permanent failure (550) + secret redaction.
for bad_email in (
    {"host": "smtp.example.com", "port": 25, "tls_mode": "none", "from": "hexu@example.com", "to": ["sec@example.com"]},
    {"host": "169.254.169.254", "port": 587, "tls_mode": "starttls", "from": "hexu@example.com", "to": ["sec@example.com"]},
):
    call("POST", "/api/v1/notifications/destinations", operator,
         json_body={"name": f"verify-email-bad-{suffix}", "payload_mode": "email", "email": bad_email}, expected=(400,))

_, email_ok = call("POST", "/api/v1/notifications/destinations", operator, json_body={
    "name": f"verify-email-retry-{suffix}",
    "payload_mode": "email",
    "email": {
        "host": "127.0.0.1",
        "port": SMTP_PORT,
        "tls_mode": "none",
        "username": "relayuser",
        "password": "secret-smtp-password",
        "from": "hexu@localhost.local",
        "to": ["retry@example.test"],
    },
}, expected=(201,))
assert "signing_secret" not in email_ok
email_ok_dest = email_ok["destination"]
destination_ids.append(email_ok_dest["id"])
assert email_ok_dest["url_display"] == f"smtp+none://127.0.0.1:{SMTP_PORT} -> retry@example.test", email_ok_dest
assert "secret-smtp-password" not in json.dumps(email_ok), email_ok

email_stored = subprocess.run(
    ["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-Atc",
     f"SELECT url, url_ciphertext IS NOT NULL, signing_secret_ciphertext IS NULL FROM notification_destinations WHERE id='{email_ok_dest['id']}'"],
    check=True, capture_output=True, text=True).stdout.strip()
assert email_stored.endswith("|t|t") and "secret-smtp-password" not in email_stored, email_stored

_, eq1 = call("POST", f"/api/v1/notifications/destinations/{email_ok_dest['id']}/test", operator, expected=(202,))


def email_retry_settled():
    _, body = call("GET", f"/api/v1/notifications/deliveries?destination_id={email_ok_dest['id']}", operator)
    match = [d for d in body["deliveries"] if d["id"] == eq1["delivery_id"]]
    return match[0] if match and match[0]["status"] in ("succeeded", "failed") else None


email_done = wait_for("SMTP retry delivery to succeed", email_retry_settled)
assert email_done["status"] == "succeeded" and email_done["attempts"] == 2 and email_done["response_status"] == 250, email_done
with lock:
    assert len(smtp_received) == 1, smtp_received
    msg_raw = smtp_received[0]["raw"]
assert "Subject: [HEXU]" in msg_raw and "X-Hexu-Event: notification.test" in msg_raw, msg_raw

_, email_rej = call("POST", "/api/v1/notifications/destinations", operator, json_body={
    "name": f"verify-email-reject-{suffix}",
    "payload_mode": "email",
    "email": {"host": "127.0.0.1", "port": SMTP_PORT, "tls_mode": "none", "from": "hexu@localhost.local", "to": ["reject@example.test"]},
}, expected=(201,))
email_rej_id = email_rej["destination"]["id"]
destination_ids.append(email_rej_id)
_, eq2 = call("POST", f"/api/v1/notifications/destinations/{email_rej_id}/test", operator, expected=(202,))


def email_perm_failed():
    _, body = call("GET", f"/api/v1/notifications/deliveries?destination_id={email_rej_id}", operator)
    match = [d for d in body["deliveries"] if d["id"] == eq2["delivery_id"]]
    return match[0] if match and match[0]["status"] == "failed" else None


email_failed = wait_for("SMTP permanent 550 delivery failure", email_perm_failed)
assert email_failed["attempts"] == 1 and email_failed["response_status"] == 550, email_failed

for destination_id in destination_ids:
    call("DELETE", f"/api/v1/notifications/destinations/{destination_id}", operator, expected=(204,))
print("notification lane verified")
