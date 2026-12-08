#!/usr/bin/env python3
"""Focused live API verification for license-aware intelligence synchronization and deterministic matching."""
import atexit
import hashlib
import json
import os
import subprocess
import time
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

status, token_body = call("POST", "/api/v1/auth/token", json_body={
    "email": os.environ.get("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
    "password": os.environ.get("HEXU_BOOTSTRAP_PASSWORD", "hexu-admin-password"),
    "name": "intelligence-verify",
}, expected=(201,))
operator = token_body["token"]
cleanup = {"project": None, "worker": None, "token": token_body["record"]["id"]}

def cleanup_fixture():
    if os.environ.get("HEXU_VERIFY_KEEP_FIXTURE"):
        return
    statements = []
    if cleanup["project"]:
        statements.append(f"DELETE FROM projects WHERE id='{cleanup['project']}';")
    if cleanup["worker"]:
        statements.append(f"DELETE FROM scan_workers WHERE id='{cleanup['worker']}';")
    statements.append(
        "DELETE FROM intelligence_sources WHERE "
        "upstream_url LIKE 'http://127.0.0.1:%/kev.json' "
        "OR upstream_url LIKE 'http://127.0.0.1:%/epss.csv.gz' "
        "OR upstream_url LIKE 'http://127.0.0.1:%/osv.zip' "
        "OR upstream_url LIKE 'http://127.0.0.1:%/ghsa.json' "
        "OR upstream_url LIKE 'http://127.0.0.1:%/nvd.json' "
        "OR upstream_url LIKE 'http://127.0.0.1:%/rustsec.zip' "
        "OR upstream_url LIKE 'http://127.0.0.1:%/govulndb.zip' "
        "OR upstream_url LIKE 'http://127.0.0.1:%/openssf-malicious.zip' "
        "OR upstream_url LIKE 'http://127.0.0.1:%/pypa.zip' "
        "OR upstream_url LIKE 'http://127.0.0.1:%/research.json';"
    )
    if cleanup["token"]:
        statements.append(f"DELETE FROM api_tokens WHERE id='{cleanup['token']}';")
    subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-q"],
                   input="\n".join(statements) + "\n", text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
atexit.register(cleanup_fixture)

_, me = call("GET", "/api/v1/auth/me", operator)
org_id = me["user"]["org_id"]
project_id = str(uuid.uuid4())
cleanup["project"] = project_id
slug = "intel-verify-" + uuid.uuid4().hex[:10]
run_id = str(uuid.uuid4())
request_id = str(uuid.uuid4())
worker_id = str(uuid.uuid4())
vulnerability_id = "GHSA-INTEL-" + uuid.uuid4().hex[:8].upper()
corroborated_id = "GHSA-5555-6666-7777"
cve = "CVE-2026-12345"
commit_sha = uuid.uuid4().hex + uuid.uuid4().hex[:8]
digest = hashlib.sha256(b"intelligence verification").hexdigest()
token_hash = hashlib.sha256(b"intelligence verification worker token").hexdigest()
sql = f"""
INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name, repo_url, default_branch)
VALUES ('{project_id}', '{org_id}', '{slug}', 'Intelligence verification fixture', 'github', 'hexu/{slug}', '', 'main');
INSERT INTO scan_workers (id, org_id, name, token_hash, token_prefix, capabilities)
VALUES ('{worker_id}', '{org_id}', 'intel-worker-{uuid.uuid4().hex[:8]}', '{token_hash}', 'hexu_test', '{{"scan_types":["dependency-vulnerabilities"]}}'::jsonb);
INSERT INTO scan_requests (id, org_id, project_id, scan_type, status, target, engine, isolation, input_digest, idempotency_key, priority, timeout_seconds)
VALUES ('{request_id}', '{org_id}', '{project_id}', 'dependency-vulnerabilities', 'succeeded',
 '{{"kind":"repository-snapshot","reference":"{commit_sha}"}}'::jsonb,
 '{{"name":"osv-scanner","version":"2.3.1","config_sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}}'::jsonb,
 '{{"disposable_workspace":true,"network_policy":"controlled-egress","credential_mode":"none","allowed_egress":["api.osv.dev"],"read_only_root_filesystem":true,"no_new_privileges":true,"max_output_bytes":1024,"max_artifact_bytes":1024,"max_memory_mib":64,"max_pids":16,"max_cpu_millicores":1000,"max_disk_mib":128}}'::jsonb,
 '{digest}', 'intel-verify-{uuid.uuid4().hex}', 100, 300);
INSERT INTO scan_runs (id, org_id, scan_request_id, project_id, worker_id, attempt, status, input_digest, lease_id, lease_expires_at, work_envelope, finished_at)
VALUES ('{run_id}', '{org_id}', '{request_id}', '{project_id}', '{worker_id}', 1, 'succeeded', '{digest}', '{uuid.uuid4()}', now() + interval '1 minute', '{{}}'::jsonb, now());
INSERT INTO scan_evidence (scan_run_id, org_id, project_id, scan_request_id, scan_type, schema, normalized_sha256, package_count, finding_count, truncated, warnings, finished_at)
VALUES ('{run_id}', '{org_id}', '{project_id}', '{request_id}', 'dependency-vulnerabilities', 'hexu.scan.normalized.v1', '{digest}', 2, 2, false, '[]'::jsonb, now());
INSERT INTO scan_findings (scan_run_id, org_id, vulnerability_id, aliases, summary, severity, package_purl, package_name, package_version, ecosystem, source_path)
VALUES
 ('{run_id}', '{org_id}', '{vulnerability_id}', '{{{cve}}}', 'intelligence verification finding', 'CRITICAL', 'pkg:npm/intel-fixture@1.0.0', 'intel-fixture', '1.0.0', 'npm', 'package-lock.json'),
 ('{run_id}', '{org_id}', '{corroborated_id}', '{{}}', 'advisory corroborated finding', 'HIGH', 'pkg:npm/intel-corroborated@2.0.0', 'intel-corroborated', '2.0.0', 'npm', 'package-lock.json');
"""
subprocess.run(["docker", "exec", "-i", "hexu-postgres", "psql", "-U", "hexu", "-d", PSQL_DB, "-v", "ON_ERROR_STOP=1", "-q"],
               input=sql, text=True, check=True, stdout=subprocess.DEVNULL)
cleanup["worker"] = worker_id

expected_counts = {
    "cisa-kev": 1,
    "first-epss": 1,
    "osv": 2,
    "ghsa": 2,
    "nvd": 1,
    "rustsec": 1,
    "govulndb": 1,
    "openssf-malicious": 1,
    "pypa": 1,
    "community-research": 1,
}
expected_classes = {
    "cisa-kev": "green",
    "first-epss": "restricted_review",
    "osv": "attribution",
    "ghsa": "attribution",
    "nvd": "green",
    "rustsec": "attribution",
    "govulndb": "attribution",
    "openssf-malicious": "attribution",
    "pypa": "attribution",
    "community-research": "restricted_review",
}

_, initial = call("GET", "/api/v1/intelligence/sources", operator)
if len(initial["sources"]) != len(expected_counts):
    raise AssertionError("expected 10 source definitions: " + json.dumps(initial))
call("POST", "/api/v1/intelligence/sources/not-a-source/sync", operator, expected=(404,))
for key in expected_counts:
    call("POST", f"/api/v1/intelligence/sources/{key}/sync", operator, expected=(202,))
deadline = time.time() + 40
while time.time() < deadline:
    _, current = call("GET", "/api/v1/intelligence/sources", operator)
    states = {row["key"]: row for row in current["sources"]}
    if all(states[key]["status"] == "succeeded" and states[key]["item_count"] == want for key, want in expected_counts.items()):
        break
    failures = [row["last_error"] for row in current["sources"] if row["status"] == "failed"]
    if failures:
        raise AssertionError("intelligence sync failed: " + json.dumps(failures))
    time.sleep(0.5)
else:
    raise AssertionError("timed out waiting for intelligence synchronization: " + json.dumps(current))

_, matches = call("GET", f"/api/v1/intelligence/matches?project_id={project_id}", operator)
if matches["page"]["total"] != 2 or len(matches["matches"]) != 2:
    raise AssertionError("wrong deterministic match page: " + json.dumps(matches))

by_vuln = {m["vulnerability_id"]: m for m in matches["matches"]}
exploited = by_vuln.get(vulnerability_id)
if not exploited or not exploited["kev_exploited"] or exploited["exploitation_likelihood"] != "observed_exploitation":
    raise AssertionError("exploited match wrong: " + json.dumps(matches))
if exploited["max_epss"] != 0.91 or len(exploited["signals"]) != 9:
    raise AssertionError("exploited match did not aggregate all 9 expected sources: " + json.dumps(exploited))
expected_exploited_sources = {
    "cisa-kev", "first-epss", "osv", "ghsa", "nvd", "rustsec", "govulndb", "pypa", "community-research",
}
if {s["source_key"] for s in exploited["signals"]} != expected_exploited_sources:
    raise AssertionError("exploited match missing source keys: " + json.dumps(exploited))

corroborated = by_vuln.get(corroborated_id)
if not corroborated or corroborated["kev_exploited"] or corroborated["max_epss"] is not None:
    raise AssertionError("corroborated match unexpected kev/epss: " + json.dumps(matches))
if corroborated["exploitation_likelihood"] != "advisory_corroborated":
    raise AssertionError("corroborated likelihood wrong: " + json.dumps(corroborated))
if {s["source_key"] for s in corroborated["signals"]} != {"ghsa", "osv", "openssf-malicious", "community-research"}:
    raise AssertionError("corroborated match missing research/community signals: " + json.dumps(corroborated))
if {s["confidence"] for s in corroborated["signals"]} != {"exact_scan_vulnerability_id", "exact_alias"}:
    raise AssertionError("corroborated confidence mismatch: " + json.dumps(corroborated))

for sig in exploited["signals"] + corroborated["signals"]:
    if not sig.get("evidence_url", "").startswith("https://"):
        raise AssertionError("signal missing https evidence_url: " + json.dumps(sig))

exploited_by_src = {s["source_key"]: s for s in exploited["signals"]}
corroborated_by_src = {s["source_key"]: s for s in corroborated["signals"]}
assert exploited_by_src["rustsec"]["evidence_url"] == "https://rustsec.org/advisories/RUSTSEC-2026-0001", exploited_by_src["rustsec"]
assert "https://github.com/rustsec/advisory-db/blob/main/crates/fixture/RUSTSEC-2026-0001.md" in exploited_by_src["rustsec"]["reference_urls"], exploited_by_src["rustsec"]
assert exploited_by_src["govulndb"]["evidence_url"] == "https://pkg.go.dev/vuln/GO-2026-12345", exploited_by_src["govulndb"]
assert "https://go.dev/cl/123456" in exploited_by_src["govulndb"]["reference_urls"], exploited_by_src["govulndb"]
assert corroborated_by_src["openssf-malicious"]["evidence_url"] == "https://osv.dev/vulnerability/MAL-2026-9999", corroborated_by_src["openssf-malicious"]
assert "https://openssf.org/blog/fixture-malicious-report" in corroborated_by_src["openssf-malicious"]["reference_urls"], corroborated_by_src["openssf-malicious"]
assert exploited_by_src["pypa"]["evidence_url"] == "https://osv.dev/vulnerability/PYSEC-2026-0042", exploited_by_src["pypa"]
assert "https://github.com/pypa/advisory-database/blob/main/vulns/fixture/PYSEC-2026-0042.yaml" in exploited_by_src["pypa"]["reference_urls"], exploited_by_src["pypa"]
assert corroborated_by_src["community-research"]["evidence_url"] == "https://research.example.invalid/advisories/RES-2026-0001", corroborated_by_src["community-research"]
assert corroborated_by_src["community-research"]["reference_urls"] == ["https://github.com/example/fixture-poc"], corroborated_by_src["community-research"]

source_meta = {row["key"]: row for row in current["sources"]}
for key, want_cls in expected_classes.items():
    if source_meta[key]["redistribution_class"] != want_cls:
        raise AssertionError(f"license redistribution class wrong for {key}: {source_meta[key]}")

_, pol_default = call("GET", "/api/v1/intelligence/policy", operator)
assert pol_default["policy"]["customized"] is False and pol_default["policy"]["epss_high_threshold"] == 0.5
assert corroborated.get("effective_severity") == "HIGH" and corroborated.get("priority_score") == 50
assert isinstance(corroborated.get("score_breakdown"), list) and len(corroborated["score_breakdown"]) >= 1
assert exploited.get("effective_severity") == "CRITICAL" and exploited.get("priority_score") == 100

call(
    "PUT",
    "/api/v1/intelligence/policy",
    operator,
    {"epss_high_threshold": 0.4, "epss_elevated_threshold": 0.4},
    expected=(400,),
)
_, pol_custom = call(
    "PUT",
    "/api/v1/intelligence/policy",
    operator,
    {"epss_high_threshold": 0.95, "kev_bonus": 40, "advisory_corroboration_bonus": 15},
)
assert pol_custom["policy"]["customized"] is True and pol_custom["policy"]["advisory_corroboration_bonus"] == 15

_, custom_matches = call("GET", f"/api/v1/intelligence/matches?project_id={project_id}", operator)
assert custom_matches["policy"]["customized"] is True
custom_by_vuln = {m["vulnerability_id"]: m for m in custom_matches["matches"]}
assert custom_by_vuln[corroborated_id]["priority_score"] == 60, custom_by_vuln[corroborated_id]

_, pol_reset = call("DELETE", "/api/v1/intelligence/policy", operator)
assert pol_reset["policy"]["customized"] is False
_, reset_matches = call("GET", f"/api/v1/intelligence/matches?project_id={project_id}", operator)
reset_by_vuln = {m["vulnerability_id"]: m for m in reset_matches["matches"]}
assert reset_by_vuln[corroborated_id]["priority_score"] == 50, reset_by_vuln[corroborated_id]

print("intelligence synchronization and matching verification passed")
