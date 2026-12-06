#!/usr/bin/env python3
"""Small deterministic KEV/EPSS/OSV/GHSA/NVD upstream fixture used only by runtime verification."""
import argparse
import gzip
import io
import json
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

KEV = json.dumps({
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "verify.1",
    "dateReleased": "2026-12-04T00:00:00Z",
    "count": 1,
    "vulnerabilities": [{
        "cveID": "CVE-2026-12345",
        "vendorProject": "Fixture Vendor",
        "product": "Fixture Product",
        "vulnerabilityName": "Fixture exploited vulnerability",
        "shortDescription": "Deterministic verification fixture.",
        "dateAdded": "2026-12-01",
        "dueDate": "2026-12-20",
        "requiredAction": "Apply the vendor fix.",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "Verification only.",
        "cwes": ["CWE-787"],
    }],
}).encode()
EPSS = gzip.compress(b"#model_version:verify,score_date:2026-12-04\ncve,epss,percentile\nCVE-2026-12345,0.91,0.99\n")

def build_osv_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Go/GO-2026-12345.json", json.dumps({
            "schema_version": "1.6.0",
            "id": "GO-2026-12345",
            "modified": "2026-12-05T10:00:00Z",
            "published": "2026-12-01T00:00:00Z",
            "aliases": ["CVE-2026-12345", "GHSA-2222-3333-4444"],
            "summary": "OSV fixture exploited advisory",
            "affected": [{"package": {"ecosystem": "Go", "name": "example.com/pkg"}}],
        }))
        zf.writestr("Go/GO-2026-54321.json", json.dumps({
            "schema_version": "1.6.0",
            "id": "GO-2026-54321",
            "modified": "2026-12-05T11:00:00Z",
            "published": "2026-12-02T00:00:00Z",
            "aliases": ["GHSA-5555-6666-7777"],
            "summary": "OSV advisory-only corroborated fixture",
            "affected": [{"package": {"ecosystem": "Go", "name": "example.com/other"}}],
        }))
    return buf.getvalue()

OSV = build_osv_zip()
GHSA = json.dumps([
    {
        "ghsa_id": "GHSA-2222-3333-4444",
        "cve_id": "CVE-2026-12345",
        "identifiers": [{"type": "GHSA", "value": "GHSA-2222-3333-4444"}, {"type": "CVE", "value": "CVE-2026-12345"}],
        "summary": "GHSA fixture exploited advisory",
        "severity": "critical",
        "published_at": "2026-12-01T00:00:00Z",
        "updated_at": "2026-12-05T12:00:00Z",
        "html_url": "https://github.com/advisories/GHSA-2222-3333-4444",
        "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "intel-fixture"}}],
    },
    {
        "ghsa_id": "GHSA-5555-6666-7777",
        "cve_id": None,
        "identifiers": [{"type": "GHSA", "value": "GHSA-5555-6666-7777"}],
        "summary": "GHSA advisory-only corroborated fixture",
        "severity": "high",
        "published_at": "2026-12-02T00:00:00Z",
        "updated_at": "2026-12-05T13:00:00Z",
        "html_url": "https://github.com/advisories/GHSA-5555-6666-7777",
        "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "intel-corroborated"}}],
    },
]).encode()
NVD = json.dumps({
    "format": "NVD_CVE",
    "version": "2.0",
    "timestamp": "2026-12-05T18:00:00.000",
    "vulnerabilities": [{
        "cve": {
            "id": "CVE-2026-12345",
            "vulnStatus": "Analyzed",
            "published": "2026-12-01T00:00:00.000",
            "lastModified": "2026-12-05T14:00:00.000",
            "descriptions": [{"lang": "en", "value": "NVD fixture critical vulnerability."}],
            "metrics": {
                "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
            },
            "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2026-12345"}],
        }
    }],
}).encode()

ROUTES = {
    "/kev.json": (KEV, "application/json"),
    "/epss.csv.gz": (EPSS, "application/gzip"),
    "/osv.zip": (OSV, "application/zip"),
    "/ghsa.json": (GHSA, "application/json"),
    "/nvd.json": (NVD, "application/json"),
}

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        entry = ROUTES.get(self.path)
        if not entry:
            self.send_error(404)
            return
        body, kind = entry
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        pass

parser = argparse.ArgumentParser()
parser.add_argument("--port-file", required=True)
args = parser.parse_args()
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
Path(args.port_file).write_text(str(server.server_address[1]))
try:
    server.serve_forever()
finally:
    server.server_close()
