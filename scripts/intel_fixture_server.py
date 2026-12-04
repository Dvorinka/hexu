#!/usr/bin/env python3
"""Small deterministic KEV/EPSS upstream fixture used only by runtime verification."""
import argparse
import gzip
import json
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

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/kev.json":
            body, kind = KEV, "application/json"
        elif self.path == "/epss.csv.gz":
            body, kind = EPSS, "application/gzip"
        else:
            self.send_error(404)
            return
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
