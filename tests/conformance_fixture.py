#!/usr/bin/env python3
"""Fixtures for ci/conformance.py (docs/CLI-STANDARD.md E8): prints one JSON line with the cases, then waits for stdin to close.
Localhost only: a tiny DNS-over-HTTPS JSON server on 127.0.0.1 (--doh-url) answers example.test-style names. No real
resolver, no real host. A port that is closed again at once plays the unreachable resolver."""
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "TXT": 16, "MX": 15, "NS": 2, "SRV": 33, "DS": 43, "CAA": 257, "SOA": 6}
# (name, type) -> data; a name that is not listed is NXDOMAIN, an existing name without the type has no data
ZONE = {
    ("bucket.hyg.test", "CNAME"): ["forgotten-bucket.s3.amazonaws.com."],  # claimable cloud name that does not exist
}
EXISTS = {"hyg.test", "clean.test"}


class Doh(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        name, rtype = q["name"][0].rstrip("."), q["type"][0]
        known = name in EXISTS or any(k[0] == name for k in ZONE)
        answers = ZONE.get((name, rtype), []) if known else []
        body = json.dumps({"Status": 0 if known else 3, "AD": False, "Answer": [
            {"name": name + ".", "type": TYPES[rtype], "TTL": 60, "data": d} for d in answers]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


srv = ThreadingHTTPServer(("127.0.0.1", 0), Doh)
threading.Thread(target=srv.serve_forever, daemon=True).start()
doh = "http://127.0.0.1:%d/dns-query" % srv.server_address[1]
s = socket.socket()
s.bind(("127.0.0.1", 0))
closed = "http://127.0.0.1:%d/dns-query" % s.getsockname()[1]
s.close()
cases = {
    "clean": {"args": ["clean.test", "--subdomains", "www", "--doh-url", doh]},  # nothing resolves: INFO only
    "findings": {"args": ["hyg.test", "--subdomains", "bucket", "--doh-url", doh]},  # FAIL: claimable dangling CNAME
    "bad_input": {"args": ["clean.test", "--only-discovered", "--doh-url", doh]},
    "unreachable": {"args": ["clean.test", "--subdomains", "www", "--doh-url", closed]},
}
print(json.dumps({"cases": cases, "env": {}}), flush=True)
sys.stdin.read()
srv.shutdown()
srv.server_close()
