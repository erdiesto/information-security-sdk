import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from information_security_sdk.agents import assess
from information_security_sdk.owasp_coverage import (
    HSTS_ASVS, HSTS_TEST, build_coverage, catalog, coverage_gate, hsts_scope, valid_hsts,
)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        if self.path == "/good":
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.end_headers()
        if self.path == "/leak":
            self.wfile.write(b'{"hostname":"db.internal","username":"alice"}')

    def log_message(self, *args):
        pass


class CoverageTests(unittest.TestCase):
    def test_catalog_and_static_evidence(self):
        entries = catalog()["entries"]
        self.assertEqual(len(entries), 759)
        self.assertEqual(len({e["id"] for e in entries}), len(entries))
        coverage = build_coverage([{"rule": "FIN001", "path": "a.py", "line": 1}])
        rows = {r["id"]: r for r in coverage["entries"]}
        self.assertEqual(rows["ASVS:5.0.0:V12.3.2"]["status"], "CANDIDATE")
        self.assertEqual(rows[HSTS_TEST]["status"], "NOT_TESTED")
        self.assertEqual(rows[HSTS_ASVS]["status"], "NOT_TESTED")

    def test_scope_validation(self):
        for origin in ("https://example.com", "http://127.0.0.1", "https://127.0.0.1:0",
                       "https://user@127.0.0.1", "https://127.0.0.1/path"):
            with self.assertRaises(ValueError):
                hsts_scope({"origin": origin, "paths": ["/"]})
        with self.assertRaises(ValueError):
            hsts_scope({"origin": "https://127.0.0.1", "paths": ["//other"]})
        self.assertFalse(valid_hsts(["max-age=31536000; max-age=0; includeSubDomains"]))
        self.assertFalse(valid_hsts(["max-age=0; includeSubDomains"]))

    @unittest.skipUnless(shutil.which("openssl"), "openssl is needed for local TLS integration")
    def test_real_tls_execution_and_scoped_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert, key = root / "cert.pem", root / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", str(key), "-out", str(cert), "-days", "1",
                            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                           check=True, capture_output=True)
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                (root / "app.py").write_text("x = 1\n")
                scope = {"origin": f"https://127.0.0.1:{server.server_port}", "paths": ["/good"]}
                policy = {"block_rules": [], "require_owasp": {HSTS_TEST: scope}}
                untrusted = assess(root, None, policy, hsts_manifest=scope)
                self.assertEqual(untrusted["decision"], "BLOCKED")
                result = assess(root, None, policy, hsts_manifest=scope, ca_file=cert)
                self.assertEqual(result["decision"], "PASSED")
                rows = {r["id"]: r for r in result["report"]["owasp"]["entries"]}
                self.assertEqual(rows[HSTS_TEST]["status"], "PASS")
                self.assertEqual(rows[HSTS_ASVS]["status"], "CANDIDATE")
                bad_scope = {**scope, "paths": ["/bad", "/good"]}
                failed = assess(root, None, policy, hsts_manifest=bad_scope, ca_file=cert)
                self.assertEqual(failed["decision"], "BLOCKED")
                self.assertEqual(coverage_gate(result["report"]["owasp"],
                                 {"require_owasp": {HSTS_TEST: bad_scope}}), [HSTS_TEST])
                disclosure_scope = {**scope, "paths": ["/leak"]}
                disclosure = assess(root, None, {"block_rules": ["DISC101"]},
                                    ca_file=cert, disclosure_manifest=disclosure_scope)
                self.assertEqual(disclosure["decision"], "BLOCKED")
                self.assertEqual({f["rule"] for f in disclosure["findings"]}, {"DISC101", "DISC103", "DISC104"})
                import json
                serialized = json.dumps(disclosure)
                self.assertNotIn("db.internal", serialized)
                self.assertNotIn("alice", serialized)
            finally:
                server.shutdown()
                server.server_close()
                thread.join()
