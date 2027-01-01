import tempfile
import unittest
from pathlib import Path

from information_security_sdk.agents import assess
from information_security_sdk.disclosure import signal_rules


class DisclosureTests(unittest.TestCase):
    def test_private_and_personal_signals_without_values(self):
        self.assertEqual(signal_rules("public 8.8.8.8 example.com"), set())
        self.assertIn("DISC101", signal_rules("backend.internal 10.0.0.4"))
        self.assertIn("DISC101", signal_rules("fd00::1"))
        self.assertIn("DISC102", signal_rules("/Users/alice/app.py Traceback (most recent call last)"))
        self.assertIn("DISC103", signal_rules('{"username":"alice"}'))
        self.assertIn("DISC103", signal_rules('{"access_token":"secret-value"}'))

    def test_source_candidates_and_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("import socket, getpass\ndef info():\n"
                                         "    host = socket.gethostname()\n"
                                         "    return {'host': host, 'user': getpass.getuser()}\n")
            result = assess(root, None, {"block_rules": ["DISC001", "DISC002"]})
            self.assertEqual(result["decision"], "BLOCKED")
            self.assertEqual({f["rule"] for f in result["findings"]}, {"DISC001", "DISC002"})
            self.assertTrue(all(f["status"] != "PASS" for f in result["findings"]))
