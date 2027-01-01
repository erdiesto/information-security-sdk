import tempfile
import unittest
from pathlib import Path

from information_security_sdk.agents import assess
from information_security_sdk.resilience_checks import scan_resilience


class ResilienceSignalTests(unittest.TestCase):
    def test_references_do_not_prove_enforcement(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "Signals.kt").write_text(
                'Debug.isDebuggerConnected()\nval s = "TracerPid:"\n')
            observations, warnings = scan_resilience(root)
            self.assertFalse(warnings)
            self.assertEqual({o["control"] for o in observations}, {"RES002", "RES004"})
            result = assess(root, None, {"block_rules": [], "block_incomplete": False})
            controls = {c["id"]: c for g in result["report"]["groups"] for c in g["controls"]}
            self.assertEqual(controls["RES002"]["status"], "STATIC_REFERENCE")
            self.assertEqual(controls["DEBUG"]["status"], "NOT_ASSESSED")
            self.assertEqual(controls["RES003"]["status"], "NOT_ASSESSED")
