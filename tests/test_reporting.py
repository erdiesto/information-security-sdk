import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from information_security_sdk.protection import protect_me
from information_security_sdk.reporting import feedback_draft, render_report


class ReportingTests(unittest.TestCase):
    def test_report_and_private_feedback(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "private_name.py").write_text("eval(input())\n")
            policy = root / "security-policy.json"
            policy.write_text(json.dumps({"block_rules": ["BG001"]}))
            result = protect_me(root, policy)
            self.assertEqual(result["decision"], "BLOCKED")
            report = result["human_report"]
            for text in ("BG001", "private_name.py", "Remediation", "NOT_TESTED"):
                self.assertIn(text, report)
            draft = feedback_draft(result)
            self.assertIn("BG001", draft)
            self.assertNotIn("private_name", draft)
            self.assertNotIn(str(root), draft)
            self.assertNotIn("Dynamic code execution", draft)

    def test_cli_markdown_preserves_gate_exit(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "app.py").write_text("eval(input())\n")
            policy = root / "policy.json"
            policy.write_text('{"block_rules":["BG001"]}')
            p = subprocess.run([sys.executable, "-m", "information_security_sdk", "protect-me",
                                str(root), "--policy", str(policy), "--format", "markdown"],
                               text=True, capture_output=True)
            self.assertEqual(p.returncode, 2)
            self.assertTrue(p.stdout.startswith("# Information Security assessment"))
            self.assertIn("BLOCKED", p.stdout)

    def test_draft_does_not_render_untrusted_text(self):
        result = {"findings": [{"rule": "BAD001", "path": "PRIVATE_PATH_SENTINEL", "message": "PRIVATE_MESSAGE_SENTINEL"}]}
        draft = feedback_draft(result)
        self.assertNotIn("PRIVATE_PATH_SENTINEL", draft)
        self.assertNotIn("PRIVATE_MESSAGE_SENTINEL", draft)

    def test_empty_report_is_not_security_guarantee(self):
        self.assertIn("does not establish", render_report({"findings": []}))
