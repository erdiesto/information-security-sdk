import tempfile
import unittest
from pathlib import Path

from information_security_sdk.layer_lab import run_layer_cases
from information_security_sdk.security_layers import layer_coverage, scan_configs


class SecurityLayersTests(unittest.TestCase):
    def test_config_candidates_and_no_secret_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text("FROM example\nUSER root\n")
            (root / "compose.yml").write_text("privileged: true\nnetwork_mode: host\n")
            (root / "main.tf").write_text('cidr = "0.0.0.0/0"\n')
            workflow = root / ".github/workflows/ci.yml"
            workflow.parent.mkdir(parents=True)
            workflow.write_text("permissions: write-all\non:\n  pull_request_target:\n")
            findings, warnings = scan_configs(root)
            self.assertFalse(warnings)
            self.assertEqual({f["rule"] for f in findings}, {f"CFG00{i}" for i in range(1, 7)})
            self.assertTrue(all(f["status"] == "candidate" for f in findings))
            self.assertNotIn("0.0.0.0/0", str(findings))

    def test_layers_never_infer_pass(self):
        empty = layer_coverage([])
        self.assertEqual(len(empty), 19)
        self.assertTrue(all(e["status"] == "NOT_TESTED" for e in empty))
        entries = layer_coverage([{"rule": "CFG002"}])
        self.assertEqual(next(e for e in entries if e["name"] == "Containers and orchestration")["status"], "CANDIDATE")
        self.assertFalse(any(e["status"] == "PASS" for e in entries))

    def test_synthetic_runtime_cases(self):
        cases = run_layer_cases()
        self.assertGreaterEqual(len(cases), 15)
        self.assertTrue(all(c["status"] == "PASS" for c in cases))
