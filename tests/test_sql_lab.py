import json
import subprocess
import sys
import unittest

from information_security_sdk.sql_lab import run_sql_lab


class SqlLabTests(unittest.TestCase):
    def test_synthetic_comparison(self):
        result = run_sql_lab()
        self.assertTrue(result["demonstrated"])
        self.assertEqual(result["unsafe_interpolation_rows"], 2)
        self.assertEqual(result["parameterized_rows"], 0)
        self.assertEqual(result["normal_parameterized_rows"], 1)

    def test_cli(self):
        result = subprocess.run(
            [sys.executable, "-m", "information_security_sdk", "sql-lab"],
            capture_output=True, text=True, check=True,
        )
        self.assertTrue(json.loads(result.stdout)["demonstrated"])

    def test_rejects_target(self):
        result = subprocess.run(
            [sys.executable, "-m", "information_security_sdk", "sql-lab",
             "https://example.invalid"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
