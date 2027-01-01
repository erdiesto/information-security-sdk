import tempfile
import unittest
from pathlib import Path

from information_security_sdk.agents import assess
from information_security_sdk.rate_limit import RateLimiter


class QueryAndLimitTests(unittest.TestCase):
    def test_sql_candidates_and_parameterized_query(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                'def bad(cursor, name):\n'
                '    sql = f"SELECT * FROM users WHERE name = {name}"\n'
                '    cursor.execute(sql)\n'
                'def good(cursor, name):\n'
                '    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))\n')
            (root / "app.js").write_text('db.query(`SELECT * FROM users WHERE id = ${id}`);')
            result = assess(root, None, {"block_rules": ["SQL001", "SQL002"]})
            self.assertEqual(result["decision"], "BLOCKED")
            self.assertEqual([f["rule"] for f in result["findings"]].count("SQL001"), 1)
            self.assertIn("SQL002", {f["rule"] for f in result["findings"]})

    def test_rate_limit_capacity_refill_and_key_bound(self):
        now = [0.0]
        limiter = RateLimiter(capacity=2, refill_per_second=1, max_keys=1, clock=lambda: now[0])
        self.assertTrue(limiter.allow("user"))
        self.assertTrue(limiter.allow("user"))
        self.assertFalse(limiter.allow("user"))
        self.assertFalse(limiter.allow("other"))
        now[0] = 1
        self.assertTrue(limiter.allow("user"))
        now[0] = 3
        self.assertTrue(limiter.allow("other"))
        self.assertFalse(limiter.allow(""))
