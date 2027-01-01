import plistlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from information_security_sdk.agents import assess
from information_security_sdk.fintech_policy import Transaction, TransactionApproval, evaluate_transaction


def control(result, rule):
    return next(c for g in result["report"]["groups"] for c in g["controls"] if c["id"] == rule)


class FintechTests(unittest.TestCase):
    def test_pinning_is_reference_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "network_security_config.xml"
            config.write_text('<network-security-config><domain-config><pin-set>'
                              '<pin digest="SHA-256">example</pin></pin-set>'
                              '</domain-config></network-security-config>')
            result = assess(root, None, {"block_rules": []})
            self.assertEqual(control(result, "PINNING")["status"], "STATIC_REFERENCE")
            config.write_text("<network-security-config/>")
            result = assess(root, None, {"block_rules": []})
            self.assertEqual(control(result, "PINNING")["status"], "NO_STATIC_REFERENCE_FOUND")
            (root / "Info.plist").write_bytes(plistlib.dumps({"NSAppTransportSecurity": {"NSPinnedDomains": {"example.test": {}}}}))
            self.assertEqual(control(assess(root, None, {"block_rules": []}), "PINNING")["status"],
                             "STATIC_REFERENCE")

    def test_review_expiry_and_file_change(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "client.py"
            source.write_text("import requests\nrequests.get('https://example.test', verify=False)\n")
            policy = {"block_rules": ["FIN001"]}
            result = assess(root, None, policy)
            self.assertEqual(result["decision"], "BLOCKED")
            fingerprint = result["findings"][0]["fingerprint"]
            today = datetime.now(timezone.utc).date()
            review = {"fingerprint": fingerprint, "reason": "Reviewed test-only fixture",
                      "expires": (today + timedelta(days=1)).isoformat()}
            policy["false_positives"] = [review]
            result = assess(root, None, policy)
            self.assertEqual(result["decision"], "BLOCKED")
            self.assertEqual(result["findings"][0]["status"], "review_claim_unverified")
            self.assertEqual(control(result, "FIN001")["status"], "FINDINGS")
            review["expires"] = (today - timedelta(days=1)).isoformat()
            self.assertEqual(assess(root, None, policy)["decision"], "BLOCKED")
            review["expires"] = (today + timedelta(days=1)).isoformat()
            source.write_text(source.read_text() + "# changed\n")
            self.assertEqual(assess(root, None, policy)["decision"], "BLOCKED")

    def test_unsafe_js_and_invalid_review(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "client.js").write_text("const options = { rejectUnauthorized: false };")
            result = assess(root, None, {"block_rules": ["FIN002"]})
            self.assertEqual(result["decision"], "BLOCKED")
            with self.assertRaises(ValueError):
                assess(root, None, {"block_rules": [], "false_positives": [{"reason": "missing fields"}]})

    def test_transaction_approval_binding(self):
        transaction = Transaction("tx1", "user1", "a", "b", 100, "TRY")
        approval = TransactionApproval(transaction, 200)
        def decide(request, **overrides):
            options = dict(now=100, already_processed=False, limit_minor=500)
            options.update(overrides)
            return evaluate_transaction(request, approval, **options)["decision"]
        self.assertEqual(decide(transaction), "ALLOW")
        self.assertEqual(decide(transaction, already_processed=True), "DENY")
        self.assertEqual(decide(transaction, now=201), "DENY")
        self.assertEqual(decide(transaction, limit_minor=99), "DENY")
        self.assertEqual(decide(Transaction("tx1", "user1", "a", "c", 100, "TRY")), "DENY")
