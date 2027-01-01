import tempfile
import unittest
from pathlib import Path

from information_security_sdk import Access, AuditLog, Principal, Resource, RuntimePolicy, protect_access
from information_security_sdk.mcp import call, handle, scoped
from information_security_sdk.protection import protect_me


class RuntimeSecurityTests(unittest.TestCase):
    def setUp(self):
        self.principal = Principal("a", "user", frozenset({"read", "export", "tool_call", "tool:report"}))
        self.resource = Resource("a", "report", "confidential")
        self.policy = RuntimePolicy(frozenset({"example.com"}), 10)

    def test_tenant_isolation(self):
        result = protect_access(self.principal, Resource("b", "report", "internal"), Access("read"), self.policy)
        self.assertEqual(result["reason"], "TENANT_MISMATCH")

    def test_export_requires_destination_and_approval(self):
        request = Access("export", purpose="reporting", destination_domain="example.com")
        self.assertEqual(protect_access(self.principal, self.resource, request, self.policy)["reason"], "APPROVAL_REQUIRED")
        approved = Access("export", purpose="reporting", destination_domain="example.com", approval_verified=True)
        self.assertTrue(protect_access(self.principal, self.resource, approved, self.policy)["allowed"])
        other = Access("export", purpose="reporting", destination_domain="example.com.evil.test", approval_verified=True)
        self.assertEqual(protect_access(self.principal, self.resource, other, self.policy)["reason"], "DESTINATION_DENIED")

    def test_agent_needs_delegation_and_approval(self):
        agent = Principal("a", "agent", self.principal.permissions, True, frozenset({"tool_call"}))
        request = Access("tool_call", purpose="reporting", tool_name="report", approval_verified=True)
        self.assertEqual(protect_access(agent, self.resource, request, self.policy)["reason"], "DELEGATION_DENIED")
        delegated = Principal("a", "agent", self.principal.permissions, True, frozenset({"tool_call", "tool:report"}))
        self.assertTrue(protect_access(delegated, self.resource, request, self.policy)["allowed"])

    def test_audit_detects_tampering_and_truncation_with_anchor(self):
        with tempfile.TemporaryDirectory() as directory:
            log = AuditLog(Path(directory) / "audit.db", b"k" * 32)
            try:
                head = log.record(self.principal, self.resource, Access("read"), {"allowed": True, "reason": "POLICY_ALLOWED"})
                self.assertTrue(log.verify(head))
                log.db.execute("UPDATE events SET payload = '{}' WHERE seq = 1")
                log.db.commit()
                self.assertFalse(log.verify(head))
                log.db.execute("DELETE FROM events")
                log.db.commit()
                self.assertFalse(log.verify(head))
            finally:
                log.close()

    def test_workspace_scope_and_protect_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            with self.assertRaises(ValueError):
                scoped(root, "../outside")
            (root / "app").mkdir()
            (root / "app" / "service.py").write_text("value = 1\n")
            (root / "security-policy.json").write_text('{"block_rules": ["BG001"], "block_incomplete": true}')
            self.assertEqual(protect_me(root / "app", root / "security-policy.json")["decision"], "PASSED")
            self.assertEqual(call(root, "protect_me", {"path": "app"})["decision"], "PASSED")
            response = handle(root, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertIn("protect_me", {tool["name"] for tool in response["result"]["tools"]})
            (root / "app" / "service.py").write_text("value = eval('1')\n")
            self.assertEqual(protect_me(root / "app", root / "security-policy.json")["decision"], "BLOCKED")
            self.assertEqual(call(root, "protect_me", {"path": "app"})["decision"], "BLOCKED")


if __name__ == "__main__":
    unittest.main()
