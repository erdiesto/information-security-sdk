"""Synthetic regression cases for the SDK runtime policy and transaction examples."""
import sqlite3
from contextlib import closing
from dataclasses import replace

from .runtime import Access, Principal, Resource, RuntimePolicy, decide


def run_layer_cases():
    results = []

    def check(name, reference, condition):
        results.append({"check": name, "reference": reference, "status": "PASS" if condition else "FAIL"})

    principal = Principal("tenant-a", "user-a", frozenset({"read", "export", "transfer", "tool_call", "tool:lookup"}))
    resource = Resource("tenant-a", "record-a", "confidential")
    policy = RuntimePolicy(frozenset({"reports.example"}), max_records=10)
    read = Access("read", purpose="review")

    def reason(p=principal, r=resource, a=read):
        return decide(p, r, a, policy)["reason"]

    check("Cross tenant read denied", "tenant isolation", reason(r=replace(resource, tenant_id="tenant-b")) == "TENANT_MISMATCH")
    check("Unknown classification denied", "data classification", reason(r=replace(resource, classification="unknown")) == "UNKNOWN_CLASSIFICATION")
    check("Purpose required for sensitive read", "privacy", reason(a=Access("read")) == "PURPOSE_REQUIRED")
    check("Record limit enforced", "abuse", reason(a=replace(read, record_count=11)) == "RECORD_LIMIT")
    check("Boolean record count rejected", "input validation", reason(a=replace(read, record_count=True)) == "RECORD_LIMIT")
    export = Access("export", purpose="review", destination_domain="other.example", approval_verified=True)
    check("Unapproved export destination denied", "data export", reason(a=export) == "DESTINATION_DENIED")
    export = replace(export, destination_domain="reports.example", approval_verified=False)
    check("Sensitive export requires approval", "approval", reason(a=export) == "APPROVAL_REQUIRED")
    check("Restricted export denied", "data export", reason(r=replace(resource, classification="restricted"), a=replace(export, approval_verified=True)) == "RESTRICTED_EXPORT_DENIED")
    agent = replace(principal, is_agent=True, delegated_permissions=frozenset({"read"}))
    tool = Access("tool_call", purpose="review", tool_name="lookup", approval_verified=True)
    check("Agent delegation enforced", "agent permissions", reason(p=agent, a=tool) == "DELEGATION_DENIED")
    check("Tool approval required", "agent permissions", reason(a=replace(tool, approval_verified=False)) == "APPROVAL_REQUIRED")
    check("Unknown tool denied", "agent permissions", reason(a=replace(tool, tool_name="other")) == "PERMISSION_DENIED")
    check("Transfer approval required", "transaction approval", reason(a=Access("transfer", purpose="review")) == "APPROVAL_REQUIRED")

    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("CREATE TABLE grants (id TEXT PRIMARY KEY, amount INTEGER NOT NULL);")
        def grant(key, amount):
            with db:
                row = db.execute("SELECT amount FROM grants WHERE id = ?", (key,)).fetchone()
                if row:
                    return "replay" if row[0] == amount else "conflict"
                db.execute("INSERT INTO grants VALUES (?, ?)", (key, amount))
                return "created"
        check("Duplicate grant is idempotent", "business logic", grant("tx-a", 10) == "created" and grant("tx-a", 10) == "replay")
        check("Changed grant rejected", "business logic", grant("tx-a", 20) == "conflict")
        try:
            with db:
                db.execute("INSERT INTO grants VALUES (?, ?)", ("tx-b", 10))
                raise ValueError("simulated interruption")
        except ValueError:
            pass
        check("Interrupted transaction rolls back", "recovery", db.execute("SELECT 1 FROM grants WHERE id = ?", ("tx-b",)).fetchone() is None)
    return results
