"""Server-side access decisions. Inputs must come from trusted server state."""

from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    subject_id: str
    permissions: frozenset[str]
    is_agent: bool = False
    delegated_permissions: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class Resource:
    tenant_id: str
    resource_id: str
    classification: str


@dataclass(frozen=True)
class Access:
    action: str
    purpose: str = ""
    record_count: int = 1
    destination_domain: str = ""
    tool_name: str = ""
    approval_verified: bool = False


@dataclass(frozen=True)
class RuntimePolicy:
    export_domains: frozenset[str] = field(default_factory=frozenset)
    max_records: int = 100


def domain(value):
    if not isinstance(value, str) or not value or value.endswith("."):
        return ""
    try:
        value = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return ""
    labels = value.split(".")
    if len(value) > 253 or len(labels) < 2 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
    ):
        return ""
    return value


def decide(principal: Principal, resource: Resource, access: Access, policy: RuntimePolicy):
    def deny(reason):
        return {"allowed": False, "reason": reason}
    if not principal.tenant_id or not principal.subject_id or not resource.resource_id or principal.tenant_id != resource.tenant_id:
        return deny("TENANT_MISMATCH")
    if resource.classification not in {"public", "internal", "confidential", "restricted"}:
        return deny("UNKNOWN_CLASSIFICATION")
    if access.action not in {"read", "export", "tool_call", "transfer"}:
        return deny("UNKNOWN_ACTION")
    required = {access.action}
    if access.action == "tool_call":
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", access.tool_name):
            return deny("INVALID_TOOL")
        required.add("tool:" + access.tool_name)
    if not required.issubset(principal.permissions):
        return deny("PERMISSION_DENIED")
    if principal.is_agent and not required.issubset(principal.delegated_permissions):
        return deny("DELEGATION_DENIED")
    if type(access.record_count) is not int or not 1 <= access.record_count <= policy.max_records:
        return deny("RECORD_LIMIT")
    sensitive = resource.classification in {"confidential", "restricted"}
    if sensitive and not access.purpose.strip():
        return deny("PURPOSE_REQUIRED")
    if access.action == "export":
        destination = domain(access.destination_domain)
        allowed = {domain(item) for item in policy.export_domains} - {""}
        if not destination or destination not in allowed:
            return deny("DESTINATION_DENIED")
        if resource.classification == "restricted":
            return deny("RESTRICTED_EXPORT_DENIED")
    if (sensitive and access.action == "export") or access.action in {"transfer", "tool_call"}:
        if access.approval_verified is not True:
            return deny("APPROVAL_REQUIRED")
    return {"allowed": True, "reason": "POLICY_ALLOWED"}


class AuditLog:
    """HMAC chained decision records. Keep the key and trusted head outside this database."""

    def __init__(self, path, key: bytes):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("Audit key must contain at least 32 bytes")
        self.key = key
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        self.db = sqlite3.connect(path, timeout=10)
        self.db.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL, mac TEXT NOT NULL)")
        self.db.commit()

    def _mac(self, data):
        return hmac.new(self.key, data.encode(), hashlib.sha256).hexdigest()

    def record(self, principal, resource, access, decision):
        pseudonym = lambda kind, value: self._mac(kind + ":" + value)
        event = {"time": int(time.time()), "tenant": pseudonym("tenant", principal.tenant_id),
                 "subject": pseudonym("subject", principal.tenant_id + ":" + principal.subject_id),
                 "resource": pseudonym("resource", resource.tenant_id + ":" + resource.resource_id),
                 "action": access.action, "agent": principal.is_agent, **decision}
        try:
            self.db.execute("BEGIN IMMEDIATE")
            last = self.db.execute("SELECT seq, mac FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            seq, previous = (last[0] + 1, last[1]) if last else (1, "")
            payload = json.dumps(event, sort_keys=True, separators=(",", ":"))
            mac = self._mac(f"{seq}:{previous}:{payload}")
            self.db.execute("INSERT INTO events VALUES (?, ?, ?)", (seq, payload, mac))
            self.db.commit()
            return mac
        except Exception:
            self.db.rollback()
            raise

    def verify(self, expected_head=None):
        previous, sequence = "", 0
        for seq, payload, mac in self.db.execute("SELECT seq, payload, mac FROM events ORDER BY seq"):
            if seq != sequence + 1 or not hmac.compare_digest(mac, self._mac(f"{seq}:{previous}:{payload}")):
                return False
            previous, sequence = mac, seq
        return expected_head is None or hmac.compare_digest(previous, expected_head)

    def close(self):
        self.db.close()


def protect_access(principal, resource, access, policy, audit=None):
    decision = decide(principal, resource, access, policy)
    if audit is not None:
        audit.record(principal, resource, access, decision)
    return decision
