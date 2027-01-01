"""Review plans and bounded configuration indicators. No network access."""
import re

from .analysis import files_under

# A matching rule is a candidate, never proof of a successful test.
LAYERS = [
    ("Identity and sessions", "Test expiry, revocation, MFA and recovery using synthetic accounts.", "Session lifecycle and negative test results", ()),
    ("Authorization and tenancy", "Test object and function access across distinct test identities.", "Role and tenant matrix with denied requests", ()),
    ("Injection and execution", "Trace untrusted input to query, command and code sinks.", "Source flow and isolated regression tests", ("SQL001", "SQL002", "BG001", "BG002", "BG004")),
    ("Business logic and concurrency", "Test duplicate submissions, ordering, races and idempotency.", "Transaction invariants and concurrent test results", ()),
    ("API and browser boundaries", "Review object fields, CSRF, output encoding and URL fetching.", "Endpoint inventory and negative integration tests", ()),
    ("Cryptography and transport", "Review key management, TLS validation and pinning where applicable.", "Configuration and scoped transport tests", ("MOB002", "FIN001", "FIN002")),
    ("Privacy and disclosure", "Check logs, error responses and data minimization.", "Redacted samples and retention configuration", ("DISC001", "DISC002", "DISC101", "DISC102", "DISC103", "DISC104")),
    ("Availability and abuse", "Verify rate limits, quotas, timeouts and recovery in staging.", "Bounded load results and service limits", ()),
    ("Mobile resilience", "Review exported components, storage, signing and device trust signals.", "Release manifest, signing and device test evidence", ("MOB003", "MOB004", "MOB005", "RES001", "RES002", "RES003", "RES004", "RES005", "RES006")),
    ("Reverse engineering resilience", "Review shipped secrets, debug settings and server trust boundaries.", "Release artifact review and threat model", ("RES002", "RES003", "RES004", "RES005", "RES006", "BG003")),
    ("Game integrity and purchases", "Verify server authority, receipt validation and duplicate grants.", "Store sandbox and interruption tests", ("GME001", "GME002", "GME003", "GME004", "GME005", "GME006", "GME007")),
    ("Fintech transactions", "Verify recipient and amount binding, replay protection and approval.", "Transaction state and negative test evidence", ()),
    ("AI and agent permissions", "Test prompt injection, tool scope, delegation and approval boundaries.", "Synthetic adversarial cases and server decisions", ()),
    ("RAG and memory integrity", "Test tenant isolation, poisoned documents and retrieval provenance.", "Retrieval traces with synthetic tenant data", ()),
    ("Cloud and infrastructure", "Review public ingress, identity permissions and secret access.", "IaC review and deployed configuration evidence", ("CFG004",)),
    ("Containers and orchestration", "Review privilege, host access and image provenance.", "Deployment manifests and runtime configuration", ("CFG001", "CFG002", "CFG003")),
    ("CI and supply chain", "Review workflow permissions, dependency pinning and provenance.", "Workflow review, dependency inventory and attestations", ("CFG005", "CFG006")),
    ("Detection and incident response", "Verify alert delivery, audit integrity and recovery procedures.", "Synthetic alert and recovery exercise records", ()),
    ("Resilience and recovery", "Test backup restoration and failure isolation in a test environment.", "Restore evidence and recovery objectives", ()),
]


def layer_coverage(findings):
    entries = []
    for name, test, evidence, rules in LAYERS:
        matches = sorted({f["rule"] for f in findings if f.get("rule") in rules})
        entries.append({"name": name, "status": "CANDIDATE" if matches else "NOT_TESTED",
                        "candidate_rules": matches, "verification": test, "evidence_needed": evidence})
    return entries


CONFIG_RULES = [
    ("CFG001", "high", "Container runs as root explicitly", "Use a non-root user and verify the final image.", "dockerfile", r"^\s*USER\s+(?:root|0)(?:\s|$)"),
    ("CFG002", "high", "Privileged compose service declared", "Remove privileged mode or document and constrain its necessity.", "compose", r"^\s*privileged\s*:\s*true\s*(?:#.*)?$"),
    ("CFG003", "high", "Host network mode declared in compose", "Review host network access and isolate the service where possible.", "compose", r"^\s*network_mode\s*:\s*['\"]?host['\"]?\s*(?:#.*)?$"),
    ("CFG004", "medium", "Unrestricted IPv4 CIDR in Terraform", "Review the associated resource, ports and intended exposure.", "terraform", r'["\']0\.0\.0\.0/0["\']'),
    ("CFG005", "high", "Workflow requests write-all permissions", "Grant the minimum required workflow permissions.", "workflow", r"^\s*permissions\s*:\s*write-all\s*(?:#.*)?$"),
    ("CFG006", "medium", "Workflow uses pull_request_target", "Review untrusted checkout and token exposure in this workflow.", "workflow", r"^\s*pull_request_target\s*:(?:\s*.*)$"),
]


def scan_configs(root):
    findings, warnings = [], []
    for path, source in files_under(root, {".yml", ".yaml", ".tf", ".dockerfile"}, warnings):
        kinds = set()
        lower = path.lower()
        if "compose" in lower.rsplit("/", 1)[-1] and lower.endswith((".yml", ".yaml")):
            kinds.add("compose")
        if lower.endswith(".tf"):
            kinds.add("terraform")
        if lower.startswith(".github/workflows/") and lower.endswith((".yml", ".yaml")):
            kinds.add("workflow")
        for number, line in enumerate(source.splitlines(), 1):
            for rule, severity, message, fix, kind, pattern in CONFIG_RULES:
                if kind in kinds and re.search(pattern, line, re.IGNORECASE):
                    findings.append(dict(rule=rule, severity=severity, path=path, line=number,
                                         message=message, remediation=fix, status="candidate"))
    # Dockerfile has no suffix, so handle it through a separate bounded reader.
    import os
    from pathlib import Path
    from .analysis import IGNORED, MAX_FILE
    base = Path(root).resolve()
    for directory, dirs, names in os.walk(base, followlinks=False):
        dirs[:] = [d for d in dirs if d not in IGNORED and not (Path(directory) / d).is_symlink()]
        for name in names:
            if name != "Dockerfile" and not name.startswith("Dockerfile."):
                continue
            file = Path(directory) / name
            relative = file.relative_to(base).as_posix()
            try:
                if file.is_symlink() or file.stat().st_size > MAX_FILE:
                    warnings.append(f"Skipped Dockerfile: {relative}")
                    continue
                for number, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
                    rule, severity, message, fix, _, pattern = CONFIG_RULES[0]
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append(dict(rule=rule, severity=severity, path=relative, line=number,
                                             message=message, remediation=fix, status="candidate"))
            except (OSError, UnicodeError):
                warnings.append(f"Unreadable Dockerfile: {relative}")
    return findings, warnings
