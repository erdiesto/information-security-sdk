"""Read-only mobile configuration checks and grouped evidence reports."""

import os
import plistlib
import re
import xml.etree.ElementTree as ET
from xml.parsers.expat import ExpatError
from pathlib import Path

from .analysis import IGNORED, MAX_FILE

ANDROID = "{http://schemas.android.com/apk/res/android}"

# A control is assessed only when its specific rule actually ran on a relevant file.
GROUPS = (
    ("application_code", "Application code", {
        "BG001": "Python dynamic execution", "BG002": "Shell execution",
        "BG003": "Private key markers", "BG004": "JavaScript dynamic execution"}),
    ("mobile_configuration", "Mobile configuration", {
        "MOB001": "Android debuggable flag", "MOB002": "Android cleartext flag",
        "MOB003": "Android exported components", "MOB004": "iOS arbitrary network loads",
        "MOB005": "iOS get-task-allow entitlement"}),
    ("device_integrity", "Device and reverse engineering resilience", {
        "ROOT": "Root and jailbreak behavior", "ATTEST": "Server-verified attestation",
        "DEBUG": "Debugger and instrumentation resilience", "TAMPER": "Code and resource integrity",
        "RES001": "Android release minification setting",
        "RES002": "Debugger detection reference", "RES003": "Signing verification reference",
        "RES004": "Process tracing signal reference", "RES005": "Root or jailbreak artifact reference",
        "RES006": "Loaded image inspection reference",
        "OBFUSCATION": "Release symbol and artifact exposure"}),
    ("game_economy", "Game integrity", {
        "GAME001": "Unity local preference writes",
        "GME001": "Godot resource packs", "GME002": "Godot RPC peer permissions",
        "GME003": "Unity economy preferences", "GME004": "Unity asset bundles",
        "GME005": "Unity RPC ownership", "GME006": "Unreal server RPC review", "AUTHORITY": "Server-authoritative game state",
        "REPLAY": "Replay and duplicate rewards", "BOT": "Automation and abuse controls"}),
    ("query_security", "Database query security", {
        "SQL001": "Python dynamic SQL construction", "SQL002": "JavaScript SQL interpolation"}),
    ("information_disclosure", "Information disclosure", {
        "DISC001": "Potential host information returned", "DISC002": "Potential system user information returned",
        "DISC101": "Internal addresses and hostnames in responses", "DISC102": "Paths and stack traces in responses",
        "DISC103": "Potential user or credential fields in responses", "DISC104": "Versioned server banners"}),
    ("data_and_transport", "Data and transport", {
        "STORAGE": "Secure storage and backups", "TLS": "TLS and certificate validation",
        "FIN001": "Python TLS verification overrides", "FIN002": "JavaScript TLS verification overrides",
        "PINNING": "Certificate or public key pinning evidence",
        "LINKS": "Deep links and platform entry points"}),
    ("fintech", "Banking and fintech", {
        "TX_AUTH": "Transaction-specific authorization", "TX_REPLAY": "Replay and idempotency",
        "TX_LIMITS": "Limits and fraud controls", "SESSION": "Session and account isolation",
        "AUDIT": "Financial audit trail", "PRIVACY": "Sensitive data minimization"}),
    ("ai_and_access", "AI and access controls", {
        "TENANT": "Tenant isolation", "TOOLS": "Agent tool permissions",
        "INJECTION": "Prompt injection and data boundaries"}),
    ("dynamic", "Dynamic checks", {"DYN001": "Configured loopback probe"}),
)


def release_minification(source):
    """Inspect explicit settings in a conventional Gradle buildTypes/release block."""
    pattern = r"""//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_]\w*|[^\s]"""
    tokens = [m for m in re.finditer(pattern, source) if not m.group().startswith(("//", "/*"))]
    stack = []
    for index, token in enumerate(tokens):
        value = token.group()
        previous = tokens[index - 1].group() if index else ""
        if value == "{":
            stack.append(previous)
        elif value == "}":
            if stack:
                stack.pop()
        elif value in {"isMinifyEnabled", "minifyEnabled"} and stack[-2:] == ["buildTypes", "release"]:
            following = [t.group() for t in tokens[index + 1:index + 3]]
            setting = following[1] if len(following) > 1 and following[0] == "=" else following[0] if following else ""
            if setting in {"true", "false"}:
                yield setting == "true", source.count("\n", 0, token.start()) + 1


def scan_platforms(root: Path, observations=None):
    observations = observations if observations is not None else []
    root = root.resolve()
    findings, warnings, checked = [], [], set()

    def add(rule, severity, path, message, remediation, line=None):
        findings.append(dict(rule=rule, severity=severity, path=path, line=line,
                             message=message, remediation=remediation, status="candidate"))

    def onerror(error):
        warnings.append(f"Directory unreadable: {error.filename}")

    for directory, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
        base = Path(directory)
        dirs[:] = [d for d in dirs if d not in IGNORED and not (base / d).is_symlink()]
        for name in sorted(names):
            path = base / name
            if name not in {"AndroidManifest.xml", "Info.plist", "build.gradle", "build.gradle.kts", "network_security_config.xml"} and path.suffix.lower() not in {".entitlements", ".cs"}:
                continue
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                warnings.append(f"Symlink file skipped: {rel}")
                continue
            try:
                if path.stat().st_size > MAX_FILE:
                    warnings.append(f"File exceeds size limit: {rel}")
                    continue
                data = path.read_bytes()
                if name == "AndroidManifest.xml":
                    if b"<!DOCTYPE" in data.replace(b"\x00", b"").upper() or b"<!ENTITY" in data.replace(b"\x00", b"").upper():
                        raise ValueError("DTD not supported")
                    manifest = ET.fromstring(data)
                    if manifest.tag != "manifest":
                        raise ValueError("Not an Android manifest")
                    app = manifest.find("application")
                    if app is None:
                        warnings.append(f"Android application element missing: {rel}")
                        continue
                    checked.update(("MOB001", "MOB002", "MOB003"))
                    for attr, rule, message in (
                        ("debuggable", "MOB001", "Application explicitly enables debugging"),
                        ("usesCleartextTraffic", "MOB002", "Application explicitly permits cleartext traffic"),
                    ):
                        if app.get(ANDROID + attr, "").lower() == "true":
                            add(rule, "high", rel, message, "Review the merged release manifest and restrict the setting.")
                    for component in app:
                        if component.tag not in {"activity", "activity-alias", "service", "receiver", "provider"}:
                            continue
                        if (component.get(ANDROID + "exported", "").lower() == "true"
                            and not component.get(ANDROID + "permission")
                            and not app.get(ANDROID + "permission")):
                            add("MOB003", "medium", rel,
                                f"Exported {component.tag} without an explicit permission",
                                "Confirm intended public access and enforce authorization where needed.")
                elif name == "network_security_config.xml":
                    if b"<!DOCTYPE" in data.replace(b"\x00", b"").upper() or b"<!ENTITY" in data.replace(b"\x00", b"").upper():
                        raise ValueError("DTD not supported")
                    config = ET.fromstring(data)
                    if config.tag != "network-security-config":
                        raise ValueError("Invalid network security config")
                    checked.add("PINNING")
                    if config.find(".//pin-set") is not None:
                        observations.append(dict(control="PINNING", path=rel, line=None,
                            evidence="Android pin-set declaration", confidence="static_reference"))
                elif name == "Info.plist" or path.suffix.lower() == ".entitlements":
                    obj = plistlib.loads(data)
                    if not isinstance(obj, dict):
                        raise ValueError("Expected a dictionary")
                    if name == "Info.plist":
                        checked.update(("MOB004", "PINNING"))
                        ats = obj.get("NSAppTransportSecurity", {})
                        if isinstance(ats, dict) and isinstance(ats.get("NSPinnedDomains"), dict) and ats["NSPinnedDomains"]:
                            observations.append(dict(control="PINNING", path=rel, line=None,
                                evidence="Apple NSPinnedDomains declaration", confidence="static_reference"))
                        if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
                            add("MOB004", "high", rel, "App Transport Security allows arbitrary loads",
                                "Use HTTPS and narrowly scoped exceptions where necessary.")
                    else:
                        checked.add("MOB005")
                        if obj.get("get-task-allow") is True or obj.get("com.apple.security.get-task-allow") is True:
                            add("MOB005", "high", rel, "Debugging entitlement is enabled",
                                "Verify that the signed distribution artifact excludes this entitlement.")
                elif name in {"build.gradle", "build.gradle.kts"}:
                    for enabled, line in release_minification(data.decode("utf-8")):
                        checked.add("RES001")
                        if not enabled:
                            add("RES001", "info", rel, "Release minification is explicitly disabled",
                                "Review the threat model and release mapping/symbol handling.", line)
                else:
                    source = data.decode("utf-8")
                    checked.add("GAME001")
                    for number, line in enumerate(source.splitlines(), 1):
                        if re.search(r"\bPlayerPrefs\s*\.\s*Set(?:String|Int|Float)\s*\(", line):
                            add("GAME001", "info", rel, "Unity PlayerPrefs write detected",
                                "Check whether sensitive or authoritative state is stored locally.", number)
            except (OSError, ValueError, UnicodeError, ET.ParseError, ExpatError, plistlib.InvalidFileException) as error:
                warnings.append(f"Platform file could not be parsed: {rel} ({type(error).__name__})")
    return findings, warnings, checked


def grouped_report(findings, checked, warnings, observations=None):
    observations = observations or []
    groups = []
    for group_id, title, rules in GROUPS:
        controls = []
        for rule, label in rules.items():
            matches = [f for f in findings if f["rule"] == rule]
            active = matches
            evidence = [o for o in observations if o["control"] == rule]
            status = ("FINDINGS" if active else "STATIC_REFERENCE" if evidence else
                      "NO_STATIC_REFERENCE_FOUND" if rule == "PINNING" and rule in checked else
                      "CHECKED_NO_FINDINGS" if rule in checked else "NOT_ASSESSED")
            controls.append(dict(id=rule, name=label, status=status, findings=matches, observations=evidence))
        groups.append(dict(id=group_id, name=title, controls=controls))
    known = {rule for _, _, rules in GROUPS for rule in rules}
    other = [f for f in findings if f["rule"] not in known]
    return dict(groups=groups, other_findings=other, coverage_warnings=warnings,
                note="Static matches are candidates. References do not prove runtime protection.")
