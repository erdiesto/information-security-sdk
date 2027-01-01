"""Candidate information disclosure checks without retaining sensitive values."""

import ast
import http.client
import ipaddress
import re
import ssl
from urllib.parse import urlsplit

from .analysis import files_under
from .owasp_coverage import hsts_scope

LIMIT = 65_536
PRIVATE_V4 = tuple(ipaddress.ip_network(n) for n in
                   ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"))
PRIVATE_V6 = tuple(ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10", "::1/128"))


def signal_rules(text):
    """Return categories only. Do not return matched values or response bodies."""
    signals = set()
    for value in re.findall(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.])", text):
        try:
            address = ipaddress.ip_address(value)
            if any(address in network for network in PRIVATE_V4):
                signals.add("DISC101")
        except ValueError:
            pass
    for value in re.findall(r"(?<![\w:])[0-9a-fA-F]*:[0-9a-fA-F:]{1,128}(?![\w:])", text):
        try:
            address = ipaddress.ip_address(value)
            if address.version == 6 and any(address in network for network in PRIVATE_V6):
                signals.add("DISC101")
        except ValueError:
            pass
    if re.search(r"\b[a-z0-9][a-z0-9.-]{0,253}\.(?:internal|local|corp|lan)\b", text, re.I):
        signals.add("DISC101")
    if re.search(r'["\'](?:server_ip|internal_ip|local_ip|hostname|server_name|host_name)["\']\s*:\s*["\'][^"\'\r\n]{1,256}["\']', text, re.I):
        signals.add("DISC101")
    if re.search(r"(?:/Users/[^/\s]+/|/home/[^/\s]+/|[A-Za-z]:\\\\?Users\\\\?[^\\\s]+\\\\?)", text):
        signals.add("DISC102")
    if re.search(r"Traceback \(most recent call last\)|\bat [\w.$]+\([^\n]*\.java:\d+\)|"
                 r"System\.[\w.]*Exception", text):
        signals.add("DISC102")
    if re.search(r'["\'](?:username|user_id|email|account_id|access_token|password)["\']\s*:\s*'
                 r'(?:["\'][^"\'\r\n]{1,256}["\']|[0-9]{1,20})', text, re.I):
        signals.add("DISC103")
    return signals


def scan_disclosure(root):
    findings, warnings, checked = [], [], set()
    host_calls = {"socket.gethostname", "socket.getfqdn", "socket.gethostbyname", "platform.node"}
    user_calls = {"os.getlogin", "getpass.getuser", "os.getuid", "os.geteuid"}
    for path, source in files_under(root, {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs"}, warnings):
        if not path.lower().endswith(".py"):
            checked.update(("DISC001", "DISC002"))
            for number, line in enumerate(source.splitlines(), 1):
                if not re.search(r"\breturn\b|\.(?:json|send|end)\s*\(", line):
                    continue
                rules = []
                if re.search(r"\b(?:os\.hostname\s*\(|process\.env\.(?:HOSTNAME|COMPUTERNAME)\b)", line):
                    rules.append("DISC001")
                if re.search(r"\b(?:os\.userInfo\s*\(|process\.env\.(?:USER|USERNAME|LOGNAME)\b)", line):
                    rules.append("DISC002")
                for rule in rules:
                    findings.append(dict(rule=rule, severity="medium", path=path, line=number,
                        status="candidate", message="Host or user information may be returned by a function",
                        remediation="Verify whether this function exposes sensitive data to unauthorized callers."))
            continue
        try:
            tree = ast.parse(source, filename=path)
        except SyntaxError:
            continue
        checked.update(("DISC001", "DISC002"))
        for function in (n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            tainted = {}
            def category(node):
                if isinstance(node, ast.Subscript) and ast.unparse(node.value) == "os.environ":
                    if isinstance(node.slice, ast.Constant):
                        if node.slice.value in {"HOSTNAME", "COMPUTERNAME"}:
                            return "DISC001"
                        if node.slice.value in {"USER", "USERNAME", "LOGNAME"}:
                            return "DISC002"
                if not isinstance(node, ast.Call):
                    return None
                name = ast.unparse(node.func)
                if name in host_calls:
                    return "DISC001"
                if name in user_calls:
                    return "DISC002"
                if name in {"os.getenv", "os.environ.get"} and node.args and isinstance(node.args[0], ast.Constant):
                    if node.args[0].value in {"HOSTNAME", "COMPUTERNAME"}:
                        return "DISC001"
                    if node.args[0].value in {"USER", "USERNAME", "LOGNAME"}:
                        return "DISC002"
                return None
            for node in ast.walk(function):
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
                    found = {category(part) for part in ast.walk(node.value)} - {None}
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        if isinstance(target, ast.Name):
                            tainted.setdefault(target.id, set()).update(found)
            for node in ast.walk(function):
                if not isinstance(node, ast.Return) or node.value is None:
                    continue
                found = set()
                for part in ast.walk(node.value):
                    rule = category(part)
                    if rule:
                        found.add(rule)
                    if isinstance(part, ast.Name):
                        found.update(tainted.get(part.id, set()))
                for rule in sorted(found):
                    findings.append(dict(rule=rule, severity="medium", path=path, line=node.lineno,
                        status="candidate", message="Host or user information may be returned by a function",
                        remediation="Verify whether this function exposes sensitive data to unauthorized callers."))
    return findings, warnings, checked


def run_disclosure_check(manifest, ca_file=None):
    scope = hsts_scope(manifest)
    parts = urlsplit(scope["origin"])
    context = ssl.create_default_context(cafile=ca_file)
    samples, findings = [], []
    for path in scope["paths"]:
        connection = http.client.HTTPSConnection(parts.hostname, parts.port, context=context, timeout=5)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            encoding = response.getheader("Content-Encoding", "identity").lower()
            if encoding != "identity":
                samples.append(dict(path=path, http_status=response.status, status="NOT_TESTED",
                                    error="UnsupportedContentEncoding"))
                continue
            body = response.read(LIMIT + 1)
            signals = signal_rules(body[:LIMIT].decode("utf-8", errors="replace"))
            for header in ("Server", "X-Powered-By"):
                value = response.getheader(header, "")
                if re.search(r"\d+\.\d+", value):
                    signals.add("DISC104")
                signals.update(signal_rules(value))
            samples.append(dict(path=path, http_status=response.status, signals=sorted(signals),
                                truncated=len(body) > LIMIT, status="CANDIDATE" if signals else "NO_MATCH_IN_SAMPLE"))
            for rule in sorted(signals):
                findings.append(dict(rule=rule, severity="medium", path=path, line=None, status="observed",
                    message="Possible information disclosure in an unauthenticated response",
                    remediation="Review the response and access controls in the authorized test environment."))
        except (OSError, http.client.HTTPException, ValueError) as error:
            samples.append(dict(path=path, status="NOT_TESTED", error=type(error).__name__))
        finally:
            connection.close()
    return findings, dict(scope=scope, samples=samples,
        limitation="Only unauthenticated sampled responses were inspected. Matched values and response bodies are excluded.")
