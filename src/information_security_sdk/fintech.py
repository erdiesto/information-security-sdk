"""Read-only fintech transport signals and explicit unsafe TLS candidates."""

import ast
import re

from .analysis import files_under


def scan_fintech(root):
    findings, warnings, checked, observations = [], [], set(), []
    for path, source in files_under(root, {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".kt", ".java", ".swift", ".cs"}, warnings):
        suffix = path.rsplit(".", 1)[-1].lower()
        if suffix in {"kt", "java", "swift"}:
            checked.add("PINNING")
        if suffix == "py":
            try:
                tree = ast.parse(source, filename=path)
            except SyntaxError:
                continue
            checked.add("FIN001")
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                name = ast.unparse(node.func)
                insecure = name == "ssl._create_unverified_context" or (
                    name.split(".")[0] in {"requests", "httpx"} and
                    any(k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False
                        for k in node.keywords))
                if insecure:
                    findings.append(dict(rule="FIN001", severity="high", path=path, line=node.lineno,
                        message="TLS certificate verification may be disabled", status="candidate",
                        remediation="Restore certificate and hostname validation; review whether this is release code."))
        if suffix in {"js", "ts", "jsx", "tsx", "mjs"}:
            checked.add("FIN002")
            for n, line in enumerate(source.splitlines(), 1):
                if re.search(r"\brejectUnauthorized\s*:\s*false\b", line):
                    findings.append(dict(rule="FIN002", severity="high", path=path, line=n,
                        message="TLS rejection of unauthorized certificates disabled",
                        status="candidate", remediation="Remove the override and validate certificates normally."))
        for n, line in enumerate(source.splitlines(), 1):
            if re.search(r"\bCertificatePinner\s*\.\s*Builder\s*\(", line):
                observations.append(dict(control="PINNING", path=path, line=n,
                    evidence="CertificatePinner builder reference", confidence="static_reference"))
    return findings, warnings, checked, observations
