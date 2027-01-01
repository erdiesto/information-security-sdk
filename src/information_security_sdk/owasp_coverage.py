"""Versioned OWASP inventory and evidence from SDK-executed checks only."""

import hashlib
import http.client
import ipaddress
import json
import re
import ssl
from collections import Counter
from importlib.resources import files
from urllib.parse import urlsplit

CATALOG_SHA256 = "2296ee4ddb51142123e5d0721b83637810b6494fa61d258b465c29aff7098f79"
HSTS_TEST = "WSTG:4.2:WSTG-CONF-07"
HSTS_ASVS = "ASVS:5.0.0:V3.4.1"

# A static hit suggests review of a requirement. It never verifies the requirement.
STATIC_MAP = {
    "SQL001": ("ASVS:5.0.0:V1.2.4", "WSTG:4.2:WSTG-INPV-05"),
    "SQL002": ("ASVS:5.0.0:V1.2.4", "WSTG:4.2:WSTG-INPV-05"),
    "DISC001": ("ASVS:5.0.0:V16.5.1",),
    "DISC002": ("ASVS:5.0.0:V16.5.1",),
    "DISC101": ("WSTG:4.2:WSTG-INFO-05",),
    "DISC102": ("WSTG:4.2:WSTG-ERRH-02", "ASVS:5.0.0:V16.5.1"),
    "DISC103": ("WSTG:4.2:WSTG-INFO-05",),
    "DISC104": ("WSTG:4.2:WSTG-INFO-02",),
    "FIN001": ("ASVS:5.0.0:V12.3.2",),
    "FIN002": ("ASVS:5.0.0:V12.3.2",),
    "MOB001": ("ASVS:5.0.0:V13.4.2",),
    "MOB002": ("MASVS:2.1.0:MASVS-NETWORK-1",),
    "MOB004": ("MASVS:2.1.0:MASVS-NETWORK-1",),
    "MOB005": ("MASVS:2.1.0:MASVS-RESILIENCE-4",),
    "RES001": ("MASVS:2.1.0:MASVS-RESILIENCE-3",),
}


def catalog():
    data = files("information_security_sdk").joinpath("data/owasp_catalog.json").read_bytes()
    if hashlib.sha256(data).hexdigest() != CATALOG_SHA256:
        raise ValueError("OWASP catalog integrity check failed")
    return json.loads(data)


def hsts_scope(manifest):
    if not isinstance(manifest, dict) or set(manifest) != {"origin", "paths"}:
        raise ValueError("HSTS manifest requires exactly origin and paths")
    origin, paths = manifest["origin"], manifest["paths"]
    if not isinstance(origin, str):
        raise ValueError("Invalid HTTPS origin")
    parts = urlsplit(origin)
    try:
        address = ipaddress.ip_address(parts.hostname or "")
        port = parts.port if parts.port is not None else 443
        if port == 0:
            raise ValueError("Port must be positive")
    except ValueError as error:
        raise ValueError("Use a literal loopback HTTPS address") from error
    if (parts.scheme != "https" or not address.is_loopback or parts.username or parts.password
        or parts.path not in {"", "/"} or parts.query or parts.fragment):
        raise ValueError("Only loopback HTTPS origins without credentials are supported")
    if (not isinstance(paths, list) or not 1 <= len(paths) <= 20
        or any(not isinstance(p, str) or not re.fullmatch(r"/[A-Za-z0-9/_-]*", p)
               or p.startswith("//") for p in paths) or len(set(paths)) != len(paths)):
        raise ValueError("Provide 1 to 20 unique simple absolute paths")
    host = f"[{address}]" if address.version == 6 else str(address)
    return {"origin": f"https://{host}:{port}", "paths": sorted(paths)}


def valid_hsts(values):
    if len(values) != 1:
        return False
    directives = [part.strip().lower() for part in values[0].split(";")]
    ages = [part for part in directives if part.startswith("max-age")]
    if len(ages) != 1 or not re.fullmatch(r"max-age\s*=\s*[0-9]{1,12}", ages[0]):
        return False
    return int(ages[0].split("=")[1].strip()) >= 31536000 and "includesubdomains" in directives


def run_hsts_check(manifest, ca_file=None):
    """Execute only the local HTTPS HSTS profile. Never follow redirects."""
    scope = hsts_scope(manifest)
    parts = urlsplit(scope["origin"])
    context = ssl.create_default_context(cafile=ca_file)
    samples = []
    for path in scope["paths"]:
        connection = http.client.HTTPSConnection(parts.hostname, parts.port, context=context, timeout=5)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            headers = response.headers.get_all("Strict-Transport-Security", [])
            samples.append(dict(path=path, http_status=response.status,
                                status="PASS" if valid_hsts(headers) else "FAIL"))
        except (OSError, http.client.HTTPException, ValueError) as error:
            samples.append(dict(path=path, status="NOT_TESTED", error=type(error).__name__))
        finally:
            connection.close()
    statuses = {s["status"] for s in samples}
    status = "FAIL" if "FAIL" in statuses else "NOT_TESTED" if "NOT_TESTED" in statuses else "PASS"
    return dict(test=HSTS_TEST, status=status, scope=scope, samples=samples,
                profile="hsts-one-year-including-subdomains",
                limitation="Only the listed HTTPS responses were tested.")


def build_coverage(findings, execution=None):
    entries = catalog()["entries"]
    rows = {e["id"]: dict(id=e["id"], status="NOT_TESTED", evidence=[]) for e in entries}
    for finding in findings:
        for ident in STATIC_MAP.get(finding["rule"], ()):
            row = rows[ident]
            row["status"] = "CANDIDATE"
            row["evidence"].append({k: finding.get(k) for k in ("rule", "path", "line", "fingerprint")})
    if execution is not None:
        # This record is produced by run_hsts_check, never loaded from a report or policy.
        row = rows[HSTS_TEST]
        row["status"] = execution["status"]
        row["evidence"].append(execution)
        if any(s["status"] in {"PASS", "FAIL"} for s in execution["samples"]):
            asvs = rows[HSTS_ASVS]
            asvs["status"] = "CANDIDATE"
            asvs["evidence"].append({"test": HSTS_TEST, "scope": execution["scope"],
                                     "limitation": "Sampled responses cannot prove all responses."})
    summary = {}
    for standard in ("ASVS", "MASVS", "WSTG", "MASTG"):
        counts = Counter(rows[e["id"]]["status"] for e in entries if e["standard"] == standard)
        summary[standard] = dict(total=sum(counts.values()), **counts)
    return dict(summary=summary, entries=list(rows.values()),
                note="PASS and FAIL refer only to the executed test profile and scope. Static hits are candidates.")


def coverage_gate(coverage, policy):
    required = policy.get("require_owasp", {})
    if not isinstance(required, dict):
        raise ValueError("require_owasp must map catalog IDs to approved scopes")
    rows = {r["id"]: r for r in coverage["entries"]}
    unmet = []
    for ident, scope in required.items():
        if ident not in rows:
            raise ValueError(f"Unknown OWASP requirement: {ident}")
        expected = hsts_scope(scope)
        row = rows[ident]
        if row["status"] != "PASS" or not any(e.get("scope") == expected for e in row["evidence"]):
            unmet.append(ident)
    return unmet
