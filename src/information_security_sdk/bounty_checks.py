"""Explicit, bounded public HTTPS header checks for published bounty scopes."""
import http.client
import ipaddress
import math
import re
import socket
import ssl
import time
from urllib.parse import urlsplit


def hostname(value):
    if not isinstance(value, str) or len(value) > 253 or value != value.lower():
        raise ValueError("Use a lowercase ASCII DNS hostname")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        raise ValueError("Use an exact DNS hostname without wildcards or ports")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("IP literals are not supported")


def validate_scope(scope):
    keys = {"program", "policy_url", "allowed_checks", "in_scope_hosts", "paths"}
    if not isinstance(scope, dict) or not keys <= set(scope) or set(scope) - keys - {"interval_seconds"}:
        raise ValueError("Scope requires program, policy_url, allowed_checks, in_scope_hosts and paths")
    interval = scope.get("interval_seconds", 1)
    if type(interval) not in (int, float) or not math.isfinite(interval) or not 1 <= interval <= 60:
        raise ValueError("interval_seconds must be between 1 and 60")
    if not isinstance(scope["program"], str) or not 1 <= len(scope["program"]) <= 100:
        raise ValueError("A program name is required")
    url = urlsplit(scope["policy_url"]) if isinstance(scope["policy_url"], str) else None
    if not url or url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError("Provide a public HTTPS program policy URL")
    hostname(url.hostname)
    if url.port not in (None, 443):
        raise ValueError("Policy URL must use the default HTTPS port")
    if scope["allowed_checks"] != ["public-security-headers"]:
        raise ValueError("Only the public-security-headers profile is supported")
    hosts = scope["in_scope_hosts"]
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= 5:
        raise ValueError("Provide 1 to 5 exact in-scope hosts")
    hosts = [hostname(h) for h in hosts]
    if len(set(hosts)) != len(hosts):
        raise ValueError("Duplicate hosts")
    paths = scope["paths"]
    if not isinstance(paths, list) or not 1 <= len(paths) <= 5:
        raise ValueError("Provide 1 to 5 explicitly allowed public paths")
    result = []
    for item in paths:
        if not isinstance(item, dict) or set(item) != {"host", "path"}:
            raise ValueError("Each path requires host and path")
        host, path = hostname(item["host"]), item["path"]
        if host not in hosts:
            raise ValueError("Host is outside the declared scope")
        if (not isinstance(path, str) or len(path) > 200
                or not re.fullmatch(r"/[A-Za-z0-9/_-]*", path) or path.startswith("//")):
            raise ValueError("Only simple public paths without queries or traversal are supported")
        if (host, path) in result:
            raise ValueError("Duplicate target")
        result.append((host, path))
    return result


def public_address(host):
    records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    addresses = sorted({item[4][0] for item in records})
    if not addresses:
        raise OSError("No DNS addresses")
    for value in addresses:
        addr = ipaddress.ip_address(value)
        if not addr.is_global or addr.is_multicast or getattr(addr, "ipv4_mapped", None):
            raise ValueError("DNS returned a non-public address")
    return addresses[0]


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, address):
        super().__init__(host, port=443, timeout=8, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def check_headers(status, headers):
    # Values remain local and are never included in the report.
    html = "text/html" in (headers.get("Content-Type", "").lower())
    hsts = headers.get("Strict-Transport-Security", "")
    match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", hsts, re.I)
    csp = headers.get("Content-Security-Policy", "")
    return {
        "http_status": status,
        "hsts_enabled": bool(match and int(match.group(1)) > 0),
        "nosniff": headers.get("X-Content-Type-Options", "").lower().strip() == "nosniff",
        "csp_present": bool(csp) if html else None,
        "frame_control_present": bool(headers.get("X-Frame-Options") or "frame-ancestors" in csp.lower()) if html else None,
        "referrer_policy_present": bool(headers.get("Referrer-Policy")) if html else None,
    }


def run_bounty_checks(scope, confirmed=False):
    if not confirmed:
        raise ValueError("Confirm the published program scope and permission before any network request")
    targets = validate_scope(scope)
    results = []
    for index, (host, path) in enumerate(targets):
        if index:
            time.sleep(scope.get("interval_seconds", 1))
        connection = None
        try:
            address = public_address(host)
            connection = PinnedHTTPSConnection(host, address)
            connection.request("GET", path, headers={"User-Agent": "InformationSecuritySkill/0.1",
                                                       "Accept": "text/html,*/*;q=0.5"})
            response = connection.getresponse()
            results.append({"host": host, "path": path, "status": "OBSERVED",
                            "checks": check_headers(response.status, response.headers),
                            "redirect_not_followed": 300 <= response.status < 400})
        except (OSError, ValueError, http.client.HTTPException) as error:
            results.append({"host": host, "path": path, "status": "NOT_TESTED",
                            "error": type(error).__name__})
        finally:
            if connection:
                connection.close()
    return {"scope": "Explicit public HTTPS header profile", "program": scope["program"],
            "results": results, "limitations": [
                "Published scope is asserted by the operator and is not independently verified.",
                "No authentication, redirects, response bodies, payloads or load tests.",
                "Header presence is not proof of correct configuration or exploitability."]}
