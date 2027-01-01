"""Conservative source indicators for game projects. Findings require review."""
import re
from pathlib import Path
from .analysis import files_under

RULES = (
    ("GME007", {".gd"}, r"\b\w+\.save\(\s*\w*(?:owned|entitlement|purchase)\w*\s*\)",
     "Possible local purchase entitlement storage",
     "Review whether local state grants paid access and whether the intended threat model requires store verification."),
    ("GME001", {".gd"}, r"\bload_resource_pack\s*\(", "Godot resource pack load",
     "Verify pack provenance, signatures and allowed sources before loading."),
    ("GME002", {".gd"}, r"@rpc\s*\([^\n]*any_peer", "Godot RPC accepts any peer",
     "Check sender identity, ownership and server-side constraints in the handler."),
    ("GME003", {".cs"}, r'\bPlayerPrefs\.Set(?:Int|Float|String)\s*\([^\n]*(?:coin|currency|balance|reward|premium|score)',
     "Economic or score data written to PlayerPrefs",
     "Keep authoritative balances and competitive scores on a trusted server."),
    ("GME004", {".cs"}, r"\b(?:UnityWebRequestAssetBundle\.GetAssetBundle|AssetBundle\.LoadFrom(?:File|Memory)(?:Async)?)\s*\(",
     "Unity AssetBundle loading path",
     "Review provenance and authenticated integrity checks for downloaded bundles."),
    ("GME005", {".cs"}, r"\bServerRpc\s*\([^\n]*RequireOwnership\s*=\s*false",
     "Unity ServerRpc disables ownership requirement",
     "Verify sender authorization and game rules inside the RPC handler."),
    ("GME006", {".h", ".cpp"}, r"UFUNCTION\s*\([^\n]*\bServer\b",
     "Unreal server RPC declaration",
     "Review server-side ownership, input bounds and rate controls for this RPC."),
)

def scan_games(root):
    findings, warnings, checked = [], [], set()
    extensions = set().union(*(r[1] for r in RULES))
    for path, source in files_under(root, extensions, warnings):
        for rule, suffixes, pattern, message, remediation in RULES:
            if Path(path).suffix.lower() not in suffixes:
                continue
            checked.add(rule)
            for number, line in enumerate(source.splitlines(), 1):
                if re.search(pattern, line, re.I):
                    findings.append({"rule": rule, "severity": "review", "path": path,
                                     "line": number, "message": message, "status": "candidate",
                                     "remediation": remediation})
    return findings, warnings, checked
