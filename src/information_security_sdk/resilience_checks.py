"""Locate defensive signals in source. References do not prove enforcement."""
import re
from .analysis import files_under

SIGNALS = (
    ("RES002", r"\b(?:isDebuggerConnected|waitingForDebugger)\s*\(|\bP_TRACED\b",
     "Debugger detection reference"),
    ("RES003", r"\b(?:GET_SIGNING_CERTIFICATES|SigningInfo|SecCodeCheckValidity)\b",
     "Code signing verification reference"),
    ("RES004", r"\bTracerPid\b",
     "Process tracing signal reference"),
    ("RES006", r"/proc/self/maps|\b_dyld_get_image_(?:count|name)\b",
     "Loaded image inspection reference"),
    ("RES005", r"/(?:system/(?:bin|xbin)/su|Applications/Cydia\.app|private/var/lib/apt)",
     "Root or jailbreak artifact reference"),
)


def scan_resilience(root):
    observations, warnings = [], []
    for path, source in files_under(root, {".kt", ".java", ".swift", ".m", ".mm", ".c", ".cpp"}, warnings):
        for line, text in enumerate(source.splitlines(), 1):
            for rule, pattern, evidence in SIGNALS:
                if re.search(pattern, text):
                    observations.append({"control": rule, "path": path, "line": line,
                                         "evidence": evidence, "confidence": "static_reference"})
    return observations, warnings
