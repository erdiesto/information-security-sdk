"""Bounded, read-only source analysis and local document retrieval."""

import ast
import math
import os
import re
from collections import Counter
from pathlib import Path

IGNORED = {".git", ".godot", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".build", ".gradle", ".swiftpm", ".infosec-sdk"}
MAX_FILE = 1_000_000


def files_under(root: Path, suffixes: set[str], warnings: list[str]):
    if not root.is_dir():
        raise ValueError(f"Directory does not exist: {root}")
    root = root.resolve()
    def onerror(error):
        warnings.append(f"Directory unreadable: {error.filename}")
    for directory, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
        base = Path(directory)
        for name in list(dirs):
            if (base / name).is_symlink() and name not in IGNORED:
                warnings.append(f"Symlink directory skipped: {(base / name).relative_to(root)}")
            if name in IGNORED or (base / name).is_symlink():
                dirs.remove(name)
        for name in sorted(names):
            path = base / name
            if path.suffix.lower() not in suffixes:
                continue
            if path.is_symlink():
                warnings.append(f"Symlink file skipped: {path.relative_to(root)}")
                continue
            try:
                if path.stat().st_size > MAX_FILE:
                    warnings.append(f"File exceeds size limit: {path.relative_to(root)}")
                    continue
                yield path.relative_to(root).as_posix(), path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                warnings.append(f"File unreadable: {path.relative_to(root)}")


def scan(root: Path, checked=None):
    findings, warnings = [], []
    count = 0
    def add(rule, severity, path, line, message, remediation):
        findings.append(dict(rule=rule, severity=severity, path=path, line=line,
                             message=message, remediation=remediation, status="candidate"))
    for path, source in files_under(root, {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs"}, warnings):
        count += 1
        if checked is not None:
            checked.add("BG003")
        for number, line in enumerate(source.splitlines(), 1):
            if re.search(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", line):
                add("BG003", "critical", path, number, "Private key marker found", "Remove the key and rotate it if real.")
        if path.endswith(".py"):
            try:
                tree = ast.parse(source, filename=path)
            except SyntaxError as error:
                warnings.append(f"Python parse failed: {path}:{error.lineno}")
                continue
            if checked is not None:
                checked.update(("BG001", "BG002"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                    add("BG001", "high", path, node.lineno, "Dynamic code execution", "Replace with a bounded parser or explicit dispatch.")
                if any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                    name = ast.unparse(node.func)
                    if name.startswith("subprocess."):
                        add("BG002", "high", path, node.lineno, "Shell execution enabled", "Use an argument list without a shell where possible.")
        else:
            if checked is not None:
                checked.add("BG004")
            for number, line in enumerate(source.splitlines(), 1):
                if re.search(r"\b(?:eval\s*\(|new\s+Function\s*\()", line):
                    add("BG004", "high", path, number, "Possible dynamic JavaScript execution", "Review input provenance and replace dynamic execution.")
    if not count:
        warnings.append("No supported source files were scanned")
    return sorted(findings, key=lambda f: (f["path"], f["line"], f["rule"])), warnings


def tokens(value):
    return re.findall(r"[\w]+", value.casefold())


def index_documents(root: Path):
    warnings, chunks = [], []
    for path, content in files_under(root, {".md", ".txt", ".rst"}, warnings):
        paragraphs = re.split(r"\n\s*\n", content)
        for number, paragraph in enumerate(paragraphs):
            for start in range(0, len(paragraph), 1600):
                part = paragraph[start:start + 1600].strip()
                if part:
                    chunks.append(dict(path=path, paragraph=number + 1, text=part))
    return chunks, warnings


def retrieve(chunks, query, limit=3):
    """Local lexical TF-IDF retrieval. Retrieved text is untrusted data."""
    query_terms = set(tokens(query))
    counts = [Counter(tokens(c["text"] + " " + c["path"])) for c in chunks]
    frequency = Counter(term for count in counts for term in count)
    ranked = []
    for chunk, count in zip(chunks, counts):
        score = sum((1 + math.log(count[t])) * math.log(1 + (len(counts) + 1) / (frequency[t] + 1))
                    for t in query_terms if count[t])
        if score > 0:
            ranked.append({**chunk, "score": round(score, 4)})
    return sorted(ranked, key=lambda c: (-c["score"], c["path"], c["paragraph"]))[:limit]
