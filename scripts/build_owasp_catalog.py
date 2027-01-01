"""Rebuild the normalized CC BY-SA OWASP index from pinned upstream inputs."""
import argparse
import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path

COMMITS = {
    "ASVS": "5cf9b032440be53ce345ab3c130fda46ba1ce7a2",
    "MASVS": "8e133d09f4140518ed04cc254b18be9ff4990ffc",
    "WSTG": "dd33419e10edb22b78d89325a6c2aad9f184e3a2",
    "MASTG": "990472dbcffe126f5556045d60270c4ffdfdde72",
}
HASHES = {
    "ASVS": "8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311",
    "WSTG": "12e11356b02fc9d6ea1b65554145e14dfdffceb9829ff9d93edf14d3654bdf3c",
}


def read_pinned(path, name):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != HASHES[name]:
        raise ValueError(f"{name} input hash mismatch")
    return json.loads(data)


def verify_checkout(path, name):
    head = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()
    if head != COMMITS[name]:
        raise ValueError(f"{name} checkout must be at {COMMITS[name]}")
    if subprocess.check_output(["git", "-C", str(path), "status", "--porcelain"], text=True).strip():
        raise ValueError(f"{name} checkout must be clean")


def build(asvs, wstg, masvs, mastg):
    verify_checkout(masvs, "MASVS")
    verify_checkout(mastg, "MASTG")
    rows = []
    def add(standard, version, ident, title, source, **extra):
        rows.append(dict(id=f"{standard}:{version}:{ident}", standard=standard, version=version,
                         title=title, source=source, **extra))
    for item in read_pinned(asvs, "ASVS")["requirements"]:
        add("ASVS", "5.0.0", item["req_id"], item["req_description"],
            f"https://github.com/OWASP/ASVS/blob/{COMMITS['ASVS']}/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json",
            level=item["L"], category=item["chapter_name"])
    for path in sorted((masvs / "controls").glob("MASVS-*.md")):
        body = path.read_text()
        statement = body.split("## Control", 1)[1].split("##", 1)[0].strip()
        add("MASVS", "2.1.0", path.stem, statement,
            f"https://github.com/OWASP/masvs/blob/{COMMITS['MASVS']}/controls/{path.name}")
    categories = read_pinned(wstg, "WSTG")["categories"]
    counts = Counter(item["id"] for group in categories.values() for item in group["tests"])
    for category, group in categories.items():
        for item in group["tests"]:
            ident = item["id"]
            if counts[ident] > 1:
                slug = re.sub(r"[^a-z0-9]+", "-", item["name"].lower()).strip("-")
                ident += ":" + slug
            add("WSTG", "4.2", ident, item["name"],
                f"https://github.com/OWASP/wstg/blob/{COMMITS['WSTG']}/checklist/checklist.json",
                category=category, upstream_id=item["id"])
    for path in sorted(mastg.glob("tests*/**/MASTG-TEST-*.md")):
        body = path.read_text()
        header = body.split("---", 2)[1]
        title = re.search(r"^title: (.+)$", header, re.M)
        status = re.search(r"^status: (.+)$", header, re.M)
        if not title:
            raise ValueError(f"Missing title: {path}")
        rel = path.relative_to(mastg).as_posix()
        add("MASTG", "2.0.0", path.stem, title.group(1).strip('"\''),
            f"https://github.com/OWASP/owasp-mastg/blob/{COMMITS['MASTG']}/{rel}",
            deprecated=bool(status and status.group(1).strip() == "deprecated"))
    if len({r["id"] for r in rows}) != len(rows):
        raise ValueError("Duplicate catalog IDs")
    return dict(attribution="OWASP Foundation and contributors, CC BY-SA 4.0",
                source_commits=COMMITS, entries=sorted(rows, key=lambda r: r["id"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("asvs", "wstg", "masvs", "mastg", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    data = build(args.asvs, args.wstg, args.masvs, args.mastg)
    args.output.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
