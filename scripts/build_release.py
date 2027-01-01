"""Build release artifacts from committed Git files only."""
import argparse
import hashlib
import io
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipapp
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_DIRS = ("skills", ".agents/skills", ".claude/skills", ".claude/commands", "packages", "docs", "examples")


def snapshot(destination):
    subprocess.run(["git", "diff", "--quiet", "HEAD"], cwd=ROOT, check=True)
    archive = subprocess.check_output(["git", "archive", "HEAD"], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
        for member in tree:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Invalid archive path")
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"Unsupported archive entry: {path}")
            target = destination.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with tree.extractfile(member) as source:
                target.write_bytes(source.read())


def build(output, wheel):
    output.mkdir(parents=True, exist_ok=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp) / "source"
        root.mkdir()
        snapshot(root)
        stage = Path(temp) / "zipapp"
        stage.mkdir()
        shutil.copytree(root / "src/information_security_sdk", stage / "information_security_sdk")
        (stage / "__main__.py").write_text("from information_security_sdk.cli import main\nmain()\n")
        zipapp.create_archive(stage, output / "infosec-skill.pyz",
                              interpreter="/usr/bin/env python3", compressed=True)
        with zipfile.ZipFile(output / "information-security-skill-bundle.zip", "w", zipfile.ZIP_DEFLATED) as archive:
            for directory in BUNDLE_DIRS:
                for path in sorted((root / directory).rglob("*")):
                    if path.is_file():
                        archive.write(path, path.relative_to(root))
            for name in ("LICENSE", "README.md", "security-policy.json", "SECURITY.md"):
                archive.write(root / name, name)
        if wheel:
            subprocess.run([sys.executable, "-m", "pip", "wheel", str(root), "--no-deps",
                            "--wheel-dir", str(output)], check=True)
    (output / "BUILD-COMMIT").write_text(commit + "\n")
    names = ["infosec-skill.pyz", "information-security-skill-bundle.zip", "BUILD-COMMIT"]
    if wheel:
        names.extend(p.name for p in output.glob("information_security_skill-*.whl"))
    (output / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256((output / name).read_bytes()).hexdigest()}  {name}\n" for name in sorted(names)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--wheel", action="store_true")
    args = parser.parse_args()
    build(args.output.resolve(), args.wheel)
