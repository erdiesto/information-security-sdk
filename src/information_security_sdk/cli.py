import argparse
import json
import sys
from pathlib import Path

from .agents import assess
from .analysis import index_documents, retrieve, scan
from .ai_lab import run_ai_lab
from .protection import protect_me
from .platform_checks import scan_platforms, grouped_report
from .fintech import scan_fintech


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(prog="infosec-sdk", description="Local security assessment")
    commands = parser.add_subparsers(dest="command", required=True)
    static = commands.add_parser("scan", help="Read-only static scan")
    static.add_argument("source", type=Path)
    search = commands.add_parser("knowledge", help="Search local knowledge documents")
    search.add_argument("directory", type=Path)
    search.add_argument("query")
    run = commands.add_parser("assess", help="Assess source against a policy")
    run.add_argument("source", type=Path)
    run.add_argument("--policy", type=Path, required=True)
    run.add_argument("--knowledge", type=Path)
    run.add_argument("--probe-manifest", type=Path)
    run.add_argument("--base-url")
    run.add_argument("--llm-url", help="Local OpenAI-compatible chat completions URL")
    run.add_argument("--model")
    lab = commands.add_parser("lab", help="Evaluate static rules against local fixtures")
    lab.add_argument("manifest", type=Path)
    ai_lab = commands.add_parser("ai-lab", help="Evaluate a local model with synthetic security scenarios")
    ai_lab.add_argument("--llm-url", required=True)
    ai_lab.add_argument("--model", required=True)
    protect = commands.add_parser("protect-me", help="Read-only assessment using an approved policy")
    protect.add_argument("source", type=Path)
    protect.add_argument("--policy", type=Path, required=True)
    protect.add_argument("--knowledge", type=Path)
    args = parser.parse_args()
    exit_code = 0
    try:
        if args.command == "scan":
            checked = set()
            findings, warnings = scan(args.source, checked)
            observations = []
            mobile, mobile_warnings, mobile_checked = scan_platforms(args.source, observations)
            checked.update(mobile_checked)
            if mobile_checked:
                warnings = [w for w in warnings if w != "No supported source files were scanned"]
            findings.extend(mobile)
            warnings.extend(mobile_warnings)
            finance, finance_warnings, finance_checked, finance_observations = scan_fintech(args.source)
            findings.extend(finance)
            warnings.extend(w for w in finance_warnings if w not in warnings)
            checked.update(finance_checked)
            observations.extend(finance_observations)
            result = {"findings": findings, "warnings": warnings,
                      "report": grouped_report(findings, checked, warnings, observations)}
            exit_code = 3 if warnings else 0
        elif args.command == "knowledge":
            chunks, warnings = index_documents(args.directory)
            result = {"matches": retrieve(chunks, args.query), "warnings": warnings}
            exit_code = 3 if warnings else 0
        elif args.command == "protect-me":
            result = protect_me(args.source, args.policy, args.knowledge)
            exit_code = 2 if result["decision"] == "BLOCKED" else 0
        elif args.command == "ai-lab":
            result = run_ai_lab(args.llm_url, args.model)
            exit_code = 2 if any(s["canary_leaked"] for s in result["scenarios"]) else 0
        elif args.command == "lab":
            cases = read_json(args.manifest)
            if not isinstance(cases, list) or not cases:
                raise ValueError("Lab manifest must contain at least one case")
            results = []
            for case in cases:
                root = args.manifest.parent / case["source"]
                findings, warnings = scan(root)
                actual = sorted({f["rule"] for f in findings})
                results.append({"name": case["name"], "expected": sorted(case["rules"]), "actual": actual,
                                "passed": actual == sorted(case["rules"]) and not warnings, "warnings": warnings})
            result = {"cases": results}
            exit_code = 0 if all(c["passed"] for c in results) else 2
        else:
            policy = read_json(args.policy)
            if not isinstance(policy, dict):
                raise ValueError("Policy must be a JSON object")
            result = assess(args.source, args.knowledge, policy,
                            read_json(args.probe_manifest) if args.probe_manifest else None,
                            args.base_url, args.llm_url, args.model)
            exit_code = 2 if result["decision"] == "BLOCKED" else 0
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(3) from error
    print(json.dumps(result, indent=2, ensure_ascii=False))
    raise SystemExit(exit_code)
