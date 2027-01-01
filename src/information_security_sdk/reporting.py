"""Local, deterministic presentation of assessment evidence."""
from collections import Counter
import re


def cell(value):
    """Keep untrusted values inside a Markdown table cell."""
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ").replace("`", "'")


def render_report(result):
    report = result.get("report", {})
    lines = ["# Information Security assessment", "",
             f"Policy decision: **{cell(result.get('decision', 'NOT_EVALUATED'))}**",
             "", "A policy decision applies only to the configured rules and scope. Static candidates do not establish exploitability.",
             "", "## Findings"]
    coverage = report.get("owasp", {})
    mappings = {}
    for entry in coverage.get("entries", []):
        for evidence in entry.get("evidence", []):
            if isinstance(evidence, dict) and "rule" in evidence:
                key = (evidence.get("rule"), evidence.get("path"), evidence.get("line"))
                mappings.setdefault(key, []).append(entry["id"])
    findings = result.get("findings", [])
    if not findings:
        lines.append("No findings were reported by the executed detectors. This does not establish application security.")
    for n, finding in enumerate(findings, 1):
        location = finding.get("path", "unknown")
        if finding.get("line") is not None:
            location = f"{location}:{finding['line']}"
        lines += ["", f"### {n}. {cell(finding.get('rule', 'unknown'))}",
                  f"- Severity: {cell(finding.get('severity', 'unknown'))}",
                  f"- Status: {cell(finding.get('status', 'unknown'))}",
                  f"- Location: {cell(location)}",
                  f"- Evidence: {cell(finding.get('message', 'No description supplied'))}",
                  f"- Remediation: {cell(finding.get('remediation', 'Manual review required'))}"]
        related = mappings.get((finding.get("rule"), finding.get("path"), finding.get("line")), [])
        if related:
            lines.append("- Related OWASP candidates: " + ", ".join(cell(i) for i in related))
        if finding.get("fingerprint"):
            lines.append(f"- Fingerprint: {cell(finding['fingerprint'])}")
        if finding.get("review"):
            lines.append(f"- Review claim, unverified: {cell(finding['review'].get('reason', ''))}")
    blocked = result.get("blocking_findings", [])
    lines += ["", "## Policy and limitations",
              f"- Blocking findings: {len(blocked)}",
              f"- Incomplete assessment: {cell(result.get('incomplete', False))}"]
    warnings = result.get("warnings", []) or report.get("coverage_warnings", [])
    lines += [f"- Warning: {cell(w)}" for w in warnings]
    for item in result.get("unmet_owasp", []):
        lines.append(f"- Unmet OWASP requirement: {cell(item)}")
    lines += ["", "## Control groups"]
    for group in report.get("groups", []):
        lines += ["", f"### {cell(group['name'])}"]
        for control in group.get("controls", []):
            lines.append(f"- {cell(control['id'])} — {cell(control['name'])} — {cell(control['status'])}")
            for observation in control.get("observations", []):
                location = observation.get("path", "unknown")
                if observation.get("line") is not None:
                    location = f"{location}:{observation['line']}"
                lines.append(f"  - {cell(location)} — {cell(observation.get('evidence', ''))} "
                             f"({cell(observation.get('confidence', 'unknown'))})")
    if coverage:
        lines += ["", "## OWASP coverage", "",
                  "PASS and FAIL apply only to the executed profile and scope. CANDIDATE and NOT_TESTED require review."]
        for standard, counts in coverage.get("summary", {}).items():
            detail = ", ".join(f"{cell(k)}={v}" for k, v in counts.items() if k != "total")
            lines.append(f"- {cell(standard)} ({counts.get('total', 0)}): {detail}")
        by_status = {}
        for entry in coverage.get("entries", []):
            by_status.setdefault(entry["status"], []).append(entry["id"])
        for status, ids in by_status.items():
            lines += ["", f"### {cell(status)} ({len(ids)})",
                      ", ".join(cell(i) for i in ids)]
    game = report.get("game_coverage", [])
    if game:
        lines += ["", "## Game security review"]
        for topic in game:
            lines.append(f"- {cell(topic['id'])} — {cell(topic['area'])} — {cell(topic['status'])}. "
                         f"Evidence needed: {cell(topic['evidence'])}")
    layers = report.get("security_layers", [])
    if layers:
        lines += ["", "## Security layers and verification plan", "",
                  "CANDIDATE indicates a matching source finding. NOT_TESTED indicates no verified test for this layer. Neither establishes a pass."]
        for layer in layers:
            lines += ["", f"### {cell(layer['name'])} — {cell(layer['status'])}",
                      f"- Verification: {cell(layer['verification'])}",
                      f"- Evidence needed: {cell(layer['evidence_needed'])}"]
            if layer["candidate_rules"]:
                lines.append("- Candidate rules: " + ", ".join(cell(r) for r in layer["candidate_rules"]))
    lines += ["", "## Next steps",
              "- Review each candidate against its surrounding code and intended trust boundary.",
              "- Fix confirmed issues and rerun the relevant checks.",
              "- Validate untested controls in an authorized environment with appropriate evidence.",
              "- Review warnings and policy coverage before treating a decision as a release gate."]
    return "\n".join(lines) + "\n"


def feedback_draft(result):
    """Create a minimal local issue draft without paths, source, messages or identities."""
    rules = Counter(f["rule"] for f in result.get("findings", [])
                    if isinstance(f.get("rule"), str) and re.fullmatch(r"[A-Z]{2,12}[0-9]{3}", f["rule"]))
    coverage = result.get("report", {}).get("owasp", {}).get("summary", {})
    lines = ["# Information Security Skill — detector feedback draft", "",
             "Review before sharing. No network request was made.",
             "", "## Detector counts"]
    lines += [f"- {rule}: {count}" for rule, count in sorted(rules.items())] or ["- No detector findings."]
    lines += ["", "## Coverage gaps"]
    for standard in ("ASVS", "MASVS", "WSTG", "MASTG"):
        counts = coverage.get(standard, {})
        if counts:
            lines.append(f"- {standard}: {int(counts.get('NOT_TESTED', 0))} NOT_TESTED, "
                         f"{int(counts.get('CANDIDATE', 0))} CANDIDATE")
    lines += ["", "## Maintainer review",
              "- Describe the missing detector or false positive using a synthetic minimal example.",
              "- Do not attach source, customer data, secrets, paths or raw reports.",
              "- Submit only through the repository's approved contribution or private security channel."]
    return "\n".join(lines) + "\n"
