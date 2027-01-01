# Detailed reports and contribution feedback

```bash
infosec-sdk protect-me ./app --policy ./security-policy.json --format markdown
infosec-sdk feedback-draft ./app --policy ./security-policy.json
```

The default CLI output remains JSON. The read-only `protect_me` response also includes `human_report`. A policy decision describes only configured rules. Review findings, evidence, remediation, control status, warnings and untested OWASP entries. Static candidates do not prove exploitability.

The feedback command prints a local draft containing detector IDs and counts and aggregate OWASP coverage gaps. It does not contact GitHub or send data. Review the draft and add a synthetic reproduction before submitting an issue through the repository's approved channel. Keep target identities, source, paths, credentials and customer data out of public issues. Use a private security reporting channel for sensitive vulnerabilities.
