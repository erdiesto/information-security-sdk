# Published bug bounty scope

A published program may authorize defined research without a separate personal letter. Read its current rules, eligibility, exact targets and prohibited techniques. A public website alone does not authorize testing.

The SDK provides one explicit low-impact profile for public HTTPS security headers. It is not a full penetration scanner. It does not verify program authorization automatically.

```json
{
  "program": "Replace with published program name",
  "policy_url": "https://example.com/brief",
  "allowed_checks": ["public-security-headers"],
  "in_scope_hosts": ["example.com"],
  "paths": [{"host": "example.com", "path": "/"}]
}
```

The example is illustrative. Replace it only with targets and paths permitted by a real program.

```bash
infosec-sdk bounty-check --scope scope.json --validate-only
infosec-sdk bounty-check --scope scope.json --confirm-public-scope
```

The first command is offline. The second sends at most five unauthenticated HTTPS GET requests, spaced at least one second apart, to exact declared public hosts. It rejects private DNS results, pins the selected address for TLS, verifies certificates and never follows redirects. It does not read response bodies or send attack payloads. Review HSTS, content type protection, CSP and related header observations manually. Missing headers alone do not prove vulnerabilities.

Set optional `interval_seconds` to 1–60 to respect a stricter program limit. If the program requires a longer interval, do not run this profile. If the published rules prohibit automated requests or this profile, do not run it. No session credentials or customer data are needed. The confirmation flag records operator intent and cannot establish authorization. Keep private findings in the program's approved reporting channel.

[HackerOne safe harbor](https://docs.hackerone.com/en/articles/8494502-safe-harbor-overview-faq) and [Bugcrowd brief details](https://docs.bugcrowd.com/researchers/engagement-management/details/) describe program scope and conditions.
