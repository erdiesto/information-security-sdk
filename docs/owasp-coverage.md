# OWASP evidence coverage

The packaged inventory contains ASVS 5.0.0 requirements, MASVS 2.1.0 controls, WSTG 4.2 procedures and MASTG 2.0.0 test files. Source commits, attribution and license details are in [OWASP attribution](../src/information_security_sdk/data/OWASP-ATTRIBUTION.md). Test procedures and requirements are different units and their counts should not be combined into a compliance percentage.

## Read the report

```bash
infosec-sdk protect-me ./app --policy ./security-policy.json
infosec-sdk owasp-catalog --standard MASVS
infosec-sdk owasp-catalog --id ASVS:5.0.0:V3.4.1
```

`report.owasp.summary` gives counts by standard. `report.owasp.entries` gives each ID, status and evidence. Static rule matches can produce `CANDIDATE`. Unverified items remain `NOT_TESTED`. No policy field, skill instruction, review comment or model response can set a requirement to PASS.

The SDK currently executes one bounded profile, HSTS over explicitly listed loopback HTTPS paths. Its WSTG result is `PASS` or `FAIL` for that profile and scope only. Connection or certificate failures are `NOT_TESTED` unless another sampled path demonstrates failure. ASVS V3.4.1 remains a candidate because samples cannot prove all responses. No automated `NOT_APPLICABLE` determination is implemented. Missing coverage must not be interpreted as passing.

## Explicit local test

Create a manifest with an authorized local test origin and paths.

```json
{"origin":"https://127.0.0.1:8443","paths":["/","/login"]}
```

```bash
infosec-sdk owasp-check ./app --policy ./security-policy.json \\
  --manifest ./hsts-manifest.json --ca-file ./test-ca.pem
```

The test uses normal TLS certificate verification, sends GET requests only to literal loopback IPs and does not follow redirects. The CA file is optional when the system trust store already trusts the certificate. Use a test environment where GET requests are safe. The profile checks a single HSTS header, a minimum one-year max-age and includeSubDomains on each listed response. It does not test other paths or production infrastructure.

To require the executed profile in CI, protect the policy and match the approved scope exactly.

```json
{
  "block_rules": [],
  "require_owasp": {
    "WSTG:4.2:WSTG-CONF-07": {
      "origin": "https://127.0.0.1:8443",
      "paths": ["/", "/login"]
    }
  }
}
```

A missing, failed or differently scoped execution blocks the gate. The read-only `protect-me` command never runs network checks, so it cannot satisfy this requirement on its own. Keep test server startup and certificate issuance under the protected CI workflow.

## Evidence and false positives

False-positive notes are annotations. They cannot suppress a blocking finding. Fix the source or improve a reproducible detector and rerun it. This removes the previous ability for a reason and expiry alone to bypass a rule. Runtime verification and wider OWASP coverage require additional tested adapters.

## Rebuild the catalog

Use clean checkouts at the commits in the attribution file. Supply the pinned ASVS flat JSON and WSTG checklist JSON with the SHA-256 hashes recorded in `scripts/build_owasp_catalog.py`. Then run that script with `--asvs`, `--wstg`, `--masvs`, `--mastg` and `--output`. Review the new catalog, update the integrity hash in `owasp_coverage.py`, and run the tests before merging.
