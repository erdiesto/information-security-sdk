# Information disclosure checks

The read-only assessment checks selected Python and JavaScript source patterns for functions returning host or system-user information. It reports candidates because a return value may stay internal or be intentionally public.

An explicitly requested local HTTPS test samples unauthenticated responses.

```bash
infosec-sdk disclosure-check ./app --policy ./examples/disclosure-security-policy.json \\
  --manifest ./local-test-scope.json --ca-file ./test-ca.pem
```

Use the same manifest format as [OWASP coverage](owasp-coverage.md), with a literal loopback HTTPS origin and up to 20 simple paths. The client verifies TLS, sends GET requests without credentials and does not follow redirects. Only the first 64 KiB of each response is inspected. Truncation or unsupported encodings make the assessment incomplete.

Checks include private or local addresses, internal hostnames, system-user paths, stack traces, user or credential field patterns and versioned server banners. Findings contain categories and locations, not matched values or response bodies. A public IP or domain alone is not evidence of disclosure. Public profiles and normal server banners may be intentional. Confirm the intended audience and access controls before treating a candidate as a vulnerability.

The example policy blocks selected candidates. Banner findings are informational for policy purposes unless explicitly added to `block_rules`. Scope testing to authorized environments where GET requests are safe. The SDK does not enumerate hosts, resolve arbitrary domains, access authenticated accounts or prove that all responses are safe.
