# Banking and fintech assessment

```bash
infosec-sdk protect-me ./release-source --policy ./examples/fintech-security-policy.json
```

Review and protect the policy before using it in CI. Scope the scan to release inputs. The example blocks explicit unsafe TLS overrides and selected mobile settings. It does not certify a financial application or automatically block every unassessed checklist item.

## Transport evidence

The report includes `PINNING` in data and transport. It recognizes Android `network_security_config.xml` pin sets, Apple `NSPinnedDomains` declarations and a `CertificatePinner.Builder` source reference. `STATIC_REFERENCE` means a reference was found. `NO_STATIC_REFERENCE_FOUND` means these limited patterns were not found in the scanned inputs. Neither proves runtime behavior. Custom implementations and other filenames can be missed.

Verify the actual release network stack, intended hosts, certificate validation, rotation, backup pins and failure behavior in an authorized test environment. Pinning can cause outages during certificate rotation and is not universally required. OWASP discusses the trade-offs in its [pinning guidance](https://cheatsheetseries.owasp.org/cheatsheets/Pinning_Cheat_Sheet.html).

`FIN001` detects selected Python TLS verification overrides. `FIN002` detects the JavaScript/TypeScript `rejectUnauthorized: false` pattern. Both are candidates and may match tests or development code.

## Financial controls

Review transaction-specific authorization, account ownership, session isolation, amount and destination binding, limits, replay, idempotency, fraud monitoring and tamper-evident audit records. These checklist controls remain unassessed without independent evidence. See [OWASP transaction authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html).

The Python SDK offers `Transaction`, `TransactionApproval` and `evaluate_transaction` for comparing a request to a trusted, expiring server approval and limit. Construct approvals only after authenticating the principal and verifying transaction-specific authorization. The helper does not perform MFA, balance checks, fraud scoring or payment execution. Enforce authorization and idempotency atomically with the ledger update.

## False-positive review

An approved policy may contain a `false_positives` list. Copy a finding's `fingerprint` into a reviewed entry with a reason and expiry date.

```json
{
  "false_positives": [
    {
      "fingerprint": "replace-with-reviewed-finding-fingerprint",
      "reason": "Confirmed test-only fixture; tracked in security review",
      "expires": "2030-01-01"
    }
  ]
}
```

A matching review annotates the finding as `review_claim_unverified`. A reason or expiry alone never removes a blocking finding. The underlying rule must stop reproducing after a verified correction. Reviews expire after the stated UTC date. The fingerprint includes the rule, path, line, message and file content hash, so editing the file invalidates the review. Dynamic observations cannot be suppressed this way. Have the owner review exceptions and protect the policy and CI configuration from unapproved changes. Never use broad exceptions for production code.
