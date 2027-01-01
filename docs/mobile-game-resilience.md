# Mobile and game resilience

## Assessment

```bash
infosec-sdk protect-me ./app --policy ./security-policy.json
```

The SDK, CLI, MCP and HTTP `protect_me` paths return the same `report.groups`. Each control has a status, evidence and remediation when a finding exists. `FINDINGS` means a candidate was matched. `CHECKED_NO_FINDINGS` means only the implemented rule ran on at least one relevant file. `NOT_ASSESSED` means no evidence was collected. Review `coverage_warnings` and the individual files before interpreting results.

| Group | Implemented checks | Additional evidence needed |
| --- | --- | --- |
| Application code | Python/JS dynamic execution, shell calls, private key markers | Data flow and manual validation |
| Mobile configuration | Explicit Android debug/cleartext/exported settings, iOS ATS and debugging entitlement | Merged manifests, signed release settings, platform exceptions |
| Device and reverse engineering resilience | Explicit disabled Android release minification in conventional Gradle blocks | Root/jailbreak behavior, attestation, debugger/hook and tamper resilience, shipped symbols |
| Game integrity | Unity PlayerPrefs writes | Server authority, duplicate rewards, economy and bot abuse |
| Data and transport | Review checklist | Keychain/Keystore, backups, TLS validation, deep links and exported entry points |
| AI and access | Review checklist | Tenant isolation, tool permissions, prompt injection boundaries |
| Dynamic | Explicit configured loopback probes through `assess` | Authorized device and service tests |

Source checks do not inspect APK/IPA contents, verify signing, prove obfuscation or confirm that a protection works at runtime. A public Android component or a local preference write can be intentional. Release minification is a defense-in-depth choice and its absence alone is not a vulnerability. Rules block only when included in the approved policy. Missing checklist evidence does not automatically block a deploy.

For a release-oriented starting point, review `examples/mobile-security-policy.json`. It blocks explicit debug and broad cleartext settings in addition to the base code rules. It may also flag development manifests or intentional exceptions. Scope the scan to release inputs and review the policy before enforcing it. Connect the CLI exit code to a protected deployment job to prevent a blocked release.

## Native signal collectors

The Android library is in `packages/android`. Include it as a Gradle Android library module in your application and add a project dependency. Build with an Android SDK matching the declared compile SDK and compatible Gradle/Java versions.

```kotlin
val signals = dev.infosec.sdk.DeviceSignalCollector.collect(context)
```

The Swift package is in `packages/ios`. Add it as a local Swift Package dependency and import its product.

```swift
import InformationSecuritySDK
let signals = DeviceSignalCollector.collect()
```

Collectors check a small set of filesystem artifacts; Android also reports debugger and debuggable flags. iOS debugger and debuggable fields are currently unavailable. Sandboxing and modified devices can hide artifacts. Legitimate devices may also match. All client fields can be forged. Avoid collecting device identifiers or raw filesystem inventories. Do not lock out users solely because of a local hint.

## Server decisions

`evaluate_integrity` accepts evidence produced by your trusted backend adapter after verifying Google Play Integrity or Apple App Attest. The SDK does not implement provider cryptography or networking. Never deserialize a client-supplied `VerifiedIntegrity` as trusted evidence.

```python
from information_security_sdk import VerifiedIntegrity, evaluate_integrity

# Only after server verification of the provider response and request binding
evidence = VerifiedIntegrity("android", "play_integrity", True, request_hash, verified_at)
decision = evaluate_integrity(evidence, expected_hash=request_hash, now=server_time)
```

Verify app identity, environment, provider verdicts and request hash/challenge. Enforce challenge freshness and one-time use atomically on the server. Choose a documented fallback for unsupported devices. The result is one control decision and does not authorize the whole transaction.

For games, `evaluate_game_event` compares a requested event with a server-issued event. Keep the authorized event and processed status in trusted storage. Apply the decision and write the reward and deduplication record in one transaction. The helper does not provide a ledger or concurrency control.

## Skills

`/protectMe` uses the grouped report. The companion `reverse-engineering-resilience` skill routes source reviews and authorized shipped-artifact reviews separately. Install the matching `.agents/skills` or `.claude/skills` directories in the target project. Other hosts must register the tool and load the skill explicitly.

## References

- [OWASP MASVS resilience](https://mas.owasp.org/MASVS/11-MASVS-RESILIENCE/)
- [OWASP root and jailbreak weakness](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0051/)
- [Google Play Integrity overview](https://developer.android.com/google/play/integrity/overview)
- [Apple App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)
- [OWASP secure agent playbook resilience reference](https://github.com/OWASP/secure-agent-playbook/blob/main/plugins/code-security-skills/data/masvs/MASVS-RESILIENCE.md)
- [Mobile reverse skill example](https://github.com/salamander97/mobile-reverse-skill)

The external skills informed routing and coverage review. Their code and instructions are not bundled.

## Reverse engineering signals

The scanner reports source references to debugger checks, signing APIs, process tracing and root/jailbreak artifacts as RES002–RES005. These are static references, not proof of active enforcement. Review the file and surrounding code. The Android collector also reads the current process's TracerPid as a nullable hint. The Apple collector queries the current process for a debugger flag where Darwin supports it. A failed query is unknown.

These signals can be absent, spoofed or triggered by legitimate development tools. Combine them with server-verified attestation, request binding and risk-based step-up. Do not automatically block users based on a local hint. The SDK does not prevent reverse engineering or implement a complete anti-tamper system.

The native collectors also expose a nullable instrumentation hint based on a limited set of loaded-image names in the current process. Raw paths are not returned. RES006 locates source references to image inspection. This does not detect every instrumentation method, and it cannot detect offline analysis of a distributed binary. Use server-side attestation and risk review for sensitive actions.
