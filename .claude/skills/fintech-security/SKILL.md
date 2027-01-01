---
name: fintech-security
description: Assess authorized banking and fintech application security, including TLS pinning evidence, transaction authorization, replay, session isolation and false-positive review.
---

# Fintech security

1. Use the approved `protect_me` tool or `infosec-sdk protect-me SOURCE --policy POLICY`. Read `report.groups`, findings and coverage warnings. Keep the policy decision unchanged.
2. Report transport, mobile resilience and fintech controls separately. For pinning, distinguish a static reference, no detected reference and verified runtime enforcement. Check endpoint coverage, backup pins and rotation plans when evidence is available. Missing pinning alone is not a vulnerability.
3. Review transaction-specific authorization bound to amount and destination, replay/idempotency, server-side limits, session isolation and audit privacy. Mark controls without evidence as not assessed. Never infer compliance or a breach from a static match.
4. Show candidate findings and exact evidence. A reviewed false positive must have a reason, expiry and matching fingerprint in the approved policy. Do not add or change exceptions during a read-only review.
5. Use synthetic data. Do not access live bank accounts, submit payments, upload artifacts or probe production services as part of this skill.
