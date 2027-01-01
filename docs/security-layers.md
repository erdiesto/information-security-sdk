# Security layer review plan

The security layer report supplements OWASP catalogs with application and operational review topics. Run `infosec-skill security-layers` to list the current plan. Run `infosec-skill protect-me SOURCE --policy POLICY --format markdown` for a project report.

## Evidence and scope

CANDIDATE means a matching source indicator needs review. NOT_TESTED means no verified test for the layer is available. Neither is a pass. A missing indicator cannot establish absence of a vulnerability. Policy decisions still cover only configured rules.

| Area | Verification work |
|---|---|
| Identity and sessions | Test expiry, revocation, recovery and MFA with synthetic accounts |
| Authorization and tenancy | Test role, object and tenant boundaries with distinct test identities |
| Injection and execution | Trace inputs into queries and execution sinks, then run isolated regression tests |
| Business logic and concurrency | Test ordering, duplicate requests, race conditions and transaction invariants |
| APIs and browsers | Review field permissions, CSRF, output encoding and URL fetching |
| Cryptography and transport | Review key lifecycle, TLS configuration and applicable pinning |
| Privacy and disclosure | Review redacted logs, error responses and retention |
| Availability and abuse | Test bounded quotas, rate limits, timeouts and recovery in staging |
| Mobile resilience | Review release manifests, signing, storage and device signals |
| Reverse engineering | Review shipped secrets, debug settings and server trust boundaries |
| Games and purchases | Verify server authority, receipts, refunds and duplicate grants |
| Fintech | Verify amount and recipient binding, approvals and replay handling |
| AI agents | Test instruction boundaries, tool permissions and delegated approval |
| RAG and memory | Test tenant isolation, provenance and poisoned documents with synthetic data |
| Cloud | Review ingress, identities and secret access |
| Containers | Review privilege, host access and image provenance |
| CI and supply chain | Review workflow permissions, dependency pinning and provenance |
| Detection and response | Verify synthetic alerts, audit integrity and incident procedures |
| Recovery | Exercise restore and failure isolation in a test environment |

## Current automation

The scanner adds candidate checks for explicit root Dockerfile users, privileged or host network Compose settings, unrestricted IPv4 CIDR literals in Terraform, workflow write-all permissions and pull_request_target. These are line-based indicators. They do not resolve effective configuration, deployment state or exploitability.

The offline pentest lab includes synthetic runtime policy and transaction cases. It tests the included fixtures and SDK policy functions. It does not test the reviewed application. The transaction fixture does not establish concurrency safety.

## Priorities

1. Add scoped integration adapters for role and tenant matrices, transaction replay and concurrency, with synthetic accounts and reproducible evidence.
2. Add configuration parsers, dependency inventories and provenance checks. Record versions and distinguish deployed evidence from source indicators.
3. Add isolated AI and RAG evaluations for prompt injection, retrieval isolation, tool authorization and data leakage.
4. Add bounded staging availability checks and restore exercises with operator-defined limits.
5. Add signed evidence imports and policy gates for verified test results. Maintain expiry, scope and false positive review.

Use [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) for assessment planning, [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final) for development practices, [SLSA](https://slsa.dev/) for provenance and [OWASP GenAI](https://genai.owasp.org/) for AI review guidance. These references do not certify compliance.
