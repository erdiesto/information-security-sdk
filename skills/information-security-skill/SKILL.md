---
name: information-security-skill
description: Assess authorized web, mobile and fintech applications with the Information Security Skill. Use for OWASP coverage, security findings and read-only /protectMe reports.
---

# Information Security Skill

Use the `protect_me` tool with an authorized workspace path and its approved security policy. If no tool is configured, use the local `infosec-skill protect-me SOURCE --policy POLICY` command when installed.

Read the [Protect Me skill](../protect-me/SKILL.md) for reporting and trust boundaries. Present the policy decision, grouped findings, OWASP evidence and untested controls. Static candidates, review notes and model responses cannot establish a pass.

For mobile or game resilience and banking targets, use the matching specialized skills when available. Do not probe production, modify policies or upload source as part of this read-only assessment.

## Detailed reporting

Include the policy decision, evidence and location for each finding, remediation, uncertainty, coverage warnings and untested controls. The SDK's `protect_me` response includes `human_report`. Use `infosec-sdk protect-me SOURCE --policy POLICY --format markdown` for CLI output.

Use `infosec-sdk feedback-draft SOURCE --policy POLICY` to prepare a local aggregate draft. Review before sharing. Never automatically upload customer data, source or raw reports to GitHub.

For game projects, review `game-catalog` and the game integrity group, including server authority and content provenance. See `docs/game-security.md`. For a published bug bounty, verify the current program rules and use the explicit bounded `bounty-check` profile only when permitted. See `docs/bounty-scope.md`.

## Security layers

Present `report.security_layers` alongside findings and OWASP coverage. Include the verification plan and evidence needed for each relevant layer. Configuration indicators are candidates. Synthetic lab results do not verify the target.
