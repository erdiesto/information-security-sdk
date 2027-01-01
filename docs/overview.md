# Information Security Skill

Information Security Skill is an open-source, local-first collection of AI agent skills and security assessment tools for web, mobile, game and fintech applications. It supports Claude Code and Codex skill folders, plus an MCP interface for compatible AI hosts.

## Install

Download the Python wheel from the [GitHub release](https://github.com/erdiesto/information-security-skill/releases), then install it with `python -m pip install ./information_security_skill-0.2.0-py3-none-any.whl`. Python 3.11 or later is required.

```bash
infosec-skill protect-me ./your-project --policy ./security-policy.json --format markdown
```

Copy the desired `.agents/skills/` or `.claude/skills/` folders from the bundle into your authorized project. Claude Code also supports the included `/protectMe` command. Codex can invoke `$information-security-skill` or `$protect-me`. Configure the MCP server as described in [AI integration](ai-integration.md). GPT and DeepSeek hosts need their own tool registration.

## What does it check?

The SDK reports grouped static findings, mobile configuration and integrity signals, selected TLS and SQL patterns, information disclosure candidates and policy decisions. It includes [OWASP coverage](owasp-coverage.md) with versioned catalogs and evidence statuses. Most catalog entries still require separate verification.

## Is it a penetration testing or compliance certificate?

The default assessment is read-only source analysis. Explicit local HTTPS checks can test bounded response samples. Results do not certify compliance or establish that a system is free of vulnerabilities. [Information disclosure](information-disclosure.md) and [query and availability controls](query-and-availability.md) describe the limits.

## Project identity

The project name is Information Security Skill. The Python import package `information_security_sdk` and `infosec-sdk` command remain available for compatibility. `infosec-skill` is the preferred CLI name.
