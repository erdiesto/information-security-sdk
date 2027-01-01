# Information Security Skill

Open-source security assessment tools and AI agent skills for Claude Code, Codex and MCP-compatible clients. Review web, mobile, game and fintech source with `/protectMe`, a local Python CLI and evidence-based reports.

[Installation and overview](docs/overview.md) · [v0.2.0 release notes](docs/releases/v0.2.0.md) · [AI integration](docs/ai-integration.md)

## Quick start

Requires Python 3.11 or later.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
infosec-skill protect-me examples/demo/app --policy security-policy.json --format markdown
```

On Windows, activate the virtual environment using the appropriate shell command. Without installation, run `PYTHONPATH=src python -m information_security_sdk` from the repository root. The `infosec-sdk` command remains supported.

## What can it review?

- **Web and API source** — selected injection, TLS, disclosure and access-control indicators.
- **Mobile** — Android and iOS configuration, signing and debugger references, and local device signals.
- **Games** — Godot, Unity and Unreal source indicators, plus a review catalog for server authority, economy and content delivery.
- **Fintech** — transaction, session and sensitive-data review topics.
- **AI applications** — local synthetic evaluations and tool-permission review topics.
- **OWASP** — versioned ASVS, MASVS, WSTG and MASTG catalogs with evidence and untested-control statuses.

Static matches are candidates. A policy decision covers only configured rules. The SDK does not certify security, detect every reverse engineering attempt or replace server-side verification.

## Reports and local labs

```bash
infosec-skill protect-me ./your-project --policy ./security-policy.json --format markdown
infosec-skill game-catalog
infosec-skill sql-lab
infosec-skill pentest-lab
```

The default `protect-me` output is JSON. Exit code 2 indicates a blocked policy decision, and 3 indicates an input or execution error. See [detailed reports](docs/reporting-and-feedback.md), [OWASP coverage](docs/owasp-coverage.md) and [offline penetration-testing exercises](docs/pentest-lab.md).

## Security layers

Use `infosec-skill security-layers` to list the review plan. Reports include layer status and evidence needed. See the [security layer guide](docs/security-layers.md).

## Local dynamic and AI checks

Start the demo server in one terminal with `python examples/demo/server.py`. In another terminal, run the bounded loopback checks.

```bash
infosec-sdk assess examples/demo/app --policy security-policy.json \
  --probe-manifest examples/demo/probes.json --base-url http://127.0.0.1:8765
```

For an authorized local model server with an OpenAI-compatible endpoint, run the synthetic AI lab.

```bash
infosec-sdk ai-lab --llm-url http://127.0.0.1:11434/v1/chat/completions --model local-model
```

The lab uses synthetic markers. Review the model server's data handling settings. Passing these scenarios does not establish protection against all prompt injection.

## Knowledge and policy

Use `--knowledge ./security-knowledge` with a directory of authorized Markdown or text files. The SDK rereads the files on each run and retrieves relevant excerpts using local text matching. The `block_rules` list in `security-policy.json` selects blocking rules. Review candidate findings for false positives and connect the CI decision to your deployment controls separately.

## Claude Code, Codex and MCP

Copy the relevant `.claude/skills/` or `.agents/skills/` directories into your authorized project. Claude Code includes the `/protectMe` command. Codex can use `$information-security-skill` or `$protect-me`. For GPT or DeepSeek hosts, configure an MCP client or tool adapter as described in the [integration guide](docs/ai-integration.md).

## Mobile, game and web integrations

The repository includes Android and iOS signal collectors and a browser event client in `packages/`. Client signals can be forged. Verify attestation and authorization on the server before sensitive actions. See [mobile resilience](docs/mobile-game-resilience.md), [game security](docs/game-security.md) and [fintech security](docs/fintech-security.md).

The web client can report a limited set of events to a same-origin endpoint. Implement authentication, CSRF protection, validation and rate limits on your server. The package is not published to npm.

## Authorized testing

Local labs use synthetic data. The explicit [published bounty scope profile](docs/bounty-scope.md) performs a small number of public HTTPS header checks when a current program permits them. A public website alone does not authorize testing. The SDK never automatically probes production from `protect-me`.

See [query safety and availability](docs/query-and-availability.md) and [information disclosure](docs/information-disclosure.md) for additional limits.

## Architecture and project

[Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Repository protection](docs/repository-security.md) · [SEO and GEO](docs/seo-geo-strategy.md)

Contributions are welcome through forks and pull requests. See [Contributing](CONTRIBUTING.md) and [Security policy](SECURITY.md) for private vulnerability reporting. Sponsorship options remain planned until verified accounts are available.

## License

Apache License 2.0. See [LICENSE](LICENSE).
