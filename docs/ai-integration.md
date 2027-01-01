# AI client integration

The shared skill is `skills/information-security/SKILL.md`. Claude Code and Codex copies live under `.claude/skills/information-security/` and `.agents/skills/information-security/`. Keep all copies synchronized.

The stdio MCP server exposes read-only `protect_me`, `security_scan`, `security_assess` and `security_knowledge` tools. Set `INFOSEC_SDK_WORKSPACE` to the authorized project directory. Paths must remain within that workspace. The server does not offer merge or deployment tools.

Install the Python package and start the server with `infosec-sdk-mcp`. The assessment tool expects `security-policy.json` at the workspace root. Review provider data policies before sending findings or retrieved text to an AI host.

## Claude Code

Register `infosec-sdk-mcp` as a stdio MCP server and set `INFOSEC_SDK_WORKSPACE` to the absolute project path. Copy the desired skill folders to the project's `.claude/skills/` directory.

## Codex

Copy the desired skill folders to `.agents/skills/` and configure the MCP server. Replace the example path with the authorized project path.

```toml
[mcp_servers.infosec-sdk]
command = "infosec-sdk-mcp"

[mcp_servers.infosec-sdk.env]
INFOSEC_SDK_WORKSPACE = "/absolute/path/to/project"
```

## DeepSeek and other hosts

Use an MCP-capable client or a tool adapter in the application hosting the model. Load the skill instructions if the host supports them. DeepSeek does not have a universal local skill installation path.

The optional model explanation supports an OpenAI-compatible chat completions endpoint on loopback HTTP.

```bash
infosec-sdk assess ./src --policy security-policy.json --llm-url http://127.0.0.1:11434/v1/chat/completions --model local-model
```

Only finding summaries and reference locations are sent to that endpoint. Remote DeepSeek API integration is not configured by this command.
