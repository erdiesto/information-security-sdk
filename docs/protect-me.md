# Protect Me

`/protectMe` is the requested interaction name. The SDK entry point is `protect_me`, the CLI command is `infosec-sdk protect-me`, and the MCP tool is `protect_me`. All perform a read-only static assessment against an approved policy. They do not automatically patch, merge or deploy.

## Local SDK

```python
from information_security_sdk import protect_me

result = protect_me("./src", "./security-policy.json", "./security-knowledge")
if result["decision"] == "BLOCKED":
    print(result["blocking_findings"])
```

The caller must enforce the decision. A passing result only covers the implemented rules.

## Claude Code

Copy `.claude/commands/protectMe.md` and `.claude/skills/protect-me/` into the target project, install the Python package, and configure the MCP server with `INFOSEC_SDK_WORKSPACE` set to the authorized project. The command file provides `/protectMe` in Claude Code environments supporting project commands.

## Codex

Copy `.agents/skills/protect-me/` into the project. Configure `infosec-sdk-mcp` as described in [AI integration](ai-integration.md). Invoke `$protect-me` or ask the agent to handle `/protectMe`. Native slash commands are controlled by the client and cannot be registered globally by this repository.

## GPT and DeepSeek

An application using either model can register `integrations/protect-me-tool.json` as a function tool. Its host must map the user command `/protectMe` to the `protect_me` tool and execute it through the scoped MCP server or local SDK. Model text alone cannot execute the tool.

For a custom GPT Action, `integrations/protect-me-openapi.yaml` is a template. Configure a real authenticated HTTPS gateway and replace its example server URL. The included `infosec-sdk-api` binds only to `127.0.0.1:8766`. Set `INFOSEC_SDK_WORKSPACE` and a random `INFOSEC_SDK_API_TOKEN` of at least 32 characters before starting it. Use a properly secured gateway with TLS, access control, rate limits and per-user workspace isolation if remote access is needed. Never expose the loopback service directly to the internet. The template is not a deployed service.

ChatGPT and DeepSeek do not automatically install repository skills or register slash commands. Their hosting application must configure the tool and authorize access. Results may reveal sensitive file paths and security findings. Confirm the model provider's data handling before sharing them.

## Grouped reports

The result includes `report.groups` with per-control evidence and coverage status. See [mobile and game resilience](mobile-game-resilience.md) for the implemented checks and the companion reverse engineering skill.

For banking and fintech targets, see [fintech security](fintech-security.md) and the `fintech-security` skill. Reports retain reviewed false positives with their expiry and reason.
