# AI Lab and DevOps roadmap

Start with one coordinator and five logical specialist roles. Use a model only where explanation is useful. Introduce separate agent processes when measurements justify them.

## Current scope

- Local static rules, bounded dynamic checks, text retrieval and optional local model explanations.
- Configurable policy decisions, synthetic security labs and detailed reports.
- Web event client, Python CLI and AI agent skills.
- Three synthetic local model scenarios. These do not establish comprehensive AI security.
- GitHub Actions security CI and owner-triggered release packaging.
- Game security source indicators, local mobile integrity hints and explicit public bounty header checks.

## Security layers

See the [security layer review plan](security-layers.md) for evidence requirements, current automation and priorities.

## Next

- Expand authorized staging validation for SQL injection, business logic and other OWASP controls.
- Extend resource-consumption and availability review with bounded test plans.
- Add provider-verified platform attestation adapters and request binding.
- Evaluate vector retrieval, change tracking and tenant-level access control.
- Add signed provenance, SBOM and build-digest verification.
- Improve measurement sets and false-positive tracking.
- Enable verified sponsorship links and an investor contact channel when available.

## Release management

Pull requests pass security CI. Protect `main` with the required check. The owner can manually start the release workflow on `main` to build artifacts. Configure GitHub environment protection separately. Workflow artifacts do not automatically publish a release or deploy to production.
