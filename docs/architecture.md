# Architecture

The SDK runs locally. Six logical roles cover coordination, static analysis, dynamic checks, knowledge retrieval, optional model explanation and policy decisions. They do not require separate processes or independent model calls.

Static analysis uses Python ASTs and bounded JavaScript, TypeScript and other source patterns. Findings are candidates. Patterns may match comments and do not prove complete data flow or business logic.

Knowledge retrieval ranks Markdown and text from an authorized directory. It rereads the directory on each run. The SDK does not currently train models or run a continuous file watcher. Treat knowledge output as potentially sensitive.

Explicit local dynamic profiles use loopback addresses. The separate public bounty header profile requires operator confirmation of a published scope. It does not follow redirects or send attack payloads. GET endpoints can have side effects, so verify the program's rules and target behavior first.

The optional local model receives finding summaries and reference locations. It has no tool authority and cannot change the deterministic policy decision. Review the model server's data handling settings.

The policy engine blocks configured rule IDs. Static candidates can create false positives. With `block_incomplete` enabled, assessment warnings can block the gate. Review policies for the actual release scope.

A successful CI job does not automatically protect deployment. Configure required status checks and protect deployment credentials separately. Browser events are untrusted client signals. Authenticate and validate the receiving endpoint and apply CSRF and rate controls.
