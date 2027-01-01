# Runtime security controls

`protect_access` provides a server-side decision for data reads, exports, tool calls and transfers. The application must enforce the result before performing the action. Derive identity, tenant, resource classification, permissions, destination and approval from trusted server state. Never accept these claims directly from a browser or model. Bind verified approval to the exact operation, recipient and amount where relevant.

```python
from information_security_sdk import Access, Principal, Resource, RuntimePolicy, protect_access

principal = Principal("tenant-a", "user-42", frozenset({"export"}))
resource = Resource("tenant-a", "report-7", "confidential")
request = Access("export", purpose="approved reporting", destination_domain="example.com", approval_verified=True)
policy = RuntimePolicy(export_domains=frozenset({"example.com"}), max_records=50)
decision = protect_access(principal, resource, request, policy)
if not decision["allowed"]:
    raise PermissionError(decision["reason"])
```

Agent calls require both the principal's permissions and delegated permissions. Tool calls additionally require `tool:NAME`. Restricted exports are denied. Sensitive exports, transfers and tool calls require verified approval. Export domains are exact matches against server-validated destinations. The application must independently validate the actual destination and prevent SSRF.

An optional `AuditLog(path, key)` records decisions in SQLite with HMAC chaining and pseudonymous identifiers. Keep the key outside the database, protect file permissions, and store trusted chain heads externally to detect truncation. `verify(expected_head)` checks against an externally retained head. Audit write errors propagate and should prevent the protected action. Use a separate connection per thread. Records describe decisions, not proof that an operation executed.

These controls do not inspect email content or replace a DLP gateway. Apply enforcement at actual export and tool boundaries. Monitor and restrict outbound channels, review repeated denied requests and configure rate limiting in the application or gateway. Availability monitoring and provider-level DDoS protection remain infrastructure responsibilities.
