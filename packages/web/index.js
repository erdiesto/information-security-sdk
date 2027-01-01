const kinds = new Set(["auth_failed", "payment_started", "integrity_warning"]);

// Events are hints only. The receiving application must authenticate and validate them.
export function createSecurityClient({ endpoint = "/security/events" } = {}) {
  const target = new URL(endpoint, globalThis.location.origin);
  if (target.origin !== globalThis.location.origin || target.username || target.password) {
    throw new Error("Security event endpoint must be same-origin");
  }
  return Object.freeze({
    async report(kind) {
      if (!kinds.has(kind)) throw new Error("Unsupported security event");
      const response = await fetch(target, {
        method: "POST", credentials: "same-origin", redirect: "error",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ version: 1, kind })
      });
      if (!response.ok) throw new Error(`Security event rejected (${response.status})`);
    }
  });
}
