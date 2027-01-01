export declare function createSecurityClient(options?: { endpoint?: string }): {
  report(kind: "auth_failed" | "payment_started" | "integrity_warning"): Promise<void>;
};
