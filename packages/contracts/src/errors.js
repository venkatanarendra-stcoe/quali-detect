/**
 * Stable machine-readable error codes. `RESOURCE_NOT_FOUND` is named in docs/technical/API_STANDARDS.md; the others are the
 * Recommended minimum for the API foundation (Phase 2) and should be confirmed with the identity and module specifications.
 * Add codes here (never inline strings in handlers).
 * @type {Readonly<Record<string, string>>}
 */
export const ERROR_CODES = Object.freeze({
  BAD_REQUEST: "BAD_REQUEST",
  VALIDATION_FAILED: "VALIDATION_FAILED",
  // A pagination cursor that is malformed, tampered with or minted for another endpoint, tenant, sort or filter set.
  INVALID_CURSOR: "INVALID_CURSOR",
  UNAUTHENTICATED: "UNAUTHENTICATED",
  FORBIDDEN: "FORBIDDEN",
  RESOURCE_NOT_FOUND: "RESOURCE_NOT_FOUND",
  CONFLICT: "CONFLICT",
  PAYLOAD_TOO_LARGE: "PAYLOAD_TOO_LARGE",
  UNSUPPORTED_MEDIA_TYPE: "UNSUPPORTED_MEDIA_TYPE",
  INTERNAL_ERROR: "INTERNAL_ERROR",
  SERVICE_UNAVAILABLE: "SERVICE_UNAVAILABLE",
  RATE_LIMITED: "RATE_LIMITED",
  // Tenant context (docs/AUTHORIZATION.md §5.9): the session's active tenant is suspended/deactivated, or the session has none.
  TENANT_SUSPENDED: "TENANT_SUSPENDED",
  TENANT_CONTEXT_REQUIRED: "TENANT_CONTEXT_REQUIRED",
  // A deactivated tenant can no longer be restored: its retention window ended (AUTHORIZATION Q25).
  TENANT_DEACTIVATION_EXPIRED: "TENANT_DEACTIVATION_EXPIRED",
  // Idempotency-Key reused with a different request, or while the first request is still running.
  IDEMPOTENCY_CONFLICT: "IDEMPOTENCY_CONFLICT",
  // An upstream provider (GitHub) is unreachable or rate limited; retry later.
  PROVIDER_UNAVAILABLE: "PROVIDER_UNAVAILABLE",
  // Access management (docs/AUTHORIZATION.md §8, Recommended): stable codes for refused policy outcomes.
  LAST_TENANT_ADMIN: "LAST_TENANT_ADMIN",
  ROLE_IN_USE: "ROLE_IN_USE",
  ROLE_ESCALATION: "ROLE_ESCALATION",
  // Second-administrator approval (docs/modules/identity-access-admin/SPEC.md 9.5): a request that is no longer pending (409) or that expired (410).
  ADMIN_CHANGE_NOT_PENDING: "ADMIN_CHANGE_NOT_PENDING",
  ADMIN_CHANGE_EXPIRED: "ADMIN_CHANGE_EXPIRED",
  // Subscription gates (separate from authorization; they never grant permissions).
  ENTITLEMENT_REQUIRED: "ENTITLEMENT_REQUIRED",
  QUOTA_EXCEEDED: "QUOTA_EXCEEDED",
  // Findings (docs/modules/findings/SPEC.md 8): a stale `expectedRev`, a refused state-machine transition, a pending exception, a
  // deleted pipeline or an already decided request. `details.reason` is one of FINDING_CONFLICT_REASONS (@qmentisai/shared).
  FINDING_STATE_CONFLICT: "FINDING_STATE_CONFLICT",
  // Reporting (docs/modules/reporting-dashboards/SPEC.md 9): stable codes of the period and report-run rules.
  REPORT_PERIOD_INVALID: "REPORT_PERIOD_INVALID",
  REPORT_PERIOD_TOO_LONG: "REPORT_PERIOD_TOO_LONG",
  // A point-in-time day before the rollup start (or beyond its retention).
  REPORT_AS_OF_UNAVAILABLE: "REPORT_AS_OF_UNAVAILABLE",
  // A report over the row cap (CSV 250,000 rows) or the PDF page cap: refused, never truncated; narrow the scope.
  REPORT_TOO_LARGE: "REPORT_TOO_LARGE",
  // 3 running exports per tenant or 20 requests per hour per user.
  REPORT_LIMIT_REACHED: "REPORT_LIMIT_REACHED",
  REPORT_NOT_READY: "REPORT_NOT_READY",
  REPORT_EXPIRED: "REPORT_EXPIRED",
  REPORT_TEMPLATE_UNKNOWN: "REPORT_TEMPLATE_UNKNOWN",
  // Identity and Access Administration (docs/modules/identity-access-admin/SPEC.md 9.5): the ONE generic failure of the credential setup
  // redeem (unknown, malformed, expired, used, revoked or mismatched token: indistinguishable), and the unverified-email guard (a seam).
  INVITATION_INVALID: "INVITATION_INVALID",
  EMAIL_NOT_VERIFIED: "EMAIL_NOT_VERIFIED",
  EMAIL_DOMAIN_NOT_ALLOWED: "EMAIL_DOMAIN_NOT_ALLOWED",
  // Custom roles (SPEC 9.5, Phase 2): a stale `expectedVersion`, a name that normalises to an existing role (409) or to a reserved built-in name (409),
  // and an impact preview over the bound (422).
  ROLE_VERSION_CONFLICT: "ROLE_VERSION_CONFLICT",
  ROLE_NAME_TAKEN: "ROLE_NAME_TAKEN",
  ROLE_NAME_RESERVED: "ROLE_NAME_RESERVED",
  PREVIEW_TOO_LARGE: "PREVIEW_TOO_LARGE",
  // Policies (SPEC 9.5, Phase 3): a value weaker than the floor (422), a value the platform cannot honour yet (422), a workspace override weaker than
  // the tenant (422), a stale `expectedVersion` (409), a relaxation whose base version moved before its approval (409), a policy no one could satisfy
  // (409) and a Findings write refused by the effective limits (409; wave 2 maps the database trigger messages and the pre-checks to it).
  POLICY_BELOW_FLOOR: "POLICY_BELOW_FLOOR",
  POLICY_VALUE_NOT_SUPPORTED: "POLICY_VALUE_NOT_SUPPORTED",
  WORKSPACE_WEAKER_THAN_TENANT: "WORKSPACE_WEAKER_THAN_TENANT",
  POLICY_VERSION_CONFLICT: "POLICY_VERSION_CONFLICT",
  POLICY_VERSION_CHANGED: "POLICY_VERSION_CHANGED",
  POLICY_UNSATISFIABLE: "POLICY_UNSATISFIABLE",
  POLICY_VIOLATION: "POLICY_VIOLATION",
  POLICY_TIGHTENED: "POLICY_TIGHTENED",
});
