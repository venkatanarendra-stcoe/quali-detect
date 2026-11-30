/**
 * Audit action names (`resource.verb`). Every state change that affects who can do what, tenant lifecycle and sensitive
 * exports is recorded with one of these. Keep names stable: they are queried and shown to tenant administrators.
 */
export const AUDIT_ACTIONS = Object.freeze({
  // Authentication
  AUTH_LOGIN: "auth.login",
  AUTH_LOGOUT: "auth.logout",
  AUTH_TENANT_SWITCHED: "auth.tenant_switched",
  PLATFORM_AUTH_LOGIN: "platform.auth.login",
  PLATFORM_AUTH_LOGOUT: "platform.auth.logout",
  PLATFORM_AUTH_MFA_VERIFIED: "platform.auth.mfa_verified",
  PLATFORM_AUTH_MFA_FAILED: "platform.auth.mfa_failed",
  // A sign-in or MFA failure streak reached the throttle cap (ADR-010)
  AUTH_THROTTLE_CAP_REACHED: "auth.throttle_cap_reached",
  PLATFORM_AUTH_THROTTLE_CAP_REACHED: "platform.auth.throttle_cap_reached",
  // Permission changes
  ROLE_CREATED: "role.created",
  ROLE_UPDATED: "role.updated",
  ROLE_DELETED: "role.deleted",
  // Custom roles (IAA_ROLES_ENABLED, docs/modules/identity-access-admin/SPEC.md 12.4, AS_BUILT_P2.md). Metadata: ids, name, versions, key NAMES added and removed; never PII.
  ROLE_CLONED: "role.cloned",
  ROLE_RENAMED: "role.renamed",
  ROLE_REASSIGNED_DELETED: "role.reassigned_deleted",
  ROLE_ASSIGNMENT_CREATED: "role_assignment.created",
  ROLE_ASSIGNMENT_UPDATED: "role_assignment.updated",
  ROLE_ASSIGNMENT_REVOKED: "role_assignment.revoked",
  // Refusals (IAA_ENABLED, docs/modules/identity-access-admin/SPEC.md 4.2): written in their own write AFTER the refused change rolled back.
  // Metadata: operation, reason code, the refused key NAMES (escalation), scope and ids; never a secret.
  USER_ESCALATION_REFUSED: "user.escalation_refused",
  TENANT_LAST_ADMIN_REFUSED: "tenant.last_admin_refused",
  // Grant rule and second-administrator approval (docs/modules/identity-access-admin/SPEC.md 7.2, 12.4; AS_BUILT_P1A2.md). Metadata: ids,
  // enums, key lists, counts and reason codes; never a justification of someone else's, never a secret.
  AUTHZ_GRANT_EXEMPTION_USED: "authz.grant_exemption_used",
  ADMIN_CHANGE_REQUESTED: "admin_change.requested",
  ADMIN_CHANGE_APPROVED: "admin_change.approved",
  ADMIN_CHANGE_REJECTED: "admin_change.rejected",
  ADMIN_CHANGE_WITHDRAWN: "admin_change.withdrawn",
  ADMIN_CHANGE_EXPIRED: "admin_change.expired",
  ADMIN_CHANGE_FAILED: "admin_change.failed",
  ADMIN_CHANGE_APPROVAL_DENIED: "admin_change.approval_denied",
  ADMIN_CHANGE_SINGLE_ADMIN_WAIVER: "admin_change.single_admin_waiver",
  // Approval and segregation-of-duties policy (IAA_POLICY_APPROVAL_ENABLED, docs/modules/identity-access-admin/AS_BUILT_P3A.md). Metadata: domain,
  // scope, versions, field names, the before and after VALUES (numbers and booleans: a policy holds no secret) and the writer's change note.
  // `policy.clamped` has no actor (system): a stored value was weaker than the floor or beyond what the platform honours and was clamped on read.
  // `policy.floor_violation_denied` is a refusal (written after the refused write): reason code and field names only.
  POLICY_APPROVAL_UPDATED: "policy.approval_updated",
  POLICY_WORKSPACE_OVERRIDE_UPDATED: "policy.workspace_override_updated",
  // `policy.approval_reset` / `policy.workspace_override_reset`: the stored values were set back to the floor defaults (AS_BUILT_P3D.md). Metadata as
  // above plus `reset: true`, and `viaFlagOff: true` when IAA_ADMIN_CHANGE_APPROVAL_ENABLED was off (the direct path, no second administrator).
  POLICY_APPROVAL_RESET: "policy.approval_reset",
  POLICY_WORKSPACE_OVERRIDE_RESET: "policy.workspace_override_reset",
  // Access policy (IAA_POLICY_ACCESS_ENABLED, AS_BUILT_P4A.md): same metadata as the Approval actions (domain "access", scopeKey "tenant", the before and after
  // VALUES: numbers and domain names, no secret). `user.invite_refused` is the refusal audit of an invitation the Access policy refused (reason `policy_email_domain`,
  // the DOMAIN of the address and never the address).
  POLICY_ACCESS_UPDATED: "policy.access_updated",
  POLICY_ACCESS_RESET: "policy.access_reset",
  POLICY_CLAMPED: "policy.clamped",
  POLICY_FLOOR_VIOLATION_DENIED: "policy.floor_violation_denied",
  // Directory
  USER_INVITED: "user.invited",
  USER_INVITE_REFUSED: "user.invite_refused",
  USER_ACTIVATED: "user.activated",
  USER_SUSPENDED: "user.suspended",
  USER_REMOVED: "user.removed",
  INVITATION_ACCEPTED: "user.invitation_accepted",
  // Identity and Access Administration, credential setup (docs/modules/identity-access-admin/AS_BUILT_P1A1.md). Metadata: ids, enums and the
  // expiry only; NEVER a token, a link, a hash or a password.
  USER_INVITATION_RESENT: "user.invitation_resent",
  USER_INVITATION_REVOKED: "user.invitation_revoked",
  USER_PASSWORD_SET: "user.password_set",
  // Phase 1 part C: one person's sessions of THIS tenant ended (admin action, suspension, removal). Metadata: count and reason only.
  USER_SESSIONS_REVOKED: "user.sessions_revoked",
  // A refused acceptance of an invitation (the account is bound to another tenant's credential setup, or the email changed).
  USER_INVITATION_ACCEPT_DENIED: "user.invitation_accept_denied",
  GROUP_CREATED: "group.created",
  GROUP_UPDATED: "group.updated",
  GROUP_DELETED: "group.deleted",
  GROUP_MEMBER_ADDED: "group.member_added",
  GROUP_MEMBER_REMOVED: "group.member_removed",
  WORKSPACE_CREATED: "workspace.created",
  WORKSPACE_UPDATED: "workspace.updated",
  WORKSPACE_ARCHIVED: "workspace.archived",
  WORKSPACE_RESTORED: "workspace.restored",
  // Written by the database trigger (never by application code) when the workspace-creation exemption of the privileged-expiry limit is used
  WORKSPACE_OWNER_ASSIGNMENT_EXEMPTED: "workspace.owner_assignment_exempted",
  WORKSPACE_MEMBER_ADDED: "workspace.member_added",
  WORKSPACE_MEMBER_REMOVED: "workspace.member_removed",
  // Tenant lifecycle (platform audit log; written by the Root Console tenant module)
  TENANT_CREATED: "tenant.created",
  TENANT_UPDATED: "tenant.updated",
  TENANT_SUSPENDED: "tenant.suspended",
  TENANT_REACTIVATED: "tenant.reactivated",
  TENANT_DEACTIVATED: "tenant.deactivated",
  TENANT_RESTORED: "tenant.restored",
  // Source control (docs/modules/repositories-github/SPEC.md)
  SCM_INSTALLATION_LINKED: "scm_installation.linked",
  SCM_INSTALLATION_UNLINKED: "scm_installation.unlinked",
  // Workspace-level links (SPEC §18, ADR-012)
  SCM_WORKSPACE_LINK_CREATED: "scm_workspace_link.created",
  SCM_WORKSPACE_LINK_REACTIVATED: "scm_workspace_link.reactivated",
  SCM_WORKSPACE_LINK_UNLINKED: "scm_workspace_link.unlinked",
  SCM_WORKSPACE_LINK_STATUS_CHANGED: "scm_workspace_link.status_changed",
  SCM_WORKSPACE_LINK_ALLOW_LIST_UPDATED: "scm_workspace_link.allow_list_updated",
  SCM_SETTINGS_WORKSPACE_LINKING_UPDATED: "scm_settings.workspace_linking_updated",
  SCM_INSTALLATION_STATUS_CHANGED: "scm_installation.status_changed",
  SCM_INSTALLATION_SELECTION_CHANGED: "scm_installation.selection_changed",
  REPOSITORY_CONNECTED: "repository.connected",
  REPOSITORY_UPDATED: "repository.updated",
  REPOSITORY_ENABLED: "repository.enabled",
  REPOSITORY_DISABLED: "repository.disabled",
  REPOSITORY_UNAVAILABLE: "repository.unavailable",
  REPOSITORY_DISCONNECTED: "repository.disconnected",
  REPOSITORY_RESTORED: "repository.restored",
  // Download of the stored (redacted) SBOM document of a repository (docs/modules/scan-engines/SPEC.md 17.r). Metadata: ids and sizes only.
  REPOSITORY_SBOM_DOWNLOADED: "repository.sbom_downloaded",
  // Pipelines and executions (docs/modules/pipelines-triggers/SPEC.md §7.4). Metadata: ids, version numbers, hashes, diff
  // summaries (paths only) and reason codes; never a secret and never commit text.
  PIPELINE_CREATED: "pipeline.created",
  PIPELINE_UPDATED: "pipeline.updated",
  PIPELINE_CONFIG_PUBLISHED: "pipeline.config_published",
  PIPELINE_ENABLED: "pipeline.enabled",
  PIPELINE_DISABLED: "pipeline.disabled",
  PIPELINE_DELETED: "pipeline.deleted",
  PIPELINE_FORK_POLICY_CHANGED: "pipeline.fork_policy_changed",
  PIPELINE_SCHEDULE_CHANGED: "pipeline.schedule_changed",
  EXECUTION_MANUAL_REQUESTED: "execution.manual_requested",
  EXECUTION_MANUAL_DENIED: "execution.manual_denied",
  EXECUTION_BLOCKED: "execution.blocked",
  EXECUTION_SKIPPED: "execution.skipped",
  EXECUTION_CANCELLED_SUPERSEDED: "execution.cancelled_superseded",
  EXECUTION_CANCELLED_PR_CLOSED: "execution.cancelled_pr_closed",
  // Cancel and retry of an execution (docs/modules/executions/SPEC.md part D, §14.1 EXE-007). Metadata: ids, status, mode and
  // reason codes; never log text, never a secret.
  EXECUTION_CANCEL_REQUESTED: "execution.cancel_requested",
  EXECUTION_CANCEL_DENIED: "execution.cancel_denied",
  EXECUTION_CANCELLED: "execution.cancelled",
  EXECUTION_RETRY_REQUESTED: "execution.retry_requested",
  EXECUTION_RETRY_DENIED: "execution.retry_denied",
  // Tenant data-egress consent for an external LLM provider (docs/modules/scan-decisioning/SPEC.md 7.2a). Metadata: previous and new value only.
  TENANT_LLM_CONSENT_CHANGED: "tenant.llm_consent_changed",
  TENANT_LLM_CODE_CONSENT_CHANGED: "tenant.llm_code_consent_changed",
  // Tenant reporting time zone (docs/modules/reporting-dashboards/AS_BUILT_TZ.md). Metadata: previous and new zone name only.
  TENANT_REPORTING_TIMEZONE_CHANGED: "tenant.reporting_timezone_changed",
  // Secret storage (ADR-009). Entries never contain a value.
  SECRET_CREATED: "secret.created",
  SECRET_ROTATED: "secret.rotated",
  SECRET_DELETED: "secret.deleted",
  // Sensitive exports (any export of findings, audit data, user lists or evidence)
  EXPORT_REQUESTED: "export.requested",
  EXPORT_DOWNLOADED: "export.downloaded",
});

const ACTION_PATTERN = /^[a-z_]+(\.[a-z_]+)+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const isUuid = (value) => typeof value === "string" && UUID.test(value);

/**
 * Before/after key diff for permission sets, the audited shape of role changes.
 * @param {readonly string[]} before
 * @param {readonly string[]} after
 */
export function diffKeys(before, after) {
  const b = new Set(before);
  const a = new Set(after);
  return {
    added: [...a].filter((k) => !b.has(k)).sort(),
    removed: [...b].filter((k) => !a.has(k)).sort(),
  };
}

/** @param {string} action */
export function assertAuditAction(action) {
  if (typeof action !== "string" || !ACTION_PATTERN.test(action))
    throw new TypeError(`Invalid audit action "${action}".`);
}
