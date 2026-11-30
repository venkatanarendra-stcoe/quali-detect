/**
 * Constants of the second-administrator approval mechanism and of the grant rule (docs/modules/identity-access-admin/SPEC.md 3.3,
 * 7.2, 8.1, decision D1 point 1; owner ruling of 2026-11-26). Everything here is a code constant: no setting can change it.
 */

/**
 * The CLOSED list of keys a tenant administrator may hand to OTHERS without holding them (decision 5 of docs/AUTHORIZATION.md:
 * the Admin bundle lacks `approval.approve` and `approval.reject`, so a custom approver role can be created and assigned). The
 * exemption is never available for the actor themselves (SOD-3) and every use is audited (`authz.grant_exemption_used`). Adding a
 * key here is an owner decision, never a side effect.
 * @type {ReadonlyArray<string>}
 */
export const ADMIN_GRANTABLE_WITHOUT_HOLDING = Object.freeze([
  "approval.approve",
  "approval.reject",
]);

/**
 * Privileged keys (SPEC 3.3): conferring any of them is a privileged grant that needs a second administrator while
 * `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` is on. Phase 1 lists the tenant keys that exist; `approval_policy.manage` joined in Phase 3
 * (wave 1) and `access_policy.manage` in Phase 4 (Access policy); the policy-domain keys of later phases (`scan_policy.manage`, `data_policy.manage`) join the list
 * in the phase that adds them to the catalogue. `policy.manage` (workspace scope) is deliberately NOT privileged: it can only tighten.
 * @type {ReadonlyArray<string>}
 */
export const PRIVILEGED_PERMISSION_KEYS = Object.freeze([
  "role.manage",
  "role_assignment.manage_tenant",
  "user.manage",
  "group.manage",
  "admin_change.approve",
  "approval_policy.manage",
  "access_policy.manage",
]);

const PRIVILEGED = new Set(PRIVILEGED_PERMISSION_KEYS);
const EXEMPT = new Set(ADMIN_GRANTABLE_WITHOUT_HOLDING);

/** The privileged keys among `keys`, sorted and distinct. @param {Iterable<string>} keys @returns {string[]} */
export const privilegedKeysIn = (keys) =>
  [...new Set(keys)].filter((k) => PRIVILEGED.has(k)).sort();

/** Whether `key` is on the closed exemption list. @param {string} key */
export const isGrantableWithoutHolding = (key) => EXEMPT.has(key);

/** Kinds of an admin change request (SPEC 8.1). Phase 1 executes `privileged_grant` only; the others are refused as not available. */
export const ADMIN_CHANGE_KINDS = Object.freeze([
  "privileged_grant",
  "policy_relaxation",
  "retention_shortening",
]);
/** The kinds a person can file EXPLICITLY through `POST /admin-change-requests` (a policy relaxation is filed only by the policy write path). */
export const ADMIN_CHANGE_AVAILABLE_KINDS = Object.freeze(["privileged_grant"]);
/** The kinds whose operations an approval can execute (`policy_relaxation`: Phase 3, filed by `PUT /policies/...`). */
export const ADMIN_CHANGE_EXECUTABLE_KINDS = Object.freeze([
  "privileged_grant",
  "policy_relaxation",
]);

/** Statuses of an admin change request; only `pending` can change (database trigger). */
export const ADMIN_CHANGE_STATUSES = Object.freeze([
  "pending",
  "approved",
  "rejected",
  "expired",
  "withdrawn",
  "failed",
]);

/** Operation types of a `privileged_grant`. */
export const PRIVILEGED_GRANT_OPERATION_TYPES = Object.freeze([
  "assign_role",
  "group_member_add",
  "role_keys_add",
  "role_reassign_delete",
]);

/** A request expires after this many hours without a decision (SPEC IAA-091 default and ceiling). */
export const ADMIN_CHANGE_DEFAULT_TTL_HOURS = 72;
export const ADMIN_CHANGE_MAX_TTL_HOURS = 168;

/**
 * Stable machine codes of a failed execution (`failure_code`). The approval re-validated the operation and refused to execute it; the
 * code never names a permission key or another tenant's data.
 */
export const ADMIN_CHANGE_FAILURE_CODES = Object.freeze([
  "requester_inactive",
  "requester_lacks_permission",
  "target_not_found",
  "guard_refused",
  "invalid_operation",
  "operation_tampered",
  "conflict",
  // Phase 3: the policy version moved since the request was filed (a later tightening or another write must be re-reviewed)
  "policy_version_changed",
  // Phase 3: the stored values or the floors no longer allow the proposed values
  "policy_invalid",
  // Phase 4: an approved privileged grant whose expiry no longer satisfies the Access policy's privileged assignment limit
  "policy_privileged_expiry",
]);

/** Reasons carried in `details.reason` of refusals of this module. */
export const ADMIN_CHANGE_REASONS = Object.freeze({
  SEPARATION_OF_DUTIES: "separation_of_duties",
  NOT_REQUESTER: "not_requester",
  OPERATION_HASH_MISMATCH: "operation_hash_mismatch",
  NO_ELIGIBLE_APPROVER: "no_eligible_approver",
  SELF_GRANT_NEEDS_APPROVER: "self_grant_requires_approver",
  NOT_PRIVILEGED: "operation_not_privileged",
  REVALIDATION_FAILED: "revalidation_failed",
  KIND_NOT_AVAILABLE: "kind_not_available",
});
