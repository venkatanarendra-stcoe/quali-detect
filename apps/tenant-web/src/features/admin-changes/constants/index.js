/**
 * Shared constants of the Identity and Access screens (SPEC identity-access-admin 3.3, 9, 12; SCREENS 5).
 * No role names anywhere: access is decided by permission keys.
 */

/** True when the screens run on the in-repo mock instead of the API (`VITE_IAA_MOCK=true`; development only). */
export const IAA_MOCK_ENABLED = import.meta.env.VITE_IAA_MOCK === "true" && !import.meta.env.PROD;

/**
 * The approve key is added to the shared catalogue by the backend work item; until it is exported there, the screens check the string
 * against the permission set directly (`useHoldsTenantKey`), because the shared `can()` throws on an unknown key.
 */
export const ADMIN_CHANGE_APPROVE = "admin_change.approve";

/**
 * SPEC 3.3 privileged keys. A usability hint ONLY ("this role needs a second administrator"); the API decides and answers 202.
 * Replace with `PRIVILEGED_PERMISSION_KEYS` from `@qmentisai/shared` when that export exists.
 */
export const PRIVILEGED_KEYS = Object.freeze([
  "role.manage",
  "role_assignment.manage_tenant",
  "user.manage",
  "group.manage",
  "approval_policy.manage",
  "access_policy.manage",
  "scan_policy.manage",
  "data_policy.manage",
  "admin_change.approve",
]);

export const ADMIN_CHANGE_KINDS = Object.freeze({
  privileged_grant: "Privileged grant",
  policy_relaxation: "Policy relaxation",
  retention_shortening: "Retention shortening",
});

/** status -> label and badge tone (status chips: icon plus text, never colour alone). */
export const ADMIN_CHANGE_STATUSES = Object.freeze({
  pending: { label: "Pending", tone: "warning" },
  approved: { label: "Approved", tone: "success" },
  rejected: { label: "Rejected", tone: "danger" },
  withdrawn: { label: "Withdrawn", tone: "neutral" },
  expired: { label: "Expired", tone: "neutral" },
  failed: { label: "Failed", tone: "danger" },
});

/** The wording of SCREENS section 5, one place. No permission key is ever named. */
export const MESSAGES = Object.freeze({
  lastAdministratorUser:
    "This is the only administrator. Make another person an administrator first.",
  lastAdministrator:
    "This would leave the organization without an administrator. Make another person an administrator first.",
  ownAdministrator: "You cannot remove your own administrator access. Ask another administrator.",
  ownAccount: "You cannot change your own access.",
  escalation: "You cannot give access you do not hold.",
  selfGrant: "You cannot give yourself, or a group you belong to, access you do not hold.",
  sod: "You cannot approve a change you requested or one that gives access to you. Another administrator must decide.",
  approvalRequired: "This needs approval from another administrator.",
  oneAdministrator:
    "Your organization has one administrator. Privileged changes are not second-person approved.",
  stale: "This changed since you opened it. Reload to see the latest.",
  linkShownOnce: "This link is shown once. We cannot show it again.",
  privilegedRole: "This role gives privileged access. A second administrator must approve.",
});

/** True when a role DTO carries privileged keys (the server's flag when it sends one, otherwise the SPEC 3.3 list). @param {any} role */
export const isPrivilegedRole = (role) =>
  typeof role?.privileged === "boolean"
    ? role.privileged
    : [...(role?.tenantPermissions ?? []), ...(role?.workspacePermissions ?? [])].some((key) =>
        PRIVILEGED_KEYS.includes(key),
      );
