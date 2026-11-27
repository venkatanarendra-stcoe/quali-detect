/**
 * Constants of the custom-role screens (docs/modules/identity-access-admin/SCREENS.md T-15, T-16, T-54 to T-56). No role name is ever an
 * input to what the screens show or allow: everything is decided by permission keys and by what the API answers.
 */

/** The wording of SCREENS section 5 for the role screens, one place. No permission key is named in a refusal. */
export const ROLE_MESSAGES = Object.freeze({
  stale: "This role changed since you opened it. Reload to see the latest.",
  nameTaken: "This name is already used or reserved.",
  escalation: "You cannot give access you do not hold.",
  lastAdministrator:
    "This would leave the organization without an administrator. Make another person an administrator first.",
  approvalRequired: "This needs approval from another administrator.",
  builtIn: "Built-in roles cannot be changed. Clone the role to customize it.",
  cloneNote:
    "Built-in roles cannot be changed. Cloning copies the permissions at that moment; later changes to a built-in role do not change your copy.",
  immediate: "I understand this takes effect immediately.",
  notHeld: "You do not hold this permission, so you cannot add it.",
  exemptKey: "Granting this key is allowed to administrators; you cannot assign it to yourself.",
  privilegedKey: "Privileged: giving this needs a second administrator.",
  tooLarge: "This role has too many assignments to move in one step. Revoke some first.",
});

/** What a stable error code of a role write means for the person (never the server text for the ones we word ourselves). */
export const ROLE_CODES = Object.freeze({
  conflict: "ROLE_VERSION_CONFLICT",
  nameTaken: "ROLE_NAME_TAKEN",
  nameReserved: "ROLE_NAME_RESERVED",
  inUse: "ROLE_IN_USE",
  escalation: "ROLE_ESCALATION",
  lastAdmin: "LAST_TENANT_ADMIN",
  tooLarge: "PREVIEW_TOO_LARGE",
});

/** change kind of a revision -> label. */
export const REVISION_KINDS = Object.freeze({
  baseline: "Recorded before the first edit",
  created: "Created",
  cloned: "Cloned",
  updated: "Edited",
  deleted: "Deleted",
});

/** Advisory warning kinds the server returns (impact preview) -> sentence. */
export const WARNING_TEXT = Object.freeze({
  inert_without_workspace_view: "These permissions have no effect without View workspace.",
  needs_view: "These permissions are most useful together with the matching View permission.",
  review_and_approve:
    "Segregation of duties: people holding both cannot approve their own decisions, but this combination is risky.",
  privileged: "Privileged: giving these needs a second administrator.",
});
