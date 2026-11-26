/**
 * Domain events of the module (`domain.entity.action`). Authentication events are recorded in the audit log instead; the administration events
 * (user, group, role, role assignment) are published through the transactional outbox while IAA_ENABLED=true.
 */
export const IDENTITY_EVENT_TYPES = Object.freeze({
  USER_LOGGED_IN: "identity.user.logged_in",
  USER_LOGGED_OUT: "identity.user.logged_out",
  ACTIVE_TENANT_CHANGED: "identity.session.active_tenant_changed",
  /** A sign-in/MFA failure streak reached the throttle cap; the account owner should be notified (outbox pending). */
  ACCOUNT_THROTTLE_CAP_REACHED: "identity.account.throttle_cap_reached",
  // Administration events (SPEC identity-access-admin 10); written through the outbox while IAA_ENABLED=true, catalogued in @qmentisai/contracts.
  USER_INVITED: "identity.user.invited",
  USER_ACTIVATED: "identity.user.activated",
  USER_SUSPENDED: "identity.user.suspended",
  USER_REMOVED: "identity.user.removed",
  GROUP_CREATED: "identity.group.created",
  GROUP_UPDATED: "identity.group.updated",
  GROUP_DELETED: "identity.group.deleted",
  GROUP_MEMBER_ADDED: "identity.group_member.added",
  GROUP_MEMBER_REMOVED: "identity.group_member.removed",
  ROLE_CREATED: "identity.role.created",
  ROLE_UPDATED: "identity.role.updated",
  ROLE_DELETED: "identity.role.deleted",
  ROLE_ASSIGNMENT_CREATED: "identity.role_assignment.created",
  ROLE_ASSIGNMENT_UPDATED: "identity.role_assignment.updated",
  ROLE_ASSIGNMENT_REVOKED: "identity.role_assignment.revoked",
});
