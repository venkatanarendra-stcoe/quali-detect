/**
 * Credential state shown to the tenant, WITHOUT any hash (the repository hands over only the boolean `user.hasPassword` and the state of
 * THIS tenant's setup link). `pending` = an unexpired pending setup link of this tenant exists; `set` = the account has a password; an
 * `invited` member reads `pending` or `none` ONLY from this tenant's link: whether the e-mail address already had an account elsewhere is
 * never revealed by an invitation.
 * @param {any} membership
 * @returns {"none" | "pending" | "set"}
 */
const passwordStateOf = (membership) => {
  if (membership.status === "invited")
    return membership.invitation?.status === "pending" ? "pending" : "none";
  if (membership.user.hasPassword === true) return "set";
  return membership.invitation?.status === "pending" ? "pending" : "none";
};

/**
 * Setup-link state of an invited member, from this tenant's token row only (never the token, hash or link). Other statuses: `none`.
 * @param {any} membership
 * @returns {{ status: "pending" | "expired" | "revoked" | "none", expiresAt: Date | null }}
 */
const invitationOf = (membership) =>
  membership.status === "invited" && membership.invitation
    ? { status: membership.invitation.status, expiresAt: membership.invitation.expiresAt }
    : { status: "none", expiresAt: null };

/**
 * Access summary of the member in THIS tenant (roles held at tenant scope, groups, privileged access), computed by the repository from this
 * tenant's assignment tables; a membership without a summary (never loaded) reads as holding nothing.
 * @param {any} membership
 */
const accessOf = (membership) => ({
  tenantRoles: membership.access?.tenantRoles ?? [],
  tenantRolesTruncated: membership.access?.tenantRolesTruncated ?? false,
  groupCount: membership.access?.groupCount ?? 0,
  holdsPrivilegedAccess: membership.access?.holdsPrivilegedAccess ?? false,
});

/**
 * Tenant view of a user = their membership. Users are global, so a tenant never sees or edits global profile data of a
 * person who has not accepted (the name stays hidden while the membership is only `invited`).
 * @param {any} membership tenant membership with `user` loaded
 */
export const toUserDto = (membership) => ({
  userId: membership.userId,
  email: membership.user.email,
  name: membership.status === "invited" ? null : membership.user.name,
  status: membership.status,
  joinedAt: membership.joinedAt,
  invitedAt: membership.createdAt,
  lastLoginAt: membership.status === "active" ? membership.user.lastLoginAt : null,
  passwordState: passwordStateOf(membership),
  invitation: invitationOf(membership),
  ...accessOf(membership),
});
