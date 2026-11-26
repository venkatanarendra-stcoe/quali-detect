/**
 * Credential state shown to the tenant, WITHOUT any hash (the repository hands over only the boolean `user.hasPassword`).
 * An `invited` member always reads `none`: whether the e-mail address already had an account elsewhere must not be revealed by an invitation.
 * TODO(A1, credential tables): `pending` when a credential-setup token of this membership is outstanding.
 * @param {any} membership
 * @returns {"none" | "pending" | "set"}
 */
const passwordStateOf = (membership) =>
  membership.status !== "invited" && membership.user.hasPassword === true ? "set" : "none";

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
});
