/**
 * Setup-link state of members, derived ONLY from this tenant's `credential_setup_tokens` rows (never the token, its hash or a link).
 * One query for any number of members (`WHERE tenant_id = ? AND user_id IN (...)`, served by the `(tenant_id, user_id, status)` index) and the
 * newest row of each member wins. A newest `used` link reads as no invitation state (the invitation was accepted).
 * @param {any} client Prisma client or transaction
 * @param {string} tenantId
 * @param {string[]} userIds
 * @param {Date} [now]
 * @returns {Promise<Map<string, { status: "pending" | "expired" | "revoked", expiresAt: Date }>>}
 */
export async function loadInvitationStates(client, tenantId, userIds, now = new Date()) {
  const states = new Map();
  if (userIds.length === 0) return states;
  const rows = await client.credentialSetupToken.findMany({
    where: { tenantId, userId: { in: userIds } },
    orderBy: { createdAt: "desc" },
    select: { userId: true, status: true, expiresAt: true },
  });
  const seen = new Set();
  for (const row of rows) {
    if (seen.has(row.userId)) continue;
    seen.add(row.userId);
    if (row.status === "used") continue; // the newest link was redeemed: no invitation state
    const status =
      row.status === "revoked"
        ? "revoked"
        : row.status === "pending" && row.expiresAt > now
          ? "pending"
          : "expired";
    states.set(row.userId, { status, expiresAt: row.expiresAt });
  }
  return states;
}

/**
 * Attaches `invitation` (`{ status, expiresAt }` or null) to each membership.
 * @param {any[]} memberships
 * @param {Map<string, any>} states
 */
export const withInvitation = (memberships, states) =>
  memberships.map((m) => (m ? { ...m, invitation: states.get(m.userId) ?? null } : m));
