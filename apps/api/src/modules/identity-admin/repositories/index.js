const USER_SELECT = {
  id: true,
  email: true,
  status: true,
  passwordHash: true,
  emailVerifiedAt: true,
};

/**
 * Data access of the credential setup flow. Prisma lives only here. Every query on tenant-owned data carries `tenantId`; the global `users`
 * table is read and written only for the person behind an invitation. A token is looked up by its SHA-256 hash only (a unique index);
 * the token itself never reaches this layer.
 * @param {{ db: any }} deps
 */
export function createIdentityAdminRepository({ db }) {
  return Object.freeze({
    transaction: (fn) => db.$transaction(fn),

    /** Locks the account row so concurrent issues, redeems and acceptances of the same person serialise. @param {string} userId */
    async lockUser(userId, client = db) {
      await client.$queryRaw`SELECT id FROM users WHERE id = ${userId}::uuid FOR UPDATE`;
    },
    /** @param {{ tenantId: string, userId: string }} input */
    findMembership: ({ tenantId, userId }, client = db) =>
      client.tenantMembership.findFirst({
        where: { tenantId, userId },
        select: {
          id: true,
          tenantId: true,
          userId: true,
          status: true,
          createdAt: true,
          updatedAt: true,
        },
      }),
    /**
     * Stamps the issuance of a (re)sent invitation on the PENDING membership: the one writer, besides the invite and re-invite upserts, of the
     * accept-window anchor. Touches no other column.
     * @param {{ tenantId: string, userId: string, at: Date }} input @returns {Promise<number>}
     */
    async markInvitationIssued({ tenantId, userId, at }, client = db) {
      return (
        await client.tenantMembership.updateMany({
          where: { tenantId, userId, status: "invited" },
          data: { invitationIssuedAt: at },
        })
      ).count;
    },
    /** @param {string} userId */
    findUser: (userId, client = db) =>
      client.user.findUnique({ where: { id: userId }, select: USER_SELECT }),
    /** Memberships of the person in OTHER tenants that give them a footing there (active or suspended). */
    countStandingElsewhere: ({ userId, exceptTenantId }, client = db) =>
      client.tenantMembership.count({
        where: {
          userId,
          tenantId: { not: exceptTenantId },
          status: { in: ["active", "suspended"] },
        },
      }),
    /** @param {{ tenantId: string }} input */
    findTenant: ({ tenantId }, client = db) =>
      client.tenant.findUnique({ where: { id: tenantId }, select: { id: true, status: true } }),

    /** Ends every PENDING token of (tenant, user): the previous link stops working. @returns {Promise<number>} rows changed */
    async revokePending({ tenantId, userId, at }, client = db) {
      return (
        await client.credentialSetupToken.updateMany({
          where: { tenantId, userId, status: "pending" },
          data: { status: "revoked", revokedAt: at },
        })
      ).count;
    },
    /**
     * @param {{ tenantId: string, userId: string, purpose: string, emailNormalized: string, tokenHash: string, createdByUserId: string, createdAt: Date, expiresAt: Date }} input
     */
    createToken(input, client = db) {
      return client.credentialSetupToken.create({
        data: input,
        select: { id: true, purpose: true, expiresAt: true },
      });
    },
    /** Tokens issued since `since` for ONE target or by ONE administrator (the reissue limits). */
    countIssuedForTarget: ({ tenantId, userId, since }, client = db) =>
      client.credentialSetupToken.count({ where: { tenantId, userId, createdAt: { gte: since } } }),
    countIssuedByActor: ({ tenantId, actorUserId, since }, client = db) =>
      client.credentialSetupToken.count({
        where: { tenantId, createdByUserId: actorUserId, createdAt: { gte: since } },
      }),

    /**
     * THE single-use gate: atomically moves a still-valid PENDING token to `used`. Under concurrent redeems exactly one caller gets 1.
     * @param {{ tokenHash: string, at: Date }} input @returns {Promise<number>}
     */
    async claimToken({ tokenHash, at }, client = db) {
      return (
        await client.credentialSetupToken.updateMany({
          where: { tokenHash, status: "pending", expiresAt: { gt: at } },
          data: { status: "used", usedAt: at },
        })
      ).count;
    },
    /** @param {string} tokenHash */
    findTokenByHash: (tokenHash, client = db) =>
      client.credentialSetupToken.findUnique({
        where: { tokenHash },
        select: {
          id: true,
          tenantId: true,
          userId: true,
          purpose: true,
          emailNormalized: true,
          status: true,
          expiresAt: true,
          createdAt: true,
        },
      }),
    /** An expired pending token is recorded as such (best effort; it never changes the answer). @param {{ tokenHash: string, at: Date }} input */
    async expireByHash({ tokenHash, at }, client = db) {
      return (
        await client.credentialSetupToken.updateMany({
          where: { tokenHash, status: "pending", expiresAt: { lte: at } },
          data: { status: "expired" },
        })
      ).count;
    },

    /** Sets the first credential; only while the account has none (a concurrent redeem of another tenant's token loses). @returns {Promise<number>} */
    async setFirstPassword({ userId, passwordHash, at }, client = db) {
      return (
        await client.user.updateMany({
          where: { id: userId, passwordHash: null },
          data: { passwordHash, passwordChangedAt: at },
        })
      ).count;
    },
    /** Invited -> active in THIS tenant only. @returns {Promise<number>} */
    async activateMembership({ tenantId, userId, at }, client = db) {
      return (
        await client.tenantMembership.updateMany({
          where: { tenantId, userId, status: "invited" },
          data: { status: "active", joinedAt: at },
        })
      ).count;
    },
  });
}
