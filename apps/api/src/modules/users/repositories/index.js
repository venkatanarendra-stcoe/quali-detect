import { toPrismaPaging } from "../../../lib/query.js";
import { loadAccessSummaries, withAccess } from "./access-summary.js";
import { loadInvitationStates, withInvitation } from "./credential-state.js";

const SORT = {
  name: (d) => ({ user: { name: d } }),
  email: (d) => ({ user: { email: d } }),
  status: (d) => ({ status: d }),
  createdAt: (d) => ({ createdAt: d }),
};
const include = {
  user: {
    select: {
      id: true,
      email: true,
      name: true,
      lastLoginAt: true,
      status: true,
      // Read only to derive the boolean `hasPassword`; replaced right below, so the hash never leaves this file.
      passwordHash: true,
    },
  },
};
/** Replaces the password hash by `hasPassword` (credential state without the secret). */
const withCredentialState = (membership) => {
  if (!membership) return membership;
  const { passwordHash, ...user } = membership.user;
  return { ...membership, user: { ...user, hasPassword: Boolean(passwordHash) } };
};

/**
 * Tenant view of users = memberships. Every query carries the tenantId; the global `users` table is only touched to
 * create the person behind an invitation.
 * @param {{ db: any }} deps
 */
export function createUserRepository({ db }) {
  return Object.freeze({
    async list({ tenantId, status, q, role, group, lastLoginBefore, sort, page, pageSize }) {
      const and = [];
      if (q)
        and.push({
          user: {
            OR: [
              { name: { contains: q, mode: "insensitive" } },
              { email: { contains: q, mode: "insensitive" } },
            ],
          },
        });
      if (lastLoginBefore)
        and.push({
          user: { OR: [{ lastLoginAt: null }, { lastLoginAt: { lt: lastLoginBefore } }] },
        });
      if (group) and.push({ groupMembers: { some: { tenantId, groupId: group } } });
      if (role)
        and.push({
          OR: [
            { userAssignments: { some: { tenantId, roleId: role, status: "active" } } },
            {
              groupMembers: {
                some: {
                  tenantId,
                  group: { assignments: { some: { tenantId, roleId: role, status: "active" } } },
                },
              },
            },
          ],
        });
      const where = {
        tenantId,
        status: status ?? { not: "removed" },
        ...(and.length > 0 ? { AND: and } : {}),
      };
      const [items, totalItems] = await Promise.all([
        db.tenantMembership.findMany({
          where,
          include,
          orderBy: sort.map(({ field, direction }) => SORT[field](direction)),
          ...toPrismaPaging({ page, pageSize }),
        }),
        db.tenantMembership.count({ where }),
      ]);
      // ONE extra query for the whole page (no N+1): the setup-link state of every listed member of THIS tenant
      const states = await loadInvitationStates(
        db,
        tenantId,
        items.map((m) => m.userId),
      );
      // ... and ONE more for the access summary (tenant roles, group count, privileged) of the whole page
      const access = await loadAccessSummaries(
        db,
        tenantId,
        items.map((m) => m.userId),
      );
      return {
        items: withAccess(withInvitation(items.map(withCredentialState), states), access),
        totalItems,
      };
    },
    findMembership: async ({ tenantId, userId }, client = db) => {
      const membership = withCredentialState(
        await client.tenantMembership.findFirst({ where: { tenantId, userId }, include }),
      );
      if (!membership) return membership;
      return withAccess(
        withInvitation([membership], await loadInvitationStates(client, tenantId, [userId])),
        await loadAccessSummaries(client, tenantId, [userId]),
      )[0];
    },
    /** Memberships that occupy a seat: invited, active and suspended. */
    countSeats: ({ tenantId }, client = db) =>
      client.tenantMembership.count({
        where: { tenantId, status: { in: ["invited", "active", "suspended"] } },
      }),
    lockSeats: (tenantId, client) =>
      client.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`limit:users:${tenantId}`}))`,
    /** Finds the global user by email or creates it; an existing user is never modified. */
    upsertUser: ({ email, name }, client = db) =>
      client.user.upsert({
        where: { email },
        create: { email, name, status: "active" },
        update: {},
      }),
    async invite({ tenantId, userId, invitedByUserId }, client = db) {
      // `invitationIssuedAt` is the anchor of the Access policy's accept window: written by the invite and the re-invite (this upsert) and
      // by the resend (credential-setup service), by nothing else (AS_BUILT_P4C.md)
      const invitationIssuedAt = new Date();
      const membership = withCredentialState(
        await client.tenantMembership.upsert({
          where: { tenantId_userId: { tenantId, userId } },
          create: { tenantId, userId, status: "invited", invitedByUserId, invitationIssuedAt },
          update: {
            status: "invited",
            invitedByUserId,
            joinedAt: null,
            invitationIssuedAt,
          },
          include,
        }),
      );
      return withAccess(
        withInvitation([membership], await loadInvitationStates(client, tenantId, [userId])),
        await loadAccessSummaries(client, tenantId, [userId]),
      )[0];
    },
    /** Moves a membership between statuses only from the allowed current ones. @returns {Promise<number>} rows changed */
    async transition({ tenantId, userId, from, to }, client = db) {
      return (
        await client.tenantMembership.updateMany({
          where: { tenantId, userId, status: { in: from } },
          data: { status: to },
        })
      ).count;
    },
    /**
     * Ends a membership: marks it removed and deletes everything it granted in this tenant (assignments, group and
     * workspace membership) so re-inviting later does not resurrect old access; detaches live sessions from the tenant.
     */
    async removeMembership({ tenantId, userId }, client = db) {
      await client.userRoleAssignment.deleteMany({ where: { tenantId, userId } });
      await client.groupMember.deleteMany({ where: { tenantId, userId } });
      await client.workspaceMember.deleteMany({ where: { tenantId, userId } });
      await client.session.updateMany({
        where: { userId, activeTenantId: tenantId, revokedAt: null },
        data: { activeTenantId: null },
      });
      return (
        await client.tenantMembership.updateMany({
          where: { tenantId, userId, status: { not: "removed" } },
          data: { status: "removed" },
        })
      ).count;
    },
  });
}
