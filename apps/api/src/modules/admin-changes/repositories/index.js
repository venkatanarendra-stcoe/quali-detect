const live = (now) => ({
  status: "active",
  OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
});
const MEMBER = { include: { user: { select: { id: true, name: true, email: true } } } };
const INCLUDE = { requestedBy: MEMBER, subject: MEMBER, decidedBy: MEMBER };

/**
 * Data access of the admin change requests and of the read models around them (name resolution, who is affected by an operation,
 * the access summary). EVERY query carries the trusted `tenantId`; a request, role, group or user id of another tenant matches
 * nothing. `client` is the Prisma client or a transaction client.
 * @param {{ db: any }} deps
 */
export function createAdminChangeRepository({ db }) {
  return Object.freeze({
    /** @param {{ tenantId: string, data: object }} input */
    create: ({ tenantId, data }, client = db) =>
      client.adminChangeRequest.create({ data: { ...data, tenantId }, include: INCLUDE }),
    /** @param {{ tenantId: string, id: string }} input */
    findById: ({ tenantId, id }, client = db) =>
      client.adminChangeRequest.findFirst({ where: { tenantId, id }, include: INCLUDE }),
    /** Locks the row for the rest of the transaction (decisions are serialized per request). */
    async lockById({ tenantId, id }, client) {
      await client.$queryRaw`SELECT 1 FROM admin_change_requests WHERE tenant_id = ${tenantId}::uuid AND id = ${id}::uuid FOR UPDATE`;
    },
    /** The open request of this requester with this exact operation, if any. */
    findPendingByHash({ tenantId, requestedByUserId, operationHash }, client = db) {
      return client.adminChangeRequest.findFirst({
        where: { tenantId, requestedByUserId, operationHash, status: "pending" },
        include: INCLUDE,
      });
    },
    /**
     * Moves a PENDING request to a terminal status (the database trigger enforces the legal changes and the separation of duties).
     * @returns {Promise<number>} 1, or 0 when the request was not pending any more
     */
    async transition({ tenantId, id, data }, client = db) {
      const { count } = await client.adminChangeRequest.updateMany({
        where: { tenantId, id, status: "pending" },
        data,
      });
      return count;
    },
    /** Pending requests whose expiry passed. */
    findDue({ tenantId, now, limit = 50 }, client = db) {
      return client.adminChangeRequest.findMany({
        where: { tenantId, status: "pending", expiresAt: { lte: now } },
        select: { id: true, kind: true },
        take: limit,
        orderBy: { expiresAt: "asc" },
      });
    },
    /** @param {{ tenantId: string, status?: string, requestedByUserId?: string, sort: Array<{field: string, direction: string}>, page: number, pageSize: number }} input */
    async list({ tenantId, status, requestedByUserId, sort, page, pageSize }, client = db) {
      const where = {
        tenantId,
        ...(status ? { status } : {}),
        ...(requestedByUserId ? { requestedByUserId } : {}),
      };
      const [items, totalItems] = await Promise.all([
        client.adminChangeRequest.findMany({
          where,
          include: INCLUDE,
          orderBy: [...sort.map(({ field, direction }) => ({ [field]: direction })), { id: "asc" }],
          skip: (page - 1) * pageSize,
          take: pageSize,
        }),
        client.adminChangeRequest.count({ where }),
      ]);
      return { items, totalItems };
    },
    countPending: ({ tenantId }, client = db) =>
      client.adminChangeRequest.count({ where: { tenantId, status: "pending" } }),

    // ---- the objects an operation names (tenant-scoped: another tenant's id is "not found") ----
    /** A role visible to the tenant (built-in or its own) with its keys. */
    findRole: ({ tenantId, id }, client = db) =>
      client.role.findFirst({
        where: { id, OR: [{ tenantId: null }, { tenantId }] },
        select: {
          id: true,
          name: true,
          kind: true,
          tenantId: true,
          permissions: { select: { permissionKey: true } },
        },
      }),
    findGroup: ({ tenantId, id }, client = db) =>
      client.group.findFirst({ where: { tenantId, id }, select: { id: true, name: true } }),
    findMember: ({ tenantId, userId }, client = db) =>
      client.tenantMembership.findFirst({
        where: { tenantId, userId },
        select: { status: true, user: { select: { id: true, name: true, email: true } } },
      }),
    /** Live tenant-scope key sets of a group's assignments (to tell whether adding a member confers a privileged key). */
    async liveGroupAssignmentKeys({ tenantId, groupId, now }, client = db) {
      const rows = await client.groupRoleAssignment.findMany({
        where: { tenantId, groupId, scopeType: "tenant", ...live(now) },
        select: { role: { select: { permissions: { select: { permissionKey: true } } } } },
      });
      return rows.flatMap((r) => r.role.permissions.map((p) => p.permissionKey));
    },
    groupMemberIds: async ({ tenantId, groupId }, client = db) =>
      (
        await client.groupMember.findMany({
          where: { tenantId, groupId },
          select: { userId: true },
        })
      ).map((m) => m.userId),
    /** Everyone who holds `roleId` through a live assignment of any scope: direct holders and the members of holding groups. */
    async roleHolderIds({ tenantId, roleId, now }, client = db) {
      const [direct, groups] = await Promise.all([
        client.userRoleAssignment.findMany({
          where: { tenantId, roleId, ...live(now) },
          select: { userId: true },
        }),
        client.groupRoleAssignment.findMany({
          where: { tenantId, roleId, ...live(now) },
          select: { groupId: true },
        }),
      ]);
      const ids = new Set(direct.map((a) => a.userId));
      if (groups.length > 0) {
        const members = await client.groupMember.findMany({
          where: { tenantId, groupId: { in: groups.map((g) => g.groupId) } },
          select: { userId: true },
        });
        for (const m of members) ids.add(m.userId);
      }
      return ids;
    },
    countAssignments: ({ tenantId, roleId }, client = db) =>
      Promise.all([
        client.userRoleAssignment.count({ where: { tenantId, roleId } }),
        client.groupRoleAssignment.count({ where: { tenantId, roleId } }),
      ]).then(([a, b]) => a + b),
    names: async ({ tenantId, userIds }, client = db) => {
      if (userIds.length === 0) return new Map();
      const rows = await client.tenantMembership.findMany({
        where: { tenantId, userId: { in: userIds } },
        select: { userId: true, user: { select: { name: true } } },
      });
      return new Map(rows.map((r) => [r.userId, r.user.name]));
    },
    /** User, tenant and membership of a person (ids and statuses) for the permission engine; null when no membership. */
    loadPrincipal: async ({ tenantId, userId }, client = db) => {
      const membership = await client.tenantMembership.findUnique({
        where: { tenantId_userId: { tenantId, userId } },
        select: { status: true, user: { select: { id: true, status: true } } },
      });
      if (!membership) return null;
      const tenant = await client.tenant.findUnique({
        where: { id: tenantId },
        select: { id: true, status: true },
      });
      return {
        user: membership.user,
        tenant,
        membership: { status: membership.status },
      };
    },

    // ---- the access summary ----
    activeMemberCounts: async ({ tenantId }, client = db) => {
      const [active, invited] = await Promise.all([
        client.tenantMembership.count({ where: { tenantId, status: "active" } }),
        client.tenantMembership.count({ where: { tenantId, status: "invited" } }),
      ]);
      return { active, invited };
    },
    /**
     * Who holds which privileged key at TENANT scope (`PRIVILEGED_PERMISSION_KEYS`) and who holds an approval decision key at any scope,
     * by direct assignment or through a group: rows `{ userId, key, via }`.
     */
    async holdersOfKeys({ tenantId, keys, now }, client = db) {
      const roles = await client.role.findMany({
        where: {
          OR: [{ tenantId: null }, { tenantId }],
          permissions: { some: { permissionKey: { in: [...keys] } } },
        },
        select: { id: true, name: true, permissions: { select: { permissionKey: true } } },
      });
      if (roles.length === 0) return [];
      const byRole = new Map(roles.map((r) => [r.id, r]));
      const where = { tenantId, roleId: { in: roles.map((r) => r.id) }, ...live(now) };
      const [direct, viaGroups] = await Promise.all([
        client.userRoleAssignment.findMany({
          where,
          select: { userId: true, roleId: true, scopeType: true, workspaceId: true },
        }),
        client.groupRoleAssignment.findMany({
          where,
          select: {
            groupId: true,
            roleId: true,
            scopeType: true,
            workspaceId: true,
            group: { select: { name: true, members: { select: { userId: true } } } },
          },
        }),
      ]);
      const wanted = new Set(keys);
      const rows = [];
      const push = (userId, a, via) => {
        const role = byRole.get(a.roleId);
        for (const { permissionKey } of role.permissions) {
          if (!wanted.has(permissionKey)) continue;
          rows.push({
            userId,
            key: permissionKey,
            scopeType: a.scopeType,
            workspaceId: a.workspaceId ?? null,
            via: { ...via, roleName: role.name },
          });
        }
      };
      for (const a of direct) push(a.userId, a, { type: "direct" });
      for (const a of viaGroups)
        for (const m of a.group.members)
          push(m.userId, a, { type: "group", groupName: a.group.name });
      return rows;
    },
    /** Active members among `userIds` with their display data. */
    async activeMembers({ tenantId, userIds }, client = db) {
      if (userIds.length === 0) return [];
      const rows = await client.tenantMembership.findMany({
        where: { tenantId, status: "active", userId: { in: userIds }, user: { status: "active" } },
        select: { userId: true, user: { select: { name: true, email: true } } },
      });
      return rows.map((r) => ({ userId: r.userId, name: r.user.name, email: r.user.email }));
    },
  });
}
