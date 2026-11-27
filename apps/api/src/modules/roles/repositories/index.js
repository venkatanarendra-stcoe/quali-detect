import { toPrismaOrderBy, toPrismaPaging } from "../../../lib/query.js";

const include = {
  permissions: { select: { permissionKey: true } },
  _count: { select: { userAssignments: true, groupAssignments: true } },
};

const live = (now) => ({
  status: "active",
  OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
});

/**
 * Data access for roles. Roles visible to a tenant: built-in (no tenant) and its own custom roles. Mutations only ever
 * match the tenant's own rows. Every query that reads assignments, groups, members or revisions carries the tenant id.
 * @param {{ db: any }} deps
 */
export function createRoleRepository({ db }) {
  const visible = (tenantId) => ({ OR: [{ tenantId: null }, { tenantId }] });
  return Object.freeze({
    async list({ tenantId, kind, q, sort, page, pageSize }) {
      const where = {
        ...visible(tenantId),
        ...(kind ? { kind } : {}),
        ...(q ? { name: { contains: q, mode: "insensitive" } } : {}),
      };
      const [items, totalItems] = await Promise.all([
        db.role.findMany({
          where,
          include,
          orderBy: toPrismaOrderBy(sort),
          ...toPrismaPaging({ page, pageSize }),
        }),
        db.role.count({ where }),
      ]);
      return { items, totalItems };
    },
    findVisible: ({ tenantId, id }, client = db) =>
      client.role.findFirst({ where: { id, ...visible(tenantId) }, include }),
    create(
      { tenantId, createdByUserId, key, name, nameNormalized, description, permissionKeys },
      client = db,
    ) {
      return client.role.create({
        data: {
          tenantId,
          ownerKey: tenantId,
          key,
          name,
          nameNormalized,
          description,
          kind: "custom",
          createdByUserId,
          permissions: {
            create: permissionKeys.map((permissionKey) => ({ permissionKey, tenantId })),
          },
        },
        include,
      });
    },
    /**
     * `expectedVersion` (Phase 2) makes the write conditional on the version read inside the same transaction and increments it; a mismatch
     * returns null like a missing row (the service has already told them apart).
     */
    async update(
      { tenantId, id, data, nameNormalized, permissionKeys, expectedVersion },
      client = db,
    ) {
      // `updatedAt` is always set: an edit of the permissions alone has an empty `data`, and Prisma updates nothing (count 0, a false 404) then
      const result = await client.role.updateMany({
        where: {
          id,
          tenantId,
          ...(expectedVersion === undefined ? {} : { version: expectedVersion }),
        },
        data: {
          ...data,
          ...(nameNormalized === undefined ? {} : { nameNormalized }),
          ...(expectedVersion === undefined ? {} : { version: { increment: 1 } }),
          updatedAt: new Date(),
        },
      });
      if (result.count === 0) return null;
      if (permissionKeys) {
        await client.rolePermission.deleteMany({ where: { roleId: id } });
        await client.rolePermission.createMany({
          data: permissionKeys.map((permissionKey) => ({ roleId: id, permissionKey, tenantId })),
        });
      }
      return client.role.findFirst({ where: { id, tenantId }, include });
    },
    async countAssignments({ tenantId, roleId }, client = db) {
      const [users, groups] = await Promise.all([
        client.userRoleAssignment.count({ where: { tenantId, roleId } }),
        client.groupRoleAssignment.count({ where: { tenantId, roleId } }),
      ]);
      return users + groups;
    },
    async delete({ tenantId, id }, client = db) {
      return (await client.role.deleteMany({ where: { id, tenantId } })).count;
    },
    /** Whether the user currently holds the role (directly or through a group); used for the no-self-escalation rule. */
    async userHoldsRole({ tenantId, userId, roleId, now }, client = db) {
      const [direct, viaGroup] = await Promise.all([
        client.userRoleAssignment.count({ where: { tenantId, userId, roleId, ...live(now) } }),
        client.groupRoleAssignment.count({
          where: { tenantId, roleId, ...live(now), group: { members: { some: { userId } } } },
        }),
      ]);
      return direct + viaGroup > 0;
    },

    // ---- Phase 2 -------------------------------------------------------------------------------------------------------------------

    /** Whether a role slug is taken by the owner (a tenant). */
    async keyExists({ tenantId, key }, client = db) {
      return (await client.role.count({ where: { ownerKey: tenantId, key } })) > 0;
    },

    /**
     * In-use counts of roles, from ALL assignments (the delete block counts every row, live or not): direct user assignments, group
     * assignments, workspace-scope assignments (either kind) and the distinct people who hold the role now (live assignments, direct or
     * through a group). Tenant-scoped on every table.
     * @param {{ tenantId: string, roleIds: string[], now: Date }} input
     * @returns {Promise<Map<string, { assignmentCount: number, userAssignmentCount: number, groupCount: number, workspaceAssignmentCount: number, memberCount: number }>>}
     */
    async usage({ tenantId, roleIds, now }, client = db) {
      const result = new Map(
        roleIds.map((id) => [
          id,
          {
            assignmentCount: 0,
            userAssignmentCount: 0,
            groupCount: 0,
            workspaceAssignmentCount: 0,
            memberCount: 0,
          },
        ]),
      );
      if (roleIds.length === 0) return result;
      const where = { tenantId, roleId: { in: roleIds } };
      const [users, groups] = await Promise.all([
        client.userRoleAssignment.findMany({
          where,
          select: { roleId: true, userId: true, scopeType: true, status: true, expiresAt: true },
        }),
        client.groupRoleAssignment.findMany({
          where,
          select: { roleId: true, groupId: true, scopeType: true, status: true, expiresAt: true },
        }),
      ]);
      const isLive = (a) => a.status === "active" && (!a.expiresAt || a.expiresAt > now);
      const groupIds = [...new Set(groups.filter(isLive).map((g) => g.groupId))];
      const members = groupIds.length
        ? await client.groupMember.findMany({
            where: { tenantId, groupId: { in: groupIds } },
            select: { groupId: true, userId: true },
          })
        : [];
      const membersOf = new Map();
      for (const m of members) {
        if (!membersOf.has(m.groupId)) membersOf.set(m.groupId, []);
        membersOf.get(m.groupId).push(m.userId);
      }
      const holders = new Map(roleIds.map((id) => [id, new Set()]));
      const groupSeen = new Map(roleIds.map((id) => [id, new Set()]));
      for (const a of users) {
        const row = result.get(a.roleId);
        row.assignmentCount += 1;
        row.userAssignmentCount += 1;
        if (a.scopeType === "workspace") row.workspaceAssignmentCount += 1;
        if (isLive(a)) holders.get(a.roleId).add(a.userId);
      }
      for (const a of groups) {
        const row = result.get(a.roleId);
        row.assignmentCount += 1;
        groupSeen.get(a.roleId).add(a.groupId);
        if (a.scopeType === "workspace") row.workspaceAssignmentCount += 1;
        if (isLive(a)) for (const u of membersOf.get(a.groupId) ?? []) holders.get(a.roleId).add(u);
      }
      for (const [id, row] of result) {
        row.groupCount = groupSeen.get(id).size;
        row.memberCount = holders.get(id).size;
      }
      return result;
    },

    /** Number of assignment rows of the role (both kinds), for the preview bound. */
    countAssignmentRows: ({ tenantId, roleId }, client = db) =>
      Promise.all([
        client.userRoleAssignment.count({ where: { tenantId, roleId } }),
        client.groupRoleAssignment.count({ where: { tenantId, roleId } }),
      ]).then(([a, b]) => a + b),

    /** Live holders of the role: the user ids (direct or through a group) and the group ids. */
    async liveHolders({ tenantId, roleId, now, scopeType }, client = db) {
      const scope = scopeType ? { scopeType } : {};
      const [direct, groups] = await Promise.all([
        client.userRoleAssignment.findMany({
          where: { tenantId, roleId, ...scope, ...live(now) },
          select: { userId: true },
        }),
        client.groupRoleAssignment.findMany({
          where: { tenantId, roleId, ...scope, ...live(now) },
          select: { groupId: true },
        }),
      ]);
      const groupIds = [...new Set(groups.map((g) => g.groupId))];
      const userIds = new Set(direct.map((a) => a.userId));
      if (groupIds.length > 0) {
        const members = await client.groupMember.findMany({
          where: { tenantId, groupId: { in: groupIds } },
          select: { userId: true },
        });
        for (const m of members) userIds.add(m.userId);
      }
      return { userIds, groupIds };
    },

    /**
     * Which of `keys` each user holds through a live assignment of ANOTHER role (direct or through a group, any scope): the preview uses
     * it to tell who would newly gain or lose a key. @returns {Promise<Map<string, Set<string>>>} userId to the keys held elsewhere
     */
    async keysHeldElsewhere({ tenantId, roleId, userIds, keys, now }, client = db) {
      const held = new Map([...userIds].map((id) => [id, new Set()]));
      if (userIds.size === 0 || keys.length === 0) return held;
      const ids = [...userIds];
      const roleFilter = {
        id: { not: roleId },
        permissions: { some: { permissionKey: { in: keys } } },
      };
      const grants = (role) =>
        role.permissions.map((p) => p.permissionKey).filter((k) => keys.includes(k));
      const permissionSelect = {
        select: {
          permissions: { where: { permissionKey: { in: keys } }, select: { permissionKey: true } },
        },
      };
      const direct = await client.userRoleAssignment.findMany({
        where: { tenantId, userId: { in: ids }, ...live(now), role: roleFilter },
        select: { userId: true, role: permissionSelect },
      });
      for (const a of direct) for (const k of grants(a.role)) held.get(a.userId).add(k);
      const memberships = await client.groupMember.findMany({
        where: { tenantId, userId: { in: ids } },
        select: { userId: true, groupId: true },
      });
      if (memberships.length > 0) {
        const byGroup = new Map();
        for (const m of memberships) {
          if (!byGroup.has(m.groupId)) byGroup.set(m.groupId, []);
          byGroup.get(m.groupId).push(m.userId);
        }
        const viaGroup = await client.groupRoleAssignment.findMany({
          where: { tenantId, groupId: { in: [...byGroup.keys()] }, ...live(now), role: roleFilter },
          select: { groupId: true, role: permissionSelect },
        });
        for (const a of viaGroup)
          for (const u of byGroup.get(a.groupId))
            for (const k of grants(a.role)) held.get(u).add(k);
      }
      return held;
    },

    /** Every assignment row of the role (both kinds), for reassign-and-delete. */
    async listAssignments({ tenantId, roleId }, client = db) {
      const [users, groups] = await Promise.all([
        client.userRoleAssignment.findMany({ where: { tenantId, roleId } }),
        client.groupRoleAssignment.findMany({ where: { tenantId, roleId } }),
      ]);
      return [
        ...users.map((row) => ({ kind: "user", subjectId: row.userId, row })),
        ...groups.map((row) => ({ kind: "group", subjectId: row.groupId, row })),
      ];
    },

    /**
     * The people behind `assignments` (rows of {@link listAssignments}), NAMED, for the reassign-and-delete confirmation only (the caller
     * holds `role.manage`): one entry per direct assignment and one per (member, group assignment). `total` counts every entry; at most
     * `limit` are read and returned in a stable order (direct first by user id, then by group and user id). A person whose membership is
     * still `invited` has no name (the tenant never sees an unaccepted person's profile). Every query carries the tenant id.
     * @returns {Promise<{ total: number, entries: { userId: string, name: string | null, email: string, via: "direct" | "group", groupName: string | null, scope: "tenant" | "workspace", workspaceName: string | null }[] }>}
     */
    async describeAffected({ tenantId, assignments, limit }, client = db) {
      const direct = assignments
        .filter((a) => a.kind === "user")
        .sort((x, y) => x.subjectId.localeCompare(y.subjectId));
      const grouped = assignments
        .filter((a) => a.kind === "group")
        .sort((x, y) => x.subjectId.localeCompare(y.subjectId));
      const groupIds = [...new Set(grouped.map((a) => a.subjectId))];
      const workspaceIds = [
        ...new Set(assignments.map((a) => a.row.workspaceId).filter((id) => id)),
      ];
      const [groups, counts, members, workspaces] = await Promise.all([
        groupIds.length
          ? client.group.findMany({
              where: { tenantId, id: { in: groupIds } },
              select: { id: true, name: true },
            })
          : [],
        groupIds.length
          ? client.groupMember.groupBy({
              by: ["groupId"],
              where: { tenantId, groupId: { in: groupIds } },
              _count: { _all: true },
            })
          : [],
        groupIds.length
          ? client.groupMember.findMany({
              where: { tenantId, groupId: { in: groupIds } },
              orderBy: [{ groupId: "asc" }, { userId: "asc" }],
              take: limit,
              select: { groupId: true, userId: true },
            })
          : [],
        workspaceIds.length
          ? client.workspace.findMany({
              where: { tenantId, id: { in: workspaceIds } },
              select: { id: true, name: true },
            })
          : [],
      ]);
      const groupName = new Map(groups.map((g) => [g.id, g.name]));
      const memberCount = new Map(counts.map((c) => [c.groupId, c._count._all]));
      const workspaceName = new Map(workspaces.map((w) => [w.id, w.name]));
      const membersOf = new Map();
      for (const m of members) {
        if (!membersOf.has(m.groupId)) membersOf.set(m.groupId, []);
        membersOf.get(m.groupId).push(m.userId);
      }
      const total =
        direct.length + grouped.reduce((n, a) => n + (memberCount.get(a.subjectId) ?? 0), 0);
      const raw = [];
      const scopeOf = (a) => ({
        scope: a.row.scopeType,
        workspaceName: a.row.workspaceId ? (workspaceName.get(a.row.workspaceId) ?? null) : null,
      });
      for (const a of direct)
        raw.push({ userId: a.subjectId, via: "direct", groupName: null, ...scopeOf(a) });
      for (const a of grouped)
        for (const userId of membersOf.get(a.subjectId) ?? [])
          raw.push({
            userId,
            via: "group",
            groupName: groupName.get(a.subjectId) ?? null,
            ...scopeOf(a),
          });
      const page = raw.slice(0, limit);
      const people = page.length
        ? await client.tenantMembership.findMany({
            where: { tenantId, userId: { in: [...new Set(page.map((e) => e.userId))] } },
            select: { userId: true, status: true, user: { select: { name: true, email: true } } },
          })
        : [];
      const byUser = new Map(people.map((m) => [m.userId, m]));
      const entries = page
        .filter((e) => byUser.has(e.userId))
        .map((e) => {
          const m = byUser.get(e.userId);
          return {
            ...e,
            name: m.status === "invited" ? null : m.user.name,
            email: m.user.email,
          };
        })
        .sort(
          (x, y) =>
            (x.name ?? x.email).localeCompare(y.name ?? y.email) ||
            x.userId.localeCompare(y.userId) ||
            x.scope.localeCompare(y.scope),
        );
      return { total, entries };
    },

    /** Whether the user is a member of the group (self test of a group assignment). */
    async isGroupMember({ tenantId, groupId, userId }, client = db) {
      return (await client.groupMember.count({ where: { tenantId, groupId, userId } })) > 0;
    },

    /**
     * Moves one assignment to another role in the same scope. When the subject already holds the replacement in that scope the old row is
     * merged into it (the later expiry wins; a live old row revives a non-live one) and deleted.
     */
    async moveAssignment({ tenantId, kind, assignment, replacementRoleId, now }, client = db) {
      const model = kind === "user" ? client.userRoleAssignment : client.groupRoleAssignment;
      const subject =
        kind === "user" ? { userId: assignment.userId } : { groupId: assignment.groupId };
      const existing = await model.findFirst({
        where: { tenantId, ...subject, roleId: replacementRoleId, scopeKey: assignment.scopeKey },
      });
      if (!existing) {
        await model.updateMany({
          where: { id: assignment.id, tenantId },
          data: { roleId: replacementRoleId, updatedAt: now },
        });
        return "moved";
      }
      const isLive = (a) => a.status === "active" && (!a.expiresAt || a.expiresAt > now);
      if (isLive(assignment)) {
        const expiresAt = !isLive(existing)
          ? assignment.expiresAt
          : existing.expiresAt === null || assignment.expiresAt === null
            ? null
            : existing.expiresAt > assignment.expiresAt
              ? existing.expiresAt
              : assignment.expiresAt;
        await model.updateMany({
          where: { id: existing.id, tenantId },
          data: { status: "active", expiresAt, updatedAt: now },
        });
      }
      await model.deleteMany({ where: { id: assignment.id, tenantId } });
      return "merged";
    },

    // ---- revisions (insert-only) ---------------------------------------------------------------------------------------------------

    insertRevision(
      {
        tenantId,
        roleId,
        version,
        name,
        description,
        permissionKeys,
        changeKind,
        clonedFromRoleId,
        userId,
      },
      client = db,
    ) {
      return client.roleRevision.create({
        data: {
          tenantId,
          roleId,
          version,
          name,
          description: description ?? null,
          permissionKeys: [...permissionKeys].sort(),
          changeKind,
          clonedFromRoleId: clonedFromRoleId ?? null,
          createdByUserId: userId,
        },
      });
    },
    async listRevisions({ tenantId, roleId, page, pageSize }, client = db) {
      const where = { tenantId, roleId };
      const skip = (page - 1) * pageSize;
      // one extra older row so the oldest row of the page can be diffed against its predecessor
      const [rows, totalItems] = await Promise.all([
        client.roleRevision.findMany({
          where,
          orderBy: { version: "desc" },
          skip,
          take: pageSize + 1,
        }),
        client.roleRevision.count({ where }),
      ]);
      return { rows, totalItems };
    },
    countRevisions: ({ tenantId, roleId }, client = db) =>
      client.roleRevision.count({ where: { tenantId, roleId } }),
    async latestRevisionVersion({ tenantId, roleId }, client = db) {
      const row = await client.roleRevision.findFirst({
        where: { tenantId, roleId },
        orderBy: { version: "desc" },
        select: { version: true },
      });
      return row?.version ?? 0;
    },

    /** Workspace of an assignment must still exist in the tenant (composite FK already guarantees it); used for the per-workspace member-management check. */
    countWorkspaceAssignments: ({ tenantId, roleId }, client = db) =>
      Promise.all([
        client.userRoleAssignment.count({ where: { tenantId, roleId, scopeType: "workspace" } }),
        client.groupRoleAssignment.count({ where: { tenantId, roleId, scopeType: "workspace" } }),
      ]).then(([a, b]) => a + b),
  });
}
