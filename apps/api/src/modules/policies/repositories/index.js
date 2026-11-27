/**
 * Data access of the policy rows (Prisma only here). EVERY query carries the trusted `tenantId`; a workspace id of another tenant matches
 * nothing. `client` is the Prisma client or a transaction client. The three tables are small: a policy row is read by primary key.
 * @param {{ db: any }} deps
 */
export function createPolicyRepository({ db }) {
  const tenantKey = (tenantId, domain) => ({ tenantId_domain: { tenantId, domain } });
  const workspaceKey = (tenantId, workspaceId, domain) => ({
    tenantId_workspaceId_domain: { tenantId, workspaceId, domain },
  });
  return Object.freeze({
    /** @param {{ tenantId: string, domain: string }} input */
    findTenantRow: ({ tenantId, domain }, client = db) =>
      client.tenantPolicy.findUnique({ where: tenantKey(tenantId, domain) }),
    /** @param {{ tenantId: string, workspaceId: string, domain: string }} input */
    findWorkspaceRow: ({ tenantId, workspaceId, domain }, client = db) =>
      client.workspacePolicyOverride.findUnique({
        where: workspaceKey(tenantId, workspaceId, domain),
      }),
    /** Locks the tenant row for the rest of the transaction (no row: nothing to lock; the primary key serializes the first insert). */
    async lockTenantRow({ tenantId, domain }, client) {
      await client.$queryRaw`SELECT 1 FROM tenant_policies WHERE tenant_id = ${tenantId}::uuid AND domain = ${domain} FOR UPDATE`;
    },
    async lockWorkspaceRow({ tenantId, workspaceId, domain }, client) {
      await client.$queryRaw`SELECT 1 FROM workspace_policy_overrides WHERE tenant_id = ${tenantId}::uuid AND workspace_id = ${workspaceId}::uuid AND domain = ${domain} FOR UPDATE`;
    },
    /** @param {{ tenantId: string, domain: string, values: object, schemaVersion: number, userId: string, now: Date }} input */
    createTenantRow: ({ tenantId, domain, values, schemaVersion, userId, now }, client = db) =>
      client.tenantPolicy.create({
        data: {
          tenantId,
          domain,
          version: 1,
          schemaVersion,
          values,
          effectiveFrom: now,
          updatedByUserId: userId,
          updatedAt: now,
        },
      }),
    /** Moves the row from `expectedVersion` to the next; 0 when the version moved. */
    async updateTenantRow(
      { tenantId, domain, expectedVersion, values, schemaVersion, userId, now },
      client = db,
    ) {
      const { count } = await client.tenantPolicy.updateMany({
        where: { tenantId, domain, version: expectedVersion },
        data: {
          version: expectedVersion + 1,
          schemaVersion,
          values,
          effectiveFrom: now,
          updatedByUserId: userId,
          updatedAt: now,
        },
      });
      return count;
    },
    createWorkspaceRow(
      { tenantId, workspaceId, domain, values, schemaVersion, userId, now },
      client = db,
    ) {
      return client.workspacePolicyOverride.create({
        data: {
          tenantId,
          workspaceId,
          domain,
          version: 1,
          schemaVersion,
          values,
          effectiveFrom: now,
          updatedByUserId: userId,
          updatedAt: now,
        },
      });
    },
    async updateWorkspaceRow(
      { tenantId, workspaceId, domain, expectedVersion, values, schemaVersion, userId, now },
      client = db,
    ) {
      const { count } = await client.workspacePolicyOverride.updateMany({
        where: { tenantId, workspaceId, domain, version: expectedVersion },
        data: {
          version: expectedVersion + 1,
          schemaVersion,
          values,
          effectiveFrom: now,
          updatedByUserId: userId,
          updatedAt: now,
        },
      });
      return count;
    },
    /** @param {{ tenantId: string, scopeKey: string, domain: string, version: number, schemaVersion: number, values: object, userId: string, note: string, adminChangeRequestId?: string | null, now: Date }} input */
    insertVersion(
      {
        tenantId,
        scopeKey,
        domain,
        version,
        schemaVersion,
        values,
        userId,
        note,
        adminChangeRequestId,
        now,
      },
      client = db,
    ) {
      return client.policyVersion.create({
        data: {
          tenantId,
          scopeKey,
          domain,
          version,
          schemaVersion,
          values,
          createdByUserId: userId,
          createdAt: now,
          changeNote: note,
          adminChangeRequestId: adminChangeRequestId ?? null,
        },
      });
    },
    /** @param {{ tenantId: string, scopeKey: string, domain: string, page: number, pageSize: number }} input */
    async listVersions({ tenantId, scopeKey, domain, page, pageSize }, client = db) {
      const where = { tenantId, scopeKey, domain };
      const [items, totalItems] = await Promise.all([
        client.policyVersion.findMany({
          where,
          orderBy: { version: "desc" },
          skip: (page - 1) * pageSize,
          take: pageSize,
        }),
        client.policyVersion.count({ where }),
      ]);
      return { items, totalItems };
    },
    /** The newest version row of a scope (the summary of the current policy), or null. */
    latestVersion: ({ tenantId, scopeKey, domain }, client = db) =>
      client.policyVersion.findFirst({
        where: { tenantId, scopeKey, domain },
        orderBy: { version: "desc" },
      }),
    countVersions: ({ tenantId, scopeKey, domain }, client = db) =>
      client.policyVersion.count({ where: { tenantId, scopeKey, domain } }),
    /** Display names of the people named in version rows (members of THIS tenant only). */
    async memberNames({ tenantId, userIds }, client = db) {
      if (userIds.length === 0) return new Map();
      const rows = await client.tenantMembership.findMany({
        where: { tenantId, userId: { in: userIds } },
        select: { userId: true, user: { select: { name: true } } },
      });
      return new Map(rows.map((r) => [r.userId, r.user?.name ?? null]));
    },
    /** A workspace of THIS tenant (or null: another tenant's workspace is indistinguishable from a missing one). */
    findWorkspace: ({ tenantId, workspaceId }, client = db) =>
      client.workspace.findFirst({
        where: { tenantId, id: workspaceId },
        select: { id: true, name: true, status: true },
      }),
    /**
     * Every role (the tenant's custom roles and the global built-in roles) with its keys among `keys`. Read-only; the role scan of the
     * review-and-approve rule (A6).
     * @param {{ tenantId: string, keys: readonly string[] }} input
     * @returns {Promise<Array<{ roleId: string, name: string, kind: string, keys: string[] }>>}
     */
    async listRolesHoldingKeys({ tenantId, keys }, client = db) {
      const rows = await client.rolePermission.findMany({
        where: {
          permissionKey: { in: [...keys] },
          role: { OR: [{ tenantId }, { tenantId: null, kind: "built_in" }] },
        },
        select: { roleId: true, permissionKey: true, role: { select: { name: true, kind: true } } },
      });
      const roles = new Map();
      for (const row of rows) {
        const entry = roles.get(row.roleId) ?? {
          roleId: row.roleId,
          name: row.role.name,
          kind: row.role.kind,
          keys: [],
        };
        entry.keys.push(row.permissionKey);
        roles.set(row.roleId, entry);
      }
      return [...roles.values()];
    },
    /**
     * Active, unexpired assignment counts per role id in THIS tenant (user and group assignments together).
     * @param {{ tenantId: string, roleIds: string[], now: Date }} input
     * @returns {Promise<Map<string, number>>}
     */
    async countActiveAssignments({ tenantId, roleIds, now }, client = db) {
      if (roleIds.length === 0) return new Map();
      const where = {
        tenantId,
        roleId: { in: roleIds },
        status: "active",
        OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
      };
      const [users, groups] = await Promise.all([
        client.userRoleAssignment.groupBy({ by: ["roleId"], where, _count: { _all: true } }),
        client.groupRoleAssignment.groupBy({ by: ["roleId"], where, _count: { _all: true } }),
      ]);
      const counts = new Map();
      for (const row of [...users, ...groups])
        counts.set(row.roleId, (counts.get(row.roleId) ?? 0) + row._count._all);
      return counts;
    },
    /** Whether `policy.clamped` was already audited for this scope, domain and version. */
    async hasClampAudit({ tenantId, targetType, targetId, domain, version }, client = db) {
      const row = await client.auditLog.findFirst({
        where: {
          tenantId,
          action: "policy.clamped",
          targetType,
          targetId,
          AND: [
            { metadata: { path: ["domain"], equals: domain } },
            { metadata: { path: ["version"], equals: version } },
          ],
        },
        select: { id: true },
      });
      return Boolean(row);
    },
    /** Serializes the once-per-version clamp audit of one scope inside a transaction. */
    lockClampAudit: ({ tenantId, key }, client) =>
      client.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`policy-clamp:${tenantId}:${key}`}))`,
    transaction: (fn) => db.$transaction(fn),
  });
}
