import { PRIVILEGED_PERMISSION_KEYS } from "@qmentisai/shared";

/** The most roles one member's DTO lists; the rest is reported by `tenantRolesTruncated`. */
export const TENANT_ROLES_CAP = 20;
const PRIVILEGED = new Set(PRIVILEGED_PERMISSION_KEYS);
const live = (now) => ({ status: "active", OR: [{ expiresAt: null }, { expiresAt: { gt: now } }] });
const ROLE = {
  select: { id: true, name: true, permissions: { select: { permissionKey: true } } },
};

/**
 * Access summary of members, derived ONLY from this tenant's assignment and group tables (SPEC identity-access-admin 9.1): TWO queries for
 * any number of members, both filtered by `tenantId` and `userId IN (...)` (the `(tenant_id, user_id)` indexes), never one per member:
 *  1. the members' own assignments at TENANT scope (active, not expired) with the role and its permission keys;
 *  2. the members' group memberships of this tenant with, per group, its active TENANT-scope assignments (same role shape).
 * `tenantRoles` = distinct roles held at tenant scope directly or through a group, sorted by name (workspace-scope roles are excluded);
 * `groupCount` = groups of this tenant the member belongs to; `holdsPrivilegedAccess` = any `PRIVILEGED_PERMISSION_KEYS` key among those roles.
 * Roles of another tenant are never read (a role must be built-in or of this tenant), whatever an assignment row says.
 * @param {any} client Prisma client or transaction
 * @param {string} tenantId
 * @param {string[]} userIds
 * @param {Date} [now]
 * @returns {Promise<Map<string, { tenantRoles: { id: string, name: string }[], tenantRolesTruncated: boolean, groupCount: number, holdsPrivilegedAccess: boolean }>>}
 */
export async function loadAccessSummaries(client, tenantId, userIds, now = new Date()) {
  const summaries = new Map();
  if (userIds.length === 0) return summaries;
  const roleScope = { OR: [{ tenantId: null }, { tenantId }] };
  const [direct, memberships] = await Promise.all([
    client.userRoleAssignment.findMany({
      where: {
        tenantId,
        userId: { in: userIds },
        scopeType: "tenant",
        ...live(now),
        role: roleScope,
      },
      select: { userId: true, role: ROLE },
    }),
    client.groupMember.findMany({
      where: { tenantId, userId: { in: userIds } },
      select: {
        userId: true,
        groupId: true,
        group: {
          select: {
            assignments: {
              where: { tenantId, scopeType: "tenant", ...live(now), role: roleScope },
              select: { role: ROLE },
            },
          },
        },
      },
    }),
  ]);
  const acc = new Map(userIds.map((id) => [id, { roles: new Map(), groups: new Set() }]));
  for (const a of direct) acc.get(a.userId)?.roles.set(a.role.id, a.role);
  for (const m of memberships) {
    const entry = acc.get(m.userId);
    if (!entry) continue;
    entry.groups.add(m.groupId);
    for (const a of m.group.assignments) entry.roles.set(a.role.id, a.role);
  }
  for (const [userId, { roles, groups }] of acc) {
    const all = [...roles.values()].sort(
      (a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id),
    );
    summaries.set(userId, {
      tenantRoles: all.slice(0, TENANT_ROLES_CAP).map(({ id, name }) => ({ id, name })),
      tenantRolesTruncated: all.length > TENANT_ROLES_CAP,
      groupCount: groups.size,
      holdsPrivilegedAccess: all.some((r) =>
        r.permissions.some((p) => PRIVILEGED.has(p.permissionKey)),
      ),
    });
  }
  return summaries;
}

/**
 * Attaches `access` (the summary of {@link loadAccessSummaries}) to each membership.
 * @param {any[]} memberships
 * @param {Map<string, any>} summaries
 */
export const withAccess = (memberships, summaries) =>
  memberships.map((m) => (m ? { ...m, access: summaries.get(m.userId) ?? null } : m));
