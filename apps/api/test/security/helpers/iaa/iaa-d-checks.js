import { randomUUID } from "node:crypto";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import { createAuthzRepository } from "../../../../src/authz/repository.js";
import { createAuthzService } from "../../../../src/authz/service.js";
import { createUserRepository } from "../../../../src/modules/users/repositories/index.js";
import { createUserService } from "../../../../src/modules/users/services/index.js";
import { realWorld } from "./iaa-a1-fixtures.js";
import { hex, j, ok, same, scenario, silent } from "./iaa-a2-world.js";
import { roleApis } from "./iaa-roles-world.js";

/**
 * Identity and Access Administration part D checks (ADR-008 area 21, docs/modules/identity-access-admin/AS_BUILT_P3FIX.md), ids `IAAD-01..13`:
 *  - IAAD-01..04: the users DTO fields `tenantRoles`, `groupCount` and `holdsPrivilegedAccess` (truth table, tenant isolation, one query per
 *    page, exact keys over real HTTP, no secret field);
 *  - IAAD-05..13: `POST /roles/{id}/reassign-preview` (permission matrix, named members, truncation, read-only, parity with the real action,
 *    last-administrator floor, tenant scoping, the impact route still names nobody, flag).
 * Tenants: the shared and B tenants of the scenarios and ONE fresh tenant (`iaad`, only IAAD-10 uses it: an exact administrator count).
 * NOT proved here: the screens (checked by hand in a browser against the in-memory mock), performance numbers.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const codeOf = (r) => [r.status, r.json?.error?.code ?? null];
const bare = (r) =>
  j({ status: r.status, ...r.json, meta: { ...r.json?.meta, correlationId: undefined } });
const CA_KEYS = [
  "role.view",
  "role.manage",
  "role_assignment.manage_tenant",
  "integration.view",
  "user.view",
];
const USER_DTO_KEYS = [
  "email",
  "groupCount",
  "holdsPrivilegedAccess",
  "invitation",
  "invitedAt",
  "joinedAt",
  "lastLoginAt",
  "name",
  "passwordState",
  "status",
  "tenantRoles",
  "tenantRolesTruncated",
  "userId",
];
const SECRET_KEY = /hash|token|secret|link|password(?!State)/i;
const keysDeep = (value, out = []) => {
  if (Array.isArray(value)) for (const v of value) keysDeep(v, out);
  else if (value && typeof value === "object")
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      keysDeep(v, out);
    }
  return out;
};

/** A person holding a fresh custom role with exactly `keys`. */
async function persona(s, label, keys) {
  await s.person(label);
  const role = await s.role(`${label}-r`, keys);
  await s.assign(label, role);
  return role;
}
const preview = (api, who, roleId, replacementRoleId) =>
  api.call(who, "POST", `/roles/${roleId}/reassign-preview`, { replacementRoleId });
const action = (api, who, roleId, replacementRoleId) =>
  api.call(who, "POST", `/roles/${roleId}/reassign-and-delete`, { replacementRoleId });
const workspace = (db, s, name) =>
  db.workspace.create({ data: { tenantId: s.tenantId, name: `${name} ${s.sfx}` } });
const wsAssign = (db, s, label, role, ws) =>
  db.userRoleAssignment.create({
    data: {
      tenantId: s.tenantId,
      userId: s.id(label),
      roleId: role.id,
      scopeType: "workspace",
      workspaceId: ws.id,
      scopeKey: ws.id,
    },
  });
const wsGroupAssign = (db, s, group, role, ws) =>
  db.groupRoleAssignment.create({
    data: {
      tenantId: s.tenantId,
      groupId: group.id,
      roleId: role.id,
      scopeType: "workspace",
      workspaceId: ws.id,
      scopeKey: ws.id,
    },
  });
/** `n` people of the scenario's tenant, each holding `role` directly at tenant scope (bulk inserts). */
async function crowd(db, s, role, n, tag) {
  const emails = Array.from({ length: n }, (_, i) => `iaad-${tag}-${i}-${s.sfx}@iaad.example`);
  await db.user.createMany({ data: emails.map((email, i) => ({ email, name: `${tag} ${i}` })) });
  const users = await db.user.findMany({ where: { email: { in: emails } }, select: { id: true } });
  await db.tenantMembership.createMany({
    data: users.map((u) => ({
      tenantId: s.tenantId,
      userId: u.id,
      status: "active",
      joinedAt: new Date(),
    })),
  });
  await db.userRoleAssignment.createMany({
    data: users.map((u) => ({
      tenantId: s.tenantId,
      userId: u.id,
      roleId: role.id,
      scopeType: "tenant",
      scopeKey: "tenant",
    })),
  });
  return users.map((u) => u.id);
}
const counts = async (db, tenantId) => ({
  audit: await db.auditLog.count({ where: { tenantId } }),
  outbox: await db.outboxMessage.count({ where: { tenantId } }),
  requests: await db.adminChangeRequest.count({ where: { tenantId } }),
  userAssignments: await db.userRoleAssignment.count({ where: { tenantId } }),
  groupAssignments: await db.groupRoleAssignment.count({ where: { tenantId } }),
  roles: await db.role.count({ where: { tenantId } }),
  revisions: await db.roleRevision.count({ where: { tenantId } }),
});

/** The users repository and service over the disposable database (in-process, tenant-scoped like the route). */
function usersRig(db) {
  const repository = createUserRepository({ db });
  const service = createUserService({
    repository,
    authz: createAuthzService({ repository: createAuthzRepository({ db }) }),
    audit: createAuditService({ db, logger: silent }),
    entitlements: { assertWithinLimit: async () => {} },
  });
  return { repository, service };
}
const query = (q) => ({
  q,
  page: 1,
  pageSize: 100,
  sort: [{ field: "name", direction: "asc" }],
});
const accessOf = (d) => [d.tenantRoles.map((r) => r.name), d.groupCount, d.holdsPrivilegedAccess];

// ------------------------------------------------------------------------------------------------------------------------------------

const IAAD_01 = {
  id: "IAAD-01",
  name: "[IAA-S13, users DTO] tenantRoles, groupCount and holdsPrivilegedAccess follow the truth table in the list AND the detail: a direct role, a role through a group, the same role twice (once), two groups, an expired and a suspended assignment (excluded), a workspace-scope role (excluded, also one holding a privileged key), a privileged key through a group and directly (built-in Admin), a group with only a workspace assignment (counts the group, no role), a member of no group; roles sorted by name",
  async run(c) {
    const p = [];
    const s = await scenario(c, { admins: 0 });
    const { service } = usersRig(c.db);
    const T = (n, keys) => s.role(n, keys);
    const rDirect = await T("zd-direct", ["role.view"]);
    const rGroup = await T("ag-group", ["integration.view"]);
    const rPriv = await T("pg-priv", ["role.manage"]);
    const rWs = await T("ws-role", ["role.view", "role.manage", "workspace.view"]);
    const rOld = await T("old-role", ["role.view"]);
    const rSusp = await T("susp-role", ["role.view"]);
    const ws = await workspace(c.db, s, "Truth Space");
    for (const l of [
      "direct",
      "viaGroup",
      "dup",
      "twoGroups",
      "expired",
      "suspended",
      "wsOnly",
      "privGroup",
      "admin",
      "wsGroup",
      "none",
    ])
      await s.person(l);
    await s.assign("direct", rDirect);
    const gRole = await s.group("g-role", ["viaGroup", "dup", "twoGroups"]);
    await s.groupAssign(gRole, rGroup);
    await s.assign("dup", rGroup);
    const gRole2 = await s.group("g-role-two", ["twoGroups"]);
    await s.groupAssign(gRole2, rGroup);
    await c.db.userRoleAssignment.create({
      data: {
        tenantId: s.tenantId,
        userId: s.id("expired"),
        roleId: rOld.id,
        scopeType: "tenant",
        scopeKey: "tenant",
        expiresAt: new Date(Date.now() - 3_600_000),
      },
    });
    await c.db.userRoleAssignment.create({
      data: {
        tenantId: s.tenantId,
        userId: s.id("suspended"),
        roleId: rSusp.id,
        scopeType: "tenant",
        scopeKey: "tenant",
        status: "suspended",
      },
    });
    await wsAssign(c.db, s, "wsOnly", rWs, ws);
    const gPriv = await s.group("g-priv", ["privGroup"]);
    await s.groupAssign(gPriv, rPriv);
    await s.assign("admin", s.adminRole);
    const gWs = await s.group("g-ws", ["wsGroup"]);
    await wsGroupAssign(c.db, s, gWs, rWs, ws);
    const actor = { tenantId: s.tenantId, userId: s.id("direct") };
    const listed = new Map(
      (await service.list(actor, query(s.sfx))).items.map((d) => [d.userId, d]),
    );
    const expected = {
      direct: [[`zd-direct ${s.sfx}`], 0, false],
      viaGroup: [[`ag-group ${s.sfx}`], 1, false],
      dup: [[`ag-group ${s.sfx}`], 1, false],
      twoGroups: [[`ag-group ${s.sfx}`], 2, false],
      expired: [[], 0, false],
      suspended: [[], 0, false],
      wsOnly: [[], 0, false],
      privGroup: [[`pg-priv ${s.sfx}`], 1, true],
      admin: [["Admin"], 0, true],
      wsGroup: [[], 1, false],
      none: [[], 0, false],
    };
    for (const [label, want] of Object.entries(expected)) {
      same(p, `list: ${label}`, accessOf(listed.get(s.id(label))), want);
      same(p, `detail: ${label}`, accessOf(await service.get(actor, s.id(label))), want);
    }
    same(
      p,
      "a role entry is exactly { id, name }",
      Object.keys(listed.get(s.id("direct")).tenantRoles[0]).sort(),
      ["id", "name"],
    );
    same(p, "no truncation", listed.get(s.id("direct")).tenantRolesTruncated, false);
    return p;
  },
};

const IAAD_02 = {
  id: "IAAD-02",
  name: "[IAA-S01, users DTO] tenant isolation: a role, a group and a privileged key of tenant B are never counted for the same person in tenant A (own memberships in both tenants), a FORGED assignment row of tenant A that points at a role of tenant B is not counted, and tenant B reads only its own",
  async run(c) {
    const p = [];
    const sA = await scenario(c, { admins: 0 });
    const sB = await scenario(c, { admins: 0, tenant: "B" });
    const { service } = usersRig(c.db);
    const user = await c.db.user.create({
      data: { email: `iaad-iso-${sA.sfx}@iaad.example`, name: `iso ${sA.sfx}` },
    });
    for (const t of [sA.tenantId, sB.tenantId])
      await c.db.tenantMembership.create({
        data: { tenantId: t, userId: user.id, status: "active", joinedAt: new Date() },
      });
    const roleA = await sA.role("iso-a", ["role.view"]);
    const roleB = await sB.role("iso-b", ["role.manage", "role_assignment.manage_tenant"]);
    await c.db.userRoleAssignment.create({
      data: {
        tenantId: sA.tenantId,
        userId: user.id,
        roleId: roleA.id,
        scopeType: "tenant",
        scopeKey: "tenant",
      },
    });
    // tenant B: its own privileged role directly and through two groups
    await c.db.userRoleAssignment.create({
      data: {
        tenantId: sB.tenantId,
        userId: user.id,
        roleId: roleB.id,
        scopeType: "tenant",
        scopeKey: "tenant",
      },
    });
    for (const n of ["iso-g1", "iso-g2"]) {
      const g = await c.db.group.create({
        data: { tenantId: sB.tenantId, name: `${n} ${sB.sfx}` },
      });
      await c.db.groupMember.create({
        data: { tenantId: sB.tenantId, groupId: g.id, userId: user.id },
      });
      await sB.groupAssign(g, roleB);
    }
    const dtoA = await service.get({ tenantId: sA.tenantId }, user.id);
    same(p, "tenant A sees only its own role, no group, not privileged", accessOf(dtoA), [
      [`iso-a ${sA.sfx}`],
      0,
      false,
    ]);
    const dtoB = await service.get({ tenantId: sB.tenantId }, user.id);
    same(p, "tenant B sees its own", accessOf(dtoB), [[`iso-b ${sB.sfx}`], 2, true]);
    // a forged row: an assignment of tenant A pointing at tenant B's role (no database rule forbids it; the read must ignore it)
    await c.db.userRoleAssignment.create({
      data: {
        tenantId: sA.tenantId,
        userId: user.id,
        roleId: roleB.id,
        scopeType: "tenant",
        scopeKey: "tenant",
      },
    });
    same(
      p,
      "a forged assignment to another tenant's role is not counted",
      accessOf(await service.get({ tenantId: sA.tenantId }, user.id)),
      [[`iso-a ${sA.sfx}`], 0, false],
    );
    const otherOnly = await c.db.user.create({
      data: { email: `iaad-iso2-${sA.sfx}@iaad.example`, name: `iso2 ${sA.sfx}` },
    });
    await c.db.tenantMembership.create({
      data: { tenantId: sB.tenantId, userId: otherOnly.id, status: "active" },
    });
    let gone = null;
    try {
      await service.get({ tenantId: sA.tenantId }, otherOnly.id);
    } catch (error) {
      gone = error?.statusCode;
    }
    same(p, "a person of another tenant is a 404 in the DTO read", gone, 404);
    return p;
  },
};

const IAAD_03 = {
  id: "IAAD-03",
  name: "[IAA-S13, users DTO] the users list reads the access summary with ONE assignment query and ONE group-membership query for the whole page (counted over a page of 14, no N+1), and the assignment query is tenant-scoped (its `where` carries the tenant id)",
  async run(c) {
    const p = [];
    const s = await scenario(c, { admins: 0 });
    const role = await s.role("count-role", ["role.view"]);
    const g = await s.group("count-group", []);
    await s.groupAssign(g, role);
    const labels = Array.from({ length: 14 }, (_, i) => `q${i}`);
    for (const l of labels) {
      await s.person(l);
      await s.assign(l, role);
      await c.db.groupMember.create({
        data: { tenantId: s.tenantId, groupId: g.id, userId: s.id(l) },
      });
    }
    const n = { assignments: 0, groups: 0 };
    const wheres = [];
    const spy = (delegate, key) =>
      new Proxy(delegate, {
        get(target, prop) {
          if (prop === "findMany")
            return (args) => {
              n[key] += 1;
              wheres.push(args?.where);
              return target.findMany(args);
            };
          const v = Reflect.get(target, prop);
          return typeof v === "function" ? v.bind(target) : v;
        },
      });
    const counting = new Proxy(c.db, {
      get(target, key) {
        if (key === "userRoleAssignment") return spy(target.userRoleAssignment, "assignments");
        if (key === "groupMember") return spy(target.groupMember, "groups");
        const v = Reflect.get(target, key);
        return typeof v === "function" ? v.bind(target) : v;
      },
    });
    const page = await createUserRepository({ db: counting }).list({
      tenantId: s.tenantId,
      q: s.sfx,
      sort: [{ field: "name", direction: "asc" }],
      page: 1,
      pageSize: 50,
    });
    same(p, "members listed", page.items.length, 14);
    same(p, "assignment queries for the page", n.assignments, 1);
    same(p, "group-membership queries for the page", n.groups, 1);
    ok(
      p,
      wheres.every((w) => w?.tenantId === s.tenantId),
      "an access query is not scoped by the tenant id",
    );
    ok(
      p,
      page.items.every((m) => m.access?.groupCount === 1 && m.access.tenantRoles.length === 1),
      "every listed member reads one role and one group",
    );
    return p;
  },
};

const IAAD_04 = {
  id: "IAAD-04",
  name: "[IAA-S13, users DTO] over the REAL API: list, detail and the invitation response carry exactly the documented keys including tenantRoles/groupCount/holdsPrivilegedAccess with the right values, a role entry is { id, name }, no hash, token, secret or link key appears anywhere, and a person of another tenant is a 404",
  async run(c) {
    const p = [];
    const { client, w, db } = await realWorld(c);
    const bOwner = w.sessions.bOwner;
    const B = w.B.id;
    const tag = `iaad${hex(3)}`;
    const role = await db.role.create({
      data: {
        tenantId: B,
        ownerKey: B,
        key: `iaad-${hex(3)}`,
        name: `Http Priv ${tag}`,
        kind: "custom",
        permissions: {
          create: ["role.view", "user.manage"].map((k) => ({ permissionKey: k, tenantId: B })),
        },
      },
    });
    const user = await db.user.create({
      data: { email: `${tag}-a@iaad.example`, name: `${tag} A` },
    });
    await db.tenantMembership.create({
      data: { tenantId: B, userId: user.id, status: "active", joinedAt: new Date() },
    });
    const group = await db.group.create({ data: { tenantId: B, name: `Http Group ${tag}` } });
    await db.groupMember.create({ data: { tenantId: B, groupId: group.id, userId: user.id } });
    await db.groupRoleAssignment.create({
      data: {
        tenantId: B,
        groupId: group.id,
        roleId: role.id,
        scopeType: "tenant",
        scopeKey: "tenant",
      },
    });
    const plain = await db.user.create({
      data: { email: `${tag}-b@iaad.example`, name: `${tag} B` },
    });
    await db.tenantMembership.create({
      data: { tenantId: B, userId: plain.id, status: "active", joinedAt: new Date() },
    });
    const list = await client.api("GET", `/users?q=${tag}&pageSize=50`, { cookie: bOwner });
    same(p, "list status", list.status, 200);
    const byId = new Map((list.json?.data ?? []).map((d) => [d.userId, d]));
    const detail = await client.api("GET", `/users/${user.id}`, { cookie: bOwner });
    for (const [label, dto, want] of [
      ["list: through a group", byId.get(user.id), [["Http Priv " + tag], 1, true]],
      ["detail: through a group", detail.json?.data, [["Http Priv " + tag], 1, true]],
      ["list: plain member", byId.get(plain.id), [[], 0, false]],
    ]) {
      same(p, `${label} keys`, Object.keys(dto ?? {}).sort(), USER_DTO_KEYS);
      same(p, `${label} values`, dto ? accessOf(dto) : null, want);
    }
    same(
      p,
      "a role entry is { id, name }",
      Object.keys(detail.json?.data?.tenantRoles?.[0] ?? {}).sort(),
      ["id", "name"],
    );
    const invited = await client.api("POST", "/users", {
      cookie: bOwner,
      body: { email: `${tag}-inv@iaad.example`, name: "Invitee" },
    });
    same(
      p,
      "invitation response keys",
      Object.keys(invited.json?.data ?? {}).sort(),
      USER_DTO_KEYS,
    );
    same(p, "an invited member holds nothing", accessOf(invited.json?.data ?? {}), [[], 0, false]);
    const leaked = [list.json, detail.json, invited.json]
      .flatMap((b) => keysDeep(b?.data))
      .filter((k) => SECRET_KEY.test(k));
    same(p, "no secret-like key in any users DTO", leaked, []);
    // a person who exists only in tenant A (the demo tenant) is a 404 for tenant B
    const me = await client.api("GET", "/me", { cookie: w.sessions.admin });
    const A = me.json?.data?.tenant?.id;
    const aOnly = await db.user.create({
      data: { email: `${tag}-aonly@iaad.example`, name: `${tag} AOnly` },
    });
    await db.tenantMembership.create({
      data: { tenantId: A, userId: aOnly.id, status: "active", joinedAt: new Date() },
    });
    same(
      p,
      "another tenant's person",
      codeOf(await client.api("GET", `/users/${aOnly.id}`, { cookie: bOwner })),
      [404, "RESOURCE_NOT_FOUND"],
    );
    await client.api("DELETE", `/users/${invited.json?.data?.userId}`, { cookie: bOwner });
    return p;
  },
};

// ------------------------------------------------------------------------------------------------------------------------------------

const IAAD_05 = {
  id: "IAAD-05",
  name: "[IAA-S02, reassign preview] the permission matrix of POST /roles/{id}/reassign-preview: it needs role.manage AND role_assignment.manage_tenant (role.view alone, role.manage alone and assignment alone are 403), the caller holding both gets 200, a role or replacement of ANOTHER tenant is the identical 404 of an unknown id, the same role is 400 and a body that names anything else (a tenant) is 400",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const sB = await scenario(c, { admins: 1, tenant: "B" });
    const R = await s.role("mx-from", ["role.view"]);
    const P = await s.role("mx-to", ["role.view"]);
    const RB = await sB.role("mx-b", ["role.view"]);
    await persona(s, "both", CA_KEYS);
    await persona(s, "viewer", ["role.view"]);
    await persona(s, "managerOnly", ["role.view", "role.manage"]);
    await persona(s, "assignOnly", ["role.view", "role_assignment.manage_tenant"]);
    same(p, "both keys", (await preview(api, s.who("both"), R.id, P.id)).status, 200);
    for (const who of ["viewer", "managerOnly", "assignOnly"])
      same(p, `${who} is refused`, codeOf(await preview(api, s.who(who), R.id, P.id)), [
        403,
        "FORBIDDEN",
      ]);
    const unknown = await preview(api, s.who("both"), randomUUID(), P.id);
    const foreign = await preview(api, s.who("both"), RB.id, P.id);
    same(p, "a role of another tenant", codeOf(foreign), [404, "RESOURCE_NOT_FOUND"]);
    same(p, "…identical to an unknown id", bare(foreign), bare(unknown));
    const foreignReplacement = await preview(api, s.who("both"), R.id, RB.id);
    same(p, "a replacement of another tenant", codeOf(foreignReplacement), [
      404,
      "RESOURCE_NOT_FOUND",
    ]);
    same(
      p,
      "…identical to an unknown replacement",
      bare(foreignReplacement),
      bare(await preview(api, s.who("both"), R.id, randomUUID())),
    );
    same(
      p,
      "the other tenant's administrator cannot read this tenant's role",
      codeOf(await preview(api, sB.who("adm1"), R.id, RB.id)),
      [404, "RESOURCE_NOT_FOUND"],
    );
    same(p, "same role", codeOf(await preview(api, s.who("both"), R.id, R.id)), [
      400,
      "VALIDATION_FAILED",
    ]);
    same(
      p,
      "a tenant in the body",
      codeOf(
        await api.call(s.who("both"), "POST", `/roles/${R.id}/reassign-preview`, {
          replacementRoleId: P.id,
          tenantId: sB.tenantId,
        }),
      ),
      [400, "VALIDATION_FAILED"],
    );
    return p;
  },
};

const IAAD_06 = {
  id: "IAAD-06",
  name: "[IAA-S13, reassign preview] the NAMED members are right: a direct tenant assignment, a workspace assignment (with the workspace name), people through a group (tenant) and through a group's workspace assignment (group and workspace names), an invited person without a name, each once per assignment; the moves are counted by scope and kind; who would GAIN a privileged key is flagged (not someone who holds it through another role, not a workspace-scope holder) and counted; the DTO keys are exactly the documented set",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 2 });
    for (const l of ["u1", "u2", "u4", "m1", "m2", "m3"]) await s.person(l);
    await s.person("inv", { status: "invited" });
    const ws = await workspace(c.db, s, "Named Space");
    const R = await s.role("nm-from", ["role.view", "workspace.view"]);
    const P = await s.role("nm-to", ["role.view", "workspace.view", "user.manage"]);
    const X = await s.role("nm-other", ["user.manage"]);
    await s.assign("u1", R);
    await wsAssign(c.db, s, "u2", R, ws);
    await s.assign("inv", R);
    await s.assign("u4", R);
    await s.assign("u4", X);
    const g = await s.group("nm-group", ["m1", "m2"]);
    await s.groupAssign(g, R);
    const g2 = await s.group("nm-group-ws", ["m3"]);
    await wsGroupAssign(c.db, s, g2, R, ws);
    const res = await preview(api, s.who("adm1"), R.id, P.id);
    same(p, "status", res.status, 200);
    const d = res.json?.data;
    const nm = (label) => `${label} ${s.sfx}`;
    const rows = (d?.members ?? [])
      .map((m) => [
        m.name,
        m.email,
        m.via,
        m.groupName,
        m.scope,
        m.workspaceName,
        m.gainsPrivileged,
      ])
      .sort((a, b) => String(a[1]).localeCompare(String(b[1])));
    const email = (label) => `iaa2-${label}-${s.sfx}@iaa2.example`;
    const gname = (n) => `${n} ${s.sfx}`;
    const want = [
      [nm("u1"), email("u1"), "direct", null, "tenant", null, true],
      [nm("u2"), email("u2"), "direct", null, "workspace", `Named Space ${s.sfx}`, false],
      [null, email("inv"), "direct", null, "tenant", null, true],
      [nm("u4"), email("u4"), "direct", null, "tenant", null, false],
      [nm("m1"), email("m1"), "group", gname("nm-group"), "tenant", null, true],
      [nm("m2"), email("m2"), "group", gname("nm-group"), "tenant", null, true],
      [
        nm("m3"),
        email("m3"),
        "group",
        gname("nm-group-ws"),
        "workspace",
        `Named Space ${s.sfx}`,
        false,
      ],
    ].sort((a, b) => String(a[1]).localeCompare(String(b[1])));
    same(p, "the named members", rows, want);
    same(p, "total and truncation", [d?.total, d?.truncated], [7, false]);
    same(p, "moves by scope and kind", d?.moves, {
      total: 6,
      tenant: 4,
      workspace: 2,
      user: 4,
      group: 2,
    });
    same(p, "who would gain a privileged key", d?.gainingPrivileged, {
      keys: ["user.manage"],
      users: 4,
    });
    same(
      p,
      "a second administrator exists: the action would be filed",
      d?.outcome,
      "needs_approval",
    );
    same(p, "no refusal", d?.refusal, null);
    same(p, "DTO keys", Object.keys(d ?? {}).sort(), [
      "gainingPrivileged",
      "members",
      "moves",
      "outcome",
      "refusal",
      "replacementName",
      "replacementRoleId",
      "roleId",
      "roleName",
      "singleAdministratorWaiver",
      "total",
      "truncated",
    ]);
    same(
      p,
      "a member entry has exactly the documented keys",
      Object.keys(d?.members?.[0] ?? {}).sort(),
      ["email", "gainsPrivileged", "groupName", "name", "scope", "userId", "via", "workspaceName"],
    );
    ok(p, !SECRET_KEY.test(keysDeep(d).join(" ")), "a secret-like key appears in the preview");
    return p;
  },
};

const IAAD_07 = {
  id: "IAAD-07",
  name: "[IAA-S13, reassign preview] truncation: 210 direct assignments are previewed with exactly 200 named members, total 210 and truncated true (the list is capped, the counts are not), 205 members of ONE group count by member, and the action's own cap (501 assignments) previews as the 422 PREVIEW_TOO_LARGE refusal with no names",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const R = await s.role("tr-from", ["role.view"]);
    const P = await s.role("tr-to", ["role.view"]);
    await crowd(c.db, s, R, 210, "tr");
    const res = (await preview(api, s.who("adm1"), R.id, P.id)).json?.data;
    same(
      p,
      "200 named of 210",
      [res?.members?.length, res?.total, res?.truncated, res?.moves?.total, res?.outcome],
      [200, 210, true, 210, "ready"],
    );
    ok(
      p,
      (res?.members ?? []).every((m) => m.email && m.via === "direct"),
      "an entry lacks an email or is not direct",
    );
    // one group of 205 members
    const R2 = await s.role("tr-from2", ["role.view"]);
    const ids = await crowd(c.db, s, P, 205, "grp");
    const g = await c.db.group.create({ data: { tenantId: s.tenantId, name: `big ${s.sfx}` } });
    await c.db.groupMember.createMany({
      data: ids.map((userId) => ({ tenantId: s.tenantId, groupId: g.id, userId })),
    });
    await s.groupAssign(g, R2);
    const res2 = (await preview(api, s.who("adm1"), R2.id, P.id)).json?.data;
    same(
      p,
      "a group counts by member",
      [res2?.members?.length, res2?.total, res2?.truncated, res2?.moves],
      [200, 205, true, { total: 1, tenant: 1, workspace: 0, user: 0, group: 1 }],
    );
    // the action's cap
    const R3 = await s.role("tr-from3", ["role.view"]);
    await crowd(c.db, s, R3, 501, "cap");
    const capped = await preview(api, s.who("adm1"), R3.id, P.id);
    same(
      p,
      "over the cap: the refusal of the action, no names",
      [
        capped.status,
        capped.json?.data?.outcome,
        capped.json?.data?.refusal?.status,
        capped.json?.data?.refusal?.code,
        capped.json?.data?.refusal?.assignmentCount,
        capped.json?.data?.members,
      ],
      [200, "refused", 422, "PREVIEW_TOO_LARGE", 501, []],
    );
    same(p, "the action agrees", codeOf(await action(api, s.who("adm1"), R3.id, P.id)), [
      422,
      "PREVIEW_TOO_LARGE",
    ]);
    return p;
  },
};

const IAAD_08 = {
  id: "IAAD-08",
  name: "[IAA-S12, reassign preview] READ-ONLY: previews that are ready, that would be filed for a second administrator, that are refused by the grant rule and that are refused as the same role change NOTHING: no assignment moved, no role or revision touched, ZERO audit rows, ZERO outbox rows, no admin-change request filed (counted before and after for the tenant)",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 2 });
    await persona(s, "ca", CA_KEYS);
    for (const l of ["u1", "u2"]) await s.person(l);
    const R1 = await s.role("ro-from", ["role.view"]);
    const Pplain = await s.role("ro-plain", ["role.view", "integration.view"]);
    const Ppriv = await s.role("ro-priv", ["role.view", "user.manage"]);
    const Pwide = await s.role("ro-wide", ["role.view", "integration.manage"]);
    await s.assign("u1", R1);
    const g = await s.group("ro-group", ["u2"]);
    await s.groupAssign(g, R1);
    const before = await counts(c.db, s.tenantId);
    const outcomes = [];
    for (const [who, repl] of [
      ["ca", Pplain],
      ["adm1", Ppriv],
      ["ca", Pwide],
      ["ca", R1],
    ]) {
      const r = await preview(api, s.who(who), R1.id, repl.id);
      outcomes.push(r.json?.data?.outcome ?? r.status);
    }
    same(p, "the four previews answered as designed", outcomes, [
      "ready",
      "needs_approval",
      "refused",
      400,
    ]);
    same(
      p,
      "nothing was written, audited, queued or filed",
      await counts(c.db, s.tenantId),
      before,
    );
    ok(
      p,
      (await c.db.role.count({ where: { id: R1.id } })) === 1,
      "the previewed role was deleted",
    );
    return p;
  },
};

const IAAD_09 = {
  id: "IAAD-09",
  name: "[IAA-S03, reassign preview] PARITY with the real action: for each scenario the preview predicts exactly the status and code the reassign-and-delete then answers with (grant rule 403 ROLE_ESCALATION with the key NAMES in the preview and a count only in the action, self-escalation, workspace not manageable 403, workspace-less replacement 400, the 500 cap 422, needs approval 202, ready 200); the action leaves the state as the preview said",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 2 });
    await persona(s, "ca", CA_KEYS);
    for (const l of ["u1", "u2"]) await s.person(l);
    const ws = await workspace(c.db, s, "Parity Space");
    const run = async (label, who, R, P, expect) => {
      const pv = await preview(api, s.who(who), R.id, P.id);
      const d = pv.json?.data;
      const predicted =
        d?.outcome === "ready"
          ? [200, null]
          : d?.outcome === "needs_approval"
            ? [202, null]
            : [d?.refusal?.status, d?.refusal?.code];
      const act = await action(api, s.who(who), R.id, P.id);
      same(p, `${label}: preview status`, pv.status, 200);
      same(
        p,
        `${label}: the action agrees with the preview`,
        [act.status, act.json?.error?.code ?? null],
        predicted,
      );
      same(p, `${label}: expected outcome`, [d?.outcome, predicted[0]], expect);
      return { d, act };
    };
    // 1 grant rule: an unheld key; the preview NAMES it, the action only counts
    const R1 = await s.role("pa-from1", ["role.view"]);
    const P1 = await s.role("pa-to1", ["role.view", "integration.manage", "tenant_settings.view"]);
    await s.assign("u1", R1);
    const one = await run("unheld keys", "ca", R1, P1, ["refused", 403]);
    same(
      p,
      "the preview names the keys, the action does not",
      [
        one.d?.refusal?.missingKeys,
        one.d?.refusal?.missingCount,
        one.act.json?.error?.details?.missingKeys,
        one.act.json?.error?.details?.missingCount,
      ],
      [["integration.manage", "tenant_settings.view"], 2, undefined, 2],
    );
    // 2 self escalation through the closed exemption list (never to oneself)
    const R2 = await s.role("pa-from2", ["role.view"]);
    const P2 = await s.role("pa-to2", ["role.view", "approval.approve"]);
    await s.assign("ca", R2);
    const two = await run("self", "ca", R2, P2, ["refused", 403]);
    same(p, "self reason", two.d?.refusal?.reason, "self_escalation");
    // 3 a workspace assignment the caller cannot manage
    const R3 = await s.role("pa-from3", ["role.view", "workspace.view"]);
    const P3 = await s.role("pa-to3", ["role.view", "workspace.view"]);
    await wsAssign(c.db, s, "u1", R3, ws);
    await run("workspace not manageable", "ca", R3, P3, ["refused", 403]);
    // 4 a replacement without workspace keys under a workspace assignment (an administrator can manage the workspace)
    const R4 = await s.role("pa-from4", ["role.view", "workspace.view"]);
    const P4 = await s.role("pa-to4", ["integration.view"]);
    await wsAssign(c.db, s, "u2", R4, ws);
    await run("workspace-less replacement", "adm1", R4, P4, ["refused", 400]);
    // 5 needs approval (a privileged key newly conferred and another administrator who can approve)
    const R5 = await s.role("pa-from5", ["role.view"]);
    const P5 = await s.role("pa-to5", ["role.view", "user.manage"]);
    await s.assign("u1", R5);
    await run("needs approval", "adm1", R5, P5, ["needs_approval", 202]);
    // 6 ready
    const R6 = await s.role("pa-from6", ["role.view"]);
    const P6 = await s.role("pa-to6", ["role.view", "integration.view"]);
    await s.assign("u2", R6);
    await run("ready", "ca", R6, P6, ["ready", 200]);
    same(
      p,
      "the ready action moved the assignment and deleted the role",
      [
        await c.db.userRoleAssignment.count({
          where: { tenantId: s.tenantId, userId: s.id("u2"), roleId: P6.id },
        }),
        await c.db.role.count({ where: { id: R6.id } }),
      ],
      [1, 0],
    );
    // 7 the cap: 501 assignments
    const R7 = await s.role("pa-from7", ["role.view"]);
    await crowd(c.db, s, R7, 501, "pcap");
    await run("cap", "ca", R7, P6, ["refused", 422]);
    return p;
  },
};

const IAAD_10 = {
  id: "IAAD-10",
  name: "[IAA-S04, reassign preview] the last-administrator floor is predicted: the only administrator holds the administration pair through the custom role, a replacement without the pair previews as 409 LAST_TENANT_ADMIN and the action answers 409 (nothing moved); a replacement WITH the pair previews ready and the action succeeds; with a second administrator the same plain replacement previews ready and the action succeeds (the one fresh tenant of this part)",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 0, tenant: "iaad" });
    await s.person("own");
    const pair = ["role.view", "role.manage", "role_assignment.manage_tenant"];
    const R = await s.role("fl-admin", pair);
    const Pplain = await s.role("fl-plain", ["role.view"]);
    const Ppair = await s.role("fl-pair", pair);
    await s.assign("own", R);
    const pv = (await preview(api, s.who("own"), R.id, Pplain.id)).json?.data;
    same(
      p,
      "the only administrator: predicted refusal",
      [pv?.outcome, pv?.refusal?.status, pv?.refusal?.code],
      ["refused", 409, "LAST_TENANT_ADMIN"],
    );
    same(
      p,
      "the action agrees and moves nothing",
      [
        codeOf(await action(api, s.who("own"), R.id, Pplain.id)),
        await c.db.role.count({ where: { id: R.id } }),
      ],
      [[409, "LAST_TENANT_ADMIN"], 1],
    );
    const keep = (await preview(api, s.who("own"), R.id, Ppair.id)).json?.data;
    same(
      p,
      "a replacement that carries the pair keeps the administrator",
      [keep?.outcome, keep?.refusal],
      ["ready", null],
    );
    await s.person("adm2");
    await s.assign("adm2", s.adminRole);
    const step = (await preview(api, s.who("own"), R.id, Pplain.id)).json?.data;
    same(p, "with a second administrator", [step?.outcome, step?.refusal], ["ready", null]);
    same(
      p,
      "…and the action succeeds",
      (await action(api, s.who("own"), R.id, Pplain.id)).status,
      200,
    );
    return p;
  },
};

const IAAD_11 = {
  id: "IAAD-11",
  name: "[IAA-S01, reassign preview] no member of another tenant is ever named or moved: a person who is a member of both tenants, a FORGED assignment row of tenant B pointing at this tenant's role and a tenant-B group holding it are all absent from the preview (only tenant A's own assignment is listed), and the other tenant's administrator gets the 404",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const sA = await scenario(c, { admins: 1 });
    const sB = await scenario(c, { admins: 1, tenant: "B" });
    const R = await sA.role("iso-from", ["role.view"]);
    const P = await sA.role("iso-to", ["role.view"]);
    await sA.person("own");
    await sA.assign("own", R);
    const both = await c.db.user.create({
      data: { email: `iaad-both-${sA.sfx}@iaad.example`, name: `Both ${sA.sfx}` },
    });
    for (const t of [sA.tenantId, sB.tenantId])
      await c.db.tenantMembership.create({
        data: { tenantId: t, userId: both.id, status: "active", joinedAt: new Date() },
      });
    await c.db.userRoleAssignment.create({
      data: {
        tenantId: sA.tenantId,
        userId: both.id,
        roleId: R.id,
        scopeType: "tenant",
        scopeKey: "tenant",
      },
    });
    // tenant B: forged assignments of A's role (no database rule forbids the row)
    await sB.person("bOnly");
    await c.db.userRoleAssignment.create({
      data: {
        tenantId: sB.tenantId,
        userId: sB.id("bOnly"),
        roleId: R.id,
        scopeType: "tenant",
        scopeKey: "tenant",
      },
    });
    await c.db.userRoleAssignment.create({
      data: {
        tenantId: sB.tenantId,
        userId: both.id,
        roleId: R.id,
        scopeType: "tenant",
        scopeKey: "tenant",
      },
    });
    const gB = await sB.group("iso-b-group", ["bOnly"]);
    await sB.groupAssign(gB, R);
    const d = (await preview(api, sA.who("adm1"), R.id, P.id)).json?.data;
    same(
      p,
      "only tenant A's own assignments are named",
      (d?.members ?? []).map((m) => m.email).sort(),
      [`iaad-both-${sA.sfx}@iaad.example`, `iaa2-own-${sA.sfx}@iaa2.example`].sort(),
    );
    same(p, "counts", [d?.total, d?.moves?.total], [2, 2]);
    ok(
      p,
      !JSON.stringify(d).includes(sB.sfx) && !JSON.stringify(d).includes(sB.id("bOnly")),
      "a tenant B person or group appears in the preview",
    );
    same(
      p,
      "tenant B's administrator is refused with the 404",
      codeOf(await preview(api, sB.who("adm1"), R.id, P.id)),
      [404, "RESOURCE_NOT_FOUND"],
    );
    return p;
  },
};

const IAAD_12 = {
  id: "IAAD-12",
  name: "[IAA-S13, impact] POST /roles/{id}/impact is unchanged: a role.view caller still gets counts and key names only, and NOTHING that names a person (no name, e-mail, user id or group name) appears anywhere in its answer, while the reassign preview of the same role to a role.manage caller does name them",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    await persona(s, "viewer", ["role.view"]);
    await s.person("holder");
    const R = await s.role("im-from", ["role.view"]);
    const P = await s.role("im-to", ["role.view"]);
    await s.assign("holder", R);
    const g = await s.group("im-group", ["holder"]);
    await s.groupAssign(g, R);
    const impact = await api.call(s.who("viewer"), "POST", `/roles/${R.id}/impact`, {});
    same(p, "role.view reads the impact", impact.status, 200);
    const text = JSON.stringify(impact.json);
    ok(
      p,
      !text.includes(s.sfx) && !text.includes(s.id("holder")) && !/@iaa2\.example/.test(text),
      "the impact answer names a person or a group",
    );
    same(p, "impact keys", Object.keys(impact.json?.data ?? {}).sort(), [
      "addedKeys",
      "affected",
      "notGrantableKeys",
      "privilegedAddedKeys",
      "removedKeys",
      "requiresApproval",
      "roleId",
      "usersGainingPrivilegedKeys",
      "usersLosingKeys",
      "version",
      "warnings",
    ]);
    same(
      p,
      "the viewer cannot reach the named preview",
      (await preview(api, s.who("viewer"), R.id, P.id)).status,
      403,
    );
    const named = (await preview(api, s.who("adm1"), R.id, P.id)).json?.data;
    ok(
      p,
      JSON.stringify(named).includes(`iaa2-holder-${s.sfx}@iaa2.example`),
      "the manager's preview does not name the holder",
    );
    return p;
  },
};

const IAAD_13 = {
  id: "IAAD-13",
  name: "[IAA-S02, reassign preview] flag-gated: with IAA_ROLES_ENABLED off, and with IAA_ENABLED off, the route answers the byte-identical 404 of a route that does not exist (even for an administrator), while with the flags on the same call is 200",
  async run(c) {
    const p = [];
    const apis = await roleApis(c);
    const s = await scenario(c, { admins: 1 });
    const R = await s.role("fl-from", ["role.view"]);
    const P = await s.role("fl-to", ["role.view"]);
    const who = s.who("adm1");
    same(p, "on", (await preview(apis.on, who, R.id, P.id)).status, 200);
    for (const name of ["rolesOff", "moduleOff"]) {
      const off = await preview(apis[name], who, R.id, P.id);
      const nowhere = await apis[name].call(who, "POST", `/roles/${R.id}/does-not-exist`, {
        replacementRoleId: P.id,
      });
      same(p, `${name}: 404`, codeOf(off), [404, "RESOURCE_NOT_FOUND"]);
      same(p, `${name}: identical to an unknown route`, bare(off), bare(nowhere));
    }
    return p;
  },
};

export const IAAD_CHECKS = [
  IAAD_01,
  IAAD_02,
  IAAD_03,
  IAAD_04,
  IAAD_05,
  IAAD_06,
  IAAD_07,
  IAAD_08,
  IAAD_09,
  IAAD_10,
  IAAD_11,
  IAAD_12,
  IAAD_13,
];
