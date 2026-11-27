import { randomBytes } from "node:crypto";
import http from "node:http";
import express from "express";
import pino from "pino";
import { createOutboxRepository } from "@qmentisai/db";
import { createOutbox } from "@qmentisai/infra";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import { configureCursorSigning } from "../../../../src/lib/cursor-signing.js";
import { createRouteKit } from "../../../../src/lib/route-kit.js";
import { createAuthorization } from "../../../../src/middleware/authorization.js";
import { correlation } from "../../../../src/middleware/correlation.js";
import { envelope } from "../../../../src/middleware/envelope.js";
import { errorHandler, notFoundHandler } from "../../../../src/middleware/error-handler.js";
import { adminChangesModule } from "../../../../src/modules/admin-changes/index.js";
import { groupsModule } from "../../../../src/modules/groups/index.js";
import { roleAssignmentsModule } from "../../../../src/modules/role-assignments/index.js";
import { rolesModule } from "../../../../src/modules/roles/index.js";

/**
 * The world of the Identity and Access Administration part A2 checks (ADR-008 area 21, docs/modules/identity-access-admin/AS_BUILT_P1A2.md):
 * the REAL modules (admin changes, role assignments, groups, roles) behind a stub authentication chain whose principals name a real user of a
 * real tenant; permissions are resolved from the DATABASE by the real engine on every request (nothing about them is stubbed), audit and
 * outbox are the real writers. Three API instances differ only in configuration: `on` (module and approval on), `moduleOff` (IAA_ENABLED
 * false) and `approvalOff` (module on, approval off). NOT proved here: the real second API process, the real session cookie, the UI.
 */

export const silent = pino({ level: "silent" });
export const hex = (n = 4) => randomBytes(n).toString("hex");
export const j = (v) => JSON.stringify(v);

/** Registers a mismatch in `p` when `got` and `want` differ (JSON equality). */
export const same = (p, label, got, want) => {
  if (j(got) !== j(want))
    p.push(`${label}: got ${j(got)?.slice(0, 300)}, want ${j(want)?.slice(0, 300)}`);
};
export const ok = (p, cond, label) => {
  if (!cond) p.push(label);
};

const principals = new Map();

/** The modules of the A2 world; a part with more modules (IAAP: the policies module) passes its own list. */
const A2_MODULES = [roleAssignmentsModule, groupsModule, rolesModule, adminChangesModule];

export async function startApi(db, iaa, modules = A2_MODULES) {
  configureCursorSigning(["iaa-a2-suite-cursor-secret-1", "iaa-a2-suite-cursor-secret-2"]);
  const pass = (_req, _res, next) => next();
  const authenticate = (req, res, next) => {
    const p = principals.get(String(req.headers["x-test-principal"] ?? ""));
    if (!p) return res.status(401).json({ success: false, error: { code: "UNAUTHENTICATED" } });
    req.principal = {
      user: { id: p.userId, status: "active" },
      tenant: { id: p.tenantId, status: "active" },
      membership: { status: "active" },
    };
    req.log = silent;
    return next();
  };
  const kit = createRouteKit({
    chains: { public: [pass], user: [authenticate], tenant: [authenticate], platform: [pass] },
    limiters: { forRoute: () => pass },
    idempotency: { forRoute: () => pass },
  });
  const ctx = {
    config: { iaa: Object.freeze({ ...iaa }) },
    log: silent,
    infra: { db },
    authz: createAuthorization({ db }),
    audit: createAuditService({ db, logger: silent }),
    outbox: createOutbox({ repository: createOutboxRepository({ db }) }),
    entitlements: null,
    register: async (routes, { prefix = "/api/v1" } = {}) => routes(kit.registrar(prefix)),
  };
  for (const module of modules) await module.plugin(ctx);
  const app = express();
  app.set("query parser", "simple");
  app.use(correlation());
  app.use(envelope());
  app.use(express.json());
  app.use("/api/v1", kit.routers.tenant);
  app.use(notFoundHandler());
  app.use(errorHandler({ logger: silent }));
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  server.unref();
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    routeTable: kit.table,
    async call(who, method, path, body, headers) {
      const response = await fetch(`${base}/api/v1${path}`, {
        method,
        headers: {
          "x-test-principal": who,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...headers,
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      return { status: response.status, json: await response.json().catch(() => null) };
    },
  };
}

/** The three API instances, built once per suite run. */
export function iaaApis(c) {
  c.__iaaApis ??= (async () => ({
    on: await startApi(c.db, { enabled: true, adminChangeApprovalEnabled: true }),
    moduleOff: await startApi(c.db, { enabled: false, adminChangeApprovalEnabled: false }),
    approvalOff: await startApi(c.db, { enabled: true, adminChangeApprovalEnabled: false }),
  }))();
  return c.__iaaApis;
}

/**
 * A scenario in a tenant with `admins` fresh Admin-role administrators and helpers to add people, roles, groups and assignments straight in the database
 * (the fixtures do not go through the code under test). `who(label)` is the principal name of a person for `api.call`.
 * @param {any} c the suite context
 * Tenants are scarce in the suite (the platform pagination checks walk every tenant with a bounded number of pages), so a scenario shares
 * `tenant: "shared"` (the default) or `"B"` (the second tenant, for isolation) with the other checks and only a check that needs an exact
 * administrator count asks for `"fresh"`. Everything a scenario creates is its own (people, roles, groups carry its suffix) and its
 * helpers (`requests`, `audit`, `outbox`) see only what ITS people did.
 * @param {{ admins?: number, tenant?: "shared" | "B" | "fresh" }} [options]
 */
export async function scenario(c, { admins = 2, tenant: which = "shared" } = {}) {
  const { db } = c;
  const sfx = hex(4);
  c.__iaaTenants ??= {};
  const makeTenant = () =>
    db.tenant.create({ data: { slug: `iaa2-${hex(4)}`, name: `IAA2 ${sfx}` } });
  const tenant =
    which === "fresh" ? await makeTenant() : await (c.__iaaTenants[which] ??= makeTenant());
  const tenantId = tenant.id;
  const adminRole = await db.role.findFirst({ where: { ownerKey: "built-in", key: "admin" } });
  const people = new Map();
  const s = {
    tenant,
    tenantId,
    sfx,
    people,
    adminRole,
    who: (label) => `${sfx}:${label}`,
    id: (label) => people.get(label).id,
    async person(label, { status = "active" } = {}) {
      const user = await db.user.create({
        data: { email: `iaa2-${label}-${sfx}@iaa2.example`.toLowerCase(), name: `${label} ${sfx}` },
      });
      await db.tenantMembership.create({
        data: { tenantId, userId: user.id, status, joinedAt: new Date() },
      });
      people.set(label, user);
      principals.set(`${sfx}:${label}`, { userId: user.id, tenantId });
      return user;
    },
    /** A custom role with exactly these keys. */
    async role(name, keys) {
      return db.role.create({
        data: {
          tenantId,
          ownerKey: tenantId,
          key: `${name}-${hex(3)}`,
          name: `${name} ${sfx}`,
          kind: "custom",
          permissions: { create: keys.map((permissionKey) => ({ permissionKey, tenantId })) },
        },
      });
    },
    assign: (label, role) =>
      db.userRoleAssignment.create({
        data: {
          tenantId,
          userId: people.get(label).id,
          roleId: role.id,
          scopeType: "tenant",
          scopeKey: "tenant",
        },
      }),
    async group(name, members = []) {
      const group = await db.group.create({ data: { tenantId, name: `${name} ${sfx}` } });
      for (const m of members)
        await db.groupMember.create({
          data: { tenantId, groupId: group.id, userId: people.get(m).id },
        });
      return group;
    },
    groupAssign: (group, role) =>
      db.groupRoleAssignment.create({
        data: {
          tenantId,
          groupId: group.id,
          roleId: role.id,
          scopeType: "tenant",
          scopeKey: "tenant",
        },
      }),
    hasAssignment: async (label, role) =>
      (await db.userRoleAssignment.count({
        where: { tenantId, userId: people.get(label).id, roleId: role.id },
      })) > 0,
    userIds: () => [...people.values()].map((u) => u.id),
    /** The admin change requests FILED BY this scenario's people. */
    requests: () =>
      db.adminChangeRequest.findMany({
        where: { tenantId, requestedByUserId: { in: [...people.values()].map((u) => u.id) } },
        orderBy: { createdAt: "asc" },
      }),
    /** Audit entries of this scenario: by its people, or the actorless entries about its requests (expiry). */
    async audit(action) {
      const requestIds = (await s.requests()).map((r) => r.id);
      return db.auditLog.findMany({
        where: {
          tenantId,
          action,
          OR: [
            { actorUserId: { in: [...people.values()].map((u) => u.id) } },
            { actorUserId: null, targetId: { in: requestIds } },
          ],
        },
        orderBy: { createdAt: "asc" },
      });
    },
    /** Outbox messages of the type about this scenario's requests. */
    async outbox(type) {
      const requestIds = (await s.requests()).map((r) => r.id);
      const rows = await db.outboxMessage.findMany({
        where: { tenantId, type },
        orderBy: { createdAt: "asc" },
      });
      return rows.filter((r) => requestIds.includes(r.payload?.payload?.requestId));
    },
  };
  for (let i = 1; i <= admins; i += 1) {
    await s.person(`adm${i}`);
    await s.assign(`adm${i}`, adminRole);
  }
  return s;
}
