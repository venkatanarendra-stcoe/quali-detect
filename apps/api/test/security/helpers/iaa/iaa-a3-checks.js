import { randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import pino from "pino";
import { io } from "socket.io-client";
import { parseMessage } from "@qmentisai/contracts";
import { createOutboxRepository } from "@qmentisai/db";
import { createOutbox } from "@qmentisai/infra";
import { BUILT_IN_ROLES, PERMISSION_CATALOG } from "@qmentisai/shared";
import { createNotificationHandler } from "../../../../../workers/src/notification/handler.js";
import { createOwnershipVerifier } from "../../../../../workers/src/ownership/index.js";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import { createAuthResolvers } from "../../../../src/auth/context.js";
import { createSessionService } from "../../../../src/auth/session-service.js";
import { createSessionStore } from "../../../../src/auth/session-store.js";
import { createIaaKit } from "../../../../src/authz/iaa-kit.js";
import { createAuthzRepository } from "../../../../src/authz/repository.js";
import { createAuthzService } from "../../../../src/authz/service.js";
import { createGroupRepository } from "../../../../src/modules/groups/repositories/index.js";
import { createGroupService } from "../../../../src/modules/groups/services/index.js";
import { createRoleAssignmentRepository } from "../../../../src/modules/role-assignments/repositories/index.js";
import { createRoleAssignmentService } from "../../../../src/modules/role-assignments/services/index.js";
import { createRoleRepository } from "../../../../src/modules/roles/repositories/index.js";
import { createRoleService } from "../../../../src/modules/roles/services/index.js";
import { createUserRepository } from "../../../../src/modules/users/repositories/index.js";
import { createUserService } from "../../../../src/modules/users/services/index.js";
import { createRealtime } from "../../../../src/realtime/index.js";
import { REALTIME_NAMESPACE, REALTIME_PATH } from "../../../../src/realtime/index.js";

/**
 * Identity and Access Administration, Phase 1 part A3 (ADR-008 area 21, docs/modules/identity-access-admin/SPEC.md 4.2, 10, 12.1 TH-3 and
 * TH-6, AS_BUILT_P1A3.md), ids `IAA3-01..15`. The REAL services of the users, groups, roles and role-assignments modules run IN PROCESS on
 * the disposable database with the real repositories, the real audit writer, the real transactional outbox and the real session service
 * (the HTTP layer in front of them is covered by the other groups). Every check builds its own fresh tenants.
 * NOT proved here: the HTTP statuses of the refused routes (the same errors are compared at the service boundary, where the route kit turns
 * them into the response), a real broker or relay, and the screens.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const silent = pino({ level: "silent" });
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const sfx = () => randomBytes(4).toString("hex");
const j = (v) => JSON.stringify(v);
const ok = (p, cond, label) => {
  if (!cond) p.push(label);
};
const same = (p, label, got, want) => {
  if (j(got) !== j(want))
    p.push(`${label}: got ${j(got)?.slice(0, 300)}, want ${j(want)?.slice(0, 300)}`);
};
const TENANT = { scopeType: "tenant" };
const sessionConfig = { auth: { sessionTtlSeconds: 3600, idleTimeoutSeconds: 3600 } };

// ------------------------------------------------------------------------------------------------------------ fixtures

/** The services of the four modules on one database, with the flag as given. `over` replaces the audit writer or the outbox. */
function rig(db, { iaa = true, audit, outbox, onRevoked, revokeAllCalls } = {}) {
  const authzService = createAuthzService({ repository: createAuthzRepository({ db }) });
  const auditService = audit ?? createAuditService({ db, logger: silent });
  const outboxWriter = outbox ?? createOutbox({ repository: createOutboxRepository({ db }) });
  const signals = [];
  const store = createSessionStore({ db, kind: "tenant" });
  const counted = {
    ...store,
    revokeAllForSubject: (...args) => {
      if (revokeAllCalls) revokeAllCalls.count += 1;
      return store.revokeAllForSubject(...args);
    },
  };
  const sessions = createSessionService({
    store: counted,
    config: sessionConfig,
    onRevoked: (event) => {
      signals.push(event);
      onRevoked?.(event);
    },
  });
  const kit = createIaaKit({
    config: { iaa: { enabled: iaa } },
    outbox: outboxWriter,
    audit: auditService,
  });
  const common = { authz: authzService, audit: auditService, ...kit };
  return {
    db,
    signals,
    sessions,
    authzService,
    audit: auditService,
    users: createUserService({
      repository: createUserRepository({ db }),
      entitlements: { assertWithinLimit: async () => {} },
      sessions,
      ...common,
    }),
    groups: createGroupService({ repository: createGroupRepository({ db }), ...common }),
    roles: createRoleService({ repository: createRoleRepository({ db }), ...common }),
    assignments: createRoleAssignmentService({
      repository: createRoleAssignmentRepository({ db }),
      ...common,
    }),
  };
}

let adminRoleId;
const adminRole = async (db) =>
  (adminRoleId ??= (await db.role.findFirst({ where: { tenantId: null, key: "admin" } })).id);

const newTenant = (db, label) =>
  db.tenant.create({ data: { slug: `iaa3-${label}-${sfx()}`, name: `IAA3 ${label} ${sfx()}` } });

/** A user with a membership in `tenant` (default active). */
async function member(db, tenant, label, { status = "active", passwordHash, lastLoginAt } = {}) {
  const user = await db.user.create({
    data: {
      email: `iaa3-${label}-${sfx()}@iaa3.example`,
      name: `${label} ${sfx()}`,
      ...(passwordHash ? { passwordHash } : {}),
      ...(lastLoginAt ? { lastLoginAt } : {}),
    },
  });
  await db.tenantMembership.create({
    data: {
      tenantId: tenant.id,
      userId: user.id,
      status,
      joinedAt: status === "invited" ? null : new Date(),
    },
  });
  return user;
}

const grant = (db, tenant, user, roleId) =>
  db.userRoleAssignment.create({
    data: { tenantId: tenant.id, userId: user.id, roleId, scopeType: "tenant", scopeKey: "tenant" },
  });

async function customRole(db, tenant, keys, label) {
  return db.role.create({
    data: {
      tenantId: tenant.id,
      ownerKey: tenant.id,
      key: `iaa3-${sfx()}`,
      name: `IAA3 ${label} ${sfx()}`,
      kind: "custom",
      permissions: {
        create: keys.map((permissionKey) => ({ permissionKey, tenantId: tenant.id })),
      },
    },
  });
}

/** A tenant with `admins` administrators (direct tenant-scope admin assignments). */
async function adminTenant(db, admins = 2, label = "t") {
  const tenant = await newTenant(db, label);
  const roleId = await adminRole(db);
  const users = [];
  const assignments = [];
  for (let i = 0; i < admins; i += 1) {
    const user = await member(db, tenant, `admin${i + 1}`);
    assignments.push(await grant(db, tenant, user, roleId));
    users.push(user);
  }
  return { tenant, users, assignments, roleId };
}

/** The acting principal of a user as the request pipeline would build it (permissions resolved from the database). */
async function actorOf(r, tenant, user) {
  const membership = await r.db.tenantMembership.findFirst({
    where: { tenantId: tenant.id, userId: user.id },
  });
  const permissions = await r.authzService.resolveFor({
    user: { id: user.id, status: "active" },
    tenant: { id: tenant.id, status: tenant.status ?? "active" },
    membership,
  });
  return {
    tenantId: tenant.id,
    userId: user.id,
    permissions,
    requestId: randomUUID(),
    ip: "127.0.0.1",
  };
}

/** The error a call throws, reduced to what the response is made of (null when it did not throw). */
async function refusal(fn) {
  try {
    await fn();
    return null;
  } catch (error) {
    return { code: error?.code, message: error?.message, details: error?.details ?? null };
  }
}

const refusalAudit = (db, tenantId, action) =>
  db.auditLog.findMany({ where: { tenantId, action }, orderBy: { createdAt: "asc" } });
const identityEvents = (db, tenantId) =>
  db.outboxMessage.findMany({
    where: { tenantId, type: { startsWith: "identity." } },
    orderBy: { createdAt: "asc" },
  });

// --------------------------------------------------------------------------------------------------------- the lock

/** Holds the tenant grant lock in an open transaction, runs `during`, and releases. Returns what `during` returned. */
async function withHeldLock(r, tenantId, during) {
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  let acquired;
  const got = new Promise((resolve) => (acquired = resolve));
  const holder = r.db.$transaction(
    async (tx) => {
      await createAuthzRepository({ db: r.db }).lockTenantGrants(tenantId, tx);
      acquired();
      await gate;
    },
    { timeout: 30000 },
  );
  await got;
  try {
    return await during();
  } finally {
    release();
    await holder;
  }
}
/** "blocked" when `promise` is still pending after `ms`, otherwise "done". */
const settledWithin = (promise, ms) =>
  Promise.race([
    promise.then(
      () => "done",
      () => "done",
    ),
    sleep(ms).then(() => "blocked"),
  ]);

const IAA3_01 = {
  id: "IAA3-01",
  name: "tenant advisory lock (SPEC IAA-023, TH-3): while another transaction holds the tenant's grant lock, a role assignment, a group member addition, a membership suspension and a revoke of the SAME tenant all wait and complete after the release, while the same operations of ANOTHER tenant are not delayed by it (one lock key per tenant, shared by every grant-changing mutation)",
  async run(c) {
    const p = [];
    const r = rig(c.db);
    const A = await adminTenant(c.db, 2, "lock-a");
    const B = await adminTenant(c.db, 2, "lock-b");
    const actorA = await actorOf(r, A.tenant, A.users[0]);
    const actorB = await actorOf(r, B.tenant, B.users[0]);
    const subject = await member(c.db, A.tenant, "subject");
    const subjectB = await member(c.db, B.tenant, "subject-b");
    const roleA = await customRole(c.db, A.tenant, ["repository.view"], "lock");
    const roleB = await customRole(c.db, B.tenant, ["repository.view"], "lock");
    const groupA = await c.db.group.create({ data: { tenantId: A.tenant.id, name: `g-${sfx()}` } });
    const toSuspend = await member(c.db, A.tenant, "to-suspend");
    const operations = {
      "assign role": () =>
        r.assignments.create(actorA, TENANT, {
          subjectType: "user",
          subjectId: subject.id,
          roleId: roleA.id,
        }),
      "add group member": () => r.groups.addMember(actorA, groupA.id, subject.id),
      "suspend membership": () => r.users.setStatus(actorA, toSuspend.id, "suspended"),
      "revoke assignment": () => r.assignments.revoke(actorA, TENANT, A.assignments[1].id),
    };
    for (const [label, run] of Object.entries(operations)) {
      let state;
      let other;
      await withHeldLock(r, A.tenant.id, async () => {
        const pending = run();
        state = await settledWithin(pending, 600);
        // another tenant is not held back by A's lock (same kind of operation, own fixtures)
        other = await settledWithin(
          r.assignments.create(actorB, TENANT, {
            subjectType: "user",
            subjectId: subjectB.id,
            roleId: roleB.id,
          }),
          5000,
        );
        // the lock is released by withHeldLock; the pending operation must finish afterwards
        r.__pending = pending;
      });
      const outcome = await settledWithin(r.__pending, 5000);
      ok(p, state === "blocked", `${label}: ran while the tenant lock was held (${state})`);
      ok(
        p,
        other === "done",
        `${label}: another tenant's mutation was blocked by this tenant's lock`,
      );
      ok(p, outcome === "done", `${label}: did not complete after the lock was released`);
      await r.__pending.catch((e) => p.push(`${label}: failed after release: ${e?.message}`));
      // fresh B subject/role for the next round (the assignment above exists now)
      await c.db.userRoleAssignment.deleteMany({
        where: { tenantId: B.tenant.id, userId: subjectB.id },
      });
    }
    return p;
  },
};

// ------------------------------------------------------------------------------------------------- step down, floor

const IAA3_02 = {
  id: "IAA3-02",
  name: "step-down ruling (owner ruling, SPEC IAA-026 rewritten): an administrator MAY revoke their OWN administrator assignment while another active administrator remains; the last administrator is refused with 409 LAST_TENANT_ADMIN for revoke and for suspending the assignment and nothing changes; suspending or removing oneself stays refused (cannot_modify_self) even with another administrator",
  async run(c) {
    const p = [];
    const r = rig(c.db, { iaa: false });
    const { tenant, users, assignments } = await adminTenant(c.db, 2, "step");
    const a1 = await actorOf(r, tenant, users[0]);
    const a2 = await actorOf(r, tenant, users[1]);
    const stepDown = await refusal(() => r.assignments.revoke(a1, TENANT, assignments[0].id));
    ok(p, stepDown === null, `step down with another administrator refused: ${j(stepDown)}`);
    ok(
      p,
      (await c.db.userRoleAssignment.count({ where: { id: assignments[0].id } })) === 0,
      "the stepped-down assignment still exists",
    );
    const last = await refusal(() => r.assignments.revoke(a2, TENANT, assignments[1].id));
    same(p, "last administrator revoke", last?.code, "LAST_TENANT_ADMIN");
    const suspendOwn = await refusal(() =>
      r.assignments.update(a2, TENANT, assignments[1].id, { status: "suspended" }),
    );
    same(p, "last administrator suspends own assignment", suspendOwn?.code, "LAST_TENANT_ADMIN");
    const row = await c.db.userRoleAssignment.findUnique({ where: { id: assignments[1].id } });
    ok(
      p,
      row?.status === "active",
      "the last administrator's assignment changed despite the refusal",
    );
    // a person never suspends or removes themselves, with or without another administrator (control: tenant with two administrators)
    const two = await adminTenant(c.db, 2, "self");
    const t1 = await actorOf(r, two.tenant, two.users[0]);
    same(
      p,
      "self suspend",
      (await refusal(() => r.users.setStatus(t1, two.users[0].id, "suspended")))?.details?.reason,
      "cannot_modify_self",
    );
    same(
      p,
      "self remove",
      (await refusal(() => r.users.remove(t1, two.users[0].id)))?.details?.reason,
      "cannot_modify_self",
    );
    ok(
      p,
      (
        await c.db.tenantMembership.findFirst({
          where: { tenantId: two.tenant.id, userId: two.users[0].id },
        })
      )?.status === "active",
      "a self-suspend or self-remove changed the membership",
    );
    return p;
  },
};

const IAA3_03 = {
  id: "IAA3-03",
  name: "two administrators stepping down concurrently (TH-6): in three rounds, both revoking their OWN assignment at once and each revoking the OTHER's at once, exactly one request succeeds, the other is 409 LAST_TENANT_ADMIN, and exactly one administrator assignment remains",
  async run(c) {
    const p = [];
    const r = rig(c.db, { iaa: false });
    for (let round = 0; round < 3; round += 1) {
      const mutual = round === 2;
      const { tenant, users, assignments } = await adminTenant(c.db, 2, `race${round}`);
      const [a1, a2] = [await actorOf(r, tenant, users[0]), await actorOf(r, tenant, users[1])];
      const results = await Promise.all([
        refusal(() => r.assignments.revoke(a1, TENANT, assignments[mutual ? 1 : 0].id)),
        refusal(() => r.assignments.revoke(a2, TENANT, assignments[mutual ? 0 : 1].id)),
      ]);
      const succeeded = results.filter((x) => x === null).length;
      const refused = results.filter((x) => x?.code === "LAST_TENANT_ADMIN").length;
      ok(
        p,
        succeeded === 1 && refused === 1,
        `round ${round}: ${succeeded} succeeded, ${refused} refused (${j(results)})`,
      );
      same(
        p,
        `round ${round} remaining administrators`,
        await c.db.userRoleAssignment.count({ where: { tenantId: tenant.id, status: "active" } }),
        1,
      );
    }
    return p;
  },
};

// ---------------------------------------------------------------------------------------------------- refusal audit

/** A tenant with a limited assigner (may assign roles, lacks the administrator keys) and a target user. */
async function limitedWorld(c, r) {
  const A = await adminTenant(c.db, 1, "lim");
  const limited = await member(c.db, A.tenant, "limited");
  const role = await customRole(
    c.db,
    A.tenant,
    ["role_assignment.manage_tenant", "role.view", "user.view", "group.manage"],
    "limited",
  );
  await grant(c.db, A.tenant, limited, role.id);
  const target = await member(c.db, A.tenant, "target");
  return { ...A, limited, target, actor: await actorOf(r, A.tenant, limited) };
}

const IAA3_04 = {
  id: "IAA3-04",
  name: "escalation refusals are audited (R7, AUTHORIZATION.md 14): a refused assignment of the administrator role and a refused self-addition to a group that holds it each write user.escalation_refused (actor, target, the refused key NAMES, scope; tenant-scoped, in their own write that survives the rolled-back change) while the refused call throws the SAME error as with the flag off; with the flag off no row is written; nothing was granted either way",
  async run(c) {
    const p = [];
    const on = rig(c.db, { iaa: true });
    const off = rig(c.db, { iaa: false });
    const W = await limitedWorld(c, on);
    const other = await adminTenant(c.db, 1, "lim-other");
    const roleId = W.roleId;
    const assign = (rg) => () =>
      rg.assignments.create(W.actor, TENANT, {
        subjectType: "user",
        subjectId: W.target.id,
        roleId,
      });
    const offError = await refusal(assign(off));
    same(p, "flag off", offError?.code, "ROLE_ESCALATION");
    same(
      p,
      "no row with the flag off",
      (await refusalAudit(c.db, W.tenant.id, "user.escalation_refused")).length,
      0,
    );
    const onError = await refusal(assign(on));
    same(p, "same response with the flag on", onError, offError);
    const rows = await refusalAudit(c.db, W.tenant.id, "user.escalation_refused");
    same(p, "one row for the assignment refusal", rows.length, 1);
    const row = rows[0];
    ok(p, row?.actorUserId === W.limited.id, "audit row does not name the actor");
    ok(p, row?.metadata?.operation === "role_assignment.create", "audit row operation");
    ok(p, row?.metadata?.reason === "escalation", `audit row reason ${row?.metadata?.reason}`);
    ok(p, row?.metadata?.scope === "tenant", "audit row scope");
    const keys = row?.metadata?.refusedKeys ?? [];
    const adminKeys = new Set(BUILT_IN_ROLES.find((x) => x.key === "admin").permissions);
    ok(p, keys.length > 0, "audit row names no refused key");
    ok(
      p,
      keys.every((k) => adminKeys.has(k)),
      "refused keys are not catalogue keys of the role",
    );
    ok(
      p,
      !keys.includes("role.view") && !keys.includes("user.view"),
      "refused keys include a held key",
    );
    ok(
      p,
      (await c.db.userRoleAssignment.count({
        where: { tenantId: W.tenant.id, userId: W.target.id },
      })) === 0,
      "the refused assignment was created",
    );
    // self-escalation through a group that holds the administrator role
    const group = await c.db.group.create({ data: { tenantId: W.tenant.id, name: `g-${sfx()}` } });
    await c.db.groupRoleAssignment.create({
      data: {
        tenantId: W.tenant.id,
        groupId: group.id,
        roleId,
        scopeType: "tenant",
        scopeKey: "tenant",
      },
    });
    const groupError = await refusal(() => on.groups.addMember(W.actor, group.id, W.limited.id));
    same(p, "group self addition refused", groupError?.code, "ROLE_ESCALATION");
    const rows2 = await refusalAudit(c.db, W.tenant.id, "user.escalation_refused");
    same(p, "second row", rows2.length, 2);
    ok(
      p,
      rows2[1]?.metadata?.reason === "self_escalation",
      `group row reason ${rows2[1]?.metadata?.reason}`,
    );
    ok(p, rows2[1]?.targetType === "group" && rows2[1]?.targetId === group.id, "group row target");
    ok(
      p,
      (await c.db.groupMember.count({ where: { tenantId: W.tenant.id, groupId: group.id } })) === 0,
      "the refused group addition was applied",
    );
    same(
      p,
      "other tenant has no refusal rows",
      (await refusalAudit(c.db, other.tenant.id, "user.escalation_refused")).length,
      0,
    );
    return p;
  },
};

const IAA3_05 = {
  id: "IAA3-05",
  name: "last-administrator refusals are audited: the sole administrator revoking their own assignment, and another member being asked to suspend the sole administrator, each write tenant.last_admin_refused in the refused tenant only while the response is the same 409 LAST_TENANT_ADMIN as with the flag off (no row with it off) and the failed audit write of the refusal cannot change the response (a writer that fails still yields the original error)",
  async run(c) {
    const p = [];
    const on = rig(c.db, { iaa: true });
    const off = rig(c.db, { iaa: false });
    const A = await adminTenant(c.db, 1, "last");
    const other = await adminTenant(c.db, 1, "last-other");
    const actor = await actorOf(on, A.tenant, A.users[0]);
    const revoke = (rg) => () => rg.assignments.revoke(actor, TENANT, A.assignments[0].id);
    const offError = await refusal(revoke(off));
    same(p, "flag off", offError?.code, "LAST_TENANT_ADMIN");
    same(
      p,
      "no row with the flag off",
      (await refusalAudit(c.db, A.tenant.id, "tenant.last_admin_refused")).length,
      0,
    );
    const onError = await refusal(revoke(on));
    same(p, "same response with the flag on", onError, offError);
    const rows = await refusalAudit(c.db, A.tenant.id, "tenant.last_admin_refused");
    same(p, "one row", rows.length, 1);
    ok(p, rows[0]?.actorUserId === A.users[0].id, "row does not name the actor");
    ok(p, rows[0]?.targetId === A.assignments[0].id, "row target");
    ok(p, rows[0]?.metadata?.reason === "last_tenant_administrator", "row reason");
    ok(p, rows[0]?.metadata?.operation === "role_assignment.revoke", "row operation");
    ok(
      p,
      (await c.db.userRoleAssignment.count({ where: { id: A.assignments[0].id } })) === 1,
      "the refused revoke removed the assignment",
    );
    // someone else suspends the sole administrator
    const helper = await member(c.db, A.tenant, "helper");
    const helperActor = await actorOf(on, A.tenant, helper);
    const suspend = await refusal(() =>
      on.users.setStatus(helperActor, A.users[0].id, "suspended"),
    );
    same(p, "suspend the sole administrator", suspend?.code, "LAST_TENANT_ADMIN");
    const rows2 = await refusalAudit(c.db, A.tenant.id, "tenant.last_admin_refused");
    same(p, "two rows", rows2.length, 2);
    ok(p, rows2[1]?.metadata?.operation === "user.suspend", "second row operation");
    same(
      p,
      "other tenant",
      (await refusalAudit(c.db, other.tenant.id, "tenant.last_admin_refused")).length,
      0,
    );
    // a failing audit writer must not change the response
    const broken = rig(c.db, {
      iaa: true,
      audit: {
        tenant: {
          record: (...args) =>
            createAuditService({ db: c.db, logger: silent }).tenant.record(...args),
          recordSafe: createAuditService({
            db: { auditLog: { create: async () => Promise.reject(new Error("audit down")) } },
            logger: silent,
          }).tenant.recordSafe,
        },
      },
    });
    const brokenError = await refusal(revoke(broken));
    same(p, "response with a failing audit writer", brokenError, offError);
    same(
      p,
      "no extra row from the failing writer",
      (await refusalAudit(c.db, A.tenant.id, "tenant.last_admin_refused")).length,
      2,
    );
    return p;
  },
};

// ----------------------------------------------------------------------------------------- sessions and sockets

const issue = (r, user, tenantId) =>
  r.sessions.issue({ subjectId: user.id, activeTenantId: tenantId, authMethod: "password" });
const live = async (db, ids) =>
  (await db.session.findMany({ where: { id: { in: ids } }, select: { id: true, revokedAt: true } }))
    .filter((s) => s.revokedAt === null)
    .map((s) => s.id);

const IAA3_06 = {
  id: "IAA3-06",
  name: "session revocation is per tenant: suspending a person in tenant A ends ONLY their sessions whose active tenant is A (their sessions in tenant B and without a tenant stay live), removing a member does the same, the per-person global revoke is never used by a tenant mutation, a refused suspension (last administrator) revokes nothing and signals nothing, the signal names the person AND the tenant, and the store method refuses the platform audience",
  async run(c) {
    const p = [];
    const calls = { count: 0 };
    const r = rig(c.db, { iaa: false, revokeAllCalls: calls });
    const A = await adminTenant(c.db, 2, "sess-a");
    const B = await adminTenant(c.db, 1, "sess-b");
    const person = await member(c.db, A.tenant, "person");
    await c.db.tenantMembership.create({
      data: { tenantId: B.tenant.id, userId: person.id, status: "active", joinedAt: new Date() },
    });
    const s = {
      a1: (await issue(r, person, A.tenant.id)).session.id,
      a2: (await issue(r, person, A.tenant.id)).session.id,
      b: (await issue(r, person, B.tenant.id)).session.id,
      none: (await issue(r, person, null)).session.id,
    };
    const actorA = await actorOf(r, A.tenant, A.users[0]);
    await r.users.setStatus(actorA, person.id, "suspended");
    const after = await live(c.db, Object.values(s));
    same(p, "live sessions after the suspension", after.sort(), [s.b, s.none].sort());
    same(p, "signals", r.signals, [{ subjectId: person.id, tenantId: A.tenant.id }]);
    // reactivate, sign in again to A, then remove
    await r.users.setStatus(actorA, person.id, "active");
    const again = (await issue(r, person, A.tenant.id)).session.id;
    await r.users.remove(actorA, person.id);
    same(
      p,
      "live sessions after the removal",
      (await live(c.db, [...Object.values(s), again])).sort(),
      [s.b, s.none].sort(),
    );
    ok(p, calls.count === 0, "the global per-person revoke was called by a tenant mutation");
    same(p, "second signal", r.signals.at(-1), { subjectId: person.id, tenantId: A.tenant.id });
    ok(
      p,
      r.signals.every((e) => e.tenantId === A.tenant.id && e.subjectId === person.id),
      "a signal without a tenant",
    );
    // a refused suspension revokes nothing
    const helper = await member(c.db, B.tenant, "helper");
    const helperActor = await actorOf(r, B.tenant, helper);
    const sole = await issue(r, B.users[0], B.tenant.id);
    const signalsBefore = r.signals.length;
    const refused = await refusal(() => r.users.setStatus(helperActor, B.users[0].id, "suspended"));
    same(p, "sole administrator suspension", refused?.code, "LAST_TENANT_ADMIN");
    same(p, "session of the refused target", (await live(c.db, [sole.session.id])).length, 1);
    same(p, "no signal for a refused change", r.signals.length, signalsBefore);
    let platformError = null;
    try {
      createSessionStore({ db: c.db, kind: "platform" }).revokeByUserAndTenant(
        person.id,
        A.tenant.id,
        new Date(),
      );
    } catch (error) {
      platformError = error;
    }
    ok(p, platformError instanceof TypeError, "the platform store accepted revokeByUserAndTenant");
    return p;
  },
};

const config = (origin) => ({
  realtime: {
    enabled: true,
    maxRoomsPerSocket: 20,
    maxDeniedJoins: 5,
    deniedWindowSeconds: 60,
    reauthSeconds: 3600,
    maxConnectionsPerIp: 500,
    maxConnectionsPerSession: 50,
    connectRatePerMinute: 100000,
    joinRatePerMinute: 1000,
    eventsPerMinute: 100000,
    maxPayloadBytes: 2048,
  },
  auth: {
    allowedOrigins: [origin],
    idleTimeoutSeconds: 3600,
    sessionTtlSeconds: 28800,
    cookieSecure: false,
  },
  http: { trustProxy: false },
});

function openSocket(url, { cookie, origin }) {
  return new Promise((resolve) => {
    const socket = io(`${url}${REALTIME_NAMESPACE}`, {
      path: REALTIME_PATH,
      transports: ["websocket"],
      reconnection: false,
      forceNew: true,
      timeout: 4000,
      extraHeaders: { cookie, origin },
    });
    socket.once("connect", () => resolve({ socket, error: null }));
    socket.once("connect_error", (error) => {
      socket.close();
      resolve({ socket: null, error: error.message });
    });
  });
}
async function until(cond, ms = 4000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await cond()) return true;
    await sleep(25);
  }
  return Boolean(await cond());
}

const IAA3_07 = {
  id: "IAA3-07",
  name: "sockets follow the tenant (AUTHORIZATION.md 9, TH): with the REAL realtime server, suspending a person in tenant A disconnects their socket joined to A at once while their socket joined to tenant B stays connected; and without any signal a socket is authorized per event: after a membership is suspended in the database, the next subscribe is answered NOT_FOUND and the socket is disconnected (the periodic sweep and the join check are the guarantee, the signal makes it immediate)",
  async run(c) {
    const p = [];
    const origin = "http://iaa3.test";
    const cfg = config(origin);
    const ref = {};
    const r = rig(c.db, {
      iaa: false,
      onRevoked: (event) => ref.realtime?.onSessionRevoked(event),
    });
    const resolvers = createAuthResolvers({
      db: c.db,
      config: cfg,
      sessions: {
        tenant: r.sessions,
        platform: createSessionService({
          store: createSessionStore({ db: c.db, kind: "platform" }),
          config: cfg,
        }),
      },
    });
    const realtime = createRealtime({
      config: cfg,
      infra: { db: c.db },
      auth: { resolvers },
      authz: { service: r.authzService },
      logger: silent,
    });
    ref.realtime = realtime;
    const http = createServer();
    realtime.start(http);
    await new Promise((resolve) => http.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${http.address().port}`;
    const sockets = [];
    try {
      const A = await adminTenant(c.db, 2, "rt-a");
      const B = await adminTenant(c.db, 1, "rt-b");
      const person = await member(c.db, A.tenant, "person");
      await c.db.tenantMembership.create({
        data: { tenantId: B.tenant.id, userId: person.id, status: "active", joinedAt: new Date() },
      });
      const connect = async (user, tenant) => {
        const { token } = await issue(r, user, tenant.id);
        const result = await openSocket(url, { cookie: `qm_session=${token}`, origin });
        if (result.socket) sockets.push(result.socket);
        return result;
      };
      const inA = await connect(person, A.tenant);
      const inB = await connect(person, B.tenant);
      ok(
        p,
        inA.socket?.connected === true,
        `control: the tenant A socket did not connect (${inA.error})`,
      );
      ok(
        p,
        inB.socket?.connected === true,
        `control: the tenant B socket did not connect (${inB.error})`,
      );
      const actorA = await actorOf(r, A.tenant, A.users[0]);
      await r.users.setStatus(actorA, person.id, "suspended");
      ok(
        p,
        await until(() => inA.socket?.disconnected === true),
        "the tenant A socket stayed connected after the suspension",
      );
      await sleep(300);
      ok(
        p,
        inB.socket?.connected === true,
        "the suspension in tenant A disconnected the person's tenant B socket",
      );
      // authorized per event: no signal at all, the membership is suspended behind the server's back
      const quiet = await member(c.db, A.tenant, "quiet");
      const q = await connect(quiet, A.tenant);
      ok(p, q.socket?.connected === true, `control: quiet socket did not connect (${q.error})`);
      await c.db.tenantMembership.updateMany({
        where: { tenantId: A.tenant.id, userId: quiet.id },
        data: { status: "suspended" },
      });
      ok(
        p,
        q.socket?.connected === true,
        "control: the socket was dropped without any event (nothing to prove)",
      );
      const ack = await new Promise((resolve) => {
        const timer = setTimeout(() => resolve({ timeout: true }), 3000);
        q.socket.emit("subscribe", { workspaceId: randomUUID() }, (reply) => {
          clearTimeout(timer);
          resolve(reply);
        });
      });
      same(p, "subscribe after the suspension", ack, { ok: false, code: "NOT_FOUND" });
      ok(
        p,
        await until(() => q.socket.disconnected === true),
        "the suspended member's socket stayed connected after the next event",
      );
    } finally {
      for (const socket of sockets) socket.close();
      await realtime.close();
      http.closeAllConnections?.();
      await new Promise((resolve) => http.close(resolve));
    }
    return p;
  },
};

// ------------------------------------------------------------------------------------------------------ outbox events

/** The whole mutation series of the four modules on a fresh tenant; returns the tenant, the actor and the final state. */
async function series(r, c) {
  const A = await adminTenant(c.db, 1, "series");
  const actor = await actorOf(r, A.tenant, A.users[0]);
  const person = await member(c.db, A.tenant, "person");
  const tag = sfx();
  await r.users.invite(actor, { email: `inv-${tag}@iaa3.example`, name: `Invitee ${tag}` });
  await r.users.setStatus(actor, person.id, "suspended");
  await r.users.setStatus(actor, person.id, "active");
  await r.users.remove(actor, person.id);
  const q = await member(c.db, A.tenant, "q");
  const group = await r.groups.create(actor, { name: `Group ${tag}`, description: "series" });
  await r.groups.update(actor, group.id, { description: "series 2" });
  await r.groups.addMember(actor, group.id, q.id);
  await r.groups.removeMember(actor, group.id, q.id);
  await r.groups.delete(actor, group.id);
  const role = await r.roles.create(actor, {
    name: `Role ${tag}`,
    description: "series",
    permissions: ["repository.view"],
  });
  await r.roles.update(actor, role.id, { description: "series 2" });
  const assignment = await r.assignments.create(actor, TENANT, {
    subjectType: "user",
    subjectId: q.id,
    roleId: role.id,
  });
  await r.assignments.update(actor, TENANT, assignment.id, { status: "suspended" });
  await r.assignments.revoke(actor, TENANT, assignment.id);
  await r.roles.delete(actor, role.id);
  return { ...A, actor };
}

const EXPECTED_EVENT_TYPES = [
  "identity.group.created",
  "identity.group.deleted",
  "identity.group.updated",
  "identity.group_member.added",
  "identity.group_member.removed",
  "identity.role.created",
  "identity.role.deleted",
  "identity.role.updated",
  "identity.role_assignment.created",
  "identity.role_assignment.revoked",
  "identity.role_assignment.updated",
  "identity.user.activated",
  "identity.user.invited",
  "identity.user.removed",
  "identity.user.suspended",
];

const IAA3_08 = {
  id: "IAA3-08",
  name: "identity.* outbox events (SPEC 10, ADR-011): with the flag on, each of the fifteen mutations of users, groups, roles and role assignments writes exactly one event row in the notification queue of ITS tenant, the stored envelope parses against the catalogue (strict payload, schemaVersion 1, tenant, initiator, subject), its payload holds ids only, and the other tenants have none",
  async run(c) {
    const p = [];
    const r = rig(c.db, { iaa: true });
    const bystander = await adminTenant(c.db, 1, "series-other");
    const S = await series(r, c);
    const rows = await identityEvents(c.db, S.tenant.id);
    same(p, "event types", rows.map((x) => x.type).sort(), EXPECTED_EVENT_TYPES);
    for (const row of rows) {
      let message = null;
      try {
        message = parseMessage(row.payload);
      } catch (error) {
        p.push(`${row.type}: stored envelope does not validate (${error.message})`);
        continue;
      }
      ok(
        p,
        row.queue === "notification" && row.tenantId === S.tenant.id,
        `${row.type}: queue or tenant column`,
      );
      ok(p, message.tenantId === S.tenant.id, `${row.type}: envelope tenant`);
      ok(
        p,
        message.kind === "event" && message.schemaVersion === 1,
        `${row.type}: kind or version`,
      );
      ok(
        p,
        message.initiator.type === "user" && message.initiator.id === S.users[0].id,
        `${row.type}: initiator`,
      );
      ok(
        p,
        typeof message.subject?.id === "string" && message.subject.id.length > 0,
        `${row.type}: subject`,
      );
      ok(
        p,
        Object.values(message.payload).every((v) => v === null || typeof v === "string"),
        `${row.type}: payload is not ids and enums only`,
      );
    }
    // the strict payloads refuse an extra field (a name or an address can never ride along)
    const bad = { ...rows[0].payload, payload: { ...rows[0].payload.payload, name: "x" } };
    let refused = false;
    try {
      parseMessage(bad);
    } catch {
      refused = true;
    }
    ok(p, refused, "an extra payload field was accepted by the catalogue");
    same(p, "bystander tenant events", (await identityEvents(c.db, bystander.tenant.id)).length, 0);
    return p;
  },
};

const IAA3_09 = {
  id: "IAA3-09",
  name: "flag off (IAA_ENABLED not true): the same fifteen mutations all succeed and write NO identity.* outbox row and NO refusal audit row (nothing is queued or written for the module while the flag is off)",
  async run(c) {
    const p = [];
    const r = rig(c.db, { iaa: false });
    const S = await series(r, c);
    same(
      p,
      "identity events with the flag off",
      (await identityEvents(c.db, S.tenant.id)).length,
      0,
    );
    ok(
      p,
      (await c.db.group.count({ where: { tenantId: S.tenant.id } })) === 0 &&
        (await c.db.role.count({ where: { tenantId: S.tenant.id } })) === 0,
      "control: the series did not run to its end",
    );
    const last = await refusal(() => r.assignments.revoke(S.actor, TENANT, S.assignments[0].id));
    same(p, "control: the last-admin guard still refuses", last?.code, "LAST_TENANT_ADMIN");
    same(
      p,
      "refusal rows with the flag off",
      await c.db.auditLog.count({
        where: {
          tenantId: S.tenant.id,
          action: { in: ["user.escalation_refused", "tenant.last_admin_refused"] },
        },
      }),
      0,
    );
    return p;
  },
};

const IAA3_10 = {
  id: "IAA3-10",
  name: "outbox atomicity (ADR-011): a mutation that fails writes no event and leaves no change (an outbox that fails rolls the group creation and its audit row back, an in-transaction audit failure leaves no event, a duplicate name conflict adds no event), and an event is committed together with its change (the created group and its event are both present)",
  async run(c) {
    const p = [];
    const A = await adminTenant(c.db, 1, "atomic");
    const healthy = rig(c.db, { iaa: true });
    const actor = await actorOf(healthy, A.tenant, A.users[0]);
    const name = `Atomic ${sfx()}`;
    const failingOutbox = rig(c.db, {
      iaa: true,
      outbox: { enqueue: async () => Promise.reject(new Error("broker row failed")) },
    });
    const e1 = await refusal(() => failingOutbox.groups.create(actor, { name, description: "x" }));
    ok(p, e1 !== null, "control: the failing outbox did not fail the mutation");
    same(
      p,
      "group after the failed outbox",
      await c.db.group.count({ where: { tenantId: A.tenant.id, name } }),
      0,
    );
    same(
      p,
      "audit row after the failed outbox",
      await c.db.auditLog.count({ where: { tenantId: A.tenant.id, action: "group.created" } }),
      0,
    );
    same(p, "events after the failed outbox", (await identityEvents(c.db, A.tenant.id)).length, 0);
    const realAudit = createAuditService({ db: c.db, logger: silent });
    const failingAudit = rig(c.db, {
      iaa: true,
      audit: {
        tenant: {
          record: async () => Promise.reject(new Error("audit failed")),
          recordSafe: realAudit.tenant.recordSafe,
        },
      },
    });
    await refusal(() => failingAudit.groups.create(actor, { name, description: "x" }));
    same(
      p,
      "group after the failed audit",
      await c.db.group.count({ where: { tenantId: A.tenant.id, name } }),
      0,
    );
    same(p, "events after the failed audit", (await identityEvents(c.db, A.tenant.id)).length, 0);
    await healthy.groups.create(actor, { name, description: "x" });
    same(
      p,
      "events after the commit",
      (await identityEvents(c.db, A.tenant.id)).map((x) => x.type),
      ["identity.group.created"],
    );
    const duplicate = await refusal(() => healthy.groups.create(actor, { name, description: "y" }));
    same(p, "duplicate name", duplicate?.code, "CONFLICT");
    same(p, "events after the conflict", (await identityEvents(c.db, A.tenant.id)).length, 1);
    return p;
  },
};

const IAA3_11 = {
  id: "IAA3-11",
  name: "canary secrets never travel (ADR-009, SPEC 10): a password hash canary on a member, canary text in a group name, a role description and an invited e-mail address and name appear in NO identity.* outbox payload, in NO refusal audit row, and (the hash) in no users DTO",
  async run(c) {
    const p = [];
    const r = rig(c.db, { iaa: true });
    const A = await adminTenant(c.db, 1, "canary");
    const actor = await actorOf(r, A.tenant, A.users[0]);
    const hashCanary = `scrypt$CANARY-HASH-${sfx()}`;
    const textCanary = `CANARY-TEXT-${sfx()}`;
    const holder = await member(c.db, A.tenant, "holder", { passwordHash: hashCanary });
    await r.users.invite(actor, {
      email: `${textCanary.toLowerCase()}@iaa3.example`,
      name: textCanary,
    });
    const group = await r.groups.create(actor, { name: textCanary, description: textCanary });
    await r.groups.addMember(actor, group.id, holder.id);
    const role = await r.roles.create(actor, {
      name: `${textCanary} role`,
      description: textCanary,
      permissions: ["repository.view"],
    });
    await r.assignments.create(actor, TENANT, {
      subjectType: "user",
      subjectId: holder.id,
      roleId: role.id,
    });
    // an escalation refusal that names the canary group
    const limited = await member(c.db, A.tenant, "lim");
    const limitedRole = await customRole(
      c.db,
      A.tenant,
      ["role_assignment.manage_tenant", "group.manage"],
      "canary",
    );
    await grant(c.db, A.tenant, limited, limitedRole.id);
    await c.db.groupRoleAssignment.create({
      data: {
        tenantId: A.tenant.id,
        groupId: group.id,
        roleId: A.roleId,
        scopeType: "tenant",
        scopeKey: "tenant",
      },
    });
    const limitedActor = await actorOf(r, A.tenant, limited);
    await refusal(() => r.groups.addMember(limitedActor, group.id, limited.id));
    const events = JSON.stringify(await identityEvents(c.db, A.tenant.id));
    const refusals = JSON.stringify(
      await c.db.auditLog.findMany({
        where: {
          tenantId: A.tenant.id,
          action: { in: ["user.escalation_refused", "tenant.last_admin_refused"] },
        },
      }),
    );
    ok(p, (await identityEvents(c.db, A.tenant.id)).length >= 5, "control: too few events written");
    ok(p, refusals.includes("user.escalation_refused"), "control: no refusal row written");
    for (const [label, text] of [
      ["events", events],
      ["refusal audit rows", refusals],
    ]) {
      ok(
        p,
        !text.includes(hashCanary) && !text.includes("CANARY-HASH"),
        `${label} carry the password hash canary`,
      );
      ok(
        p,
        !text.includes(textCanary) && !text.includes(textCanary.toLowerCase()),
        `${label} carry a name, description or address canary`,
      );
    }
    const dto = JSON.stringify(
      await r.users.list(actor, {
        page: 1,
        pageSize: 100,
        sort: [{ field: "name", direction: "asc" }],
      }),
    );
    ok(
      p,
      !dto.includes(hashCanary) && !dto.includes("CANARY-HASH"),
      "the users DTO carries the hash canary",
    );
    return p;
  },
};

// ----------------------------------------------------------------------------------------- policy keys, users DTO

const IAA3_12 = {
  id: "IAA3-12",
  name: "workspace policy keys (SPEC R2, item 5; changed deliberately by the owner ruling of Phase 3 wave 1): policy.view and policy.manage stay in the catalogue at workspace scope; policy.view is now enforced (the workspace policy read and the explainer, only inside the policies module) and held by every built-in role; policy.manage stays Reserved and required by NO route (workspace overrides are written with the tenant key approval_policy.manage), is held by Admin ONLY (removed from Manager) and its description says who holds it",
  async run() {
    const p = [];
    for (const key of ["policy.view", "policy.manage"]) {
      const entry = PERMISSION_CATALOG.find((x) => x.key === key);
      ok(p, entry?.scope === "workspace", `${key}: missing or not workspace scope`);
    }
    const manageEntry = PERMISSION_CATALOG.find((x) => x.key === "policy.manage");
    ok(
      p,
      /^Reserved/.test(manageEntry?.description ?? "") &&
        /Admin role only/.test(manageEntry?.description ?? "") &&
        /approval_policy\.manage/.test(manageEntry?.description ?? ""),
      `policy.manage: description does not say Reserved, Admin only and approval_policy.manage (${manageEntry?.description})`,
    );
    const holders = (key) =>
      BUILT_IN_ROLES.filter((x) => x.permissions.includes(key)).map((x) => x.key);
    same(p, "holders of policy.manage", holders("policy.manage"), ["admin"]);
    ok(
      p,
      BUILT_IN_ROLES.every((x) => x.permissions.includes("policy.view")),
      "a built-in role lost policy.view",
    );
    const root = join(fileURLToPath(new URL("../../../../src", import.meta.url)));
    const offenders = [];
    const walk = (dir) => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) walk(path);
        else if (name.endsWith(".js")) {
          const source = readFileSync(path, "utf8");
          // policy.manage is required by NO route; policy.view only inside the policies module (the explainer and the workspace reads)
          if (/["'`]policy\.manage["'`]/.test(source)) offenders.push(path.slice(root.length));
          else if (
            /["'`]policy\.view["'`]/.test(source) &&
            !path.slice(root.length).startsWith("/modules/policies/")
          )
            offenders.push(path.slice(root.length));
        }
      }
    };
    walk(root);
    same(
      p,
      "API source files that name policy.manage, or policy.view outside the policies module",
      offenders,
      [],
    );
    return p;
  },
};

const DTO_KEYS = [
  "email",
  "groupCount",
  "holdsPrivilegedAccess",
  "invitation", // Phase 1 part C (AS_BUILT_P1C.md): this tenant's setup-link state `{ status, expiresAt }`, never the token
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

const IAA3_13 = {
  id: "IAA3-13",
  name: "users DTO (SPEC 9.1): list and detail carry exactly the documented fields with passwordState none|set (an invited member always reads none, so an invitation never reveals whether the address already has an account), no hash or token field of any name appears in the DTO or its JSON, and the invitation response has the same shape for a new and an existing account",
  async run(c) {
    const p = [];
    const r = rig(c.db, { iaa: false });
    const A = await adminTenant(c.db, 1, "dto");
    const actor = await actorOf(r, A.tenant, A.users[0]);
    const hash = `scrypt$DTO-HASH-${sfx()}`;
    const withPassword = await member(c.db, A.tenant, "pw", { passwordHash: hash });
    const without = await member(c.db, A.tenant, "nopw");
    const invitedExisting = await c.db.user.create({
      data: { email: `existing-${sfx()}@iaa3.example`, name: "Existing", passwordHash: hash },
    });
    const query = { page: 1, pageSize: 100, sort: [{ field: "name", direction: "asc" }] };
    const list = await r.users.list(actor, query);
    const byId = new Map(list.items.map((x) => [x.userId, x]));
    same(p, "passwordState set", byId.get(withPassword.id)?.passwordState, "set");
    same(p, "passwordState none", byId.get(without.id)?.passwordState, "none");
    for (const item of list.items)
      same(p, `DTO keys of ${item.userId}`, Object.keys(item).sort(), DTO_KEYS);
    const detail = await r.users.get(actor, withPassword.id);
    same(p, "detail keys", Object.keys(detail).sort(), DTO_KEYS);
    // inviting an address that already has an account with a password
    const invitedNew = await r.users.invite(actor, {
      email: `new-${sfx()}@iaa3.example`,
      name: "New",
    });
    const invitedOld = await r.users.invite(actor, {
      email: invitedExisting.email,
      name: "Existing",
    });
    same(p, "invited new passwordState", invitedNew.passwordState, "none");
    same(p, "invited existing passwordState", invitedOld.passwordState, "none");
    same(p, "invitation shapes", Object.keys(invitedOld).sort(), Object.keys(invitedNew).sort());
    const json = JSON.stringify([list, detail, invitedNew, invitedOld]);
    ok(
      p,
      !json.includes(hash) &&
        !/hash|token|secret|password"/i.test(json.replace(/passwordState/g, "")),
      "a hash, token or secret field appears in a users DTO",
    );
    return p;
  },
};

const IAA3_14 = {
  id: "IAA3-14",
  name: "users list filters (SPEC 9.1) are tenant-scoped: status, search, role (direct and through a group), group and lastLoginBefore each return exactly the expected members; a group or role id of ANOTHER tenant and a member of another tenant never match (an empty page, no error leak); the tenant never sees the other tenant's members",
  async run(c) {
    const p = [];
    const r = rig(c.db, { iaa: false });
    const A = await adminTenant(c.db, 1, "filt-a");
    const B = await adminTenant(c.db, 1, "filt-b");
    const actor = await actorOf(r, A.tenant, A.users[0]);
    const old = new Date("2020-01-01T00:00:00Z");
    const recent = new Date();
    const direct = await member(c.db, A.tenant, "direct", { lastLoginAt: old });
    const viaGroup = await member(c.db, A.tenant, "viagroup", { lastLoginAt: recent });
    const suspended = await member(c.db, A.tenant, "susp", {
      status: "suspended",
      lastLoginAt: recent,
    });
    const searchable = await member(c.db, A.tenant, "findme", { lastLoginAt: recent });
    const foreign = await member(c.db, B.tenant, "foreign");
    const role = await customRole(c.db, A.tenant, ["repository.view"], "filter");
    const roleB = await customRole(c.db, B.tenant, ["repository.view"], "filter-b");
    await grant(c.db, A.tenant, direct, role.id);
    const group = await c.db.group.create({ data: { tenantId: A.tenant.id, name: `g-${sfx()}` } });
    const groupB = await c.db.group.create({ data: { tenantId: B.tenant.id, name: `g-${sfx()}` } });
    await c.db.groupMember.create({
      data: { tenantId: A.tenant.id, groupId: group.id, userId: viaGroup.id },
    });
    await c.db.groupRoleAssignment.create({
      data: {
        tenantId: A.tenant.id,
        groupId: group.id,
        roleId: role.id,
        scopeType: "tenant",
        scopeKey: "tenant",
      },
    });
    await c.db.groupMember.create({
      data: { tenantId: B.tenant.id, groupId: groupB.id, userId: foreign.id },
    });
    const q = async (filter) =>
      (
        await r.users.list(actor, {
          page: 1,
          pageSize: 100,
          sort: [{ field: "name", direction: "asc" }],
          ...filter,
        })
      ).items
        .map((x) => x.userId)
        .sort();
    same(
      p,
      "role (direct and through the group)",
      await q({ role: role.id }),
      [direct.id, viaGroup.id].sort(),
    );
    same(p, "group", await q({ group: group.id }), [viaGroup.id]);
    same(p, "status", await q({ status: "suspended" }), [suspended.id]);
    same(p, "search", await q({ q: "findme" }), [searchable.id]);
    const before = await q({ lastLoginBefore: new Date("2021-01-01T00:00:00Z") });
    ok(p, before.includes(direct.id) && !before.includes(viaGroup.id), "lastLoginBefore");
    same(p, "another tenant's role", await q({ role: roleB.id }), []);
    same(p, "another tenant's group", await q({ group: groupB.id }), []);
    ok(p, !(await q({})).includes(foreign.id), "a member of another tenant is listed");
    return p;
  },
};

const IAA3_15 = {
  id: "IAA3-15",
  name: "consumers (SPEC 10): the notification worker acknowledges every identity.* administration event (logs ids only) instead of dead-lettering it, and the ownership verifier accepts an identity.user event for a member of the message's tenant and refuses (resource-not-in-tenant) one naming a person with no membership there; nothing else consumes these events yet",
  async run(c) {
    const p = [];
    const r = rig(c.db, { iaa: true });
    const A = await adminTenant(c.db, 1, "cons-a");
    const B = await adminTenant(c.db, 1, "cons-b");
    await series(r, c);
    const S = await series(r, c);
    const rows = await identityEvents(c.db, S.tenant.id);
    const logged = [];
    const handler = createNotificationHandler({ db: c.db });
    const log = { info: (...a) => logged.push(a), warn: (...a) => logged.push(a) };
    for (const row of rows) {
      const outcome = await handler(row.payload, { log, attempt: 1 }).then(
        () => "ok",
        (e) => `failed: ${e.message}`,
      );
      if (outcome !== "ok") p.push(`${row.type}: ${outcome}`);
    }
    ok(
      p,
      logged.length === rows.length && logged.length > 0,
      "the handler did not log every event",
    );
    ok(p, !JSON.stringify(logged).includes("@"), "the handler logged an address");
    const verify = createOwnershipVerifier({ db: c.db });
    const userEvent = rows.find((x) => x.type === "identity.user.suspended").payload;
    ok(
      p,
      (await verify(userEvent).then(
        () => true,
        () => false,
      )) === true,
      "the verifier refused an event of the tenant's own member",
    );
    const forged = { ...userEvent, tenantId: B.tenant.id };
    const refused = await verify(forged).then(
      () => null,
      (e) => e,
    );
    ok(
      p,
      refused?.reason === "resource-not-in-tenant" || /belong/.test(refused?.message ?? ""),
      `a forged tenant was not refused (${refused?.message})`,
    );
    void A;
    return p;
  },
};

export const IAA3_CHECKS = [
  IAA3_01,
  IAA3_02,
  IAA3_03,
  IAA3_04,
  IAA3_05,
  IAA3_06,
  IAA3_07,
  IAA3_08,
  IAA3_09,
  IAA3_10,
  IAA3_11,
  IAA3_12,
  IAA3_13,
  IAA3_14,
  IAA3_15,
];

/** Fixtures shared with the Phase 1 part C checks (iaa-c-checks.js), which build on the same in-process style. */
export const IAA3_SHARED = {
  config,
  openSocket,
  until,
  issue,
  live,
  member,
  actorOf,
  sfx,
  silent,
  sleep,
  ok,
  same,
  j,
};
