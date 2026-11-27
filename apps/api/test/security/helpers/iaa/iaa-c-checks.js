import { randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createServer } from "node:http";
import http from "node:http";
import express from "express";
import { MESSAGE_TYPES, createEventEnvelope, parseMessage } from "@qmentisai/contracts";
import { createOutboxRepository } from "@qmentisai/db";
import { createOutbox } from "@qmentisai/infra";
import { BUILT_IN_ROLES, permissionKeysByScope } from "@qmentisai/shared";
import { createNotificationHandler } from "../../../../../workers/src/notification/handler.js";
import { createOwnershipVerifier } from "../../../../../workers/src/ownership/index.js";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import { createAuthResolvers } from "../../../../src/auth/context.js";
import { createSessionService } from "../../../../src/auth/session-service.js";
import { createSessionStore } from "../../../../src/auth/session-store.js";
import { createIaaKit } from "../../../../src/authz/iaa-kit.js";
import { createAuthzRepository } from "../../../../src/authz/repository.js";
import { createAuthzService } from "../../../../src/authz/service.js";
import { createRouteKit } from "../../../../src/lib/route-kit.js";
import { createAuthorization } from "../../../../src/middleware/authorization.js";
import { correlation } from "../../../../src/middleware/correlation.js";
import { envelope } from "../../../../src/middleware/envelope.js";
import { errorHandler, notFoundHandler } from "../../../../src/middleware/error-handler.js";
import { createIdempotency } from "../../../../src/middleware/idempotency.js";
import { createIdentityAdminRepository } from "../../../../src/modules/identity-admin/repositories/index.js";
import {
  createMembershipEndRevoker,
  hashCredentialToken,
} from "../../../../src/modules/identity-admin/services/credential-setup.js";
import { createUserController } from "../../../../src/modules/users/controllers/index.js";
import { createUserRepository } from "../../../../src/modules/users/repositories/index.js";
import { userRoutes } from "../../../../src/modules/users/routes/index.js";
import { createUserService } from "../../../../src/modules/users/services/index.js";
import { createRealtime } from "../../../../src/realtime/index.js";
import { IAA3_SHARED } from "./iaa-a3-checks.js";
import { goodPassword, mainClient, parseLink, realWorld } from "./iaa-a1-fixtures.js";

/**
 * Identity and Access Administration, Phase 1 part C (ADR-008 area 21, docs/modules/identity-access-admin/AS_BUILT_P1C.md), ids
 * `IAAC-01..10`: the ONE tenant-scoped revocation (sessions and sockets of THIS tenant only) behind suspend, remove and the on-demand route
 * `POST /users/{userId}/sessions/revoke`; the invalidation of pending setup links of the member in that tenant; the users DTO credential
 * state. Two layers: the SECOND real API process (IAA flags on, real sessions, real HTTP: helpers `realWorld`) and in-process services on the
 * disposable database (real session service, real realtime server, real audit and outbox). Fresh tenants: none (the world tenants A and B).
 * NOT proved here: a real broker, the screens (checked by hand in a browser against the in-memory mock), the e-mail transport.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const { config, openSocket, until, issue, member, actorOf, sfx, silent, sleep, ok, same, j } =
  IAA3_SHARED;
const rand = (n = 4) => randomBytes(n).toString("hex");
const silentBase = {
  warn() {},
  info() {},
  error() {},
  debug() {},
  child() {
    return this;
  },
};
const ROUTE = "/sessions/revoke";
const bare = (r) =>
  j({ status: r.status, ...r.json, meta: { ...r.json?.meta, correlationId: undefined } });
const DTO_KEYS = [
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

// ------------------------------------------------------------------------------------------------ in-process fixtures

/** The users service with the credential hook, the real session service and (optionally) a failing audit writer. */
function rig(db, { iaa = true, failAudit, onRevoked } = {}) {
  const authzService = createAuthzService({ repository: createAuthzRepository({ db }) });
  const realAudit = createAuditService({ db, logger: silent });
  const audit = failAudit
    ? {
        ...realAudit,
        tenant: {
          ...realAudit.tenant,
          record: async (entry, options) => {
            if (entry.action === failAudit) throw new Error("audit write failed");
            return realAudit.tenant.record(entry, options);
          },
        },
      }
    : realAudit;
  const outbox = createOutbox({ repository: createOutboxRepository({ db }) });
  const signals = [];
  const sessions = createSessionService({
    store: createSessionStore({ db, kind: "tenant" }),
    config: { auth: { sessionTtlSeconds: 3600, idleTimeoutSeconds: 3600 } },
    onRevoked: (event) => {
      signals.push(event);
      onRevoked?.(event);
    },
  });
  const kit = createIaaKit({ config: { iaa: { enabled: iaa } }, outbox, audit });
  const repository = createUserRepository({ db });
  const users = createUserService({
    repository,
    authz: authzService,
    audit,
    entitlements: { assertWithinLimit: async () => {} },
    sessions,
    credentialTokens: createMembershipEndRevoker({
      repository: createIdentityAdminRepository({ db }),
      outbox,
    }),
    ...kit,
  });
  return { db, users, repository, sessions, signals, authzService, audit, outbox };
}

let adminRoleId;
/** A member with a direct tenant-scope administrator assignment (so the last-administrator floor never interferes). */
async function adminMember(db, tenant, label) {
  const user = await member(db, tenant, label);
  adminRoleId ??= (await db.role.findFirst({ where: { tenantId: null, key: "admin" } })).id;
  await db.userRoleAssignment.create({
    data: {
      tenantId: tenant.id,
      userId: user.id,
      roleId: adminRoleId,
      scopeType: "tenant",
      scopeKey: "tenant",
    },
  });
  return user;
}

const pendingToken = (
  db,
  { tenantId, userId, issuerId, purpose = "accept_invitation", hours = 72 },
) =>
  db.credentialSetupToken.create({
    data: {
      tenantId,
      userId,
      purpose,
      emailNormalized: `${rand(4)}@iaac.example`,
      tokenHash: rand(32),
      createdByUserId: issuerId,
      expiresAt: new Date(Date.now() + hours * 3_600_000),
    },
  });
const tokenRow = (db, id) => db.credentialSetupToken.findUnique({ where: { id } });
const auditRows = (db, tenantId, targetId) =>
  db.auditLog.findMany({
    where: { tenantId, action: "user.sessions_revoked", ...(targetId ? { targetId } : {}) },
    orderBy: { createdAt: "asc" },
  });

/** The real users routes on a stub authentication chain (a principal is named by a header), with the REAL Idempotency-Key middleware. */
async function startUsersApi(db, { iaa = true, onRevoked } = {}) {
  const r = rig(db, { iaa, onRevoked });
  const principals = new Map();
  const pass = (_req, _res, next) => next();
  const authenticate = (req, res, next) => {
    const p = principals.get(String(req.headers["x-test-principal"] ?? ""));
    if (!p) return res.status(401).json({ success: false, error: { code: "UNAUTHENTICATED" } });
    req.principal = {
      user: { id: p.userId },
      tenant: { id: p.tenantId, status: "active" },
      membership: { status: "active" },
      permissions: p.permissions,
    };
    req.log = silentBase;
    return next();
  };
  const cfg = { app: { environment: "test" }, http: { idempotencyTtlSeconds: 60 } };
  const kit = createRouteKit({
    chains: { public: [pass], user: [authenticate], tenant: [authenticate], platform: [pass] },
    limiters: { forRoute: () => pass },
    idempotency: createIdempotency({ config: cfg, infra: { redis: null }, logger: silentBase }),
  });
  await userRoutes(createUserController({ service: r.users }), createAuthorization({ db }), {
    iaaEnabled: iaa,
  })(kit.registrar("/api/v1"));
  const app = express();
  app.set("query parser", "simple");
  app.use(correlation());
  app.use(envelope());
  app.use(express.json());
  app.use("/api/v1", kit.routers.tenant);
  app.use(notFoundHandler());
  app.use(errorHandler({ logger: silentBase }));
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  server.unref();
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    r,
    routeTable: kit.table,
    register(name, { userId, tenantId, tenant = [] }) {
      principals.set(name, {
        userId,
        tenantId,
        permissions: { tenant: [...tenant], allWorkspaces: [], workspaces: [] },
      });
    },
    async call(name, method, path, body, headers = {}) {
      const response = await fetch(`${base}/api/v1${path}`, {
        method,
        headers: {
          ...(name ? { "x-test-principal": name } : {}),
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...headers,
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const text = await response.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
      return { status: response.status, json, text };
    },
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

// ------------------------------------------------------------------------------------------------ real API fixtures

async function httpWorld(c) {
  c.__iaac ??= (async () => {
    const { client, w, db } = await realWorld(c);
    const me = await client.api("GET", "/me", { cookie: w.sessions.admin });
    const A = me.json?.data?.tenant?.id;
    if (!A) throw new Error("fixture: tenant A id not found in /me");
    return { client, w, db, A, B: w.B.id };
  })();
  return c.__iaac;
}

const probe = async (h, cookie) => (await h.client.api("GET", "/me", { cookie })).status;

/** A person invited to tenants A and B, with the invitations accepted and three live sessions: two in A, one in B. */
async function makePerson(h, label, { inB = true } = {}) {
  const { client, w } = h;
  const email = `iaac-${label}-${rand(4)}@iaac.example`;
  const login = () =>
    client.api("POST", "/auth/login", { body: { email, password: w.secrets.tenantPassword } });
  const invA = await client.api("POST", "/users", {
    cookie: w.sessions.admin,
    body: { email, name: `IAAC ${label}` },
  });
  if (invA.status !== 201) throw new Error(`fixture: invite A -> ${invA.status}`);
  const userId = invA.json.data.userId;
  if (inB) {
    const invB = await client.api("POST", "/users", {
      cookie: w.sessions.bOwner,
      body: { email, name: `IAAC ${label}` },
    });
    if (invB.status !== 201) throw new Error(`fixture: invite B -> ${invB.status}`);
  }
  const first = await login();
  for (const t of inB ? [h.A, h.B] : [h.A]) {
    const accepted = await client.api("POST", `/me/invitations/${t}/accept`, {
      cookie: first.cookie,
    });
    if (accepted.status !== 200) throw new Error(`fixture: accept -> ${accepted.status}`);
  }
  const sessionIn = async (tenantId) => {
    const s = await login();
    const sel = await client.api("PUT", "/me/active-tenant", {
      cookie: s.cookie,
      body: { tenantId },
    });
    if (sel.status !== 200) throw new Error(`fixture: select tenant -> ${sel.status}`);
    return s.cookie;
  };
  const sessions = { a1: await sessionIn(h.A), a2: await sessionIn(h.A) };
  if (inB) sessions.b = await sessionIn(h.B);
  return { email, userId, sessions, login };
}

/** Ends whatever a check left behind so tenant seats are released. */
async function cleanup(h, ...people) {
  for (const person of people) {
    await h.client.api("DELETE", `/users/${person.userId}`, { cookie: h.w.sessions.admin });
    await h.client.api("DELETE", `/users/${person.userId}`, { cookie: h.w.sessions.bOwner });
  }
}

const liveInTenant = (db, userId, tenantId) =>
  db.session.count({ where: { userId, activeTenantId: tenantId, revokedAt: null } });

// ------------------------------------------------------------------------------------------------------------- checks

const IAAC_01 = {
  id: "IAAC-01",
  name: "[IAA-008] revocation is per tenant over real HTTP (second API, real sessions): for suspend, remove and the on-demand route, a person with two sessions in tenant A and one in tenant B has the A sessions refused on the NEXT request (401) while the B session stays valid, the route answers the count it ended and a second call ends nothing, and each audits user.sessions_revoked in A only with the reason and the count",
  async run(c) {
    const p = [];
    const h = await httpWorld(c);
    for (const trigger of ["suspend", "remove", "route"]) {
      const person = await makePerson(h, trigger);
      try {
        const { a1, a2, b } = person.sessions;
        same(
          p,
          `${trigger}: control, all three sessions live`,
          [await probe(h, a1), await probe(h, a2), await probe(h, b)],
          [200, 200, 200],
        );
        const liveBefore = await liveInTenant(h.db, person.userId, h.A);
        const admin = h.w.sessions.admin;
        const done =
          trigger === "suspend"
            ? await h.client.api("PATCH", `/users/${person.userId}`, {
                cookie: admin,
                body: { status: "suspended" },
              })
            : trigger === "remove"
              ? await h.client.api("DELETE", `/users/${person.userId}`, { cookie: admin })
              : await h.client.api("POST", `/users/${person.userId}${ROUTE}`, { cookie: admin });
        same(p, `${trigger}: status`, done.status, 200);
        same(
          p,
          `${trigger}: A sessions refused on the next request`,
          [await probe(h, a1), await probe(h, a2)],
          [401, 401],
        );
        same(p, `${trigger}: the B session is still valid`, await probe(h, person.sessions.b), 200);
        same(
          p,
          `${trigger}: live sessions in B (database)`,
          await liveInTenant(h.db, person.userId, h.B),
          1,
        );
        same(
          p,
          `${trigger}: live sessions in A (database)`,
          await liveInTenant(h.db, person.userId, h.A),
          0,
        );
        if (trigger === "route") {
          same(p, "route: response", done.json?.data, { revoked: liveBefore });
          ok(p, liveBefore >= 2, "fixture: fewer than two live sessions in A");
          const again = await h.client.api("POST", `/users/${person.userId}${ROUTE}`, {
            cookie: admin,
          });
          same(
            p,
            "route: second call (idempotent)",
            [again.status, again.json?.data],
            [200, { revoked: 0 }],
          );
          same(
            p,
            "route: the B session after the second call",
            await probe(h, person.sessions.b),
            200,
          );
        }
        const rows = await auditRows(h.db, h.A, person.userId);
        const reason = { suspend: "suspended", remove: "removed", route: "admin_action" }[trigger];
        const first = rows[0];
        same(
          p,
          `${trigger}: first audit row`,
          [first?.metadata?.reason, first?.metadata?.count],
          [reason, liveBefore],
        );
        ok(p, first?.actorUserId === h.w.A.adminUserId, `${trigger}: audit actor`);
        same(
          p,
          `${trigger}: no row in tenant B`,
          (await auditRows(h.db, h.B, person.userId)).length,
          0,
        );
      } finally {
        await cleanup(h, person);
      }
    }
    return p;
  },
};

const IAAC_02 = {
  id: "IAAC-02",
  name: "[IAA-008] sockets follow the same mechanism: with the REAL realtime server, suspend, remove and the on-demand revoke of tenant A each disconnect the person's socket joined to A at once while their socket joined to tenant B stays connected, and the one signal names the person AND the tenant",
  async run(c) {
    const p = [];
    const origin = "http://iaac.test";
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
    const server = createServer();
    realtime.start(server);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${server.address().port}`;
    const sockets = [];
    try {
      const A = c.A.tenant;
      const B = c.B.tenant;
      const adminA = await adminMember(c.db, A, "sock-admin");
      const actor = await actorOf(r, A, adminA);
      for (const trigger of ["suspend", "remove", "route"]) {
        const person = await member(c.db, A, `sock-${trigger}`);
        await c.db.tenantMembership.create({
          data: { tenantId: B.id, userId: person.id, status: "active", joinedAt: new Date() },
        });
        const connect = async (tenant) => {
          const { token } = await issue(r, person, tenant.id);
          const result = await openSocket(url, { cookie: `qm_session=${token}`, origin });
          if (result.socket) sockets.push(result.socket);
          return result;
        };
        const inA = await connect(A);
        const inB = await connect(B);
        ok(
          p,
          inA.socket?.connected === true,
          `${trigger}: control, socket A did not connect (${inA.error})`,
        );
        ok(
          p,
          inB.socket?.connected === true,
          `${trigger}: control, socket B did not connect (${inB.error})`,
        );
        const before = r.signals.length;
        if (trigger === "suspend") await r.users.setStatus(actor, person.id, "suspended");
        else if (trigger === "remove") await r.users.remove(actor, person.id);
        else await r.users.revokeSessions(actor, person.id);
        ok(
          p,
          await until(() => inA.socket?.disconnected === true),
          `${trigger}: the tenant A socket stayed connected`,
        );
        await sleep(300);
        ok(p, inB.socket?.connected === true, `${trigger}: the tenant B socket was disconnected`);
        same(p, `${trigger}: signal`, r.signals.slice(before), [
          { subjectId: person.id, tenantId: A.id },
        ]);
      }
    } finally {
      for (const socket of sockets) socket.close();
      await realtime.close();
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
    }
    return p;
  },
};

const IAAC_03 = {
  id: "IAAC-03",
  name: "[IAA-008] POST /users/{id}/sessions/revoke over real HTTP: the seven seeded roles of the demo tenant (only the tenant administrator holds user.manage) get 200 or 403 and a refused call ends nothing, a user of ANOTHER tenant and an unknown id answer the identical 404 and end nothing, and a body that names a tenant is refused",
  async run(c) {
    const p = [];
    const h = await httpWorld(c);
    const person = await makePerson(h, "matrix", { inB: false });
    const other = await makePerson(h, "other-tenant", { inB: true });
    try {
      for (const role of [
        "manager",
        "lead",
        "analyst",
        "devlead",
        "developer",
        "viewer",
        "admin",
      ]) {
        const login = await h.client.api("POST", "/auth/login", {
          body: { email: `demo.${role}@demo.example`, password: h.w.secrets.tenantPassword },
        });
        const r = await h.client.api("POST", `/users/${person.userId}${ROUTE}`, {
          cookie: login.cookie,
        });
        same(p, `role ${role}`, r.status, role === "admin" ? 200 : 403);
        if (role !== "admin")
          same(
            p,
            `role ${role}: nothing was ended`,
            await liveInTenant(h.db, person.userId, h.A),
            2,
          );
      }
      same(p, "the administrator call ended them", await liveInTenant(h.db, person.userId, h.A), 0);
      // another tenant's user (member of B only for this purpose: `other` is a member of both, so use a B-only person)
      const bOnly = await h.db.user.create({
        data: { email: `iaac-bonly-${rand(4)}@iaac.example`, name: "B only" },
      });
      await h.db.tenantMembership.create({
        data: { tenantId: h.B, userId: bOnly.id, status: "active", joinedAt: new Date() },
      });
      const live = await issue(
        {
          sessions: createSessionService({
            store: createSessionStore({ db: h.db, kind: "tenant" }),
            config: { auth: { sessionTtlSeconds: 3600, idleTimeoutSeconds: 3600 } },
          }),
        },
        bOnly,
        h.B,
      );
      const admin = h.w.sessions.admin;
      const foreign = await h.client.api("POST", `/users/${bOnly.id}${ROUTE}`, { cookie: admin });
      const unknown = await h.client.api("POST", `/users/${randomUUID()}${ROUTE}`, {
        cookie: admin,
      });
      same(
        p,
        "another tenant's user",
        [foreign.status, foreign.json?.error?.code],
        [404, "RESOURCE_NOT_FOUND"],
      );
      same(
        p,
        "unknown id",
        [unknown.status, unknown.json?.error?.code],
        [404, "RESOURCE_NOT_FOUND"],
      );
      same(p, "identical bodies", bare(foreign), bare(unknown));
      same(
        p,
        "the other tenant's session was not touched",
        await h.db.session.count({ where: { id: live.session.id, revokedAt: null } }),
        1,
      );
      const named = await h.client.api("POST", `/users/${other.userId}${ROUTE}`, {
        cookie: admin,
        body: { tenantId: h.B },
      });
      same(p, "a body naming a tenant", named.status, 400);
      same(p, "its sessions in B are untouched", await probe(h, other.sessions.b), 200);
    } finally {
      await cleanup(h, person, other);
    }
    return p;
  },
};

const IAAC_04 = {
  id: "IAAC-04",
  name: "[IAA-008] the route in process (real service, real Idempotency-Key middleware): every built-in role's permission set and a custom set with and without user.manage get 200 or 403 by that one permission, a non-member and a removed member answer the identical 404, counts and the Idempotency-Key replay are exact, revoking ONESELF is allowed and counted, the audit row holds the count and the reason only (no token, no hash), the route is registered with the write rate limit and Idempotency-Key, and the signal names person and tenant",
  async run(c) {
    const p = [];
    const api = await startUsersApi(c.db, { iaa: true });
    try {
      const A = c.A.tenant;
      const B = c.B.tenant;
      const actor = await adminMember(c.db, A, "route-actor");
      const target = await member(c.db, A, "route-target");
      await c.db.tenantMembership.create({
        data: { tenantId: B.id, userId: target.id, status: "active", joinedAt: new Date() },
      });
      const sess = {
        a1: await issue(api.r, target, A.id),
        a2: await issue(api.r, target, A.id),
        a3: await issue(api.r, target, A.id),
        b: await issue(api.r, target, B.id),
      };
      const tenantPermsOf = (keys) =>
        keys.filter((k) => permissionKeysByScope("tenant").includes(k));
      const subjects = [
        ...BUILT_IN_ROLES.map((role) => [`role ${role.key}`, tenantPermsOf(role.permissions)]),
        ["custom with user.manage", ["user.manage"]],
        ["custom with user.view only", ["user.view"]],
        ["no permission", []],
      ];
      for (const [label, perms] of subjects) {
        api.register(label, { userId: actor.id, tenantId: A.id, tenant: perms });
        if (perms.includes("user.manage")) continue; // the allowed callers run last, below
        const r = await api.call(label, "POST", `/users/${target.id}${ROUTE}`);
        same(p, `${label}`, r.status, 403);
      }
      same(
        p,
        "refused callers ended nothing",
        await c.db.session.count({
          where: { userId: target.id, activeTenantId: A.id, revokedAt: null },
        }),
        3,
      );
      same(
        p,
        "no audit row from refused callers",
        (await auditRows(c.db, A.id, target.id)).length,
        0,
      );
      const allowed = subjects.filter(([, perms]) => perms.includes("user.manage"));
      ok(p, allowed.length >= 2, "fixture: no allowed subject");
      const idle = await member(c.db, A, "route-idle");
      for (const [label] of allowed) {
        const r = await api.call(label, "POST", `/users/${idle.id}${ROUTE}`);
        same(p, `${label}`, [r.status, r.json?.data], [200, { revoked: 0 }]);
      }
      api.register("manage", { userId: actor.id, tenantId: A.id, tenant: ["user.manage"] });
      // idempotency: the same key replays the first answer; a call without a key then finds nothing left
      const key = { "Idempotency-Key": `iaac-${rand(8)}` };
      const first = await api.call("manage", "POST", `/users/${target.id}${ROUTE}`, undefined, key);
      same(p, "first call", [first.status, first.json?.data], [200, { revoked: 3 }]);
      const replay = await api.call(
        "manage",
        "POST",
        `/users/${target.id}${ROUTE}`,
        undefined,
        key,
      );
      same(
        p,
        "replay with the same key",
        [replay.status, replay.json?.data],
        [200, { revoked: 3 }],
      );
      const plain = await api.call("manage", "POST", `/users/${target.id}${ROUTE}`);
      same(p, "a call without a key afterwards", plain.json?.data, { revoked: 0 });
      same(
        p,
        "the B session is live",
        await c.db.session.count({ where: { id: sess.b.session.id, revokedAt: null } }),
        1,
      );
      same(
        p,
        "one audit row for the one execution (the replay wrote none)",
        (await auditRows(c.db, A.id, target.id)).length,
        2,
      );
      const row = (await auditRows(c.db, A.id, target.id))[0];
      same(p, "audit metadata keys", Object.keys(row?.metadata ?? {}).sort(), ["count", "reason"]);
      same(p, "audit metadata", row?.metadata, { count: 3, reason: "admin_action" });
      const dump = j(row);
      for (const s of Object.values(sess))
        ok(p, !dump.includes(s.token), "a session token is in the audit row");
      ok(
        p,
        !/hash|secret|cookie|password/i.test(dump.replace(/passwordState/g, "")),
        "a secret-like field is in the audit row",
      );
      same(p, "signal", api.r.signals.at(-1), { subjectId: target.id, tenantId: A.id });
      // non-members of THIS tenant answer the identical 404
      const bOnly = await member(c.db, B, "route-bonly");
      const removed = await member(c.db, A, "route-removed", { status: "active" });
      await c.db.tenantMembership.updateMany({
        where: { tenantId: A.id, userId: removed.id },
        data: { status: "removed" },
      });
      const nm = await api.call("manage", "POST", `/users/${bOnly.id}${ROUTE}`);
      const un = await api.call("manage", "POST", `/users/${randomUUID()}${ROUTE}`);
      const rm = await api.call("manage", "POST", `/users/${removed.id}${ROUTE}`);
      same(p, "non-member", [nm.status, nm.json?.error?.code], [404, "RESOURCE_NOT_FOUND"]);
      same(p, "identical 404 bodies", [bare(nm), bare(rm)], [bare(un), bare(un)]);
      same(p, "no row for refused targets", (await auditRows(c.db, A.id, bOnly.id)).length, 0);
      // oneself: allowed, counted, tenant-scoped
      const own = await issue(api.r, actor, A.id);
      const ownB = await issue(api.r, actor, B.id);
      api.register("self", { userId: actor.id, tenantId: A.id, tenant: ["user.manage"] });
      const self = await api.call("self", "POST", `/users/${actor.id}${ROUTE}`);
      same(p, "revoking oneself", [self.status, self.json?.data?.revoked >= 1], [200, true]);
      same(
        p,
        "own session of A ended",
        await c.db.session.count({ where: { id: own.session.id, revokedAt: null } }),
        0,
      );
      same(
        p,
        "own session of B kept",
        await c.db.session.count({ where: { id: ownB.session.id, revokedAt: null } }),
        1,
      );
      // route table
      const entry = api.routeTable.find(
        (e) => e.method === "POST" && e.url === `/api/v1/users/:userId${ROUTE}`,
      );
      same(
        p,
        "route registration",
        [entry?.permission, entry?.rateLimit, entry?.idempotent, entry?.audience],
        ["user.manage", "write", true, "tenant"],
      );
    } finally {
      await api.close();
    }
    return p;
  },
};

const IAAC_05 = {
  id: "IAAC-05",
  name: "[IAA-008] flag off (IAA_ENABLED false): on the main API of the suite and in process the route answers the identical 404 of an unknown route, before authorization (a caller without permission sees the same 404) and nothing is written or ended, while the automatic revocation of suspend and remove stays unconditional",
  async run(c) {
    const p = [];
    const client = mainClient();
    const login = await client.api("POST", "/auth/login", {
      body: { email: "demo.admin@demo.example", password: process.env.SECURITY_TENANT_PASSWORD },
    });
    const viewer = await client.api("POST", "/auth/login", {
      body: { email: "demo.viewer@demo.example", password: process.env.SECURITY_TENANT_PASSWORD },
    });
    const analyst = (await client.api("GET", "/users?q=analyst", { cookie: login.cookie })).json
      ?.data?.[0]?.userId;
    ok(p, !!analyst, "fixture: demo analyst not found");
    const before = await c.db.auditLog.count({ where: { action: "user.sessions_revoked" } });
    const unknown = await client.api("POST", `/users/${analyst}/sessions-nothing`, {
      cookie: login.cookie,
    });
    for (const [who, cookie] of [
      ["administrator", login.cookie],
      ["viewer", viewer.cookie],
    ]) {
      const r = await client.api("POST", `/users/${analyst}${ROUTE}`, { cookie });
      same(p, `main API, ${who}`, [r.status, r.json?.error?.code], [404, "RESOURCE_NOT_FOUND"]);
      same(
        p,
        `main API, ${who}: body equals the unknown-route body`,
        r.text.replace(/"correlationId":"[^"]*"/, ""),
        unknown.text.replace(/"correlationId":"[^"]*"/, ""),
      );
    }
    same(
      p,
      "nothing written (main API)",
      await c.db.auditLog.count({ where: { action: "user.sessions_revoked" } }),
      before,
    );
    // in process, flag off
    const api = await startUsersApi(c.db, { iaa: false });
    try {
      const A = c.A.tenant;
      const actor = await adminMember(c.db, A, "off-actor");
      const target = await member(c.db, A, "off-target");
      const s = await issue(api.r, target, A.id);
      api.register("admin", { userId: actor.id, tenantId: A.id, tenant: ["user.manage"] });
      api.register("nobody", { userId: actor.id, tenantId: A.id, tenant: [] });
      const unknownLocal = await api.call("admin", "POST", `/users/${target.id}/sessions-nothing`);
      for (const who of ["admin", "nobody"]) {
        const r = await api.call(who, "POST", `/users/${target.id}${ROUTE}`);
        same(p, `in process, ${who}`, bare(r), bare({ ...unknownLocal }));
      }
      same(
        p,
        "the session is live",
        await c.db.session.count({ where: { id: s.session.id, revokedAt: null } }),
        1,
      );
      same(p, "no audit row", (await auditRows(c.db, A.id, target.id)).length, 0);
      // suspend stays unconditional with the flag off
      const live = await issue(api.r, target, A.id);
      await api.r.users.setStatus(await actorOf(api.r, A, actor), target.id, "suspended");
      same(
        p,
        "suspend with the flag off still ends the sessions",
        await c.db.session.count({
          where: { id: { in: [s.session.id, live.session.id] }, revokedAt: null },
        }),
        0,
      );
    } finally {
      await api.close();
    }
    return p;
  },
};

const IAAC_06 = {
  id: "IAAC-06",
  name: "[IAA-008, token invalidation] suspending or removing a member revokes their pending setup links of THAT tenant only, in the same transaction (status revoked, revoked_at set, one identity.credential_setup.revoked event with a reason and no token field, the count in the audit row): a link of tenant B for the same person stays pending, reactivating a suspended member does not resurrect the link, and the removal of an invited member ends the invitation link",
  async run(c) {
    const p = [];
    const r = rig(c.db, { iaa: true });
    const A = c.A.tenant;
    const B = c.B.tenant;
    const adminA = await adminMember(c.db, A, "tok-admin-a");
    const adminB = await adminMember(c.db, B, "tok-admin-b");
    const actor = await actorOf(r, A, adminA);
    // (1) removal of an invited person
    const invited = await member(c.db, A, "tok-invited", { status: "invited" });
    await c.db.tenantMembership.create({
      data: { tenantId: B.id, userId: invited.id, status: "invited" },
    });
    const tA = await pendingToken(c.db, {
      tenantId: A.id,
      userId: invited.id,
      issuerId: adminA.id,
    });
    const tB = await pendingToken(c.db, {
      tenantId: B.id,
      userId: invited.id,
      issuerId: adminB.id,
    });
    await r.users.remove(actor, invited.id);
    const a1 = await tokenRow(c.db, tA.id);
    same(p, "removal: link of A", [a1.status, a1.revokedAt !== null], ["revoked", true]);
    same(p, "removal: link of B untouched", (await tokenRow(c.db, tB.id)).status, "pending");
    const rows = await auditRows(c.db, A.id, invited.id);
    same(
      p,
      "removal: audit",
      [rows[0]?.metadata?.reason, rows[0]?.metadata?.links],
      ["removed", 1],
    );
    const events = await c.db.outboxMessage.findMany({
      where: { type: "identity.credential_setup.revoked" },
    });
    const mine = events.filter((e) => e.payload?.subject?.id === invited.id);
    same(p, "removal: one event, tenant A", [mine.length, mine[0]?.tenantId], [1, A.id]);
    same(p, "removal: event payload", mine[0]?.payload?.payload, {
      reason: "membership_ended",
      userId: invited.id,
    });
    ok(
      p,
      !/token|hash|link|secret/i.test(j(mine[0]?.payload?.payload)),
      "a secret field is in the event payload",
    );
    // (2) suspension of an active member with a pending set-password link in both tenants
    const active = await member(c.db, A, "tok-active");
    await c.db.tenantMembership.create({
      data: { tenantId: B.id, userId: active.id, status: "active", joinedAt: new Date() },
    });
    const sA = await pendingToken(c.db, {
      tenantId: A.id,
      userId: active.id,
      issuerId: adminA.id,
      purpose: "set_password",
    });
    const sB = await pendingToken(c.db, {
      tenantId: B.id,
      userId: active.id,
      issuerId: adminB.id,
      purpose: "set_password",
    });
    await r.users.setStatus(actor, active.id, "suspended");
    same(p, "suspension: link of A", (await tokenRow(c.db, sA.id)).status, "revoked");
    same(p, "suspension: link of B untouched", (await tokenRow(c.db, sB.id)).status, "pending");
    const reactivated = await r.users.setStatus(actor, active.id, "active");
    same(
      p,
      "reactivation: the link of A stays revoked",
      (await tokenRow(c.db, sA.id)).status,
      "revoked",
    );
    same(
      p,
      "reactivation: no pending link of A",
      await c.db.credentialSetupToken.count({
        where: { tenantId: A.id, userId: active.id, status: "pending" },
      }),
      0,
    );
    same(
      p,
      "reactivation: DTO",
      [reactivated.passwordState, reactivated.invitation.status],
      ["none", "none"],
    );
    return p;
  },
};

const IAAC_07 = {
  id: "IAAC-07",
  name: "[IAA-008, token invalidation] over real HTTP: invite, issue link 1, remove, re-invite and issue link 2: link 1 gives the same generic 400 INVITATION_INVALID as a random token (its row is revoked), link 2 redeems, and the users DTO reads pending for the fresh link",
  async run(c) {
    const p = [];
    const h = await httpWorld(c);
    const { client, w, db } = h;
    const bOwner = w.sessions.bOwner;
    const email = `iaac-relink-${rand(4)}@iaac.example`;
    const invited = await client.api("POST", "/users", {
      cookie: bOwner,
      body: { email, name: "Relink" },
    });
    const userId = invited.json?.data?.userId;
    try {
      const issue1 = await client.api("POST", `/users/${userId}/invitation/resend`, {
        cookie: bOwner,
      });
      const link1 = parseLink(
        issue1.json?.data?.invitation?.setupLink ?? "https://x.invalid/",
      ).token;
      ok(p, !!link1, "fixture: no first link");
      same(
        p,
        "remove",
        (await client.api("DELETE", `/users/${userId}`, { cookie: bOwner })).status,
        200,
      );
      same(
        p,
        "link 1 row after the removal",
        (
          await db.credentialSetupToken.findUnique({
            where: { tokenHash: hashCredentialToken(link1) },
          })
        )?.status,
        "revoked",
      );
      same(
        p,
        "re-invite",
        (await client.api("POST", "/users", { cookie: bOwner, body: { email, name: "Relink" } }))
          .status,
        201,
      );
      const issue2 = await client.api("POST", `/users/${userId}/invitation/resend`, {
        cookie: bOwner,
      });
      const link2 = parseLink(
        issue2.json?.data?.invitation?.setupLink ?? "https://x.invalid/",
      ).token;
      ok(p, !!link2 && link2 !== link1, "fixture: no second link");
      const detail = await client.api("GET", `/users/${userId}`, { cookie: bOwner });
      same(
        p,
        "DTO after the second link",
        [detail.json?.data?.passwordState, detail.json?.data?.invitation?.status],
        ["pending", "pending"],
      );
      const password = goodPassword();
      const old = await client.api("POST", "/auth/credential-setup/redeem", {
        body: { token: link1, password },
      });
      const bogus = await client.api("POST", "/auth/credential-setup/redeem", {
        body: { token: "A".repeat(43), password },
      });
      same(p, "old link", [old.status, old.json?.error?.code], [400, "INVITATION_INVALID"]);
      same(p, "old link body equals a random token's body", bare(old), bare(bogus));
      same(
        p,
        "no password was set by the old link",
        (await db.user.findUnique({ where: { id: userId } }))?.passwordHash,
        null,
      );
      const fresh = await client.api("POST", "/auth/credential-setup/redeem", {
        body: { token: link2, password },
      });
      same(p, "the new link redeems", fresh.status, 200);
    } finally {
      await client.api("DELETE", `/users/${userId}`, { cookie: bOwner });
    }
    return p;
  },
};

const IAAC_08 = {
  id: "IAAC-08",
  name: "[IAA-008, token invalidation] the revocation is transactional: when the audit write inside the suspend or remove fails, the membership keeps its status, the pending link stays pending, the session stays live and no revocation event or audit row exists",
  async run(c) {
    const p = [];
    const A = c.A.tenant;
    const good = rig(c.db, { iaa: true });
    const bad = rig(c.db, { iaa: true, failAudit: "user.sessions_revoked" });
    const adminA = await adminMember(c.db, A, "tx-admin");
    const actor = await actorOf(good, A, adminA);
    const active = await member(c.db, A, "tx-active");
    const sToken = await pendingToken(c.db, {
      tenantId: A.id,
      userId: active.id,
      issuerId: adminA.id,
      purpose: "set_password",
    });
    const s = await issue(good, active, A.id);
    const invited = await member(c.db, A, "tx-invited", { status: "invited" });
    const iToken = await pendingToken(c.db, {
      tenantId: A.id,
      userId: invited.id,
      issuerId: adminA.id,
    });
    const eventsBefore = await c.db.outboxMessage.count({
      where: { tenantId: A.id, type: "identity.credential_setup.revoked" },
    });
    let e1 = null;
    let e2 = null;
    try {
      await bad.users.setStatus(actor, active.id, "suspended");
    } catch (error) {
      e1 = error;
    }
    try {
      await bad.users.remove(actor, invited.id);
    } catch (error) {
      e2 = error;
    }
    ok(p, e1 !== null && e2 !== null, "the failing audit writer did not fail the operation");
    same(
      p,
      "member status",
      (await c.db.tenantMembership.findFirst({ where: { tenantId: A.id, userId: active.id } }))
        ?.status,
      "active",
    );
    same(
      p,
      "invited status",
      (await c.db.tenantMembership.findFirst({ where: { tenantId: A.id, userId: invited.id } }))
        ?.status,
      "invited",
    );
    same(
      p,
      "links",
      [(await tokenRow(c.db, sToken.id)).status, (await tokenRow(c.db, iToken.id)).status],
      ["pending", "pending"],
    );
    same(
      p,
      "session",
      await c.db.session.count({ where: { id: s.session.id, revokedAt: null } }),
      1,
    );
    same(
      p,
      "no event",
      await c.db.outboxMessage.count({
        where: { tenantId: A.id, type: "identity.credential_setup.revoked" },
      }),
      eventsBefore,
    );
    same(
      p,
      "no audit row",
      (await auditRows(c.db, A.id, active.id)).length +
        (await auditRows(c.db, A.id, invited.id)).length,
      0,
    );
    same(p, "no signal for the failed change", bad.signals, []);
    // control: the same operations succeed with a working writer
    await good.users.setStatus(actor, active.id, "suspended");
    same(p, "control: link revoked", (await tokenRow(c.db, sToken.id)).status, "revoked");
    return p;
  },
};

const IAAC_09 = {
  id: "IAAC-09",
  name: "[IAA-008, DTO] users list and detail over real HTTP: passwordState and invitation follow the truth table (no link: none; link: pending with an expiry; expired; revoked; redeemed and active: set; an invited account that ALREADY has a password reads none, and a pending link of ANOTHER tenant for it is invisible), keys are exactly the documented set and no hash, token or link field appears anywhere",
  async run(c) {
    const p = [];
    const h = await httpWorld(c);
    const { client, w, db } = h;
    const bOwner = w.sessions.bOwner;
    const read = async (userId) =>
      (await client.api("GET", `/users/${userId}`, { cookie: bOwner })).json?.data;
    const listed = async (userId) => {
      const r = await client.api("GET", "/users?pageSize=100", { cookie: bOwner });
      return r.json?.data?.find((u) => u.userId === userId);
    };
    const state = (d) => [d?.passwordState, d?.invitation?.status, typeof d?.invitation?.expiresAt];
    const email = `iaac-dto-${rand(4)}@iaac.example`;
    const inv = await client.api("POST", "/users", {
      cookie: bOwner,
      body: { email, name: "Dto" },
    });
    const id = inv.json?.data?.userId;
    const seen = [inv.json?.data];
    try {
      same(p, "invited, no link (invite response)", state(inv.json?.data), [
        "none",
        "none",
        "object",
      ]);
      same(p, "invited, no link (detail)", state(await read(id)), ["none", "none", "object"]);
      const issued = await client.api("POST", `/users/${id}/invitation/resend`, { cookie: bOwner });
      const token = parseLink(
        issued.json?.data?.invitation?.setupLink ?? "https://x.invalid/",
      ).token;
      same(p, "pending (detail)", state(await read(id)), ["pending", "pending", "string"]);
      same(p, "pending (list)", state(await listed(id)), ["pending", "pending", "string"]);
      // an expired link (the expiry of a row is immutable: a row issued two hours ago with a one hour life)
      const late = await client.api("POST", "/users", {
        cookie: bOwner,
        body: { email: `iaac-dto-late-${rand(4)}@iaac.example`, name: "Late" },
      });
      const lateId = late.json?.data?.userId;
      try {
        await db.credentialSetupToken.create({
          data: {
            tenantId: h.B,
            userId: lateId,
            purpose: "accept_invitation",
            emailNormalized: `${rand(4)}@iaac.example`,
            tokenHash: rand(32),
            createdByUserId: w.B.userId,
            createdAt: new Date(Date.now() - 2 * 3_600_000),
            expiresAt: new Date(Date.now() - 3_600_000),
          },
        });
        same(
          p,
          "expired",
          [state(await read(lateId)), state(await listed(lateId))],
          [
            ["none", "expired", "string"],
            ["none", "expired", "string"],
          ],
        );
      } finally {
        await client.api("DELETE", `/users/${lateId}`, { cookie: bOwner });
      }
      await client.api("POST", `/users/${id}/invitation/resend`, { cookie: bOwner });
      same(p, "pending again", state(await read(id))[1], "pending");
      await client.api("POST", `/users/${id}/invitation/revoke`, { cookie: bOwner });
      same(p, "revoked", state(await read(id)), ["none", "revoked", "string"]);
      const second = await client.api("POST", `/users/${id}/invitation/resend`, { cookie: bOwner });
      const token2 = parseLink(
        second.json?.data?.invitation?.setupLink ?? "https://x.invalid/",
      ).token;
      const done = await client.api("POST", "/auth/credential-setup/redeem", {
        body: { token: token2, password: goodPassword() },
      });
      same(p, "redeem", done.status, 200);
      same(p, "active with a password", state(await read(id)), ["set", "none", "object"]);
      seen.push(await read(id), await listed(id));
      // an invited account that already has a password: nothing is revealed, and tenant A's pending link is invisible to B
      const hashed = await db.user.create({
        data: {
          email: `iaac-pw-${rand(4)}@iaac.example`,
          name: "Has password",
          passwordHash: `scrypt$v=1$${rand(8)}`,
        },
      });
      await db.tenantMembership.create({
        data: {
          tenantId: h.A,
          userId: hashed.id,
          status: "invited",
          invitedByUserId: w.A.adminUserId,
        },
      });
      await db.tenantMembership.create({
        data: { tenantId: h.B, userId: hashed.id, status: "invited", invitedByUserId: w.B.userId },
      });
      const aToken = await pendingToken(db, {
        tenantId: h.A,
        userId: hashed.id,
        issuerId: w.A.adminUserId,
      });
      same(
        p,
        "B reads none for an invited account with a password and a link elsewhere",
        [state(await read(hashed.id)), state(await listed(hashed.id))],
        [
          ["none", "none", "object"],
          ["none", "none", "object"],
        ],
      );
      const aList = await client.api("GET", `/users/${hashed.id}`, { cookie: w.sessions.admin });
      same(p, "A reads its own pending link, not the password", state(aList.json?.data), [
        "pending",
        "pending",
        "string",
      ]);
      seen.push(await read(hashed.id), aList.json?.data);
      await db.credentialSetupToken.delete({ where: { id: aToken.id } });
      // shape and secrets
      const everything = [
        ...seen,
        ...(await client.api("GET", "/users?pageSize=100", { cookie: bOwner })).json.data,
      ];
      for (const dto of everything.filter(Boolean)) {
        same(p, `DTO keys of ${dto.userId}`, Object.keys(dto).sort(), DTO_KEYS);
        same(p, "invitation keys", Object.keys(dto.invitation).sort(), ["expiresAt", "status"]);
      }
      const text =
        j(everything) + (await client.api("GET", "/users?pageSize=100", { cookie: bOwner })).text;
      ok(
        p,
        !/scrypt|tokenHash|token_hash|setupLink|"token"|passwordHash|"hash"/.test(text),
        "a hash, token or link field appears in a users DTO",
      );
      ok(
        p,
        !text.includes(token) && !text.includes(token2),
        "a setup token appears in a users DTO",
      );
      await db.tenantMembership.deleteMany({ where: { userId: hashed.id } });
      await db.user.delete({ where: { id: hashed.id } });
    } finally {
      await client.api("DELETE", `/users/${id}`, { cookie: bOwner });
    }
    return p;
  },
};

const IAAC_10 = {
  id: "IAAC-10",
  name: "[IAA-008, DTO] the users list reads the setup-link state with ONE tenant-scoped query for the whole page (counted, no N+1), the tenant's links of other tenants for the same people are invisible, and the query is served by the (tenant_id, user_id, status) index (plan with sequential scans disabled)",
  async run(c) {
    const p = [];
    const A = c.A.tenant;
    const B = c.B.tenant;
    const adminA = await adminMember(c.db, A, "q-admin-a");
    const adminB = await adminMember(c.db, B, "q-admin-b");
    const tag = `iaacq${sfx()}`;
    const people = [];
    for (let i = 0; i < 12; i += 1) {
      const user = await c.db.user.create({
        data: { email: `${tag}-${i}@iaac.example`, name: `${tag} ${i}` },
      });
      await c.db.tenantMembership.create({
        data: {
          tenantId: A.id,
          userId: user.id,
          status: i % 2 === 0 ? "invited" : "active",
          joinedAt: i % 2 === 0 ? null : new Date(),
        },
      });
      people.push(user);
    }
    // links of tenant A for the invited ones, links of tenant B for the first three (same people, other tenant)
    for (let i = 0; i < 12; i += 2)
      await pendingToken(c.db, { tenantId: A.id, userId: people[i].id, issuerId: adminA.id });
    for (const user of people.slice(0, 3)) {
      await c.db.tenantMembership.create({
        data: { tenantId: B.id, userId: user.id, status: "invited" },
      });
      await pendingToken(c.db, { tenantId: B.id, userId: user.id, issuerId: adminB.id });
    }
    // an extra B-only person with a link whose id is listed nowhere in A
    let tokenQueries = 0;
    const delegate = c.db.credentialSetupToken;
    const counting = new Proxy(c.db, {
      get(target, key) {
        if (key === "credentialSetupToken")
          return {
            findMany: (...args) => {
              tokenQueries += 1;
              return delegate.findMany(...args);
            },
          };
        const value = Reflect.get(target, key);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const repository = createUserRepository({ db: counting });
    const page = await repository.list({
      tenantId: A.id,
      q: tag,
      sort: [{ field: "email", direction: "asc" }],
      page: 1,
      pageSize: 50,
    });
    same(p, "members listed", page.items.length, 12);
    same(p, "token queries for the page", tokenQueries, 1);
    const invited = page.items.filter((m) => m.status === "invited");
    ok(
      p,
      invited.length === 6 && invited.every((m) => m.invitation?.status === "pending"),
      "every invited member of the page reads pending",
    );
    ok(
      p,
      page.items.filter((m) => m.status === "active").every((m) => m.invitation === null),
      "an active member has no invitation state",
    );
    // tenant B reads only its own links: the first three people have a B link and are listed in B with their B state
    const pageB = await createUserRepository({ db: c.db }).list({
      tenantId: B.id,
      q: tag,
      sort: [{ field: "email", direction: "asc" }],
      page: 1,
      pageSize: 50,
    });
    same(p, "tenant B lists only its three members", pageB.items.length, 3);
    ok(
      p,
      pageB.items.every((m) => m.invitation?.status === "pending"),
      "tenant B reads its own links",
    );
    // a person who has a link in A only is invisible to B's page and their state is not borrowed
    const lone = people[4];
    ok(
      p,
      !pageB.items.some((m) => m.userId === lone.id),
      "an A-only member appears in tenant B's list",
    );
    const plan = await c.db.$transaction(async (tx) => {
      await tx.$executeRawUnsafe("SET LOCAL enable_seqscan = off");
      return tx.$queryRawUnsafe(
        "EXPLAIN SELECT user_id, status, expires_at FROM credential_setup_tokens WHERE tenant_id = $1::uuid AND user_id = ANY($2::uuid[]) ORDER BY created_at DESC",
        A.id,
        people.map((u) => u.id),
      );
    });
    const planText = plan.map((row) => row["QUERY PLAN"]).join("\n");
    ok(
      p,
      /credential_setup_tokens_tenant_id_user_id_status_idx/.test(planText),
      `the plan does not use the (tenant, user, status) index: ${planText.slice(0, 300)}`,
    );
    return p;
  },
};

const IAAC_11 = {
  id: "IAAC-11",
  name: "[IAA-S12] every identity.* event type written to the outbox is registered in the contracts registry and handled by the notification worker; the three credential-setup events (72 of them were dead-lettered `unknown-type` in the live test of 2026-11-27) run strictly through the registry, the handler and the ownership verifier, and a forged tenant is refused",
  async run(c) {
    const p = [];
    // Every identity.* event type that was ACTUALLY WRITTEN to the outbox by the scenarios of this run is in the contracts registry and
    // has a case in the worker handler (the invariant whose violation the live test found: a producer that parses with
    // `allowUnknownTypes` can write what no consumer accepts). Types that exist only as unbuilt names in a constants list are not written
    // and are not a failure.
    const handlerText = readFileSync(
      fileURLToPath(new URL("../../../../../workers/src/notification/handler.js", import.meta.url)),
      "utf8",
    );
    const written = (
      await c.db.$queryRawUnsafe(
        "SELECT DISTINCT type FROM outbox_messages WHERE type LIKE 'identity.%' ORDER BY type",
      )
    ).map((row) => row.type);
    ok(
      p,
      written.length >= 5,
      `only ${written.length} identity event types were written: ${written.join(", ")}`,
    );
    for (const type of written) {
      if (!Object.hasOwn(MESSAGE_TYPES, type))
        p.push(`${type}: written to the outbox but not in the contracts registry`);
      if (!handlerText.includes(`case "${type}"`))
        p.push(`${type}: written to the outbox but no case in the notification handler`);
    }
    // Behavioural: the three credential events through parseMessage (strict registry), the handler and the verifier.
    // A member of tenant A who is NOT also a member of tenant B (other scenarios create people in both world tenants, so a plain
    // findFirst would be data dependent and the forged-tenant assertion below could not be proved).
    const inB = new Set(
      (
        await c.db.tenantMembership.findMany({
          where: { tenantId: c.B.tenant.id },
          select: { userId: true },
        })
      ).map((m) => m.userId),
    );
    const membership = (
      await c.db.tenantMembership.findMany({
        where: { tenantId: c.A.tenant.id },
        select: { userId: true },
        orderBy: { createdAt: "asc" },
      })
    ).find((m) => !inB.has(m.userId));
    ok(p, Boolean(membership), "no member of tenant A outside tenant B to prove the forged tenant");
    if (!membership) return p;
    const bystanderTenant = c.B.tenant.id;
    const payloads = {
      "identity.credential_setup.issued": {
        userId: membership.userId,
        purpose: "accept_invitation",
        expiresAt: new Date(Date.now() + 86400000).toISOString(),
      },
      "identity.credential_setup.revoked": {
        userId: membership.userId,
        reason: "membership_ended",
      },
      "identity.credential_setup.redeemed": { userId: membership.userId, purpose: "set_password" },
    };
    const logged = [];
    const handler = createNotificationHandler({ db: c.db });
    const log = { info: (...a) => logged.push(a), warn: (...a) => logged.push(a) };
    const verify = createOwnershipVerifier({ db: c.db });
    for (const [type, payload] of Object.entries(payloads)) {
      let message = null;
      try {
        message = parseMessage(
          createEventEnvelope({
            type,
            schemaVersion: 1,
            tenantId: c.A.tenant.id,
            initiator: { type: "user", id: membership.userId },
            subject: { type: "user", id: membership.userId },
            payload,
          }),
        );
      } catch (error) {
        p.push(`${type}: the strict registry refused a valid event (${error.message})`);
        continue;
      }
      const out = await handler(message, { log, attempt: 1 }).then(
        () => "ok",
        (e) => `failed: ${e.message}`,
      );
      if (out !== "ok") p.push(`${type}: the worker handler ${out}`);
      const own = await verify(message).then(
        () => true,
        () => false,
      );
      ok(p, own === true, `${type}: the verifier refused the tenant's own member`);
      const forged = await verify({ ...message, tenantId: bystanderTenant }).then(
        () => null,
        (e) => e,
      );
      ok(p, forged !== null, `${type}: a forged tenant was accepted by the verifier`);
      // the strict payload refuses a smuggled secret field
      let smuggled = true;
      try {
        parseMessage(
          createEventEnvelope({
            type,
            schemaVersion: 1,
            tenantId: c.A.tenant.id,
            initiator: { type: "user", id: membership.userId },
            subject: { type: "user", id: membership.userId },
            payload: { ...payload, token: "x".repeat(40) },
          }),
        );
      } catch {
        smuggled = false;
      }
      ok(p, smuggled === false, `${type}: a token field was accepted in the payload`);
    }
    ok(
      p,
      logged.length === 3 && !JSON.stringify(logged).includes("@"),
      "the handler did not log exactly the three ids-only lines",
    );
    return p;
  },
};

export const IAAC_CHECKS = [
  IAAC_01,
  IAAC_02,
  IAAC_03,
  IAAC_04,
  IAAC_05,
  IAAC_06,
  IAAC_07,
  IAAC_08,
  IAAC_09,
  IAAC_10,
  IAAC_11,
];
