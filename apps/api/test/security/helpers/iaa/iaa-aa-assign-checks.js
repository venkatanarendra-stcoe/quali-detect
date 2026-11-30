import {
  accessApis,
  approve,
  codeOf,
  data,
  ok,
  resetAccessPolicy,
  same,
  scenario,
  writeRawAccessPolicy,
} from "./iaa-aa-world.js";

/**
 * Privileged assignment expiry (part IAAA, Phase 4, IAA-105): through the REAL role-assignment, group, admin-change and policy modules behind the
 * stub authentication chain. The shared tenant is used and its policy neutralised again at the end; the assignments the check makes are removed.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const DAY = 86_400_000;
const inDays = (days, extraMs = 0) => new Date(Date.now() + days * DAY + extraMs).toISOString();

const IAAA_07 = {
  id: "IAAA-07",
  name: "Privileged assignment expiry (owner requirement): while privilegedAssignmentMaxDays is set, creating a user or group assignment of a role that holds ANY privileged key, at tenant or workspace scope, needs expiresAt within N x 24 hours: a missing expiry and one beyond the limit are 409 POLICY_VIOLATION with details { reason: privileged_assignment_expiry_required | privileged_assignment_expiry_too_long, limit, field: expiresAt } BEFORE any second-administrator request is filed or anything is written; a value inside the limit goes on (202 for the tenant scope, which still needs the second administrator, 201 for the workspace scope); a role without a privileged key is untouched; the update path judges the state AFTER a reactivation or an extension (a suspend and a shortening are never refused; removing the expiry is refused); an assignment that existed before the limit is GRANDFATHERED (never shortened, still suspendable); an approved request executes through the SAME check and a request that no longer satisfies the policy FAILS safely with failureCode policy_privileged_expiry (nothing granted, request marked failed, a stable 409); a tenant with no limit is unchanged",
  async run(c) {
    const p = [];
    const apis = await accessApis(c);
    const api = apis.on;
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const adm1 = s.who("adm1");
    const adm2 = s.who("adm2");
    await s.person("m1");
    await s.person("m2");
    const privRole = await s.role("priv", ["group.manage"]);
    const priv2 = await s.role("priv2", ["user.manage"]);
    const priv3 = await s.role("priv3", ["user.manage", "group.manage"]);
    const privWs = await s.role("privws", ["group.manage", "workspace.view"]);
    const plain = await s.role("plain", ["integration.view"]);
    const group = await s.group("iaaa-g");
    const ws = await c.db.workspace.create({
      data: { tenantId: s.tenantId, name: `iaaa ${s.sfx}` },
    });
    const post = (body, workspaceId = null) =>
      api.call(
        adm1,
        "POST",
        workspaceId ? `/workspaces/${workspaceId}/role-assignments` : "/role-assignments",
        body,
      );
    const requests = () =>
      c.db.adminChangeRequest.count({
        where: { tenantId: s.tenantId, requestedByUserId: s.id("adm1") },
      });
    const rowsFor = (roleId) =>
      Promise.all([
        c.db.userRoleAssignment.count({ where: { tenantId: s.tenantId, roleId } }),
        c.db.groupRoleAssignment.count({ where: { tenantId: s.tenantId, roleId } }),
      ]).then(([u, g]) => u + g);
    const violation = (r, reason, limit) =>
      same(
        p,
        `${reason} ${limit}`,
        [r.status, r.json?.error?.code, r.json?.error?.details],
        [409, "POLICY_VIOLATION", { reason, limit, field: "expiresAt" }],
      );
    const userBody = (roleId, expiresAt, who = "m1") => ({
      subjectType: "user",
      subjectId: s.id(who),
      roleId,
      ...(expiresAt === undefined ? {} : { expiresAt }),
    });
    try {
      await resetAccessPolicy(c.db, s.tenantId);
      // before any limit: a privileged grant without an expiry is filed as a request (unchanged behaviour), a plain one is created
      const before = await post(userBody(priv3.id));
      same(p, "no policy: a privileged grant without an expiry is filed (202)", before.status, 202);
      const earlyRequestId = data(before)?.requestId;
      same(
        p,
        "no policy: a plain role without an expiry",
        (await post(userBody(plain.id))).status,
        201,
      );
      // an assignment that exists before the limit (grandfathered)
      await s.assign("m2", priv2);

      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: { privilegedAssignmentMaxDays: 30 },
      });
      const filed = await requests();
      // ---- create: tenant scope, user ----
      violation(await post(userBody(privRole.id)), "privileged_assignment_expiry_required", 30);
      violation(
        await post(userBody(privRole.id, null)),
        "privileged_assignment_expiry_required",
        30,
      );
      violation(
        await post(userBody(privRole.id, inDays(31))),
        "privileged_assignment_expiry_too_long",
        30,
      );
      violation(
        await post(userBody(privRole.id, inDays(30, 60_000))),
        "privileged_assignment_expiry_too_long",
        30,
      );
      same(
        p,
        "nothing was filed or written by the refusals",
        [await requests(), await rowsFor(privRole.id)],
        [filed, 0],
      );
      // at the limit (a hair inside): the grant goes on to the second administrator
      const within = await post(userBody(privRole.id, inDays(30, -5000)));
      same(p, "inside the limit: filed for the second administrator", within.status, 202);
      same(p, "the request exists", await requests(), filed + 1);
      const approved = await approve(api, adm2, data(within).requestId);
      same(p, "the second administrator executes it", approved.status, 200);
      same(
        p,
        "the assignment exists with its expiry",
        (
          await c.db.userRoleAssignment.findFirst({
            where: { tenantId: s.tenantId, roleId: privRole.id },
          })
        )?.expiresAt instanceof Date,
        true,
      );
      // a role without a privileged key is untouched
      same(
        p,
        "a plain role needs no expiry",
        (await post(userBody(plain.id, undefined, "m2"))).status,
        201,
      );
      same(
        p,
        "a plain role with a far expiry",
        (await post({ ...userBody(plain.id, inDays(300)), subjectId: s.id("adm2") })).status,
        201,
      );
      // ---- create: group ----
      const g = (roleId, expiresAt) => ({
        subjectType: "group",
        subjectId: group.id,
        roleId,
        ...(expiresAt === undefined ? {} : { expiresAt }),
      });
      violation(await post(g(privRole.id)), "privileged_assignment_expiry_required", 30);
      violation(
        await post(g(privRole.id, inDays(45))),
        "privileged_assignment_expiry_too_long",
        30,
      );
      same(p, "group inside the limit", (await post(g(privRole.id, inDays(10)))).status, 202);
      same(p, "group, a plain role", (await post(g(plain.id))).status, 201);
      // ---- create: workspace scope (the role needs a workspace key; the owner's rule names the scope) ----
      violation(
        await post(userBody(privWs.id), ws.id),
        "privileged_assignment_expiry_required",
        30,
      );
      violation(
        await post(userBody(privWs.id, inDays(31)), ws.id),
        "privileged_assignment_expiry_too_long",
        30,
      );
      same(
        p,
        "workspace scope inside the limit",
        (await post(userBody(privWs.id, inDays(29)), ws.id)).status,
        201,
      );
      same(
        p,
        "workspace scope, a plain role with a workspace key",
        (await post(userBody(privWs.id, inDays(29), "m2"), ws.id)).status,
        201,
      );
      // ---- update: grandfathering, reactivation, extension ----
      const old = await c.db.userRoleAssignment.findFirst({
        where: { tenantId: s.tenantId, roleId: priv2.id },
      });
      const patch = (body) => api.call(adm1, "PATCH", `/role-assignments/${old.id}`, body);
      same(
        p,
        "the grandfathered assignment (no expiry) is still there and active",
        [old.status, old.expiresAt],
        ["active", null],
      );
      same(p, "suspending it is never refused", (await patch({ status: "suspended" })).status, 200);
      violation(await patch({ status: "active" }), "privileged_assignment_expiry_required", 30);
      same(
        p,
        "reactivating with an expiry inside the limit",
        (await patch({ status: "active", expiresAt: inDays(20) })).status,
        200,
      );
      violation(
        await patch({ expiresAt: inDays(40) }),
        "privileged_assignment_expiry_too_long",
        30,
      );
      violation(await patch({ expiresAt: null }), "privileged_assignment_expiry_required", 30);
      same(p, "extending inside the limit", (await patch({ expiresAt: inDays(25) })).status, 200);
      same(p, "shortening", (await patch({ expiresAt: inDays(10) })).status, 200);
      same(
        p,
        "the stored expiry is the last accepted one",
        Math.round(
          ((await c.db.userRoleAssignment.findUnique({ where: { id: old.id } })).expiresAt -
            Date.now()) /
            DAY,
        ),
        10,
      );

      // ---- the executor path: a request that no longer satisfies the policy FAILS safely ----
      const requestBefore = await c.db.adminChangeRequest.findUnique({
        where: { tenantId_id: { tenantId: s.tenantId, id: earlyRequestId } },
      });
      same(
        p,
        "the early request (filed with no expiry) is still pending",
        requestBefore?.status,
        "pending",
      );
      const failed = await approve(api, adm2, earlyRequestId);
      same(
        p,
        "approving it now: the stable 409",
        [failed.status, failed.json?.error?.code, failed.json?.error?.details?.failureCode],
        [409, "CONFLICT", "policy_privileged_expiry"],
      );
      const failedRow = await c.db.adminChangeRequest.findUnique({
        where: { tenantId_id: { tenantId: s.tenantId, id: earlyRequestId } },
      });
      same(
        p,
        "the request is marked failed with the safe code",
        [failedRow.status, failedRow.failureCode],
        ["failed", "policy_privileged_expiry"],
      );
      same(p, "nothing was granted", await rowsFor(priv3.id), 0);
      // a request that satisfied the policy when filed and no longer does after a tightening
      const second = await post({ ...userBody(priv3.id, inDays(25)), subjectId: s.id("m2") });
      same(p, "filed inside a 30-day limit", second.status, 202);
      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: { privilegedAssignmentMaxDays: 10 },
      });
      const failed2 = await approve(api, adm2, data(second).requestId);
      same(
        p,
        "after a tightening the approval fails safely",
        [failed2.status, failed2.json?.error?.details?.failureCode],
        [409, "policy_privileged_expiry"],
      );
      same(p, "still nothing granted", await rowsFor(priv3.id), 0);
      // and with no limit at all the same kind of request executes
      await writeRawAccessPolicy(c.db, { tenantId: s.tenantId, userId: s.id("adm1"), values: {} });
      same(
        p,
        "a policy-less tenant: a fresh request is filed",
        (await post({ ...userBody(priv3.id), subjectId: s.id("m2") })).status,
        202,
      );
      void codeOf;
      void ok;
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
      await c.db.userRoleAssignment.deleteMany({
        where: {
          tenantId: s.tenantId,
          roleId: { in: [privRole.id, priv2.id, priv3.id, privWs.id, plain.id] },
        },
      });
      await c.db.groupRoleAssignment.deleteMany({
        where: {
          tenantId: s.tenantId,
          roleId: { in: [privRole.id, priv2.id, priv3.id, privWs.id, plain.id] },
        },
      });
    }
    return p;
  },
};

export const IAAA_ASSIGN_CHECKS = [IAAA_07];
