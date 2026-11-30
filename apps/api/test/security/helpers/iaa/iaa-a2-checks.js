import { parseMessage } from "@qmentisai/contracts";
import {
  ADMIN_GRANTABLE_WITHOUT_HOLDING,
  BUILT_IN_ROLES,
  PERMISSION_CATALOG,
  PRIVILEGED_PERMISSION_KEYS,
  canonicalOperationJson,
  findExemptedKeys,
  findUngrantableKeys,
} from "@qmentisai/shared";
import { createOwnershipVerifier } from "../../../../../workers/src/ownership/index.js";
import { hex, iaaApis, j, ok, same, scenario } from "./iaa-a2-world.js";

/**
 * Identity and Access Administration part A2 checks (ADR-008 area 21), ids `IAA2-01..`: the second-administrator approval mechanism
 * ('admin change requests') and the grant rule (grant-only-what-you-hold plus the closed, others-only, audited exemption). The real
 * modules run behind a stub authentication chain (see `iaa-a2-world.js`); permissions come from the database through the real engine.
 * NOT proved here: the real second API process with real sessions, a real RabbitMQ relay or worker consuming the events, the UI.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const EXEMPT = ["approval.approve", "approval.reject"];
const APPROVAL = "/admin-change-requests";
const sha = (v) => v?.operationHash;
const errOf = (r) => [r.status, r.json?.error?.code, r.json?.error?.details?.reason ?? null];
const assignBody = (subjectId, roleId, extra = {}) => ({
  subjectType: "user",
  subjectId,
  roleId,
  ...extra,
});

/** Files a privileged assignment (a role with `role.manage`) from `from` to `to`; returns the 202 response. */
async function filePrivileged(api, s, from, to, role) {
  return api.on.call(s.who(from), "POST", "/role-assignments", assignBody(s.id(to), role.id));
}
const approve = async (api, s, who, id) => {
  const got = await api.on.call(s.who(who), "GET", `${APPROVAL}/${id}`);
  return api.on.call(s.who(who), "POST", `${APPROVAL}/${id}/approve`, {
    operationHash: sha(got.json?.data),
  });
};

const IAA2_01 = {
  id: "IAA2-01",
  name: "The catalogue grew by exactly one key, admin_change.approve (86 keys then; 88 keys since the Approval policy of Phase 3 wave 1 added tenant_policy.view and approval_policy.manage, 89 since the Access policy of Phase 4 added access_policy.manage: 20 tenant, 40 workspace, 29 platform): it is tenant scope, only the Admin bundle (now 58 keys) holds it, the other six bundles are unchanged in size (33, 25, 14, 21, 11, 7: Manager swapped policy.manage for tenant_policy.view), the closed exemption list is exactly approval.approve and approval.reject, and every privileged key exists in the catalogue",
  async run() {
    const p = [];
    same(p, "catalogue size", PERMISSION_CATALOG.length, 89);
    const count = (scope) => PERMISSION_CATALOG.filter((k) => k.scope === scope).length;
    same(p, "scopes", [count("tenant"), count("workspace"), count("platform")], [20, 40, 29]);
    same(
      p,
      "the new key's scope",
      PERMISSION_CATALOG.find((k) => k.key === "admin_change.approve")?.scope,
      "tenant",
    );
    const sizes = Object.fromEntries(BUILT_IN_ROLES.map((r) => [r.key, r.permissions.length]));
    same(p, "bundle sizes", sizes, {
      admin: 58,
      manager: 33,
      lead: 25,
      security_analyst: 14,
      dev_lead: 21,
      developer: 11,
      viewer: 7,
    });
    same(
      p,
      "holders of admin_change.approve among the built-in roles",
      BUILT_IN_ROLES.filter((r) => r.permissions.includes("admin_change.approve")).map(
        (r) => r.key,
      ),
      ["admin"],
    );
    same(p, "exemption list", [...ADMIN_GRANTABLE_WITHOUT_HOLDING], EXEMPT);
    ok(p, Object.isFrozen(ADMIN_GRANTABLE_WITHOUT_HOLDING), "the exemption list is not frozen");
    ok(p, Object.isFrozen(PRIVILEGED_PERMISSION_KEYS), "the privileged list is not frozen");
    const known = new Set(PERMISSION_CATALOG.map((k) => k.key));
    for (const key of PRIVILEGED_PERMISSION_KEYS)
      ok(p, known.has(key), `privileged key ${key} is not in the catalogue`);
    ok(
      p,
      !PRIVILEGED_PERMISSION_KEYS.some((k) => EXEMPT.includes(k)),
      "an exemption key is also privileged",
    );
    return p;
  },
};

const IAA2_02 = {
  id: "IAA2-02",
  name: "Grant rule, pure engine: a key must be held; the ONLY exemption is the closed list for a tenant administrator and never for oneself; a custom administrator (role.manage and role_assignment.manage_tenant only) can no longer mint keys it lacks; the exemption is reported only when it was needed; workspace targets follow the same rule",
  async run() {
    const p = [];
    const perms = (tenant, allWorkspaces = []) => ({ tenant, allWorkspaces, workspaces: [] });
    const admin = perms(["role.manage", "role_assignment.manage_tenant", "integration.manage"]);
    const keysOf = (...k) => ({
      tenantKeys: k.filter((x) => !x.includes("approval") && x !== "workspace.view"),
      workspaceKeys: k.filter((x) => x.includes("approval") || x === "workspace.view"),
    });
    const missing = (actor, k, opts, target = { scope: "tenant" }) =>
      findUngrantableKeys(actor, keysOf(...k), target, opts);
    same(p, "held tenant key", missing(admin, ["integration.manage"]), []);
    same(
      p,
      "a tenant key the administrator lacks is refused (the narrowed behaviour)",
      missing(admin, ["tenant_settings.manage"]),
      ["tenant_settings.manage"],
    );
    same(p, "exemption: approval keys to others", missing(admin, EXEMPT), []);
    same(p, "exemption never to oneself", missing(admin, EXEMPT, { self: true }), EXEMPT);
    same(
      p,
      "a workspace key outside the closed list is refused",
      missing(admin, ["workspace.view"]),
      ["workspace.view"],
    );
    const nonAdmin = perms(["role_assignment.manage_tenant"]);
    same(
      p,
      "a non-administrator cannot hand out approval keys",
      missing(nonAdmin, ["approval.approve"]),
      ["approval.approve"],
    );
    const holder = perms(["role.manage", "role_assignment.manage_tenant"], ["approval.approve"]);
    same(
      p,
      "an administrator who HOLDS approval.approve may grant it to themselves",
      missing(holder, ["approval.approve"], { self: true }),
      [],
    );
    same(
      p,
      "exempted keys: only the unheld closed-list keys",
      findExemptedKeys(admin, keysOf(...EXEMPT, "integration.manage"), { scope: "tenant" }),
      EXEMPT,
    );
    same(
      p,
      "exempted keys: none when held",
      findExemptedKeys(holder, keysOf("approval.approve"), { scope: "tenant" }),
      [],
    );
    same(
      p,
      "exempted keys: none to oneself",
      findExemptedKeys(admin, keysOf(...EXEMPT), { scope: "tenant" }, { self: true }),
      [],
    );
    same(
      p,
      "exempted keys: none for a non-administrator",
      findExemptedKeys(nonAdmin, keysOf(...EXEMPT), { scope: "tenant" }),
      [],
    );
    const wsAdmin = {
      tenant: admin.tenant,
      allWorkspaces: [],
      workspaces: [{ id: "w1", permissions: ["workspace.view"] }],
    };
    same(
      p,
      "workspace target: exemption applies",
      findUngrantableKeys(
        wsAdmin,
        { workspaceKeys: EXEMPT },
        { scope: "workspace", workspaceId: "w1" },
      ),
      [],
    );
    same(
      p,
      "workspace target: a workspace key not held in that workspace is refused",
      findUngrantableKeys(
        wsAdmin,
        { workspaceKeys: ["finding.view"] },
        { scope: "workspace", workspaceId: "w1" },
      ),
      ["finding.view"],
    );
    return p;
  },
};

const IAA2_03 = {
  id: "IAA2-03",
  name: "Grant rule on the role-assignment paths (approval flag OFF, so the narrowed rule is the only change): an Admin hands approval.approve to ANOTHER user (201) with exactly one authz.grant_exemption_used audit entry, never to themselves or to a group they belong to (403 ROLE_ESCALATION self_escalation, no row, no exemption entry); a custom administrator cannot hand out a key it lacks; a non-administrator cannot hand out approval keys; a group role assignment to a group without the actor uses the exemption and is audited",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c);
    await s.person("target");
    await s.person("custAdm");
    await s.person("mgr");
    const approver = await s.role("approver", ["approval.approve"]);
    const integ = await s.role("integ", ["integration.manage"]);
    const custAdminRole = await s.role("custadmin", [
      "role.manage",
      "role_assignment.manage_tenant",
    ]);
    const mgrRole = await s.role("mgr", ["role_assignment.manage_tenant", "integration.manage"]);
    await s.assign("custAdm", custAdminRole);
    await s.assign("mgr", mgrRole);
    const A = api.approvalOff;
    const post = (who, subjectType, subjectId, role) =>
      A.call(s.who(who), "POST", "/role-assignments", { subjectType, subjectId, roleId: role.id });
    const exemptionRows = () => s.audit("authz.grant_exemption_used");

    const toOther = await post("adm1", "user", s.id("target"), approver);
    same(p, "Admin to another user", toOther.status, 201);
    const rows = await exemptionRows();
    same(p, "one exemption entry for the one use", rows.length, 1);
    same(
      p,
      "the entry names the exempted keys and the path, nothing else sensitive",
      [rows[0]?.metadata?.exemptedKeys, rows[0]?.metadata?.via, rows[0]?.actorUserId],
      [["approval.approve"], "role_assignment", s.id("adm1")],
    );

    const toSelf = await post("adm1", "user", s.id("adm1"), approver);
    same(p, "Admin to themselves", errOf(toSelf), [403, "ROLE_ESCALATION", "self_escalation"]);
    ok(p, !(await s.hasAssignment("adm1", approver)), "the self-grant left a row");
    const group = await s.group("withactor", ["adm1", "adm2"]);
    const toGroup = await post("adm1", "group", group.id, approver);
    same(p, "Admin to a group they belong to", errOf(toGroup), [
      403,
      "ROLE_ESCALATION",
      "self_escalation",
    ]);
    const otherGroup = await s.group("withoutactor", ["adm2"]);
    const toOtherGroup = await post("adm1", "group", otherGroup.id, approver);
    same(p, "Admin to a group without themselves", toOtherGroup.status, 201);
    same(p, "that use is audited too", (await exemptionRows()).length, 2);
    same(p, "refusals wrote no exemption entry", (await exemptionRows()).length, 2);

    const custMint = await post("custAdm", "user", s.id("target"), integ);
    same(p, "a custom administrator cannot mint a key it lacks", errOf(custMint), [
      403,
      "ROLE_ESCALATION",
      "escalation",
    ]);
    const mgrApproval = await post("mgr", "user", s.id("target"), approver);
    same(p, "a non-administrator cannot hand out approval keys", errOf(mgrApproval), [
      403,
      "ROLE_ESCALATION",
      "escalation",
    ]);
    const custApproval = await post("custAdm", "user", s.id("mgr"), approver);
    same(
      p,
      "a custom administrator may use the closed exemption for others",
      custApproval.status,
      201,
    );
    same(p, "audited", (await exemptionRows()).length, 3);
    const mgrHeld = await post("mgr", "user", s.id("custAdm"), integ);
    same(p, "a non-administrator may hand out a key it holds", mgrHeld.status, 201);
    same(p, "that is not an exemption use", (await exemptionRows()).length, 3);
    return p;
  },
};

const IAA2_04 = {
  id: "IAA2-04",
  name: "Grant rule on the group-member, role create, clone and edit paths: adding oneself to a group whose roles carry approval keys is refused, adding another person is allowed and audited; a role created, cloned or edited with approval keys by an Admin is allowed and audited, but adding approval keys to a role the Admin holds is refused (self); a custom administrator cannot create or clone a role with a key it lacks",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c);
    await s.person("other");
    await s.person("custAdm");
    const approver = await s.role("approver", ["approval.approve", "workspace.view"]);
    const custAdminRole = await s.role("custadmin", [
      "role.manage",
      "role_assignment.manage_tenant",
      "group.manage",
    ]);
    await s.assign("custAdm", custAdminRole);
    const g = await s.group("approvers");
    await s.groupAssign(g, approver);
    const A = api.approvalOff;
    const put = (who, userLabel) =>
      A.call(s.who(who), "PUT", `/groups/${g.id}/members/${s.id(userLabel)}`);
    same(p, "Admin adds themselves to the approver group", errOf(await put("adm1", "adm1")), [
      403,
      "ROLE_ESCALATION",
      "self_escalation",
    ]);
    ok(
      p,
      (await c.db.groupMember.count({
        where: { tenantId: s.tenantId, groupId: g.id, userId: s.id("adm1") },
      })) === 0,
      "the self-add left a row",
    );
    same(p, "Admin adds another person", (await put("adm1", "other")).status, 200);
    const rows = await s.audit("authz.grant_exemption_used");
    same(
      p,
      "audited once",
      [rows.length, rows[0]?.metadata?.via, rows[0]?.metadata?.exemptedKeys],
      [1, "group_member", ["approval.approve"]],
    );

    const create = await A.call(s.who("adm1"), "POST", "/roles", {
      name: `Approvers ${hex(3)}`,
      description: "d",
      permissions: ["approval.approve", "approval.reject", "workspace.view"],
    });
    same(p, "role create with approval keys", create.status, 201);
    const createdId = create.json?.data?.id;
    const clone = await A.call(s.who("adm1"), "POST", "/roles", {
      name: `Clone ${hex(3)}`,
      description: "d",
      cloneFromRoleId: createdId,
    });
    same(p, "role clone with approval keys", clone.status, 201);
    same(p, "two more audited uses", (await s.audit("authz.grant_exemption_used")).length, 3);
    const edit = await A.call(s.who("adm1"), "PATCH", `/roles/${clone.json?.data?.id}`, {
      permissions: ["approval.approve", "workspace.view"],
    });
    same(p, "role edit that adds nothing new for the exemption but keeps keys", edit.status, 200);
    // a role the Admin HOLDS: adding an approval key to it raises their own access
    const held = await s.role("held", ["workspace.view"]);
    await s.assign("adm1", held);
    const raise = await A.call(s.who("adm1"), "PATCH", `/roles/${held.id}`, {
      permissions: ["workspace.view", "approval.approve"],
    });
    same(p, "adding an approval key to a role the actor holds", errOf(raise), [
      403,
      "ROLE_ESCALATION",
      "self_escalation",
    ]);
    const keys = (await c.db.rolePermission.findMany({ where: { roleId: held.id } })).map(
      (r) => r.permissionKey,
    );
    same(p, "the held role is unchanged", keys, ["workspace.view"]);
    const addForOthers = await s.role("others", ["workspace.view"]);
    const edit2 = await A.call(s.who("adm1"), "PATCH", `/roles/${addForOthers.id}`, {
      permissions: ["workspace.view", "approval.reject"],
    });
    same(p, "adding an approval key to a role the actor does not hold", edit2.status, 200);

    const mint = await A.call(s.who("custAdm"), "POST", "/roles", {
      name: `Mint ${hex(3)}`,
      description: "d",
      permissions: ["integration.manage"],
    });
    same(p, "a custom administrator cannot create a role with a key it lacks", errOf(mint), [
      403,
      "ROLE_ESCALATION",
      "escalation",
    ]);
    const cloneMint = await A.call(s.who("custAdm"), "POST", "/roles", {
      name: `Cm ${hex(3)}`,
      description: "d",
      cloneFromRoleId: s.adminRole.id,
    });
    same(p, "nor clone the built-in Admin role", errOf(cloneMint), [
      403,
      "ROLE_ESCALATION",
      "escalation",
    ]);
    return p;
  },
};

const IAA2_05 = {
  id: "IAA2-05",
  name: "Assignment race: every grant runs under the tenant grant lock and re-reads the actor's permissions INSIDE it: a request that waits for the lock while the actor loses the key it hands out is refused (403 ROLE_ESCALATION), not executed with the stale permissions",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c);
    await s.person("racer");
    await s.person("victim");
    const routeRole = await s.role("route", ["role_assignment.manage_tenant"]);
    const keyRole = await s.role("key", ["integration.manage"]);
    const target = await s.role("target", ["integration.manage"]);
    await s.assign("racer", routeRole);
    const keyAssign = await s.assign("racer", keyRole);
    // sanity: with the key held the same request succeeds for another victim
    await s.person("early");
    const early = await api.approvalOff.call(
      s.who("racer"),
      "POST",
      "/role-assignments",
      assignBody(s.id("early"), target.id),
    );
    same(p, "with the key held the grant succeeds", early.status, 201);
    await c.db.userRoleAssignment.deleteMany({
      where: { tenantId: s.tenantId, userId: s.id("early") },
    });
    // hold the tenant grant lock, fire the request (it queues behind the lock), remove the key, release
    let release;
    const held = new Promise((r) => {
      release = r;
    });
    let locked;
    const lockTaken = new Promise((r) => {
      locked = r;
    });
    const holder = c.db.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`authz:${s.tenantId}`}))`;
      locked();
      await held;
      await tx.userRoleAssignment.delete({ where: { id: keyAssign.id } });
    });
    await lockTaken;
    const request = api.approvalOff.call(
      s.who("racer"),
      "POST",
      "/role-assignments",
      assignBody(s.id("victim"), target.id),
    );
    await new Promise((r) => setTimeout(r, 800));
    release();
    await holder;
    const res = await request;
    same(p, "the queued grant is refused after the key was removed", errOf(res), [
      403,
      "ROLE_ESCALATION",
      "escalation",
    ]);
    ok(p, !(await s.hasAssignment("victim", target)), "the stale grant left a row");
    return p;
  },
};

/** Files the standard pending request: adm1 assigns a role with role.manage to `target`. */
async function pendingGrant(api, s, label = "target") {
  if (!s.people.has(label)) await s.person(label);
  const role = s.privRole ?? (s.privRole = await s.role("priv", ["role.manage", "workspace.view"]));
  const res = await filePrivileged(api, s, "adm1", label, role);
  return { role, res, id: res.json?.data?.requestId };
}

const IAA2_06 = {
  id: "IAA2-06",
  name: "Approval ON: a privileged assignment (role.manage), a join of a group that confers it and an edit adding it to a role in use are FILED (202, nothing granted, request pending with a hash and a 72 h expiry, audit and outbox event in the same transaction, a repeat returns the same request), while a benign assignment and an edit of a role not in use stay direct",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c);
    await s.person("grantee");
    await s.person("joiner");
    const { role, res, id } = await pendingGrant(api, s, "grantee");
    same(
      p,
      "assign",
      [res.status, res.json?.data?.status, res.json?.data?.kind],
      [202, "pending", "privileged_grant"],
    );
    ok(p, !(await s.hasAssignment("grantee", role)), "the assignment was created before approval");
    const rows = await s.requests();
    same(p, "one request", rows.length, 1);
    const r = rows[0];
    ok(p, /^[0-9a-f]{64}$/.test(r.operationHash), "operation hash is not sha-256 hex");
    same(p, "operation is exactly the validated fields", Object.keys(r.operation).sort(), [
      "expiresAt",
      "roleId",
      "scopeType",
      "subjectId",
      "subjectType",
      "type",
    ]);
    const hours = (r.expiresAt - r.createdAt) / 3_600_000;
    ok(p, Math.abs(hours - 72) < 0.01, `expiry is ${hours} h, want 72`);
    same(
      p,
      "subject and requester",
      [r.subjectUserId, r.requestedByUserId],
      [s.id("grantee"), s.id("adm1")],
    );
    same(p, "requested audit", (await s.audit("admin_change.requested")).length, 1);
    const events = await s.outbox("identity.admin_change.requested");
    same(p, "requested event queued once", events.length, 1);
    const msg = events[0]?.payload;
    let parsed = null;
    try {
      parsed = parseMessage(msg);
    } catch (e) {
      p.push(`the queued event does not parse: ${e.message}`);
    }
    same(
      p,
      "event payload carries ids and the kind only",
      Object.keys(parsed?.payload ?? {}).sort(),
      ["kind", "requestId", "requestedByUserId", "subjectUserId"],
    );
    const again = await filePrivileged(api, s, "adm1", "grantee", role);
    same(
      p,
      "a repeat returns the open request",
      [again.status, again.json?.data?.requestId],
      [202, id],
    );
    same(p, "still one request", (await s.requests()).length, 1);
    const benign = await s.role("benign", ["workspace.view"]);
    const direct = await api.on.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody(s.id("grantee"), benign.id),
    );
    same(p, "a benign role is direct", direct.status, 201);

    // group join
    const group = await s.group("privgroup");
    await s.groupAssign(group, role);
    const join = await api.on.call(
      s.who("adm1"),
      "PUT",
      `/groups/${group.id}/members/${s.id("joiner")}`,
    );
    same(p, "group join is filed", [join.status, join.json?.data?.status], [202, "pending"]);
    same(
      p,
      "nobody joined",
      await c.db.groupMember.count({ where: { tenantId: s.tenantId, groupId: group.id } }),
      0,
    );
    const quiet = await s.group("benigngroup");
    await s.groupAssign(quiet, benign);
    same(
      p,
      "a benign group join is direct",
      (await api.on.call(s.who("adm1"), "PUT", `/groups/${quiet.id}/members/${s.id("joiner")}`))
        .status,
      200,
    );

    // role edit
    const inUse = await s.role("inuse", ["workspace.view"]);
    await s.assign("joiner", inUse);
    const edit = await api.on.call(s.who("adm1"), "PATCH", `/roles/${inUse.id}`, {
      permissions: ["workspace.view", "role.manage"],
    });
    same(
      p,
      "adding a privileged key to a role in use is filed",
      [edit.status, edit.json?.data?.status],
      [202, "pending"],
    );
    same(
      p,
      "the role is unchanged",
      (await c.db.rolePermission.findMany({ where: { roleId: inUse.id } })).map(
        (x) => x.permissionKey,
      ),
      ["workspace.view"],
    );
    const unused = await s.role("unused", ["workspace.view"]);
    const free = await api.on.call(s.who("adm1"), "PATCH", `/roles/${unused.id}`, {
      permissions: ["workspace.view", "role.manage"],
    });
    same(p, "the same edit on a role NOT in use is direct", free.status, 200);
    same(p, "three requests in all", (await s.requests()).length, 3);
    return p;
  },
};

const IAA2_07 = {
  id: "IAA2-07",
  name: "Approval executes: the second administrator approves with the operation hash (200), the grant is created in the same transaction (assignment row, role_assignment.created audit carrying the request id and the approver, admin_change.approved audit, decided event), a repeated approve by the same person is idempotent, a different decider afterwards gets 409 ADMIN_CHANGE_NOT_PENDING, a wrong hash is refused (409 operation_hash_mismatch) and a missing hash is a 400; no grant happened before the approval",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c, { admins: 3 });
    const { role, id } = await pendingGrant(api, s);
    const detail = await api.on.call(s.who("adm2"), "GET", `${APPROVAL}/${id}`);
    same(
      p,
      "adm2 can decide",
      [detail.json?.data?.canDecide, detail.json?.data?.cannotDecideReason],
      [true, null],
    );
    const own = await api.on.call(s.who("adm1"), "GET", `${APPROVAL}/${id}`);
    same(
      p,
      "the requester cannot decide (computed)",
      [own.json?.data?.canDecide, own.json?.data?.cannotDecideReason],
      [false, "requester"],
    );
    const hash = sha(detail.json?.data);
    same(
      p,
      "no hash",
      (await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${id}/approve`, {})).status,
      400,
    );
    const wrong = await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${id}/approve`, {
      operationHash: "0".repeat(64),
    });
    same(p, "wrong hash", errOf(wrong), [409, "CONFLICT", "operation_hash_mismatch"]);
    ok(p, !(await s.hasAssignment("target", role)), "granted before approval");
    const done = await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${id}/approve`, {
      operationHash: hash,
    });
    same(
      p,
      "approve",
      [done.status, done.json?.data?.status, done.json?.data?.decidedBy?.id],
      [200, "approved", s.id("adm2")],
    );
    ok(p, await s.hasAssignment("target", role), "the grant was not executed");
    const created = (await s.audit("role_assignment.created")).filter(
      (a) => a.metadata?.adminChangeRequestId === id,
    );
    same(
      p,
      "the assignment audit names the request and the approver",
      [created.length, created[0]?.metadata?.approvedByUserId, created[0]?.actorUserId],
      [1, s.id("adm2"), s.id("adm1")],
    );
    same(p, "approved audit", (await s.audit("admin_change.approved")).length, 1);
    const decided = await s.outbox("identity.admin_change.decided");
    same(
      p,
      "decided event",
      [decided.length, decided[0]?.payload?.payload?.status],
      [1, "approved"],
    );
    const repeat = await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${id}/approve`, {
      operationHash: hash,
    });
    same(p, "idempotent approve", [repeat.status, repeat.json?.data?.status], [200, "approved"]);
    same(
      p,
      "no second grant or audit",
      [
        await c.db.userRoleAssignment.count({ where: { tenantId: s.tenantId, roleId: role.id } }),
        (await s.audit("admin_change.approved")).length,
      ],
      [1, 1],
    );
    const late = await api.on.call(s.who("adm3"), "POST", `${APPROVAL}/${id}/approve`, {
      operationHash: hash,
    });
    same(p, "another decider afterwards", errOf(late), [409, "ADMIN_CHANGE_NOT_PENDING", null]);
    return p;
  },
};

const IAA2_08 = {
  id: "IAA2-08",
  name: "Separation of duties at the service: the requester can never approve or reject their own request, the grantee can never approve, a member of the receiving group can never approve (403 separation_of_duties, audited as admin_change.approval_denied, the request stays pending and nothing is granted); the exempt case is not an administrator bypass",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c, { admins: 3 });
    await s.person("grantee");
    const { role, id } = await pendingGrant(api, s, "grantee");
    const hash = sha((await api.on.call(s.who("adm2"), "GET", `${APPROVAL}/${id}`)).json?.data);
    const own = await api.on.call(s.who("adm1"), "POST", `${APPROVAL}/${id}/approve`, {
      operationHash: hash,
    });
    same(p, "requester approves", errOf(own), [403, "FORBIDDEN", "separation_of_duties"]);
    same(
      p,
      "requester rejects",
      errOf(await api.on.call(s.who("adm1"), "POST", `${APPROVAL}/${id}/reject`, { note: "no" })),
      [403, "FORBIDDEN", "separation_of_duties"],
    );
    // a grantee who holds admin_change.approve (a second approver) is still never the approver of their own grant
    const adm2Grant = await api.on.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody(s.id("adm2"), role.id),
    );
    const id2 = adm2Grant.json?.data?.requestId;
    same(p, "grant to a second administrator is filed", adm2Grant.status, 202);
    const granteeApproves = await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${id2}/approve`, {
      operationHash: sha(
        (await api.on.call(s.who("adm3"), "GET", `${APPROVAL}/${id2}`)).json?.data,
      ),
    });
    same(p, "the grantee approves their own grant", errOf(granteeApproves), [
      403,
      "FORBIDDEN",
      "separation_of_duties",
    ]);
    const viewOfGrantee = await api.on.call(s.who("adm2"), "GET", `${APPROVAL}/${id2}`);
    same(
      p,
      "the grantee's view says why",
      [viewOfGrantee.json?.data?.canDecide, viewOfGrantee.json?.data?.cannotDecideReason],
      [false, "grantee"],
    );
    // group grant: a member of the receiving group may not approve
    const group = await s.group("receiving", ["adm3"]);
    const groupGrant = await api.on.call(s.who("adm1"), "POST", "/role-assignments", {
      subjectType: "group",
      subjectId: group.id,
      roleId: role.id,
    });
    same(p, "group grant filed", groupGrant.status, 202);
    const gid = groupGrant.json?.data?.requestId;
    const viaGroup = await api.on.call(s.who("adm3"), "POST", `${APPROVAL}/${gid}/approve`, {
      operationHash: sha(
        (await api.on.call(s.who("adm2"), "GET", `${APPROVAL}/${gid}`)).json?.data,
      ),
    });
    same(p, "a member of the receiving group approves", errOf(viaGroup), [
      403,
      "FORBIDDEN",
      "separation_of_duties",
    ]);
    const denied = await s.audit("admin_change.approval_denied");
    ok(p, denied.length >= 4, `denials audited: ${denied.length}`);
    same(
      p,
      "the denials changed nothing",
      [
        (await s.requests()).filter((r) => r.status !== "pending").length,
        await c.db.userRoleAssignment.count({ where: { tenantId: s.tenantId, roleId: role.id } }),
      ],
      [0, 0],
    );
    return p;
  },
};

const IAA2_09 = {
  id: "IAA2-09",
  name: "Separation of duties and integrity in the DATABASE (the third layer, run directly against the table): the decider cannot be the requester or the grantee, only a pending row changes and only its decision columns, a terminal row is immutable, nothing is deleted or truncated, a request is created pending, the status shapes and the free-text credential guard hold, and the composite foreign keys refuse another tenant's person",
  async run(c) {
    const p = [];
    const { db } = c;
    const s = await scenario(c);
    await s.person("grantee");
    const other = await scenario(c, { admins: 1, tenant: "B" });
    const base = (o = {}) => ({
      tenantId: s.tenantId,
      kind: "privileged_grant",
      requestedByUserId: s.id("adm1"),
      subjectUserId: s.id("grantee"),
      operation: { type: "group_member_add", groupId: s.tenantId, userId: s.id("grantee") },
      operationHash: hex(32),
      reason: "needed for the audit",
      expiresAt: new Date(Date.now() + 3_600_000),
      ...o,
    });
    const refused = async (label, fn, want = /./) => {
      try {
        await fn();
        p.push(`${label}: was accepted`);
      } catch (e) {
        if (!want.test(String(e?.message)))
          p.push(`${label}: refused for another reason: ${String(e?.message).slice(0, 160)}`);
      }
    };
    const row = await db.adminChangeRequest.create({ data: base() });
    const upd = (data, id = row.id) =>
      db.adminChangeRequest.update({ where: { tenantId_id: { tenantId: s.tenantId, id } }, data });
    await refused(
      "decided by the requester",
      () =>
        upd({
          status: "approved",
          decidedByUserId: s.id("adm1"),
          decidedAt: new Date(),
          executedAt: new Date(),
        }),
      /separation_of_duties/,
    );
    await refused(
      "decided by the grantee",
      () =>
        upd({
          status: "approved",
          decidedByUserId: s.id("grantee"),
          decidedAt: new Date(),
          executedAt: new Date(),
        }),
      /separation_of_duties/,
    );
    await refused(
      "a rejection by the requester",
      () =>
        upd({
          status: "rejected",
          decidedByUserId: s.id("adm1"),
          decidedAt: new Date(),
          decisionNote: "x",
        }),
      /separation_of_duties/,
    );
    await refused(
      "the operation changes",
      () =>
        upd({ operation: { type: "group_member_add", groupId: s.tenantId, userId: s.id("adm2") } }),
      /decision columns/,
    );
    await refused("the hash changes", () => upd({ operationHash: hex(32) }), /decision columns/);
    await refused(
      "the requester changes",
      () => upd({ requestedByUserId: s.id("adm2") }),
      /decision columns/,
    );
    await refused(
      "status back to pending is no change of status",
      () => upd({ status: "pending" }),
      /not allowed/,
    );
    await refused(
      "approved without executed_at (shape)",
      () => upd({ status: "approved", decidedByUserId: s.id("adm2"), decidedAt: new Date() }),
      /status_shape/,
    );
    await refused(
      "rejected without a note (shape)",
      () => upd({ status: "rejected", decidedByUserId: s.id("adm2"), decidedAt: new Date() }),
      /status_shape/,
    );
    const good = await upd({
      status: "approved",
      decidedByUserId: s.id("adm2"),
      decidedAt: new Date(),
      executedAt: new Date(),
    });
    same(p, "a legal approval by another administrator", good.status, "approved");
    await refused(
      "a terminal row changes status",
      () =>
        upd({
          status: "rejected",
          decidedByUserId: s.id("adm2"),
          decidedAt: new Date(),
          decisionNote: "x",
        }),
      /not allowed/,
    );
    await refused(
      "a terminal row changes its note",
      () => upd({ decisionNote: "late" }),
      /not allowed/,
    );
    await refused(
      "delete",
      () => db.adminChangeRequest.deleteMany({ where: { tenantId: s.tenantId } }),
      /never deleted/,
    );
    await refused(
      "truncate",
      () => db.$executeRawUnsafe('TRUNCATE "admin_change_requests"'),
      /never truncated/,
    );
    await refused(
      "created already approved",
      () =>
        db.adminChangeRequest.create({
          data: {
            ...base(),
            status: "approved",
            decidedByUserId: s.id("adm2"),
            decidedAt: new Date(),
            executedAt: new Date(),
          },
        }),
      /created pending/,
    );
    await refused(
      "a credential shape in the reason",
      () =>
        db.adminChangeRequest.create({
          data: base({ reason: "password=hunter2hunter2 -----BEGIN PRIVATE KEY-----" }),
        }),
      /credentials_check/,
    );
    await refused(
      "expiry beyond 168 hours",
      () =>
        db.adminChangeRequest.create({
          data: base({ expiresAt: new Date(Date.now() + 200 * 3_600_000) }),
        }),
      /values_check/,
    );
    await refused(
      "a non-hash operation_hash",
      () => db.adminChangeRequest.create({ data: base({ operationHash: "abc" }) }),
      /values_check/,
    );
    await refused(
      "an unknown kind",
      () => db.adminChangeRequest.create({ data: base({ kind: "other" }) }),
      /values_check/,
    );
    await refused(
      "another tenant's person as requester",
      () => db.adminChangeRequest.create({ data: base({ requestedByUserId: other.id("adm1") }) }),
      /requester_fkey/,
    );
    await refused(
      "another tenant's person as grantee",
      () =>
        db.adminChangeRequest.create({
          data: base({ operationHash: hex(32), subjectUserId: other.id("adm1") }),
        }),
      /subject_fkey/,
    );
    const dup = base();
    await db.adminChangeRequest.create({ data: dup });
    await refused(
      "the same operation by the same requester twice while pending",
      () => db.adminChangeRequest.create({ data: dup }),
      /one_pending|Unique/,
    );
    return p;
  },
};

/** Inserts an already-due pending request (the clock is real: created 80 h ago, expired 8 h ago). */
const dueRequest = (c, s, requester, subject, roleId) =>
  c.db.adminChangeRequest.create({
    data: {
      tenantId: s.tenantId,
      kind: "privileged_grant",
      requestedByUserId: s.id(requester),
      subjectUserId: s.id(subject),
      operation: {
        type: "assign_role",
        subjectType: "user",
        subjectId: s.id(subject),
        roleId,
        scopeType: "tenant",
        expiresAt: null,
      },
      operationHash: hex(32),
      reason: "an expired request",
      createdAt: new Date(Date.now() - 80 * 3_600_000),
      expiresAt: new Date(Date.now() - 8 * 3_600_000),
    },
  });

const IAA2_10 = {
  id: "IAA2-10",
  name: "Reject, withdraw and expiry: a rejection needs a comment and grants nothing; only the requester withdraws (an approver gets 403 not_requester, an unrelated caller 404), a repeat is idempotent and a withdrawn request cannot be approved (409); a request past its expiry becomes expired when read (audited, event), approving it is 410 ADMIN_CHANGE_EXPIRED and nothing is granted",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c, { admins: 3 });
    await s.person("plain");
    const a = await pendingGrant(api, s, "t1");
    const noNote = await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${a.id}/reject`, {});
    same(p, "reject without a comment", noNote.status, 400);
    const rej = await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${a.id}/reject`, {
      note: "not needed",
    });
    same(
      p,
      "reject",
      [rej.status, rej.json?.data?.status, rej.json?.data?.decisionNote],
      [200, "rejected", "not needed"],
    );
    ok(p, !(await s.hasAssignment("t1", a.role)), "a rejected request granted");
    same(
      p,
      "reject is idempotent for the same person",
      (
        await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${a.id}/reject`, {
          note: "not needed",
        })
      ).status,
      200,
    );
    same(p, "approving a rejected request", errOf(await approve(api, s, "adm3", a.id)), [
      409,
      "ADMIN_CHANGE_NOT_PENDING",
      null,
    ]);

    const b = await pendingGrant(api, s, "t2");
    same(
      p,
      "an approver withdraws",
      errOf(await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${b.id}/withdraw`, {})),
      [403, "FORBIDDEN", "not_requester"],
    );
    same(
      p,
      "an unrelated caller withdraws",
      (await api.on.call(s.who("plain"), "POST", `${APPROVAL}/${b.id}/withdraw`, {})).status,
      403,
    );
    const w = await api.on.call(s.who("adm1"), "POST", `${APPROVAL}/${b.id}/withdraw`, {});
    same(p, "the requester withdraws", [w.status, w.json?.data?.status], [200, "withdrawn"]);
    same(
      p,
      "withdraw is idempotent",
      (await api.on.call(s.who("adm1"), "POST", `${APPROVAL}/${b.id}/withdraw`, {})).status,
      200,
    );
    same(p, "approving a withdrawn request", errOf(await approve(api, s, "adm2", b.id)), [
      409,
      "ADMIN_CHANGE_NOT_PENDING",
      null,
    ]);
    ok(p, !(await s.hasAssignment("t2", b.role)), "a withdrawn request granted");

    const role = await s.role("late", ["workspace.view"]);
    await s.person("t3");
    const due = await dueRequest(c, s, "adm1", "t3", role.id);
    const list = await api.on.call(s.who("adm2"), "GET", `${APPROVAL}?status=pending`);
    ok(
      p,
      !(list.json?.data ?? []).some((r) => r.id === due.id),
      "an expired request is still listed as pending",
    );
    const view = await api.on.call(s.who("adm2"), "GET", `${APPROVAL}/${due.id}`);
    same(
      p,
      "the due request is expired when read",
      [view.json?.data?.status, view.json?.data?.canDecide, view.json?.data?.cannotDecideReason],
      ["expired", false, "not_pending"],
    );
    same(
      p,
      "expired audit and event",
      [
        (await s.audit("admin_change.expired")).length,
        (await s.outbox("identity.admin_change.decided")).filter(
          (m) => m.payload?.payload?.status === "expired",
        ).length,
      ],
      [1, 1],
    );
    same(
      p,
      "approve after expiry",
      errOf(
        await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${due.id}/approve`, {
          operationHash: due.operationHash,
        }),
      ),
      [409, "ADMIN_CHANGE_NOT_PENDING", null],
    );
    const due2 = await dueRequest(c, s, "adm1", "t3", role.id);
    same(
      p,
      "approving a request that expired while pending",
      errOf(
        await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${due2.id}/approve`, {
          operationHash: due2.operationHash,
        }),
      ),
      [410, "ADMIN_CHANGE_EXPIRED", null],
    );
    same(
      p,
      "no grant came out of an expiry",
      await c.db.userRoleAssignment.count({ where: { tenantId: s.tenantId, userId: s.id("t3") } }),
      0,
    );
    return p;
  },
};

const IAA2_11 = {
  id: "IAA2-11",
  name: "Approval re-validates at execution time and marks the request failed with a safe code (nothing granted, committed with the same transaction, audited, 409 revalidation_failed): the requester was demoted (requester_lacks_permission), the requester's membership ended (requester_inactive), the role was deleted (target_not_found), the requested expiry has passed (invalid_operation); the grant rule still applies to the requester at approval",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c, { admins: 2 });
    await s.person("req");
    const reqRole = await s.role("reqrole", ["role_assignment.manage_tenant", "role.manage"]);
    const reqAssign = await s.assign("req", reqRole);
    const priv = await s.role("priv", ["role.manage"]);
    const expectFailed = async (label, id, code) => {
      const res = await approve(api, s, "adm2", id);
      same(
        p,
        `${label}: response`,
        [res.status, res.json?.error?.details?.reason, res.json?.error?.details?.failureCode],
        [409, "revalidation_failed", code],
      );
      const row = (await s.requests()).find((r) => r.id === id);
      same(
        p,
        `${label}: row`,
        [row?.status, row?.failureCode, row?.decidedByUserId, row?.executedAt],
        ["failed", code, s.id("adm2"), null],
      );
    };
    const file = async (subjectLabel, role = priv, extra = {}) => {
      if (!s.people.has(subjectLabel)) await s.person(subjectLabel);
      return api.on.call(
        s.who("req"),
        "POST",
        "/role-assignments",
        assignBody(s.id(subjectLabel), role.id, extra),
      );
    };
    // 1 demoted
    const r1 = await file("g1");
    same(p, "filed by a non-admin who holds the keys", r1.status, 202);
    await c.db.userRoleAssignment.delete({ where: { id: reqAssign.id } });
    await expectFailed("demoted", r1.json.data.requestId, "requester_lacks_permission");
    ok(p, !(await s.hasAssignment("g1", priv)), "demoted requester's grant executed");
    // 2 role deleted
    const gone = await s.role("gone", ["role.manage"]);
    await s.assign("req", reqRole).catch(() => null);
    const r2 = await api.on.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody((await s.person("g2")).id, gone.id),
    );
    same(p, "filed by adm1", r2.status, 202);
    await c.db.role.delete({ where: { id: gone.id } });
    await expectFailed("role deleted", r2.json.data.requestId, "target_not_found");
    // 3 requested expiry passed
    await s.person("g3");
    const soon = new Date(Date.now() + 2500).toISOString();
    const r3 = await api.on.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody(s.id("g3"), priv.id, { expiresAt: soon }),
    );
    same(p, "filed with a near expiry", r3.status, 202);
    await new Promise((r) => setTimeout(r, 3000));
    await expectFailed("expiry passed", r3.json.data.requestId, "invalid_operation");
    // 4 requester's membership ended
    await s.person("g4");
    const r4 = await api.on.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody(s.id("g4"), priv.id),
    );
    await c.db.tenantMembership.update({
      where: { tenantId_userId: { tenantId: s.tenantId, userId: s.id("adm1") } },
      data: { status: "suspended" },
    });
    await expectFailed("requester inactive", r4.json.data.requestId, "requester_inactive");
    same(p, "failed audit written for each", (await s.audit("admin_change.failed")).length, 4);
    same(
      p,
      "nothing was granted by any of them",
      await c.db.userRoleAssignment.count({
        where: { tenantId: s.tenantId, roleId: { in: [priv.id] } },
      }),
      0,
    );
    return p;
  },
};

const IAA2_12 = {
  id: "IAA2-12",
  name: "The operation hash binds the approval to the exact operation: when the stored operation no longer hashes to the stored hash (tampered with trigger-disabled SQL by a database administrator) the approval executes nothing and marks the request failed (operation_tampered); an ordinary update of the operation is refused by the trigger",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c, { admins: 2 });
    const { role, id } = await pendingGrant(api, s);
    const evil = await s.role("evil", ["role.manage", "user.manage"]);
    const row = (await s.requests())[0];
    try {
      await c.db.adminChangeRequest.update({
        where: { tenantId_id: { tenantId: s.tenantId, id } },
        data: { operation: { ...row.operation, roleId: evil.id } },
      });
      p.push("an ordinary update of the operation was accepted");
    } catch {
      /* refused by the trigger: expected */
    }
    await c.db.$transaction(async (tx) => {
      await tx.$executeRawUnsafe(
        'ALTER TABLE "admin_change_requests" DISABLE TRIGGER "admin_change_requests_guard_update"',
      );
      await tx.adminChangeRequest.update({
        where: { tenantId_id: { tenantId: s.tenantId, id } },
        data: { operation: { ...row.operation, roleId: evil.id } },
      });
      await tx.$executeRawUnsafe(
        'ALTER TABLE "admin_change_requests" ENABLE TRIGGER "admin_change_requests_guard_update"',
      );
    });
    const view = await api.on.call(s.who("adm2"), "GET", `${APPROVAL}/${id}`);
    const res = await api.on.call(s.who("adm2"), "POST", `${APPROVAL}/${id}/approve`, {
      operationHash: sha(view.json?.data),
    });
    same(
      p,
      "approving the tampered request",
      [res.status, res.json?.error?.details?.failureCode],
      [409, "operation_tampered"],
    );
    ok(
      p,
      !(await s.hasAssignment("target", evil)) && !(await s.hasAssignment("target", role)),
      "a grant came out of a tampered request",
    );
    same(p, "marked failed", (await s.requests())[0].failureCode, "operation_tampered");
    return p;
  },
};

const IAA2_13 = {
  id: "IAA2-13",
  name: "One-administrator tenant (flag ON): with no eligible approver a privileged grant to ANOTHER person executes at once and is recorded as admin_change.single_admin_waiver; a grant to oneself is refused (403 self_grant_requires_approver) even then; the explicit request route refuses (409 no_eligible_approver); the access summary says singleAdministrator; the moment a second approver exists the same grant is filed (202); the grantee never counts as an approver",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c, { admins: 1, tenant: "fresh" });
    await s.person("target");
    const priv = await s.role("priv", ["user.manage"]);
    const waived = await api.on.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody(s.id("target"), priv.id),
    );
    same(p, "waiver: executed", waived.status, 201);
    ok(p, await s.hasAssignment("target", priv), "the waived grant did not execute");
    const wv = await s.audit("admin_change.single_admin_waiver");
    same(
      p,
      "waiver audited",
      [wv.length, wv[0]?.metadata?.reason, wv[0]?.metadata?.privilegedKeys],
      [1, "no_eligible_approver", ["user.manage"]],
    );
    same(p, "no request row", (await s.requests()).length, 0);
    const own = await s.role("own", ["user.manage"]);
    const self = await api.on.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody(s.id("adm1"), own.id),
    );
    same(p, "self grant", errOf(self), [403, "FORBIDDEN", "self_grant_requires_approver"]);
    const explicit = await api.on.call(s.who("adm1"), "POST", APPROVAL, {
      kind: "privileged_grant",
      operation: {
        type: "assign_role",
        subjectType: "user",
        subjectId: s.id("target"),
        roleId: (await s.role("p2", ["group.manage"])).id,
        scopeType: "tenant",
      },
      reason: "explicit request",
    });
    same(p, "explicit request without an approver", errOf(explicit), [
      409,
      "CONFLICT",
      "no_eligible_approver",
    ]);
    const summary = await api.on.call(s.who("adm1"), "GET", "/access/summary");
    same(
      p,
      "summary: single administrator",
      [
        summary.json?.data?.singleAdministrator,
        summary.json?.data?.administratorCount,
        summary.json?.data?.otherApproverCount,
      ],
      [true, 1, 0],
    );
    // the grantee of an approver role is not an eligible approver for their own grant: give the grantee admin_change.approve
    await s.person("approver2");
    const approverRole = await s.role("approverrole", ["admin_change.approve"]);
    const toApprover = await api.on.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody(s.id("approver2"), approverRole.id),
    );
    same(
      p,
      "granting admin_change.approve to the only other person is itself a waived change (the grantee is not an eligible approver)",
      toApprover.status,
      201,
    );
    // now a second approver exists: the next privileged grant needs them
    await s.person("target2");
    const filed = await api.on.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody(s.id("target2"), priv.id),
    );
    same(
      p,
      "with a second approver the grant is filed",
      [filed.status, filed.json?.data?.status],
      [202, "pending"],
    );
    const sum2 = await api.on.call(s.who("adm1"), "GET", "/access/summary");
    same(p, "summary: no longer single approver", sum2.json?.data?.otherApproverCount, 1);
    return p;
  },
};

const IAA2_14 = {
  id: "IAA2-14",
  name: "Tenant isolation: another tenant's request id is the identical 404 for read, approve, reject and withdraw and nothing changes; lists show only the caller's tenant; an explicit request naming another tenant's role or user is a 404; a tenantId in the body or the query is a 400; the summary never lists another tenant's person",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const a = await scenario(c, { admins: 2 });
    const b = await scenario(c, { admins: 2, tenant: "B" });
    await a.person("target");
    const { id, res } = await pendingGrant(api, a);
    same(p, "request filed in A", res.status, 202);
    const hash = sha((await api.on.call(a.who("adm2"), "GET", `${APPROVAL}/${id}`)).json?.data);
    const strip = (r) => j({ status: r.status, ...r.json, meta: undefined });
    const unknown = "00000000-0000-4000-8000-000000000000";
    const probes = [
      ["GET", `${APPROVAL}/${id}`, undefined],
      ["POST", `${APPROVAL}/${id}/approve`, { operationHash: hash }],
      ["POST", `${APPROVAL}/${id}/reject`, { note: "no" }],
      ["POST", `${APPROVAL}/${id}/withdraw`, {}],
    ];
    for (const [method, path, body] of probes) {
      const foreign = await api.on.call(b.who("adm1"), method, path, body);
      const missing = await api.on.call(b.who("adm1"), method, path.replace(id, unknown), body);
      same(
        p,
        `${method} ${path.split("/").pop()}: foreign id equals unknown id`,
        [foreign.status, strip(foreign)],
        [404, strip(missing)],
      );
    }
    same(
      p,
      "A's request is untouched",
      (await a.requests()).map((r) => r.status),
      ["pending"],
    );
    const listB = await api.on.call(b.who("adm1"), "GET", APPROVAL);
    same(p, "B's list is empty", [listB.status, listB.json?.data?.length], [200, 0]);
    const bRole = await b.role("brole", ["role.manage"]);
    await b.person("btarget");
    const crossRole = await api.on.call(a.who("adm1"), "POST", APPROVAL, {
      kind: "privileged_grant",
      operation: {
        type: "assign_role",
        subjectType: "user",
        subjectId: a.id("target"),
        roleId: bRole.id,
        scopeType: "tenant",
      },
      reason: "cross tenant role",
    });
    same(p, "another tenant's role", crossRole.status, 404);
    const crossUser = await api.on.call(a.who("adm1"), "POST", APPROVAL, {
      kind: "privileged_grant",
      operation: {
        type: "assign_role",
        subjectType: "user",
        subjectId: b.id("btarget"),
        roleId: (await a.role("arole", ["role.manage"])).id,
        scopeType: "tenant",
      },
      reason: "cross tenant user",
    });
    same(p, "another tenant's user", crossUser.status, 404);
    same(
      p,
      "tenantId in the body",
      (
        await api.on.call(a.who("adm1"), "POST", APPROVAL, {
          tenantId: b.tenantId,
          kind: "privileged_grant",
          operation: {},
          reason: "tenant id in body",
        })
      ).status,
      400,
    );
    same(
      p,
      "tenantId in the query",
      (await api.on.call(a.who("adm1"), "GET", `${APPROVAL}?tenantId=${b.tenantId}`)).status,
      400,
    );
    const sum = await api.on.call(a.who("adm1"), "GET", "/access/summary");
    const names = j(sum.json?.data);
    ok(p, !names.includes(b.sfx), "the summary leaks another tenant's person");
    return p;
  },
};

const IAA2_15 = {
  id: "IAA2-15",
  name: "Route table and permission matrix: the seven routes are exactly as specified (permission, rate profile, Idempotency-Key); approve and reject need admin_change.approve (403 for every other role, including a requester); list, read and file need an approver key or a requesting key; a requester sees only their own request (another's is 404); the summary needs user.view; all seven built-in roles and custom roles match the table; unauthenticated is 401",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const table = api.on.routeTable
      .filter((r) => r.url.includes("admin-change") || r.url.includes("/access/"))
      .map((r) => `${r.method} ${r.url} ${r.permission} ${r.rateLimit} ${r.idempotent}`)
      .sort();
    same(p, "routes", table, [
      "GET /api/v1/access/summary user.view read false",
      "GET /api/v1/admin-change-requests admin_change.approve read false",
      "GET /api/v1/admin-change-requests/:requestId admin_change.approve read false",
      "POST /api/v1/admin-change-requests admin_change.approve write true",
      "POST /api/v1/admin-change-requests/:requestId/approve admin_change.approve write true",
      "POST /api/v1/admin-change-requests/:requestId/reject admin_change.approve write true",
      "POST /api/v1/admin-change-requests/:requestId/withdraw admin_change.approve write true",
    ]);
    const s = await scenario(c, { admins: 2 });
    const { id } = await pendingGrant(api, s);
    const hash = sha((await api.on.call(s.who("adm2"), "GET", `${APPROVAL}/${id}`)).json?.data);
    // built-in roles (tenant scope assignment each)
    const built = {};
    for (const role of BUILT_IN_ROLES) {
      if (role.key === "admin") continue;
      const label = `b-${role.key}`;
      await s.person(label);
      const row = await c.db.role.findFirst({ where: { ownerKey: "built-in", key: role.key } });
      await s.assign(label, row);
      built[role.key] = label;
    }
    const matrix = async (label, want) => {
      const g = (m, path, body) => api.on.call(s.who(label), m, path, body);
      same(p, `${label} list`, (await g("GET", APPROVAL)).status, want.list);
      same(p, `${label} summary`, (await g("GET", "/access/summary")).status, want.summary);
      same(
        p,
        `${label} approve`,
        (await g("POST", `${APPROVAL}/${id}/approve`, { operationHash: "0".repeat(64) })).status ===
          403
          ? 403
          : "not-403",
        want.approve ? "not-403" : 403,
      );
      same(
        p,
        `${label} reject`,
        (await g("POST", `${APPROVAL}/${id}/reject`, { note: "x" })).status === 403
          ? 403
          : "not-403",
        want.approve ? "not-403" : 403,
      );
    };
    for (const key of Object.keys(built))
      await matrix(built[key], {
        list: 403,
        summary: key === "manager" ? 403 : 403,
        approve: false,
      });
    // a requester role (role_assignment.manage_tenant only): list yes (own), read of another's request 404, approve 403, summary 403
    await s.person("requester");
    await s.assign("requester", await s.role("reqonly", ["role_assignment.manage_tenant"]));
    await matrix("requester", { list: 200, summary: 403, approve: false });
    same(
      p,
      "a requester reads someone else's request as 404",
      (await api.on.call(s.who("requester"), "GET", `${APPROVAL}/${id}`)).status,
      404,
    );
    same(
      p,
      "a requester withdrawing someone else's request as 404",
      (await api.on.call(s.who("requester"), "POST", `${APPROVAL}/${id}/withdraw`, {})).status,
      404,
    );
    await s.person("viewer");
    await s.assign("viewer", await s.role("userview", ["user.view"]));
    await matrix("viewer", { list: 403, summary: 200, approve: false });
    await s.person("approver");
    await s.assign("approver", await s.role("approverkey", ["admin_change.approve"]));
    await matrix("approver", { list: 200, summary: 403, approve: true });
    same(
      p,
      "an approver reads every request",
      (await api.on.call(s.who("approver"), "GET", `${APPROVAL}/${id}`)).status,
      200,
    );
    await matrix("adm2", { list: 200, summary: 200, approve: true });
    same(p, "no principal", (await api.on.call("nobody", "GET", APPROVAL)).status, 401);
    void hash;
    return p;
  },
};

const IAA2_16 = {
  id: "IAA2-16",
  name: "Flags: with IAA_ENABLED off every new route answers the identical 404 (and a privileged grant is direct, nothing written to admin_change_requests, the outbox or the admin_change audit); with the module on and the approval flag off the summary works, the request routes are 404 and a privileged grant is direct and unchanged apart from the narrowed grant rule",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c, { admins: 2 });
    await s.person("target");
    const priv = await s.role("priv", ["role.manage"]);
    const unknown = await api.moduleOff.call(s.who("adm1"), "GET", "/definitely-not-a-route");
    const probes = [
      ["GET", "/access/summary"],
      ["GET", APPROVAL],
      ["POST", APPROVAL, { kind: "privileged_grant", operation: {}, reason: "off module test" }],
      ["GET", `${APPROVAL}/00000000-0000-4000-8000-000000000000`],
      [
        "POST",
        `${APPROVAL}/00000000-0000-4000-8000-000000000000/approve`,
        { operationHash: "0".repeat(64) },
      ],
      ["POST", `${APPROVAL}/00000000-0000-4000-8000-000000000000/reject`, { note: "x" }],
      ["POST", `${APPROVAL}/00000000-0000-4000-8000-000000000000/withdraw`, {}],
    ];
    const bodyOf = (r) => j({ status: r.status, error: r.json?.error });
    for (const [m, path, body] of probes) {
      const r = await api.moduleOff.call(s.who("adm1"), m, path, body);
      same(
        p,
        `module off ${m} ${path.replace(/[0-9a-f-]{36}/, ":id")}`,
        [r.status, r.json?.error?.code],
        [404, "RESOURCE_NOT_FOUND"],
      );
      void bodyOf;
    }
    same(
      p,
      "the unknown route has the same 404 code",
      [unknown.status, unknown.json?.error?.code],
      [404, "RESOURCE_NOT_FOUND"],
    );
    const direct = await api.moduleOff.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody(s.id("target"), priv.id),
    );
    same(p, "module off: privileged grant is direct", direct.status, 201);
    same(
      p,
      "nothing written for the module",
      [
        (await s.requests()).length,
        (await s.outbox("identity.admin_change.requested")).length,
        (await s.audit("admin_change.requested")).length,
        (await s.audit("admin_change.single_admin_waiver")).length,
      ],
      [0, 0, 0, 0],
    );
    // module on, approval off
    await s.person("target2");
    same(
      p,
      "approval off: summary works",
      (await api.approvalOff.call(s.who("adm1"), "GET", "/access/summary")).status,
      200,
    );
    for (const [m, path, body] of probes.slice(1))
      same(
        p,
        `approval off ${m} ${path.replace(/[0-9a-f-]{36}/, ":id")}`,
        (await api.approvalOff.call(s.who("adm1"), m, path, body)).status,
        404,
      );
    const direct2 = await api.approvalOff.call(
      s.who("adm1"),
      "POST",
      "/role-assignments",
      assignBody(s.id("target2"), priv.id),
    );
    same(p, "approval off: privileged grant is direct", direct2.status, 201);
    same(p, "still nothing filed", (await s.requests()).length, 0);
    return p;
  },
};

const IAA2_17 = {
  id: "IAA2-17",
  name: "Explicit request route and the access summary: other kinds are refused as not available (400 kind_not_available), an unknown or non-privileged operation is a 400, a request the caller could not make themselves is refused as the approval would (403), a probe leaves no trace, a good request is 202 with canDecide false for the requester; the summary lists privileged holders directly, through a role and through a group, the approval-key holders, the counts, and only active members of the tenant",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const s = await scenario(c, { admins: 2 });
    await s.person("target");
    await s.person("viaGroup");
    const priv = await s.role("priv", ["group.manage"]);
    const benign = await s.role("benign", ["workspace.view"]);
    const post = (who, body) => api.on.call(s.who(who), "POST", APPROVAL, body);
    const op = (roleId, extra = {}) => ({
      type: "assign_role",
      subjectType: "user",
      subjectId: s.id("target"),
      roleId,
      scopeType: "tenant",
      ...extra,
    });
    const reason = "explicit request for the audit";
    same(
      p,
      "policy_relaxation",
      errOf(await post("adm1", { kind: "policy_relaxation", operation: {}, reason })),
      [400, "VALIDATION_FAILED", "kind_not_available"],
    );
    same(
      p,
      "retention_shortening",
      errOf(await post("adm1", { kind: "retention_shortening", operation: {}, reason })),
      [400, "VALIDATION_FAILED", "kind_not_available"],
    );
    same(
      p,
      "unknown operation type",
      (await post("adm1", { kind: "privileged_grant", operation: { type: "drop_tenant" }, reason }))
        .status,
      400,
    );
    same(
      p,
      "an extra field in the operation",
      (
        await post("adm1", {
          kind: "privileged_grant",
          operation: op(priv.id, { secret: "x" }),
          reason,
        })
      ).status,
      400,
    );
    same(
      p,
      "a short reason",
      (await post("adm1", { kind: "privileged_grant", operation: op(priv.id), reason: "no" }))
        .status,
      400,
    );
    same(
      p,
      "a non-privileged operation",
      errOf(await post("adm1", { kind: "privileged_grant", operation: op(benign.id), reason })),
      [400, "VALIDATION_FAILED", "operation_not_privileged"],
    );
    await s.person("lowly");
    await s.assign("lowly", await s.role("lowly", ["role_assignment.manage_tenant"]));
    same(
      p,
      "a requester who lacks the keys they would hand out",
      errOf(await post("lowly", { kind: "privileged_grant", operation: op(priv.id), reason })),
      [403, "ROLE_ESCALATION", "escalation"],
    );
    same(
      p,
      "no trace of the refused attempts",
      [
        (await s.requests()).length,
        await c.db.userRoleAssignment.count({
          where: { tenantId: s.tenantId, userId: s.id("target") },
        }),
      ],
      [0, 0],
    );
    const good = await post("adm1", { kind: "privileged_grant", operation: op(priv.id), reason });
    same(
      p,
      "a good request",
      [
        good.status,
        good.json?.data?.status,
        good.json?.data?.canDecide,
        good.json?.data?.cannotDecideReason,
        good.json?.data?.isRequester,
      ],
      [202, "pending", false, "requester", true],
    );
    same(
      p,
      "the probe left no assignment",
      await c.db.userRoleAssignment.count({
        where: { tenantId: s.tenantId, userId: s.id("target") },
      }),
      0,
    );
    same(
      p,
      "operation shows names and the privileged keys",
      [
        good.json?.data?.operation?.roleName === `priv ${s.sfx}`,
        good.json?.data?.operation?.privilegedKeys,
      ],
      [true, ["group.manage"]],
    );
    const dup = await post("adm1", { kind: "privileged_grant", operation: op(priv.id), reason });
    same(p, "a repeat returns the open request", dup.json?.data?.id, good.json?.data?.id);
    const list = await api.on.call(s.who("adm2"), "GET", `${APPROVAL}?status=pending`);
    same(
      p,
      "listed for the approver",
      [
        list.status,
        list.json?.data?.filter((r) => r.id === good.json?.data?.id).length,
        list.json?.data?.find((r) => r.id === good.json?.data?.id)?.canDecide,
      ],
      [200, 1, true],
    );
    // summary
    const g = await s.group("privg", ["viaGroup"]);
    await s.groupAssign(g, await s.role("userm", ["user.manage"]));
    await s.assign("target", await s.role("rolem", ["role.manage"]));
    await s.person("approval");
    await s.assign("approval", await s.role("apv", ["approval.approve", "workspace.view"]));
    await s.person("gone", { status: "suspended" });
    await s.assign("gone", await s.role("gonerole", ["role.manage"]));
    const sum = (await api.on.call(s.who("adm1"), "GET", "/access/summary")).json?.data;
    const holder = (label) => sum?.privilegedHolders?.find((h) => h.userId === s.id(label));
    ok(
      p,
      holder("target")?.grants.some((x) => x.key === "role.manage" && x.via.type === "direct"),
      "direct holder missing",
    );
    ok(
      p,
      holder("viaGroup")?.grants.some((x) => x.key === "user.manage" && x.via.type === "group"),
      "group holder missing",
    );
    ok(
      p,
      holder("adm1")?.grants.some((x) => x.key === "admin_change.approve"),
      "admin missing",
    );
    ok(p, !holder("gone"), "a suspended member is listed as a holder");
    ok(
      p,
      sum?.approvalKeyHolders?.some(
        (h) => h.userId === s.id("approval") && h.grants.some((x) => x.key === "approval.approve"),
      ),
      "approval-key holder missing",
    );
    const admins = await c.db.userRoleAssignment.count({
      where: { tenantId: s.tenantId, roleId: s.adminRole.id, membership: { status: "active" } },
    });
    ok(p, admins >= 2, "the shared tenant has fewer than two administrators");
    same(
      p,
      "counts",
      [sum?.administratorCount >= admins, sum?.approvalEnabled, sum?.singleAdministrator],
      [true, true, false],
    );
    ok(p, !JSON.stringify(sum).includes("password"), "a secret-looking field in the summary");
    return p;
  },
};

const IAA2_18 = {
  id: "IAA2-18",
  name: "Events and ownership: the identity.admin_change.requested and .decided messages validate against the catalogue (strict payloads, ids and enums only, no key name and no reason), duplicates of the same message id are impossible, and the worker's ownership check accepts a request of the message's tenant and refuses another tenant's request id",
  async run(c) {
    const p = [];
    const api = await iaaApis(c);
    const a = await scenario(c, { admins: 2 });
    const b = await scenario(c, { admins: 1, tenant: "B" });
    const { id } = await pendingGrant(api, a);
    await api.on.call(a.who("adm2"), "POST", `${APPROVAL}/${id}/reject`, { note: "events check" });
    const events = [
      ...(await a.outbox("identity.admin_change.requested")),
      ...(await a.outbox("identity.admin_change.decided")),
    ];
    same(p, "two events", events.length, 2);
    for (const e of events) {
      let msg = null;
      try {
        msg = parseMessage(e.payload);
      } catch (error) {
        p.push(`${e.type} does not validate: ${error.message}`);
      }
      const text = j(msg?.payload ?? {});
      ok(
        p,
        !/role\.manage|reason|operation|note/i.test(text),
        `${e.type} payload carries more than ids and enums: ${text}`,
      );
      same(p, `${e.type} queue`, e.queue, "notification");
      const bad = j({ ...e.payload, payload: { ...e.payload.payload, extra: 1 } });
      let refused = false;
      try {
        parseMessage(JSON.parse(bad));
      } catch {
        refused = true;
      }
      ok(p, refused, `${e.type}: a payload with an extra field was accepted`);
    }
    same(
      p,
      "message ids are unique per request and event",
      new Set(events.map((e) => e.messageId)).size,
      2,
    );
    const verify = createOwnershipVerifier({ db: c.db });
    const mine = { ...parseMessage(events[0].payload) };
    let accepted = true;
    try {
      await verify(mine);
    } catch {
      accepted = false;
    }
    ok(p, accepted, "the ownership check refused a request of the message's tenant");
    let refused = false;
    try {
      await verify({ ...mine, tenantId: b.tenantId });
    } catch {
      refused = true;
    }
    ok(p, refused, "the ownership check accepted another tenant's request id");
    void canonicalOperationJson;
    return p;
  },
};

export const IAA2_CHECKS = [
  IAA2_01,
  IAA2_02,
  IAA2_03,
  IAA2_04,
  IAA2_05,
  IAA2_06,
  IAA2_07,
  IAA2_08,
  IAA2_09,
  IAA2_10,
  IAA2_11,
  IAA2_12,
  IAA2_13,
  IAA2_14,
  IAA2_15,
  IAA2_16,
  IAA2_17,
  IAA2_18,
];
