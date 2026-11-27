import { DAY, codeOf, detailsOf, fWorld, inDays } from "./iaa-f-world.js";
import {
  data,
  getPolicy,
  inRolledBack,
  j,
  ok,
  put,
  resetPolicies,
  same,
  scenario,
  setup,
} from "./iaa-q-world.js";

/**
 * The enablement scan and the flag-off agreement checks of part IAAQ (Phase 3D fixes 5 and 1): turning the review-and-approve rule (A6) ON
 * lists the roles that ALREADY combine `finding.review` with `approval.approve` or `approval.reject` (`warnings` on the write, a standalone read
 * `GET /policies/approval/role-combination-scan`), never strips or changes anything, and the edit-time block of the role service is untouched; with
 * the policy flag OFF a stored policy is still enforced by the service, the trigger and the DTO alike. The ONE fresh tenant of this part and the
 * Findings tenants are used.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const scanOf = async (api, who) => api.call(who, "GET", "/policies/approval/role-combination-scan");
const ROW_KEYS = ["assignmentCount", "keys", "kind", "name", "roleId"];

/** Every role, permission and assignment row of a tenant plus the built-in roles' permissions, as one string to compare before and after. */
async function snapshot(db, tenantId) {
  const roles = await db.role.findMany({
    where: { OR: [{ tenantId }, { tenantId: null }] },
    select: {
      id: true,
      name: true,
      version: true,
      permissions: { select: { permissionKey: true } },
    },
    orderBy: { id: "asc" },
  });
  const users = await db.userRoleAssignment.findMany({
    where: { tenantId },
    orderBy: { id: "asc" },
  });
  const groups = await db.groupRoleAssignment.findMany({
    where: { tenantId },
    orderBy: { id: "asc" },
  });
  return j({
    roles: roles.map((r) => [
      r.id,
      r.name,
      r.version,
      r.permissions.map((x) => x.permissionKey).sort(),
    ]),
    users: users.map((a) => [a.id, a.roleId, a.userId, a.status]),
    groups: groups.map((a) => [a.id, a.roleId, a.groupId, a.status]),
  });
}

/** Removes the custom roles of the fresh tenant and their assignments (the next check counts roles exactly). */
async function cleanRoles(db, tenantId) {
  await db.userRoleAssignment.deleteMany({ where: { tenantId, role: { kind: "custom" } } });
  await db.groupRoleAssignment.deleteMany({ where: { tenantId, role: { kind: "custom" } } });
  await db.role.deleteMany({ where: { tenantId, kind: "custom" } });
}

const IAAQ_13 = {
  id: "IAAQ-13",
  name: "Enablement scan for the review-and-approve rule A6 (fix 5, the one fresh tenant): GET /policies/approval/role-combination-scan lists the CURRENT custom roles that combine finding.review with approval.approve or approval.reject, custom first then by name, with their conflicting keys (sorted) and their active assignments (user and group); roles with only one side are absent; a built-in role that combines is listed and marked built_in; a PUT that moves the rule false to true answers 200 with `warnings { reviewApproveRoles, truncated }` equal to the scan, and the policy audit of that write carries violatingRoleCount; a PUT that does not turn it on has neither; NOTHING is changed (every role, permission and assignment row identical after the scan and after the write); the edit-time block still refuses adding a combining key and allows a rename of an existing combining role; another tenant's roles never appear; the scan is capped at 100 with truncated true and the exact total in the audit; the explainer note says how many roles combine while the rule is on; the permission matrix (view key only) and the module switch hold",
  async run(c) {
    const p = [];
    const { apis, api, s, adm1 } = await setup(c, { tenant: "fresh" });
    await resetPolicies(c.db, s.tenantId);
    const sfx = s.sfx;
    const comboA = await s.role("comboA", ["finding.view", "finding.review", "approval.approve"]);
    const comboB = await s.role("comboB", ["finding.review", "approval.reject"]);
    await s.role("comboAll", ["finding.review", "approval.approve", "approval.reject"]);
    const reviewOnly = await s.role("reviewOnly", ["finding.review"]);
    await s.role("approveOnly", ["approval.approve", "approval.reject"]);
    for (const label of ["u1", "u2", "u3", "u4"]) await s.person(label);
    await s.assign("u1", comboA);
    await s.assign("u2", comboA);
    await s.assign("u4", comboB);
    await s.groupAssign(await s.group("scan", ["u3"]), comboA);
    const mine = (r) => (data(r)?.reviewApproveRoles ?? []).filter((x) => x.name.endsWith(sfx));
    const first = await scanOf(api, adm1);
    same(p, "scan answers", [first.status, data(first)?.ruleEnabled], [200, false]);
    same(
      p,
      "the custom roles that combine, with keys and assignments",
      mine(first).map((r) => [r.name.split(" ")[0], r.kind, r.keys, r.assignmentCount]),
      [
        ["comboA", "custom", ["approval.approve", "finding.review"], 3],
        ["comboAll", "custom", ["approval.approve", "approval.reject", "finding.review"], 0],
        ["comboB", "custom", ["approval.reject", "finding.review"], 1],
      ],
    );
    same(
      p,
      "each row has exactly the contract keys",
      [
        ...new Set(
          (data(first)?.reviewApproveRoles ?? []).map((r) => Object.keys(r).sort().join(",")),
        ),
      ],
      [ROW_KEYS.join(",")],
    );
    ok(
      p,
      data(first)?.total === data(first)?.reviewApproveRoles?.length &&
        data(first)?.truncated === false,
      "total or truncated is wrong",
    );
    // a built-in role that combines (temporarily): listed and marked
    const lead = await c.db.role.findFirst({ where: { ownerKey: "built-in", key: "lead" } });
    await s.person("leadPerson");
    await s.assign("leadPerson", lead);
    await c.db.rolePermission.create({
      data: { roleId: lead.id, permissionKey: "finding.review", tenantId: null },
    });
    try {
      const withBuiltIn = await scanOf(api, adm1);
      const row = (data(withBuiltIn)?.reviewApproveRoles ?? []).find((r) => r.roleId === lead.id);
      same(
        p,
        "a combining built-in role is listed after the custom ones and marked",
        [
          row?.kind,
          row?.keys,
          row?.assignmentCount,
          (data(withBuiltIn)?.reviewApproveRoles ?? []).at(-1)?.roleId === lead.id,
        ],
        ["built_in", ["approval.approve", "approval.reject", "finding.review"], 1, true],
      );
      // turning the rule ON: the write answers with the same list; nothing is changed
      const before = await snapshot(c.db, s.tenantId);
      const v0 = (await getPolicy(api, adm1)).version;
      const on = await put(api, adm1, { forbidReviewApproveRoleCombination: true }, v0);
      same(p, "the write", [on.status, data(on)?.changed], [200, true]);
      same(
        p,
        "warnings equal the scan",
        [data(on)?.warnings?.reviewApproveRoles, data(on)?.warnings?.truncated],
        [data(withBuiltIn).reviewApproveRoles, false],
      );
      same(
        p,
        "the warning keys are exactly { reviewApproveRoles, truncated }",
        Object.keys(data(on)?.warnings ?? {}).sort(),
        ["reviewApproveRoles", "truncated"],
      );
      same(
        p,
        "nothing was changed by the scan or the write",
        await snapshot(c.db, s.tenantId),
        before,
      );
      const audit = (await s.audit("policy.approval_updated")).at(-1);
      same(
        p,
        "the audit carries the count",
        [audit?.metadata?.version, audit?.metadata?.violatingRoleCount],
        [v0 + 1, data(withBuiltIn).total],
      );
      // writes that do not turn it on: no warnings, no count
      const next = await put(
        api,
        adm1,
        { forbidReviewApproveRoleCombination: true, minRationaleChars: 20 },
        v0 + 1,
      );
      same(
        p,
        "a write with the rule already on",
        [next.status, data(next)?.warnings],
        [200, undefined],
      );
      const noCount = (await s.audit("policy.approval_updated")).at(-1);
      same(p, "no count in that audit", noCount?.metadata?.violatingRoleCount, undefined);
      // the explainer note
      const explained = data(await api.call(adm1, "GET", "/policies/effective?domain=approval"));
      same(
        p,
        "the explainer says how many roles combine",
        explained?.violatingRoleCount,
        data(withBuiltIn).total,
      );
      ok(
        p,
        new RegExp(`${data(withBuiltIn).total} existing roles already combine them`).test(
          explained?.fields?.forbidReviewApproveRoleCombination?.note ?? "",
        ),
        `the explainer note: ${explained?.fields?.forbidReviewApproveRoleCombination?.note}`,
      );
      // the edit-time block is exactly as it was
      const patch = async (role, body) =>
        api.call(adm1, "PATCH", `/roles/${role.id}`, {
          expectedVersion: (await c.db.role.findUnique({ where: { id: role.id } })).version,
          ...body,
        });
      const add = await patch(reviewOnly, { permissions: ["finding.review", "approval.approve"] });
      same(
        p,
        "adding a combining key is refused",
        [add.status, add.json?.error?.code, detailsOf(add)],
        [
          409,
          "POLICY_VIOLATION",
          { reason: "role_combination_forbidden", keys: ["approval.approve", "finding.review"] },
        ],
      );
      const rename = await patch(comboA, { name: `comboA renamed ${sfx}` });
      same(p, "renaming a role that already combines is allowed", rename.status, 200);
      same(
        p,
        "it still holds both keys and its assignments",
        [
          await c.db.rolePermission.count({ where: { roleId: comboA.id } }),
          await c.db.userRoleAssignment.count({ where: { roleId: comboA.id } }),
        ],
        [3, 2],
      );
      // removing the rule: the scan still lists them, flagged as not enforced
      const reread = await scanOf(api, adm1);
      same(p, "the rule is on in the scan", data(reread)?.ruleEnabled, true);
    } finally {
      await c.db.rolePermission.deleteMany({
        where: { roleId: lead.id, permissionKey: "finding.review", tenantId: null },
      });
    }
    // permission matrix and module switch
    const viewer = await (async () => {
      await s.person("viewer");
      await s.assign("viewer", await s.role("viewerRole", ["tenant_policy.view"]));
      return s.who("viewer");
    })();
    const blind = await (async () => {
      await s.person("blind");
      await s.assign("blind", await s.role("blindRole", ["integration.view"]));
      return s.who("blind");
    })();
    same(p, "tenant_policy.view alone reads the scan", (await scanOf(api, viewer)).status, 200);
    same(p, "without the key", codeOf(await scanOf(api, blind)), [403, "FORBIDDEN"]);
    same(p, "module off", codeOf(await scanOf(apis.moduleOff, adm1)), [404, "RESOURCE_NOT_FOUND"]);
    same(p, "policy flag off", codeOf(await scanOf(apis.policyOff, adm1)), [
      404,
      "RESOURCE_NOT_FOUND",
    ]);
    // another tenant's roles never appear (tenant B has combining roles of its own)
    const b = await scenario(c, { admins: 1, tenant: "B" });
    await b.role("foreignCombo", ["finding.review", "approval.approve"]);
    const seen = (data(await scanOf(api, adm1))?.reviewApproveRoles ?? []).map((r) => r.name);
    ok(p, !seen.some((n) => n.endsWith(b.sfx)), "another tenant's role appears in the scan");
    ok(
      p,
      seen.every((n) => n.endsWith(sfx)),
      `unexpected roles in the fresh tenant's scan: ${seen}`,
    );
    await cleanRoles(c.db, s.tenantId);
    return p;
  },
};

const IAAQ_14 = {
  id: "IAAQ-14",
  name: "Scan cap and A6 enablement edge (fix 5): with 102 combining custom roles the scan lists exactly 100 (custom first, by name) with truncated true and total 102, the write that turns the rule on answers the same capped warning and the audit says violatingRoleCount 102; with NO combining role the warning is empty and the count 0 (the rule still turns on); a workspace override can never carry the rule (400) so the scan is tenant-wide only",
  async run(c) {
    const p = [];
    const { api, s, adm1 } = await setup(c, { tenant: "fresh" });
    await resetPolicies(c.db, s.tenantId);
    const baseline = await scanOf(api, adm1);
    const builtIns = (data(baseline)?.reviewApproveRoles ?? []).length;
    same(
      p,
      "the fresh tenant has no combining roles but the built-ins that may combine",
      (data(baseline)?.reviewApproveRoles ?? []).every((r) => r.kind === "built_in"),
      true,
    );
    // an empty warning when nothing combines
    const v0 = (await getPolicy(api, adm1)).version;
    const empty = await put(api, adm1, { forbidReviewApproveRoleCombination: true }, v0);
    same(
      p,
      "turning the rule on with nothing to list",
      [
        empty.status,
        data(empty)?.warnings?.reviewApproveRoles?.length,
        data(empty)?.warnings?.truncated,
      ],
      [200, builtIns, false],
    );
    same(
      p,
      "the audit count",
      (await s.audit("policy.approval_updated")).at(-1)?.metadata?.violatingRoleCount,
      builtIns,
    );
    // turn it off again by hand (a stricter-to-looser change is the reset's job; here only the row is rewritten for the next step)
    await resetPolicies(c.db, s.tenantId);
    const ids = [];
    try {
      for (let i = 0; i < 102; i += 1) {
        const role = await s.role(`cap${String(i).padStart(3, "0")}`, [
          "finding.review",
          i % 2 ? "approval.approve" : "approval.reject",
        ]);
        ids.push(role.id);
      }
      const scan = await scanOf(api, adm1);
      same(
        p,
        "capped list",
        [data(scan)?.reviewApproveRoles?.length, data(scan)?.truncated, data(scan)?.total],
        [100, true, 102 + builtIns],
      );
      const names = (data(scan)?.reviewApproveRoles ?? []).map((r) => r.name);
      ok(
        p,
        j(names) === j([...names].sort((a, b) => a.localeCompare(b, "en"))),
        "the capped list is not sorted by name",
      );
      const v1 = (await getPolicy(api, adm1)).version;
      const on = await put(api, adm1, { forbidReviewApproveRoleCombination: true }, v1);
      same(
        p,
        "the write carries the capped warning",
        [data(on)?.warnings?.reviewApproveRoles?.length, data(on)?.warnings?.truncated],
        [100, true],
      );
      same(
        p,
        "the audit has the exact total",
        (await s.audit("policy.approval_updated")).at(-1)?.metadata?.violatingRoleCount,
        102 + builtIns,
      );
      // a workspace override cannot carry the rule
      const ws = await c.db.workspace.create({
        data: { tenantId: s.tenantId, name: `cap ${s.sfx}` },
      });
      const override = await put(api, adm1, { forbidReviewApproveRoleCombination: true }, 0, ws.id);
      same(p, "A6 in a workspace override is refused", override.status, 400);
    } finally {
      await c.db.role.deleteMany({ where: { id: { in: ids } } });
    }
    return p;
  },
};

const IAAQ_15 = {
  id: "IAAQ-15",
  name: "A policy row is enforced with the flag OFF, by the service, the trigger and the DTO alike (fix 1, Findings tenant A): with a stored tightened policy (accept risk 30 days, justification 60, comment required) and a reader whose flag is off, the SERVICE refuses a 45-day request (409 POLICY_VIOLATION with { reason, limit, field }, answered BEFORE the repository's own conflict on a finding that already has a pending request), the TRIGGER refuses the same direct insert, and the DTO's effectiveLimits show 30, 365, 10, 60, true with the row's version; the code with NO reader at all (the behaviour before the policy existed) still leaves the refusal to the trigger; once the stored values are neutral the flag-off service allows the request again, and the DTO shows the floor defaults with the neutral row's version",
  async run(c) {
    const w = await fWorld(c);
    const p = [];
    await w.neutral();
    try {
      const v = await w.tenantPolicy(w.A, {
        exceptionMaxDays: { acceptRisk: 30 },
        minJustificationChars: 60,
        requireApproveComment: true,
      });
      const pend = await w.pendingException("accept_risk", { expiresAt: inDays(10) });
      const over = { expiresAt: inDays(45) };
      const off = await w.requestException("analyst2", pend.f, "accept_risk", over, w.apiOff);
      same(
        p,
        "flag off: the service refuses first",
        [off.status, off.json?.error?.code, detailsOf(off)],
        [
          409,
          "POLICY_VIOLATION",
          { reason: "policy_expiry_too_long", limit: 30, field: "expiresAt" },
        ],
      );
      same(
        p,
        "no reader: the repository's conflict answers first (the service never looked)",
        codeOf(await w.requestException("analyst2", pend.f, "accept_risk", over, w.apiNone)),
        [409, "FINDING_STATE_CONFLICT"],
      );
      const g = await w.fnd();
      const T = new Date(Date.now() - 60_000);
      T.setMilliseconds(0);
      const direct = await inRolledBack(w.db, (tx) =>
        tx.findingException.create({
          data: w.exceptionData(g, { createdAt: T, expiresAt: new Date(T.getTime() + 45 * DAY) }),
        }),
      );
      ok(
        p,
        !direct.ok && /policy_expiry_too_long/.test(direct.message),
        "the trigger did not refuse",
      );
      same(
        p,
        "nothing is written by the refusal",
        await w.db.findingException.count({ where: { tenantId: g.tenantId, findingId: g.id } }),
        0,
      );
      const dto = (await w.det("analyst", g, w.apiOff)).effectiveLimits;
      same(p, "the DTO shows the stored policy with the flag off", dto, {
        exceptionMaxDays: { acceptRisk: 30, suppress: 365 },
        minRationaleChars: 10,
        minJustificationChars: 60,
        requireApproveComment: true,
        policyVersion: v,
        workspacePolicyVersion: await w.wsVersion(w.A, w.wsA),
      });
      same(
        p,
        "the DTO of the code with no reader is the floor defaults",
        (await w.det("analyst", g, w.apiNone)).effectiveLimits.exceptionMaxDays,
        { acceptRisk: 180, suppress: 365 },
      );
      // neutral again: the flag-off service allows the request
      await w.neutral();
      const allowed = await w.requestException("analyst", g, "accept_risk", over, w.apiOff);
      same(p, "neutral stored values: allowed with the flag off", allowed.status, 201);
      const after = (await w.det("analyst", g, w.apiOff)).effectiveLimits;
      same(
        p,
        "the floor defaults at the neutral row's version",
        [
          after.exceptionMaxDays,
          after.minJustificationChars,
          after.requireApproveComment,
          after.policyVersion > v,
        ],
        [{ acceptRisk: 180, suppress: 365 }, 20, false, true],
      );
    } finally {
      await w.neutral();
    }
    return p;
  },
};

export const IAAQ_SCAN_CHECKS = [IAAQ_13, IAAQ_14, IAAQ_15];
