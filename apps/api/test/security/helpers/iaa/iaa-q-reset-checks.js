import { BUILT_IN_ROLES } from "@qmentisai/shared";
import {
  NOTE,
  approve,
  codeOf,
  data,
  freshTenant,
  getPolicy,
  j,
  ok,
  outboxOf,
  policyApis,
  put,
  readerOf,
  reset,
  resetPolicies,
  same,
  scenario,
  setup,
  sorted,
  versionRows,
  workspaceOf,
} from "./iaa-q-world.js";
import { writeRawPolicy } from "./iaa-p-world.js";

/**
 * The reset checks of part IAAQ (Phase 3D fix 1; docs/modules/identity-access-admin/AS_BUILT_P3D.md): `POST /policies/approval/reset` and
 * `POST /workspaces/{id}/policies/approval/reset` are the way back from a policy. They go through the EXISTING relaxation machinery (a second
 * administrator, the base version, the single-administrator waiver), answer 200 `{ changed: false }` when the policy already equals the
 * defaults, and work while `IAA_POLICY_APPROVAL_ENABLED` is OFF. The shared and B tenants of the IAA scenarios and ONE fresh tenant are used.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const tenantRoute = "POST /api/v1/policies/approval/reset";
const workspaceRoute = "POST /api/v1/workspaces/:workspaceId/policies/approval/reset";
const scanRoute = "GET /api/v1/policies/approval/role-combination-scan";

/** A person holding a fresh custom role with exactly `keys` (tenant-scope assignment). */
async function persona(s, label, keys) {
  await s.person(label);
  await s.assign(label, await s.role(label, keys));
  return s.who(label);
}
async function builtIn(c, s, label, key) {
  await s.person(label);
  await s.assign(label, await c.db.role.findFirst({ where: { ownerKey: "built-in", key } }));
  return s.who(label);
}

const IAAQ_01 = {
  id: "IAAQ-01",
  name: "Reset routes, permission matrix and tenant isolation (fix 1): both reset routes and the role scan are in the route table with the documented key (approval_policy.manage, idempotent; tenant_policy.view); for the seven built-in roles AND custom roles the reset answers 200 (changed false at the defaults) only with approval_policy.manage and 403 otherwise (Manager 403: it reads the policy and cannot reset it), the scan answers 200 only with tenant_policy.view; an unknown workspace is 404 and so is a workspace of ANOTHER tenant, and nothing of the other tenant is touched; a tenantId in the body, a missing or short note and a negative version are 400; with IAA_ENABLED off both reset routes and the scan answer the identical 404",
  async run(c) {
    const p = [];
    const { apis, api, s } = await setup(c);
    const table = Object.fromEntries(api.routeTable.map((r) => [`${r.method} ${r.url}`, r]));
    for (const [key, permission, idempotent] of [
      [tenantRoute, "approval_policy.manage", true],
      [workspaceRoute, "approval_policy.manage", true],
      [scanRoute, "tenant_policy.view", false],
    ]) {
      const row = table[key];
      ok(p, Boolean(row), `route missing: ${key}`);
      if (row) {
        same(p, `${key} permission`, row.permission, permission);
        same(p, `${key} idempotent`, row.idempotent, idempotent);
        same(p, `${key} audience`, row.audience, "tenant");
      }
    }
    const ws = await workspaceOf(c, s, "reset-matrix");
    const actors = [];
    for (const role of BUILT_IN_ROLES)
      actors.push({
        label: `built-in ${role.key}`,
        who: await builtIn(c, s, `b-${role.key}`, role.key),
        keys: role.permissions,
      });
    for (const [label, keys] of [
      ["tenant_policy.view only", ["tenant_policy.view"]],
      ["approval_policy.manage only", ["approval_policy.manage"]],
      ["workspace policy.manage only", ["policy.manage", "workspace.view", "policy.view"]],
      ["nothing policy related", ["integration.view"]],
    ])
      actors.push({
        label: `custom ${label}`,
        who: await persona(s, `c${actors.length}`, keys),
        keys,
      });
    const v0 = (await getPolicy(api, s.who("adm1"))).version;
    const w0 = (await getPolicy(api, s.who("adm1"), ws.id)).version;
    for (const { label, who, keys } of actors) {
      const manage = keys.includes("approval_policy.manage") ? 200 : 403;
      const view = keys.includes("tenant_policy.view") ? 200 : 403;
      for (const [route, response, want] of [
        ["reset", await reset(api, who, v0), manage],
        ["reset workspace", await reset(api, who, w0, ws.id), manage],
        ["scan", await api.call(who, "GET", "/policies/approval/role-combination-scan"), view],
      ])
        if (response.status !== want)
          p.push(
            `${label}: ${route} answered ${response.status} ${response.json?.error?.code ?? ""}, want ${want}`,
          );
    }
    const manager = actors.find((a) => a.label === "built-in manager").who;
    same(p, "Manager cannot reset", codeOf(await reset(api, manager, v0)), [403, "FORBIDDEN"]);
    const adm1 = s.who("adm1");
    // unknown and foreign workspaces: the identical 404
    const b = await scenario(c, { admins: 1, tenant: "B" });
    await resetPolicies(c.db, b.tenantId);
    const foreign = await workspaceOf(c, b, "foreign");
    await writeRawPolicy(c.db, {
      tenantId: b.tenantId,
      userId: b.id("adm1"),
      values: { minRationaleChars: 40 },
    });
    await writeRawPolicy(c.db, {
      tenantId: b.tenantId,
      userId: b.id("adm1"),
      workspaceId: foreign.id,
      values: { minRationaleChars: 50 },
    });
    const bVersions = async () => [
      await c.db.tenantPolicy.findUnique({
        where: { tenantId_domain: { tenantId: b.tenantId, domain: "approval" } },
      }),
      await c.db.workspacePolicyOverride.findUnique({
        where: {
          tenantId_workspaceId_domain: {
            tenantId: b.tenantId,
            workspaceId: foreign.id,
            domain: "approval",
          },
        },
      }),
    ];
    const bBefore = j((await bVersions()).map((r) => [r.version, r.values]));
    const unknown = await reset(api, adm1, 0, "00000000-0000-4000-8000-00000000dead");
    const other = await reset(api, adm1, 1, foreign.id);
    same(p, "unknown workspace", codeOf(unknown), [404, "RESOURCE_NOT_FOUND"]);
    same(
      p,
      "another tenant's workspace is the identical 404",
      [codeOf(other), j(other.json?.error)],
      [codeOf(unknown), j(unknown.json?.error)],
    );
    const own = await reset(api, adm1, v0);
    same(p, "own tenant answers", [own.status, data(own)?.changed], [200, false]);
    same(
      p,
      "the other tenant's policy rows are untouched",
      j((await bVersions()).map((r) => [r.version, r.values])),
      bBefore,
    );
    await resetPolicies(c.db, b.tenantId);
    // validation
    for (const [label, body] of [
      ["tenantId in the body", { expectedVersion: v0, changeNote: NOTE, tenantId: b.tenantId }],
      ["no note", { expectedVersion: v0 }],
      ["short note", { expectedVersion: v0, changeNote: "abc" }],
      ["negative version", { expectedVersion: -1, changeNote: NOTE }],
      ["no version", { changeNote: NOTE }],
      ["values in the body", { expectedVersion: v0, changeNote: NOTE, values: {} }],
    ])
      same(
        p,
        `validation: ${label}`,
        codeOf(await api.call(adm1, "POST", "/policies/approval/reset", body)),
        [400, "VALIDATION_FAILED"],
      );
    // the module off: the identical 404 on all three routes
    const off = apis.moduleOff;
    const answers = [
      await reset(off, adm1, v0),
      await reset(off, adm1, w0, ws.id),
      await off.call(adm1, "GET", "/policies/approval/role-combination-scan"),
    ];
    for (const r of answers) same(p, "IAA_ENABLED off", codeOf(r), [404, "RESOURCE_NOT_FOUND"]);
    ok(
      p,
      new Set(answers.map((r) => j(r.json?.error))).size === 1,
      "the three module-off answers differ",
    );
    return p;
  },
};

const IAAQ_02 = {
  id: "IAAQ-02",
  name: "The reset is a relaxation (fix 1): undoing a tightened policy answers 202 { requestId } and changes NOTHING (policy, version, history, event); the request is a policy_relaxation with EMPTY nextValues, the base version and reset true, a second identical reset returns the open request, the requester cannot decide it (403) and a second administrator can; the approval applies it in ONE transaction: stored values {} at version+1, a version row linked to the request with the requester's note, the audit policy.approval_reset (reset true, request id, approver, tightened/relaxed lists, never policy.approval_updated) and ONE policy.updated event; the effective policy is the floor defaults again",
  async run(c) {
    const p = [];
    const { api, s, adm1, adm2 } = await setup(c);
    const v0 = (await getPolicy(api, adm1)).version;
    const tight = await put(
      api,
      adm1,
      {
        exceptionMaxDays: { acceptRisk: 30, suppress: 100 },
        minRationaleChars: 40,
        requireApproveComment: true,
      },
      v0,
    );
    same(p, "setup tightening", tight.status, 200);
    const v = data(tight).version;
    const rows0 = (await versionRows(c, s.tenantId)).length;
    const events0 = (await outboxOf(c, s.tenantId)).length;
    const filed = await reset(api, adm1, v);
    same(
      p,
      "reset of a tightened policy",
      [filed.status, data(filed)?.kind],
      [202, "policy_relaxation"],
    );
    const requestId = data(filed)?.requestId;
    ok(p, typeof requestId === "string", "no request id");
    same(
      p,
      "nothing changed yet",
      [
        (await getPolicy(api, adm1)).version,
        (await versionRows(c, s.tenantId)).length,
        (await outboxOf(c, s.tenantId)).length,
        sorted((await getPolicy(api, adm1)).values),
      ],
      [
        v,
        rows0,
        events0,
        sorted({
          exceptionMaxDays: { acceptRisk: 30, suppress: 100 },
          minRationaleChars: 40,
          requireApproveComment: true,
        }),
      ],
    );
    const row = (await s.requests()).find((r) => r.id === requestId);
    same(
      p,
      "the request",
      [row?.kind, row?.status, sorted(row?.operation)],
      [
        "policy_relaxation",
        "pending",
        sorted({
          type: "policy_relaxation",
          domain: "approval",
          scopeType: "tenant",
          workspaceId: null,
          baseVersion: v,
          nextValues: {},
          reset: true,
        }),
      ],
    );
    const again = await reset(api, adm1, v);
    same(
      p,
      "the same reset again returns the open request",
      [again.status, data(again)?.requestId],
      [202, requestId],
    );
    const own = await approve(api, adm1, requestId);
    same(p, "the requester cannot decide", own.status, 403);
    const decided = await approve(api, adm2, requestId);
    same(p, "a second administrator approves", decided.status, 200);
    const after = await getPolicy(api, adm1);
    same(
      p,
      "stored values are empty at the next version",
      [after.values, after.version, after.effective.values.exceptionMaxDays],
      [{}, v + 1, { acceptRisk: 180, suppress: 365 }],
    );
    const last = (await versionRows(c, s.tenantId)).at(-1);
    same(
      p,
      "the version row",
      [last?.version, last?.values, last?.adminChangeRequestId, last?.changeNote],
      [v + 1, {}, requestId, NOTE],
    );
    const audits = await s.audit("policy.approval_reset");
    const audit = audits.at(-1);
    same(
      p,
      "the reset audit",
      [
        audits.length,
        audit?.metadata?.reset,
        audit?.metadata?.adminChangeRequestId,
        audit?.metadata?.approvedByUserId,
        audit?.metadata?.version,
        audit?.metadata?.viaFlagOff,
      ],
      [1, true, requestId, s.id("adm2"), v + 1, undefined],
    );
    ok(
      p,
      (audit?.metadata?.relaxed ?? []).includes("exceptionMaxDays.acceptRisk") &&
        (audit?.metadata?.relaxed ?? []).includes("minRationaleChars"),
      `the reset audit does not list the relaxed fields: ${j(audit?.metadata?.relaxed)}`,
    );
    same(
      p,
      "no policy.approval_updated for the reset version",
      (await s.audit("policy.approval_updated")).filter((a) => a.metadata?.version === v + 1)
        .length,
      0,
    );
    same(
      p,
      "one policy.updated event for the reset",
      (await outboxOf(c, s.tenantId)).length,
      events0 + 1,
    );
    return p;
  },
};

const IAAQ_03 = {
  id: "IAAQ-03",
  name: "The reset is bound to the version it was requested against (fix 1): a reset against a stale expectedVersion is 409 POLICY_VERSION_CONFLICT and files nothing; a filed reset approved after ANOTHER write moved the policy is 409 POLICY_VERSION_CHANGED, the request is marked failed (policy_version_changed) and the later write stands; a reset of a workspace override is bound the same way",
  async run(c) {
    const p = [];
    const { api, s, adm1, adm2 } = await setup(c);
    const ws = await workspaceOf(c, s, "reset-bound");
    const v0 = (await getPolicy(api, adm1)).version;
    const t = await put(api, adm1, { exceptionMaxDays: { acceptRisk: 60 } }, v0);
    const v = data(t).version;
    const requests0 = (await s.requests()).length;
    const stale = await reset(api, adm1, v - 1);
    same(p, "stale expectedVersion", codeOf(stale), [409, "POLICY_VERSION_CONFLICT"]);
    same(
      p,
      "the conflict carries the current version",
      stale.json?.error?.details?.currentVersion,
      v,
    );
    same(p, "nothing was filed", (await s.requests()).length, requests0);
    // a filed reset, then another write moves the version
    const filed = await reset(api, adm1, v);
    const requestId = data(filed)?.requestId;
    const later = await put(api, adm2, { exceptionMaxDays: { acceptRisk: 20 } }, v);
    same(p, "a later tightening", [later.status, data(later)?.version], [200, v + 1]);
    const refused = await approve(api, adm2, requestId);
    same(p, "approval of the stale reset", codeOf(refused), [409, "POLICY_VERSION_CHANGED"]);
    const row = (await s.requests()).find((r) => r.id === requestId);
    same(
      p,
      "the request failed",
      [row?.status, row?.failureCode],
      ["failed", "policy_version_changed"],
    );
    const now = await getPolicy(api, adm1);
    same(
      p,
      "the later write stands",
      [now.version, now.values],
      [v + 1, { exceptionMaxDays: { acceptRisk: 20 } }],
    );
    same(p, "no reset audit", (await s.audit("policy.approval_reset")).length, 0);
    // a workspace override
    const w1 = await put(api, adm1, { exceptionMaxDays: { acceptRisk: 10 } }, 0, ws.id);
    same(p, "override created", w1.status, 200);
    const wFiled = await reset(api, adm1, 1, ws.id);
    same(p, "workspace reset filed", wFiled.status, 202);
    const wLater = await put(api, adm2, { exceptionMaxDays: { acceptRisk: 5 } }, 1, ws.id);
    same(p, "override tightened again", wLater.status, 200);
    same(
      p,
      "approval of the stale workspace reset",
      codeOf(await approve(api, adm2, data(wFiled)?.requestId)),
      [409, "POLICY_VERSION_CHANGED"],
    );
    same(
      p,
      "the workspace override keeps the later write",
      (await getPolicy(api, adm1, ws.id)).values,
      { exceptionMaxDays: { acceptRisk: 5 } },
    );
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAQ_04 = {
  id: "IAAQ-04",
  name: "A policy that already equals the defaults answers 200 { changed: false } (fix 1): with no policy row (version 0) and with a stored row that is empty, the reset writes nothing (no version row, no audit, no event, no request) and the response carries the unchanged version; a stored row that holds only a value EQUAL to the floor default is not 'already at the defaults' by its stored values and is reset at once as a non-relaxation (200 changed true, no request)",
  async run(c) {
    const p = [];
    const { api, s, adm1 } = await setup(c);
    const rows0 = (await versionRows(c, s.tenantId)).length;
    const events0 = (await outboxOf(c, s.tenantId)).length;
    const requests0 = (await s.requests()).length;
    const none = await reset(api, adm1, (await getPolicy(api, adm1)).version);
    same(
      p,
      "no row yet",
      [
        none.status,
        data(none)?.changed,
        data(none)?.values,
        data(none)?.tightened,
        data(none)?.relaxed,
      ],
      [200, false, {}, [], []],
    );
    // a stored empty row (a reset policy)
    await writeRawPolicy(c.db, { tenantId: s.tenantId, userId: s.id("adm1"), values: {} });
    const version = (await getPolicy(api, adm1)).version;
    const empty = await reset(api, adm1, version);
    same(
      p,
      "an empty stored row",
      [empty.status, data(empty)?.changed, data(empty)?.version],
      [200, false, version],
    );
    same(
      p,
      "nothing was written",
      [
        (await versionRows(c, s.tenantId)).length,
        (await outboxOf(c, s.tenantId)).length,
        (await s.requests()).length,
        (await s.audit("policy.approval_reset")).length,
      ],
      [rows0, events0, requests0, 0],
    );
    // a stored value equal to the floor default: effective policy unchanged, so not a relaxation: reset at once
    await writeRawPolicy(c.db, {
      tenantId: s.tenantId,
      userId: s.id("adm1"),
      values: { exceptionMaxDays: { acceptRisk: 180 } },
    });
    const equal = (await getPolicy(api, adm1)).version;
    const done = await reset(api, adm1, equal);
    same(
      p,
      "a stored value equal to the default is cleared at once",
      [done.status, data(done)?.changed, data(done)?.version],
      [200, true, equal + 1],
    );
    same(p, "no request was filed", (await s.requests()).length, requests0);
    same(p, "stored values now empty", (await getPolicy(api, adm1)).values, {});
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAQ_05 = {
  id: "IAAQ-05",
  name: "The single-administrator waiver and the approval flag off (fix 1): on the fresh one-administrator tenant a reset of a tightened policy applies at once (200 changed true), audited as policy.approval_reset with singleAdminWaiver and as admin_change.single_admin_waiver, no request row; with a SECOND administrator it is a 202 request again; with IAA_ADMIN_CHANGE_APPROVAL_ENABLED OFF (no second administrator can exist) the reset by an approval_policy.manage holder is applied DIRECTLY and ALWAYS audited with viaFlagOff true, while a relaxing PUT stays refused 409 relaxation_requires_admin_change_approval",
  async run(c) {
    const p = [];
    const apis = await policyApis(c);
    const fresh = await freshTenant(c);
    const api = apis.on;
    // a tenant with NO policy row: a reader whose flag is off answers the floor defaults, with no version, and reads nothing from a row
    const noRows = await readerOf(c.db, {
      policyApprovalEnabled: false,
      workspaceOverridesEnabled: false,
    }).getEffectiveApprovalPolicy({ tenantId: fresh.tenantId });
    same(
      p,
      "no policy rows, flag off: the floor defaults",
      [
        noRows.values.exceptionMaxDays,
        noRows.values.minRationaleChars,
        noRows.versions,
        noRows.rows,
      ],
      [
        { acceptRisk: 180, suppress: 365 },
        10,
        { tenant: null, workspace: null },
        { tenant: null, workspace: null },
      ],
    );
    const adm1 = fresh.who("adm1");
    const t = await put(api, adm1, { exceptionMaxDays: { acceptRisk: 30 } }, 0);
    same(p, "tightening", [t.status, data(t)?.version], [200, 1]);
    const done = await reset(api, adm1, 1);
    same(
      p,
      "reset by the only administrator",
      [done.status, data(done)?.changed, data(done)?.version],
      [200, true, 2],
    );
    same(p, "stored values empty", (await getPolicy(api, adm1)).values, {});
    const audit = (await fresh.audit("policy.approval_reset")).at(-1);
    same(
      p,
      "reset audit marks the waiver",
      [audit?.metadata?.reset, audit?.metadata?.singleAdminWaiver, audit?.metadata?.viaFlagOff],
      [true, true, undefined],
    );
    const waiver = (await fresh.audit("admin_change.single_admin_waiver")).at(-1);
    same(
      p,
      "waiver audit",
      [waiver?.metadata?.operationType, waiver?.metadata?.reason],
      ["policy_relaxation", "no_eligible_approver"],
    );
    same(p, "no request row", (await fresh.requests()).length, 0);
    // a second administrator: the reset is a request again
    await fresh.person("adm2");
    await fresh.assign("adm2", fresh.adminRole);
    await put(api, adm1, { exceptionMaxDays: { acceptRisk: 30 } }, 2);
    const needsSecond = await reset(api, adm1, 3);
    same(p, "with a second administrator", needsSecond.status, 202);
    // the approval flag off: direct, always audited as viaFlagOff
    const { apis: shared, s, adm1: a1 } = await setup(c);
    const off = shared.approvalOff;
    const v0 = (await getPolicy(off, a1)).version;
    const tighten = await put(off, a1, { exceptionMaxDays: { acceptRisk: 30 } }, v0);
    same(p, "tightening still works", tighten.status, 200);
    const relax = await put(
      off,
      a1,
      { exceptionMaxDays: { acceptRisk: 90 } },
      data(tighten).version,
    );
    same(p, "a relaxing PUT is refused with the flag off", codeOf(relax), [409, "CONFLICT"]);
    same(
      p,
      "the refusal names the mechanism",
      relax.json?.error?.details?.reason,
      "relaxation_requires_admin_change_approval",
    );
    const direct = await reset(off, a1, data(tighten).version);
    same(
      p,
      "the reset is applied directly",
      [direct.status, data(direct)?.changed, data(direct)?.version],
      [200, true, data(tighten).version + 1],
    );
    same(p, "stored values empty", (await getPolicy(off, a1)).values, {});
    const flagged = (await s.audit("policy.approval_reset")).at(-1);
    same(
      p,
      "audited as viaFlagOff",
      [
        flagged?.metadata?.reset,
        flagged?.metadata?.viaFlagOff,
        flagged?.metadata?.relaxed?.length > 0,
      ],
      [true, true, true],
    );
    same(p, "no request was filed", (await s.requests()).length, 0);
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAQ_06 = {
  id: "IAAQ-06",
  name: "Workspace override reset (fix 1): resetting an override is a relaxation (202), approved by a second administrator it clears ONLY that workspace's override (stored values {}, version+1, a version row with scope key the workspace, audit policy.workspace_override_reset with the workspace id, one policy.updated event naming the workspace), the organization policy and another workspace's override are untouched, the effective policy of the workspace falls back to the organization's; a reset of an override that does not exist is 200 changed false",
  async run(c) {
    const p = [];
    const { api, s, adm1, adm2 } = await setup(c);
    const ws = await workspaceOf(c, s, "reset-override");
    const other = await workspaceOf(c, s, "keeps-override");
    const t = await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 90 } },
      (await getPolicy(api, adm1)).version,
    );
    await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 30 }, requireApproveComment: true },
      0,
      ws.id,
    );
    await put(api, adm1, { minRationaleChars: 50 }, 0, other.id);
    const none = await reset(api, adm1, 0, (await workspaceOf(c, s, "no-override")).id);
    same(p, "no override: nothing to reset", [none.status, data(none)?.changed], [200, false]);
    const events0 = (await outboxOf(c, s.tenantId)).length;
    const filed = await reset(api, adm1, 1, ws.id);
    same(
      p,
      "override reset is a request",
      [filed.status, data(filed)?.kind],
      [202, "policy_relaxation"],
    );
    const row = (await s.requests()).find((r) => r.id === data(filed)?.requestId);
    same(
      p,
      "the request names the workspace and an empty value set",
      [
        row?.operation?.scopeType,
        row?.operation?.workspaceId,
        row?.operation?.nextValues,
        row?.operation?.reset,
      ],
      ["workspace", ws.id, {}, true],
    );
    same(
      p,
      "nothing changed yet",
      [(await getPolicy(api, adm1, ws.id)).version, (await outboxOf(c, s.tenantId)).length],
      [1, events0],
    );
    same(p, "approval", (await approve(api, adm2, data(filed).requestId)).status, 200);
    const after = await getPolicy(api, adm1, ws.id);
    same(
      p,
      "the override is empty at version 2",
      [after.values, after.version, after.effective.values.exceptionMaxDays.acceptRisk],
      [{}, 2, 90],
    );
    same(
      p,
      "the organization policy and the other override are untouched",
      [
        (await getPolicy(api, adm1)).values,
        (await getPolicy(api, adm1)).version,
        (await getPolicy(api, adm1, other.id)).values,
      ],
      [{ exceptionMaxDays: { acceptRisk: 90 } }, data(t).version, { minRationaleChars: 50 }],
    );
    const last = (await versionRows(c, s.tenantId, ws.id)).at(-1);
    same(
      p,
      "the version row",
      [last?.version, last?.values, last?.adminChangeRequestId],
      [2, {}, data(filed).requestId],
    );
    const audit = (await s.audit("policy.workspace_override_reset")).at(-1);
    same(
      p,
      "the audit",
      [
        audit?.targetId,
        audit?.metadata?.scopeKey,
        audit?.metadata?.reset,
        audit?.metadata?.version,
      ],
      [ws.id, ws.id, true, 2],
    );
    same(p, "no tenant reset audit", (await s.audit("policy.approval_reset")).length, 0);
    same(p, "one more policy.updated event", (await outboxOf(c, s.tenantId)).length, events0 + 1);
    const event = (await outboxOf(c, s.tenantId)).at(-1);
    same(p, "the event names the workspace", event?.payload?.workspaceId, ws.id);
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAQ_07 = {
  id: "IAAQ-07",
  name: "THE FLAG IS A RELEASE GATE, NOT A KILL-SWITCH (fix 1): with IAA_POLICY_APPROVAL_ENABLED off the policy routes (read, write, validate, versions, explainer, workspace, scan) answer the identical 404 and nothing new can be written, but a stored row is still read by the effective-policy reader at the service layer (flag off and flag on answer the SAME effective policy for a tenant WITH rows, the floor defaults for a tenant with NO rows), the reset still works with the policy flag off (IAA_ENABLED only, and the workspace reset with the override flag off), and the same reset after approval restores the floor defaults",
  async run(c) {
    const p = [];
    const { apis, s, adm1, adm2 } = await setup(c);
    const on = apis.on;
    const off = apis.policyOff;
    const ws = await workspaceOf(c, s, "flag-off");
    await put(
      on,
      adm1,
      { exceptionMaxDays: { acceptRisk: 45 }, requireApproveComment: true },
      (await getPolicy(on, adm1)).version,
    );
    await put(on, adm1, { minRationaleChars: 50 }, 0, ws.id);
    const probes = [
      ["GET", "/policies/approval"],
      ["PUT", "/policies/approval", { values: {}, expectedVersion: 1, changeNote: TIGHT_NOTE }],
      ["POST", "/policies/approval/validate", { values: {} }],
      ["GET", "/policies/approval/versions"],
      ["GET", "/policies/effective?domain=approval"],
      ["GET", "/policies/approval/role-combination-scan"],
      ["GET", `/workspaces/${ws.id}/policies/approval`],
      [
        "PUT",
        `/workspaces/${ws.id}/policies/approval`,
        { values: {}, expectedVersion: 1, changeNote: TIGHT_NOTE },
      ],
    ];
    const bodies = [];
    for (const [method, path, body] of probes) {
      const r = await off.call(adm1, method, path, body);
      same(p, `flag off: ${method} ${path}`, codeOf(r), [404, "RESOURCE_NOT_FOUND"]);
      bodies.push(j(r.json?.error));
    }
    ok(p, new Set(bodies).size === 1, "the flag-off 404s are not identical");
    // the rows are enforced by the reader with the flag off, identically to the flag on
    const readers = {
      on: readerOf(c.db, { policyApprovalEnabled: true, workspaceOverridesEnabled: true }),
      off: readerOf(c.db, { policyApprovalEnabled: false, workspaceOverridesEnabled: false }),
    };
    const view = async (r, workspaceId) => {
      const x = await r.getEffectiveApprovalPolicy({ tenantId: s.tenantId, workspaceId });
      return { values: x.values, versions: x.versions, enabled: x.enabled };
    };
    const onView = await view(readers.on, ws.id);
    const offView = await view(readers.off, ws.id);
    same(
      p,
      "flag off reads the rows: same values and versions as flag on (only `enabled` differs)",
      [offView.values, offView.versions, offView.enabled],
      [onView.values, onView.versions, false],
    );
    same(
      p,
      "the values are the stored policy",
      [
        offView.values.exceptionMaxDays.acceptRisk,
        offView.values.minRationaleChars,
        offView.values.requireApproveComment,
      ],
      [45, 50, true],
    );
    // a tenant with NO rows: the floor defaults, unchanged
    const empty = await scenario(c, { admins: 1, tenant: "B" });
    await resetPolicies(c.db, empty.tenantId);
    // (B may hold a neutral row from other checks: its stored values are empty, so the effective policy is the floor defaults either way)
    const none = await readers.off.getEffectiveApprovalPolicy({ tenantId: empty.tenantId });
    same(p, "neutral tenant: the floor defaults", none.values.exceptionMaxDays, {
      acceptRisk: 180,
      suppress: 365,
    });
    // the reset works with the policy flag OFF (and the workspace reset with the override flag off)
    const v = (await getPolicy(on, adm1)).version;
    const filed = await reset(off, adm1, v);
    same(
      p,
      "reset with the policy flag off",
      [filed.status, data(filed)?.kind],
      [202, "policy_relaxation"],
    );
    const wFiled = await reset(off, adm1, 1, ws.id);
    same(p, "workspace reset with the flags off", wFiled.status, 202);
    same(
      p,
      "a second administrator approves both",
      [
        (await approve(off, adm2, data(filed).requestId)).status,
        (await approve(off, adm2, data(wFiled).requestId)).status,
      ],
      [200, 200],
    );
    same(
      p,
      "the floor defaults apply again (read through the flag-on API)",
      [
        (await getPolicy(on, adm1)).values,
        (await getPolicy(on, adm1)).effective.values.exceptionMaxDays,
        (await getPolicy(on, adm1, ws.id)).values,
      ],
      [{}, { acceptRisk: 180, suppress: 365 }, {}],
    );
    const afterOff = await view(readers.off, ws.id);
    same(
      p,
      "the reader with the flag off now answers the defaults",
      afterOff.values.exceptionMaxDays,
      { acceptRisk: 180, suppress: 365 },
    );
    await resetPolicies(c.db, s.tenantId);
    await resetPolicies(c.db, empty.tenantId);
    return p;
  },
};

const TIGHT_NOTE = "Tightening for the security check";

export const IAAQ_RESET_CHECKS = [IAAQ_01, IAAQ_02, IAAQ_03, IAAQ_04, IAAQ_05, IAAQ_06, IAAQ_07];
