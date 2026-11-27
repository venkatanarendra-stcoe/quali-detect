import { randomUUID } from "node:crypto";
import { parseMessage } from "@qmentisai/contracts";
import { BUILT_IN_ROLES } from "@qmentisai/shared";
import { createOwnershipVerifier } from "../../../../../workers/src/ownership/index.js";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import {
  createPolicyReader,
  createPolicyRepository,
} from "../../../../src/modules/policies/index.js";
import {
  j,
  ok,
  policyApis,
  resetPolicies,
  same,
  scenario,
  silent,
  writeRawPolicy,
} from "./iaa-p-world.js";

/**
 * The API checks of part IAAP (Phase 3 wave 1): the REAL policies, admin-change, roles, groups and role-assignment modules behind the stub
 * authentication chain (permissions are resolved from the DATABASE by the real engine; audit and outbox are the real writers). The shared tenant
 * and B tenant of the IAA scenarios are reused; ONE fresh tenant exists (the single-administrator waiver, which needs exactly one administrator).
 * NOT proved here: the real second API process, sessions and cookies, the screens.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const codeOf = (r) => [r.status, r.json?.error?.code ?? null];
/** Object keys sorted at every level: jsonb stores keys by length and then alphabetically, so stored values compare by content. */
const sorted = (v) =>
  Array.isArray(v)
    ? v.map(sorted)
    : v && typeof v === "object"
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map((k) => [k, sorted(v[k])]),
        )
      : v;
const data = (r) => r.json?.data;
/** A response without the correlation id: two answers that must be identical compare equal. */
const bare = (r) =>
  j({ status: r.status, ...r.json, meta: { ...r.json?.meta, correlationId: undefined } });
const SECRET_WORDS = /hash|token|secret|password|tenantId|tenant_id/i;
const keysDeep = (value, out = []) => {
  if (Array.isArray(value)) for (const v of value) keysDeep(v, out);
  else if (value && typeof value === "object")
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      keysDeep(v, out);
    }
  return out;
};

/** The world of a check: the API instances and a scenario of the shared tenant with every policy row neutral. */
async function setup(c, { admins = 2, tenant = "shared" } = {}) {
  const apis = await policyApis(c);
  const s = await scenario(c, { admins, tenant });
  if (tenant !== "fresh") await resetPolicies(c.db, s.tenantId);
  return { apis, api: apis.on, s, adm1: s.who("adm1"), adm2: s.who("adm2") };
}
const PATH = (ws) => (ws ? `/workspaces/${ws}/policies/approval` : "/policies/approval");
const NOTE = "Tightening for the security check";
const getPolicy = async (api, who, ws) => data(await api.call(who, "GET", PATH(ws)));
const put = (api, who, values, expectedVersion, ws, note = NOTE) =>
  api.call(who, "PUT", PATH(ws), { values, expectedVersion, changeNote: note });
const workspaceOf = (c, s, name) =>
  c.db.workspace.create({ data: { tenantId: s.tenantId, name: `${name} ${s.sfx}` } });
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
const policyAudits = (s, action) => s.audit(action);
const versionRows = (c, tenantId, scopeKey = "tenant") =>
  c.db.policyVersion.findMany({
    where: { tenantId, scopeKey, domain: "approval" },
    orderBy: { version: "asc" },
  });
const outboxOf = (c, tenantId, type = "policy.updated") =>
  c.db.outboxMessage.findMany({ where: { tenantId, type }, orderBy: { createdAt: "asc" } });

// ---------------------------------------------------------------------------------------------------------------------------------

const IAAP_09 = {
  id: "IAAP-09",
  name: "Route table and permission matrix: the eight policy routes carry the documented permission and idempotency; for the seven built-in roles AND custom roles (only tenant_policy.view, only approval_policy.manage, only the workspace policy.manage, policy.view without workspace.view, nothing) every route answers exactly 200, 403 (the key is missing) or 404 (the workspace is not visible); Manager reads (tenant_policy.view, policy.view) and can NOT write (no approval_policy.manage, workspace policy.manage opens nothing: the owner change)",
  async run(c) {
    const p = [];
    const { api, s } = await setup(c);
    const table = Object.fromEntries(api.routeTable.map((r) => [`${r.method} ${r.url}`, r]));
    const expected = {
      "GET /api/v1/policies/approval": ["tenant_policy.view", false],
      "PUT /api/v1/policies/approval": ["approval_policy.manage", true],
      "POST /api/v1/policies/approval/validate": ["approval_policy.manage", false],
      "GET /api/v1/policies/approval/versions": ["tenant_policy.view", false],
      "GET /api/v1/policies/effective": ["tenant_policy.view", false],
      "GET /api/v1/workspaces/:workspaceId/policies/approval": ["policy.view", false],
      "PUT /api/v1/workspaces/:workspaceId/policies/approval": ["approval_policy.manage", true],
      "GET /api/v1/workspaces/:workspaceId/policies/approval/versions": ["policy.view", false],
    };
    for (const [key, [permission, idempotent]] of Object.entries(expected)) {
      const row = table[key];
      ok(p, Boolean(row), `route missing: ${key}`);
      if (row) {
        same(p, `${key} permission`, row.permission, permission);
        same(p, `${key} idempotent`, row.idempotent, idempotent);
        same(p, `${key} audience`, row.audience, "tenant");
      }
    }
    const ws = await workspaceOf(c, s, "matrix");
    const actors = [];
    for (const role of BUILT_IN_ROLES)
      actors.push({
        label: `built-in ${role.key}`,
        who: await builtIn(c, s, `b-${role.key}`, role.key),
        keys: role.permissions,
      });
    const custom = [
      ["tenant_policy.view only", ["tenant_policy.view"]],
      ["approval_policy.manage only", ["approval_policy.manage"]],
      ["workspace policy.manage only", ["policy.manage", "workspace.view", "policy.view"]],
      ["policy.view without workspace.view", ["policy.view"]],
      [
        "both new keys and the workspace keys",
        ["tenant_policy.view", "approval_policy.manage", "workspace.view", "policy.view"],
      ],
      ["nothing policy related", ["integration.view"]],
    ];
    for (const [label, keys] of custom)
      actors.push({
        label: `custom ${label}`,
        who: await persona(s, `c${actors.length}`, keys),
        keys,
      });
    const tenantVersion = (await getPolicy(api, s.who("adm1"))).version;
    const wsVersion = (await getPolicy(api, s.who("adm1"), ws.id)).version;
    const noop = (v) => ({ values: {}, expectedVersion: v, changeNote: NOTE });
    for (const { label, who, keys } of actors) {
      const has = (k) => keys.includes(k);
      const tenantView = has("tenant_policy.view") ? 200 : 403;
      const manage = has("approval_policy.manage") ? 200 : 403;
      const wsView = !has("workspace.view") ? 404 : has("policy.view") ? 200 : 403;
      const calls = [
        ["GET /policies/approval", await api.call(who, "GET", "/policies/approval"), tenantView],
        [
          "GET /policies/approval/versions",
          await api.call(who, "GET", "/policies/approval/versions"),
          tenantView,
        ],
        [
          "GET /policies/effective",
          await api.call(who, "GET", "/policies/effective?domain=approval"),
          tenantView,
        ],
        [
          "GET /policies/effective?workspaceId",
          await api.call(who, "GET", `/policies/effective?domain=approval&workspaceId=${ws.id}`),
          wsView,
        ],
        [
          "PUT /policies/approval",
          await api.call(who, "PUT", "/policies/approval", noop(tenantVersion)),
          manage,
        ],
        [
          "POST /policies/approval/validate",
          await api.call(who, "POST", "/policies/approval/validate", { values: {} }),
          manage,
        ],
        ["GET workspace", await api.call(who, "GET", PATH(ws.id)), wsView],
        ["GET workspace versions", await api.call(who, "GET", `${PATH(ws.id)}/versions`), wsView],
        ["PUT workspace", await api.call(who, "PUT", PATH(ws.id), noop(wsVersion)), manage],
      ];
      for (const [route, response, want] of calls)
        if (response.status !== want)
          p.push(
            `${label}: ${route} answered ${response.status} ${response.json?.error?.code ?? ""}, want ${want}`,
          );
    }
    // the owner change, stated plainly
    const manager = actors.find((a) => a.label === "built-in manager").who;
    same(
      p,
      "Manager reads the policy",
      (await api.call(manager, "GET", "/policies/approval")).status,
      200,
    );
    same(
      p,
      "Manager cannot write the policy",
      codeOf(await api.call(manager, "PUT", "/policies/approval", noop(tenantVersion))),
      [403, "FORBIDDEN"],
    );
    same(
      p,
      "Manager cannot write an override",
      codeOf(await api.call(manager, "PUT", PATH(ws.id), noop(wsVersion))),
      [403, "FORBIDDEN"],
    );
    return p;
  },
};

const IAAP_10 = {
  id: "IAAP-10",
  name: "Tenant isolation: another tenant's workspace is the identical 404 on every workspace route and on the explainer (read, write, versions), a tenantId in the body, in the values or in the query is a 400, one tenant's write changes nothing of the other's policy, versions, audit or outbox, another tenant's admin-change request is a 404, and no response of either tenant names the other tenant's id",
  async run(c) {
    const p = [];
    const { api, s, adm1 } = await setup(c);
    const B = await scenario(c, { admins: 1, tenant: "B" });
    const bAdmin = B.who("adm1");
    const wsA = await workspaceOf(c, s, "iso");
    const wsB = await workspaceOf(c, B, "iso");
    const missing = randomUUID();
    const reference = bare(await api.call(bAdmin, "GET", PATH(missing)));
    for (const [label, call] of [
      ["GET", () => api.call(bAdmin, "GET", PATH(wsA.id))],
      [
        "PUT",
        () =>
          api.call(bAdmin, "PUT", PATH(wsA.id), {
            values: {},
            expectedVersion: 0,
            changeNote: NOTE,
          }),
      ],
      ["versions", () => api.call(bAdmin, "GET", `${PATH(wsA.id)}/versions`)],
      [
        "explainer",
        () => api.call(bAdmin, "GET", `/policies/effective?domain=approval&workspaceId=${wsA.id}`),
      ],
    ]) {
      const got = await call();
      same(p, `${label} on another tenant's workspace`, codeOf(got), [404, "RESOURCE_NOT_FOUND"]);
    }
    same(
      p,
      "another tenant's workspace reads like a missing one",
      bare(await api.call(bAdmin, "GET", PATH(wsA.id))),
      reference,
    );
    same(
      p,
      "explainer of a foreign workspace reads like a missing one",
      bare(
        await api.call(bAdmin, "GET", `/policies/effective?domain=approval&workspaceId=${wsA.id}`),
      ),
      bare(
        await api.call(bAdmin, "GET", `/policies/effective?domain=approval&workspaceId=${missing}`),
      ),
    );
    // a tenantId in the body, in the values, in the query: 400
    const bVersion = (await getPolicy(api, bAdmin)).version;
    for (const [label, body] of [
      ["body", { values: {}, expectedVersion: bVersion, changeNote: NOTE, tenantId: s.tenantId }],
      ["values", { values: { tenantId: s.tenantId }, expectedVersion: bVersion, changeNote: NOTE }],
    ])
      same(
        p,
        `tenantId in the ${label}`,
        codeOf(await api.call(bAdmin, "PUT", "/policies/approval", body)),
        [400, "VALIDATION_FAILED"],
      );
    same(
      p,
      "tenantId in the query",
      codeOf(await api.call(bAdmin, "GET", `/policies/approval?tenantId=${s.tenantId}`)),
      [400, "VALIDATION_FAILED"],
    );
    same(
      p,
      "tenantId in the explainer query",
      codeOf(
        await api.call(bAdmin, "GET", `/policies/effective?domain=approval&tenantId=${s.tenantId}`),
      ),
      [400, "VALIDATION_FAILED"],
    );
    // A tightens; B sees nothing of it
    const bBefore = await getPolicy(api, bAdmin);
    const bVersionsBefore = (await versionRows(c, B.tenantId)).length;
    const bOutboxBefore = (await outboxOf(c, B.tenantId)).length;
    const wrote = await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 45 } },
      (await getPolicy(api, adm1)).version,
    );
    same(p, "A's tightening", wrote.status, 200);
    const bAfter = await getPolicy(api, bAdmin);
    same(
      p,
      "B's policy is untouched",
      [bAfter.version, bAfter.values, bAfter.effective.values.exceptionMaxDays.acceptRisk],
      [bBefore.version, bBefore.values, 180],
    );
    same(p, "B's history", (await versionRows(c, B.tenantId)).length, bVersionsBefore);
    same(p, "B's outbox", (await outboxOf(c, B.tenantId)).length, bOutboxBefore);
    same(
      p,
      "B's version list is B's own",
      (await api.call(bAdmin, "GET", "/policies/approval/versions")).json?.data.length,
      bVersionsBefore,
    );
    // a relaxation request of A is invisible to B
    const relax = await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 90 } },
      (await getPolicy(api, adm1)).version,
    );
    same(p, "A's relaxation is a request", relax.status, 202);
    const requestId = data(relax)?.requestId;
    same(
      p,
      "B cannot see A's request",
      codeOf(await api.call(bAdmin, "GET", `/admin-change-requests/${requestId}`)),
      [404, "RESOURCE_NOT_FOUND"],
    );
    // the other direction: B's override names B's workspace only
    const bPut = await put(api, bAdmin, { exceptionMaxDays: { acceptRisk: 20 } }, 0, wsB.id);
    same(p, "B writes an override of its own workspace", bPut.status, 200);
    same(p, "A cannot read B's override", codeOf(await api.call(adm1, "GET", PATH(wsB.id))), [
      404,
      "RESOURCE_NOT_FOUND",
    ]);
    same(p, "A's workspace shows no override", (await getPolicy(api, adm1, wsA.id)).exists, false);
    // no response names the other tenant
    for (const [who, path, foreign] of [
      [adm1, "/policies/approval", B.tenantId],
      [adm1, "/policies/approval/versions", B.tenantId],
      [adm1, "/policies/effective?domain=approval", B.tenantId],
      [bAdmin, "/policies/approval", s.tenantId],
      [bAdmin, "/policies/approval/versions", s.tenantId],
      [bAdmin, `${PATH(wsB.id)}/versions`, s.tenantId],
    ])
      ok(
        p,
        !JSON.stringify((await api.call(who, "GET", path)).json).includes(foreign),
        `${path} names the other tenant`,
      );
    await resetPolicies(c.db, s.tenantId);
    await resetPolicies(c.db, B.tenantId);
    return p;
  },
};

const BAD_BODIES = [
  ["unknown field", { nonsense: 1 }, [400, "VALIDATION_FAILED"]],
  ["unknown nested field", { exceptionMaxDays: { other: 1 } }, [400, "VALIDATION_FAILED"]],
  ["wrong type (string)", { minRationaleChars: "20" }, [400, "VALIDATION_FAILED"]],
  ["wrong type (boolean for a number)", { minRationaleChars: true }, [400, "VALIDATION_FAILED"]],
  ["a fraction", { minRationaleChars: 20.5 }, [400, "VALIDATION_FAILED"]],
  ["zero days", { exceptionMaxDays: { acceptRisk: 0 } }, [400, "VALIDATION_FAILED"]],
  ["negative", { minJustificationChars: -4 }, [400, "VALIDATION_FAILED"]],
  [
    "a rationale minimum above the stored maximum",
    { minRationaleChars: 2001 },
    [400, "VALIDATION_FAILED"],
  ],
  [
    "approvalsRequired far above the declared range",
    { approvalsRequired: { tpDecision: 99 } },
    [400, "VALIDATION_FAILED"],
  ],
  ["a flag that is a string", { requireApproveComment: "yes" }, [400, "VALIDATION_FAILED"]],
  [
    "accept risk above the floor",
    { exceptionMaxDays: { acceptRisk: 181 } },
    [422, "POLICY_BELOW_FLOOR"],
  ],
  [
    "suppression above the floor",
    { exceptionMaxDays: { suppress: 366 } },
    [422, "POLICY_BELOW_FLOOR"],
  ],
  ["rationale below the floor", { minRationaleChars: 9 }, [422, "POLICY_BELOW_FLOOR"]],
  ["justification below the floor", { minJustificationChars: 19 }, [422, "POLICY_BELOW_FLOOR"]],
  [
    "admin-change lifetime above its default",
    { adminChangeTtlHours: 73 },
    [422, "POLICY_BELOW_FLOOR"],
  ],
  [
    "two approvals (A8)",
    { approvalsRequired: { tpDecision: 2 } },
    [422, "POLICY_VALUE_NOT_SUPPORTED"],
  ],
  [
    "two approvals for suppression (A8)",
    { approvalsRequired: { suppress: 2 } },
    [422, "POLICY_VALUE_NOT_SUPPORTED"],
  ],
  ["mfaRequired true", { mfaRequired: true }, [422, "POLICY_VALUE_NOT_SUPPORTED"]],
  ["mfaRequired false", { mfaRequired: false }, [422, "POLICY_VALUE_NOT_SUPPORTED"]],
  [
    "a good tightening mixed with an unsupported value",
    { exceptionMaxDays: { acceptRisk: 30 }, approvalsRequired: { fpDecision: 2 } },
    [422, "POLICY_VALUE_NOT_SUPPORTED"],
  ],
  [
    "a good tightening mixed with a value below the floor",
    { exceptionMaxDays: { acceptRisk: 30 }, minRationaleChars: 5 },
    [422, "POLICY_BELOW_FLOOR"],
  ],
];

const IAAP_11 = {
  id: "IAAP-11",
  name: "Validation: an unknown field, a wrong type, a fraction, a zero, a negative and an out-of-range number are 400 VALIDATION_FAILED; a value below the floor is 422 POLICY_BELOW_FLOOR with the floor in the details; a second approval (A8) and mfaRequired (in any form) are 422 POLICY_VALUE_NOT_SUPPORTED with details field, reason not_supported_yet and supportedMax or supported; a good change mixed with a bad one saves NOTHING; no version row, no policy audit, no event: only a refusal audit (policy.floor_violation_denied, field names and the code, never a value) for the 422 answers; a change note with a credential shape is a 400; a stale or missing expectedVersion and a note of four characters are 400; the dry run reports the same refusals as valid:false and writes nothing",
  async run(c) {
    const p = [];
    const { api, s, adm1 } = await setup(c);
    const before = await getPolicy(api, adm1);
    const versionsBefore = (await versionRows(c, s.tenantId)).length;
    const outboxBefore = (await outboxOf(c, s.tenantId)).length;
    const updatedBefore = (await policyAudits(s, "policy.approval_updated")).length;
    const deniedBefore = (await policyAudits(s, "policy.floor_violation_denied")).length;
    let denied = 0;
    for (const [label, values, want] of BAD_BODIES) {
      const got = await put(api, adm1, values, before.version);
      same(p, label, codeOf(got), want);
      if (want[0] === 422) {
        denied += 1;
        const details = got.json?.error?.details;
        if (want[1] === "POLICY_VALUE_NOT_SUPPORTED") {
          ok(
            p,
            details?.reason === "not_supported_yet" && typeof details?.field === "string",
            `${label}: details ${j(details)}`,
          );
          ok(
            p,
            details?.supportedMax === 1 || details?.supported === false,
            `${label}: no supportedMax or supported in ${j(details)}`,
          );
        }
        if (want[1] === "POLICY_BELOW_FLOOR")
          ok(
            p,
            details?.reason === "below_floor" && Number.isFinite(details?.floor),
            `${label}: no floor in ${j(details)}`,
          );
      }
      // the dry run says the same and writes nothing
      const dry = await api.call(adm1, "POST", "/policies/approval/validate", { values });
      same(p, `${label} (dry run status)`, dry.status, 200);
      ok(
        p,
        data(dry)?.valid === false || want[0] === 400 || dry.status !== 200,
        `${label}: the dry run accepted it`,
      );
      if (want[0] === 422)
        same(p, `${label} (dry run code)`, data(dry)?.errors?.[0]?.code, want[1]);
    }
    // structure of the body itself
    for (const [label, body] of [
      ["no expectedVersion", { values: {}, changeNote: NOTE }],
      ["no changeNote", { values: {}, expectedVersion: before.version }],
      [
        "a four-character note",
        { values: {}, expectedVersion: before.version, changeNote: "four" },
      ],
      ["a negative version", { values: {}, expectedVersion: -1, changeNote: NOTE }],
      [
        "an unknown top-level field",
        { values: {}, expectedVersion: before.version, changeNote: NOTE, force: true },
      ],
      [
        "values that are not an object",
        { values: [1], expectedVersion: before.version, changeNote: NOTE },
      ],
    ])
      same(p, label, codeOf(await api.call(adm1, "PUT", "/policies/approval", body)), [
        400,
        "VALIDATION_FAILED",
      ]);
    const credential = await api.call(adm1, "PUT", "/policies/approval", {
      values: { exceptionMaxDays: { acceptRisk: 30 } },
      expectedVersion: before.version,
      changeNote: `rotated key ghp_${"A".repeat(36)} for the audit`,
    });
    same(
      p,
      "credential-shaped note",
      [credential.status, credential.json?.error?.details?.reason],
      [400, "credential_shape"],
    );
    // nothing changed
    const after = await getPolicy(api, adm1);
    same(p, "policy untouched", [after.version, after.values], [before.version, before.values]);
    same(p, "no version row", (await versionRows(c, s.tenantId)).length, versionsBefore);
    same(p, "no event", (await outboxOf(c, s.tenantId)).length, outboxBefore);
    same(
      p,
      "no policy audit",
      (await policyAudits(s, "policy.approval_updated")).length,
      updatedBefore,
    );
    const denials = (await policyAudits(s, "policy.floor_violation_denied")).slice(deniedBefore);
    same(p, "one refusal audit per 422 answer", denials.length, denied);
    for (const d of denials) {
      const meta = d.metadata ?? {};
      ok(
        p,
        typeof meta.code === "string" && Array.isArray(meta.fields),
        `refusal audit shape ${j(meta)}`,
      );
      ok(p, !/ghp_/.test(j(d)), "a refusal audit carries a credential");
      ok(p, !("values" in meta) && !d.changes, "a refusal audit carries values");
    }
    same(
      p,
      "the audit entries of a refusal are not 'updated' entries",
      (await policyAudits(s, "policy.approval_updated")).length,
      updatedBefore,
    );
    // a workspace override: the same refusals and the weaker-than-tenant refusal
    const ws = await workspaceOf(c, s, "validation");
    const wsBefore = await getPolicy(api, adm1, ws.id);
    same(
      p,
      "A6 in a workspace body",
      codeOf(
        await put(api, adm1, { forbidReviewApproveRoleCombination: true }, wsBefore.version, ws.id),
      ),
      [400, "VALIDATION_FAILED"],
    );
    same(
      p,
      "A7 in a workspace body",
      codeOf(await put(api, adm1, { adminChangeTtlHours: 24 }, wsBefore.version, ws.id)),
      [400, "VALIDATION_FAILED"],
    );
    same(
      p,
      "A8 in a workspace body",
      codeOf(
        await put(api, adm1, { approvalsRequired: { tpDecision: 2 } }, wsBefore.version, ws.id),
      ),
      [422, "POLICY_VALUE_NOT_SUPPORTED"],
    );
    same(
      p,
      "mfaRequired in a workspace body",
      codeOf(await put(api, adm1, { mfaRequired: true }, wsBefore.version, ws.id)),
      [422, "POLICY_VALUE_NOT_SUPPORTED"],
    );
    same(
      p,
      "below the floor in a workspace body",
      codeOf(await put(api, adm1, { minRationaleChars: 5 }, wsBefore.version, ws.id)),
      [422, "POLICY_BELOW_FLOOR"],
    );
    same(
      p,
      "the workspace still has no override",
      (await getPolicy(api, adm1, ws.id)).exists,
      false,
    );
    return p;
  },
};

const IAAP_12 = {
  id: "IAAP-12",
  name: "Optimistic version and concurrency: a stale expectedVersion is 409 POLICY_VERSION_CONFLICT with the current version in the details and changes nothing; a write moves the version up by exactly one; of TWO concurrent writes with the same expectedVersion exactly one wins and the other is the 409 (also for the very FIRST write of a tenant with no row); the history is gap-free; the Idempotency-Key header is accepted",
  async run(c) {
    const p = [];
    const { api, s, adm1, adm2 } = await setup(c);
    const v0 = (await getPolicy(api, adm1)).version;
    const first = await api.call(
      adm1,
      "PUT",
      PATH(),
      { values: { exceptionMaxDays: { acceptRisk: 120 } }, expectedVersion: v0, changeNote: NOTE },
      { "idempotency-key": `iaap-${randomUUID()}` },
    );
    same(
      p,
      "first write",
      [first.status, data(first)?.version, data(first)?.changed],
      [200, v0 + 1, true],
    );
    const stale = await put(api, adm2, { exceptionMaxDays: { acceptRisk: 100 } }, v0);
    same(p, "stale expectedVersion", codeOf(stale), [409, "POLICY_VERSION_CONFLICT"]);
    same(
      p,
      "conflict details",
      [stale.json?.error?.details?.currentVersion, stale.json?.error?.details?.expectedVersion],
      [v0 + 1, v0],
    );
    same(
      p,
      "the stale write changed nothing",
      (await getPolicy(api, adm1)).effective.values.exceptionMaxDays.acceptRisk,
      120,
    );
    // a race on an existing row
    const v1 = v0 + 1;
    const race = await Promise.all([
      put(api, adm1, { exceptionMaxDays: { acceptRisk: 60 } }, v1),
      put(api, adm2, { exceptionMaxDays: { acceptRisk: 70 } }, v1),
    ]);
    same(p, "race: one 200 and one 409", race.map((r) => r.status).sort(), [200, 409]);
    const winner = race.find((r) => r.status === 200);
    const loser = race.find((r) => r.status === 409);
    same(p, "race: the loser's code", loser?.json?.error?.code, "POLICY_VERSION_CONFLICT");
    same(p, "race: version", (await getPolicy(api, adm1)).version, v1 + 1);
    same(
      p,
      "race: the stored value is the winner's",
      (await getPolicy(api, adm1)).effective.values.exceptionMaxDays.acceptRisk,
      data(winner)?.values.exceptionMaxDays.acceptRisk,
    );
    // a race on the very first write: tenant B has no row until here
    const B = await scenario(c, { admins: 2, tenant: "B" });
    const bRows = await c.db.tenantPolicy.count({ where: { tenantId: B.tenantId } });
    if (bRows === 0) {
      const firstRace = await Promise.all([
        put(api, B.who("adm1"), { minRationaleChars: 40 }, 0),
        put(api, B.who("adm2"), { minRationaleChars: 50 }, 0),
      ]);
      same(
        p,
        "first-write race: one 200 and one 409",
        firstRace.map((r) => r.status).sort(),
        [200, 409],
      );
      same(p, "first-write race: version", (await getPolicy(api, B.who("adm1"))).version, 1);
      same(p, "first-write race: one history row", (await versionRows(c, B.tenantId)).length, 1);
      await resetPolicies(c.db, B.tenantId);
    }
    // gap-free history
    // history rows written by the service in this check (an operator's direct reset moves the row version without a history row)
    const rows = (await versionRows(c, s.tenantId)).filter((r) => r.version > v0);
    same(
      p,
      "versions are consecutive",
      rows.map((r) => r.version),
      rows.map((_, i) => v0 + 1 + i),
    );
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAP_13 = {
  id: "IAAP-13",
  name: "A tightening commits at once and atomically: the row, the policy_versions row (values, note, author), the audit entry policy.approval_updated (before and after values, the note, the tightened fields, the version) and the outbox event policy.updated (strict payload: domain, scopeKey, version) exist together; a failing audit write rolls EVERYTHING back (no row, no version, no event, the response is not a success); writing the same values again is a no-op (200, changed false, no version, no audit, no event); the version list is newest first and names the author; the audit and the event carry no secret",
  async run(c) {
    const p = [];
    const { api, s, adm1 } = await setup(c);
    const start = await getPolicy(api, adm1);
    const rows0 = (await versionRows(c, s.tenantId)).length;
    const events0 = (await outboxOf(c, s.tenantId)).length;
    const audits0 = (await policyAudits(s, "policy.approval_updated")).length;
    const values = {
      exceptionMaxDays: { acceptRisk: 90, suppress: 200 },
      minRationaleChars: 40,
      requireApproveComment: true,
    };
    const res = await put(
      api,
      adm1,
      values,
      start.version,
      null,
      "Quarterly tightening for the audit committee",
    );
    same(
      p,
      "tightening status",
      [res.status, data(res)?.changed, data(res)?.version],
      [200, true, start.version + 1],
    );
    same(p, "tightened fields", [...(data(res)?.tightened ?? [])].sort(), [
      "exceptionMaxDays.acceptRisk",
      "exceptionMaxDays.suppress",
      "minRationaleChars",
      "requireApproveComment",
    ]);
    same(p, "no relaxed field", data(res)?.relaxed, []);
    const after = await getPolicy(api, adm1);
    same(p, "stored values", sorted(after.values), sorted(values));
    same(
      p,
      "effective",
      sorted([
        after.effective.values.exceptionMaxDays,
        after.effective.values.minRationaleChars,
        after.effective.values.requireApproveComment,
      ]),
      sorted([{ acceptRisk: 90, suppress: 200 }, 40, true]),
    );
    const rows = await versionRows(c, s.tenantId);
    same(p, "one version row more", rows.length, rows0 + 1);
    const last = rows.at(-1);
    same(
      p,
      "the version row",
      sorted([
        last.version,
        last.values,
        last.changeNote,
        last.createdByUserId,
        last.adminChangeRequestId,
        last.scopeKey,
      ]),
      sorted([
        start.version + 1,
        values,
        "Quarterly tightening for the audit committee",
        s.id("adm1"),
        null,
        "tenant",
      ]),
    );
    const audits = await policyAudits(s, "policy.approval_updated");
    same(p, "one audit entry more", audits.length, audits0 + 1);
    const audit = audits.at(-1);
    same(
      p,
      "audit before and after",
      sorted([audit.changes?.before, audit.changes?.after]),
      sorted([start.values, values]),
    );
    same(
      p,
      "audit metadata",
      [
        audit.metadata?.version,
        audit.metadata?.previousVersion,
        audit.metadata?.changeNote,
        audit.metadata?.domain,
        audit.metadata?.scopeKey,
      ],
      [
        start.version + 1,
        start.version,
        "Quarterly tightening for the audit committee",
        "approval",
        "tenant",
      ],
    );
    same(
      p,
      "audit target",
      [audit.targetType, audit.targetId, audit.actorUserId],
      ["tenant_policy", s.tenantId, s.id("adm1")],
    );
    const events = await outboxOf(c, s.tenantId);
    same(p, "one event more", events.length, events0 + 1);
    const envelope = events.at(-1)?.payload;
    let parsed = null;
    try {
      parsed = parseMessage(envelope);
    } catch (error) {
      p.push(`the event does not validate: ${String(error.message).slice(0, 200)}`);
    }
    same(p, "event payload", parsed?.payload, {
      domain: "approval",
      scopeKey: "tenant",
      version: start.version + 1,
    });
    ok(
      p,
      parsed?.tenantId === s.tenantId && parsed?.subject?.type === "policy",
      "event envelope tenant or subject",
    );
    ok(
      p,
      !/ghp_|password|token/i.test(JSON.stringify(envelope) + JSON.stringify(audit)),
      "a secret-looking word in the event or the audit",
    );
    // the same values again: a no-op
    const again = await put(api, adm1, values, start.version + 1);
    same(
      p,
      "same values again",
      [again.status, data(again)?.changed, data(again)?.version],
      [200, false, start.version + 1],
    );
    same(p, "no-op writes no version", (await versionRows(c, s.tenantId)).length, rows0 + 1);
    same(
      p,
      "no-op writes no audit",
      (await policyAudits(s, "policy.approval_updated")).length,
      audits0 + 1,
    );
    same(p, "no-op writes no event", (await outboxOf(c, s.tenantId)).length, events0 + 1);
    // a field at its floor default is "no opinion": adding one is a no-op as well
    const floorField = await put(
      api,
      adm1,
      { ...values, exceptionMaxDays: { ...values.exceptionMaxDays }, minJustificationChars: 20 },
      start.version + 1,
    );
    same(
      p,
      "a floor-default field changes nothing",
      [floorField.status, data(floorField)?.changed],
      [200, false],
    );
    // a failing audit write rolls everything back
    await c.db.$executeRawUnsafe(
      `CREATE OR REPLACE FUNCTION iaap_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'policy.approval_updated' AND NEW.tenant_id = '${s.tenantId}'::uuid THEN RAISE EXCEPTION 'iaap forced audit failure'; END IF; RETURN NEW; END $$`,
    );
    await c.db.$executeRawUnsafe("DROP TRIGGER IF EXISTS iaap_fail_audit ON audit_logs");
    await c.db.$executeRawUnsafe(
      "CREATE TRIGGER iaap_fail_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION iaap_fail_audit()",
    );
    try {
      const failing = await put(
        api,
        adm1,
        { ...values, exceptionMaxDays: { acceptRisk: 30, suppress: 200 } },
        start.version + 1,
      );
      ok(p, failing.status >= 500, `a failing audit must not be a success (${failing.status})`);
    } finally {
      await c.db.$executeRawUnsafe("DROP TRIGGER IF EXISTS iaap_fail_audit ON audit_logs");
      await c.db.$executeRawUnsafe("DROP FUNCTION IF EXISTS iaap_fail_audit()");
    }
    const rolledBack = await getPolicy(api, adm1);
    same(
      p,
      "rolled back: version and values",
      sorted([rolledBack.version, rolledBack.values]),
      sorted([start.version + 1, values]),
    );
    same(p, "rolled back: no version row", (await versionRows(c, s.tenantId)).length, rows0 + 1);
    same(p, "rolled back: no event", (await outboxOf(c, s.tenantId)).length, events0 + 1);
    // the list: newest first, author named
    const list = await api.call(adm1, "GET", "/policies/approval/versions?pageSize=100");
    const items = list.json?.data ?? [];
    ok(
      p,
      items.length >= 1 &&
        items[0].version === start.version + 1 &&
        items.every((v, i) => i === 0 || items[i - 1].version > v.version),
      "version list order",
    );
    same(
      p,
      "list item",
      [items[0]?.createdBy?.id, items[0]?.changeNote, items[0]?.scope],
      [s.id("adm1"), "Quarterly tightening for the audit committee", "tenant"],
    );
    ok(
      p,
      !keysDeep(items).some((k) => SECRET_WORDS.test(k)),
      "the version list names a secret-looking field",
    );
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

/** Files a relaxation and returns its request. */
async function fileRelaxation(api, who, values, expectedVersion, ws) {
  const res = await put(
    api,
    who,
    values,
    expectedVersion,
    ws,
    "Relaxing for a documented business reason",
  );
  return { res, requestId: data(res)?.requestId };
}
const approve = async (api, who, requestId) => {
  const request = await api.call(who, "GET", `/admin-change-requests/${requestId}`);
  return api.call(who, "POST", `/admin-change-requests/${requestId}/approve`, {
    operationHash: data(request)?.operationHash,
  });
};

const IAAP_14 = {
  id: "IAAP-14",
  name: "A relaxation needs a second administrator: dropping a tightened field, raising a ceiling, and a change that mixes tightening and relaxing each answer 202 with a pending policy_relaxation request and CHANGE NOTHING (policy, version, history, event); the request shows the fields and the old and new effective values to the approver; the same request again returns the open one; the requester cannot decide it (403 separation_of_duties) while a second administrator can; the approval applies it in ONE transaction (policy row, version row linked to the request, audit with the request id, event, request approved); a rejection leaves the policy as it was; with the second-administrator approval OFF a relaxation is refused 409 and a tightening still works",
  async run(c) {
    const p = [];
    const { apis, api, s, adm1, adm2 } = await setup(c);
    const tight = await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 30 }, minRationaleChars: 40 },
      (await getPolicy(api, adm1)).version,
    );
    same(p, "setup tightening", tight.status, 200);
    const v = data(tight).version;
    const rows0 = (await versionRows(c, s.tenantId)).length;
    const events0 = (await outboxOf(c, s.tenantId)).length;
    const unchanged = async (label) => {
      const now = await getPolicy(api, adm1);
      same(
        p,
        `${label}: policy`,
        [now.version, now.values],
        [v, { exceptionMaxDays: { acceptRisk: 30 }, minRationaleChars: 40 }],
      );
      same(p, `${label}: history`, (await versionRows(c, s.tenantId)).length, rows0);
      same(p, `${label}: events`, (await outboxOf(c, s.tenantId)).length, events0);
    };
    // the three shapes of relaxation
    const raise = await fileRelaxation(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 60 }, minRationaleChars: 40 },
      v,
    );
    same(
      p,
      "raising a ceiling",
      [raise.res.status, data(raise.res)?.kind, data(raise.res)?.status],
      [202, "policy_relaxation", "pending"],
    );
    ok(p, typeof data(raise.res)?.expiresAt === "string", "202 without expiresAt");
    const drop = await fileRelaxation(api, adm1, { exceptionMaxDays: { acceptRisk: 30 } }, v);
    same(p, "dropping a tightened field", drop.res.status, 202);
    const mixed = await fileRelaxation(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 60 }, minRationaleChars: 40, requireApproveComment: true },
      v,
    );
    same(p, "a mix of tightening and relaxing", mixed.res.status, 202);
    await unchanged("after three requests");
    // the same request again is the open one
    const repeat = await fileRelaxation(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 60 }, minRationaleChars: 40 },
      v,
    );
    same(
      p,
      "the same request again",
      [repeat.res.status, repeat.requestId],
      [202, raise.requestId],
    );
    const requests = (await s.requests()).filter(
      (r) => r.kind === "policy_relaxation" && r.status === "pending",
    );
    same(p, "three pending relaxation requests (not four)", requests.length, 3);
    const requested = (await s.audit("admin_change.requested")).filter(
      (a) => a.metadata?.kind === "policy_relaxation",
    );
    ok(
      p,
      requested.length >= 3 &&
        requested.every(
          (a) => a.metadata?.policyDomain === "approval" && a.metadata?.scopeType === "tenant",
        ),
      "admin_change.requested metadata for a policy relaxation",
    );
    // what the approver sees
    const seen = await api.call(adm2, "GET", `/admin-change-requests/${raise.requestId}`);
    const op = data(seen)?.operation;
    same(
      p,
      "operation summary",
      [
        op?.type,
        op?.domain,
        op?.scopeType,
        op?.baseVersion,
        op?.change?.stale,
        op?.change?.relaxed,
      ],
      ["policy_relaxation", "approval", "tenant", v, false, ["exceptionMaxDays.acceptRisk"]],
    );
    same(p, "old and new effective value", op?.change?.changes, [
      { field: "exceptionMaxDays.acceptRisk", from: 30, to: 60 },
    ]);
    same(
      p,
      "the approver can decide, the requester cannot",
      [
        data(seen)?.canDecide,
        data(await api.call(adm1, "GET", `/admin-change-requests/${raise.requestId}`))?.canDecide,
      ],
      [true, false],
    );
    // separation of duties
    const self = await approve(api, adm1, raise.requestId);
    same(
      p,
      "the requester approves",
      [self.status, self.json?.error?.details?.reason],
      [403, "separation_of_duties"],
    );
    await unchanged("after a refused self-approval");
    // reject: nothing changes
    const rejected = await api.call(
      adm2,
      "POST",
      `/admin-change-requests/${drop.requestId}/reject`,
      { note: "Not justified" },
    );
    same(p, "reject", [rejected.status, data(rejected)?.status], [200, "rejected"]);
    await unchanged("after a rejection");
    // approve: applies in one transaction
    const done = await approve(api, adm2, raise.requestId);
    same(p, "approve", [done.status, data(done)?.status], [200, "approved"]);
    const now = await getPolicy(api, adm1);
    same(
      p,
      "relaxed policy",
      [now.version, now.values, now.effective.values.exceptionMaxDays.acceptRisk],
      [v + 1, { exceptionMaxDays: { acceptRisk: 60 }, minRationaleChars: 40 }, 60],
    );
    const last = (await versionRows(c, s.tenantId)).at(-1);
    same(
      p,
      "version row linked to the request",
      [last.version, last.adminChangeRequestId, last.createdByUserId],
      [v + 1, raise.requestId, s.id("adm1")],
    );
    const updated = (await policyAudits(s, "policy.approval_updated")).at(-1);
    same(
      p,
      "audit of the applied relaxation",
      [
        updated.metadata?.adminChangeRequestId,
        updated.metadata?.approvedByUserId,
        updated.metadata?.relaxed,
      ],
      [raise.requestId, s.id("adm2"), ["exceptionMaxDays.acceptRisk"]],
    );
    same(
      p,
      "one event for the applied relaxation",
      (await outboxOf(c, s.tenantId)).length,
      events0 + 1,
    );
    same(
      p,
      "a second approval of the same request is idempotent for the same approver",
      (await approve(api, adm2, raise.requestId)).status,
      200,
    );
    // the other two requests were filed against the OLD version: they are stale now
    const stale = await approve(api, adm2, mixed.requestId);
    same(p, "a request against an older version", codeOf(stale), [409, "POLICY_VERSION_CHANGED"]);
    // the approval flag off: a relaxation is refused, a tightening works
    const off = apis.approvalOff;
    const vNow = (await getPolicy(off, adm1)).version;
    const refusedOff = await put(off, adm1, {}, vNow);
    same(
      p,
      "relaxation without the approval mechanism",
      [refusedOff.status, refusedOff.json?.error?.details?.reason],
      [409, "relaxation_requires_admin_change_approval"],
    );
    same(
      p,
      "a tightening without the approval mechanism",
      (await put(off, adm1, { exceptionMaxDays: { acceptRisk: 20 }, minRationaleChars: 40 }, vNow))
        .status,
      200,
    );
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAP_15 = {
  id: "IAAP-15",
  name: "A moved version is never overridden: a relaxation approved after ANOTHER write moved the policy is refused 409 POLICY_VERSION_CHANGED, the request is marked failed (failure_code policy_version_changed, audit admin_change.failed) and the policy keeps the later write; the same request cannot be approved again (409 ADMIN_CHANGE_NOT_PENDING); a requester who lost approval_policy.manage before the approval fails the request as requester_lacks_permission and changes nothing; a relaxation of a workspace override whose workspace changed fails the same way",
  async run(c) {
    const p = [];
    const { api, s, adm1, adm2 } = await setup(c);
    const v0 = (await getPolicy(api, adm1)).version;
    const base = await put(api, adm1, { exceptionMaxDays: { acceptRisk: 30 } }, v0);
    const v = data(base).version;
    const filed = await fileRelaxation(api, adm1, { exceptionMaxDays: { acceptRisk: 90 } }, v);
    same(p, "relaxation filed", filed.res.status, 202);
    // another write moves the version
    const later = await put(api, adm2, { exceptionMaxDays: { acceptRisk: 20 } }, v);
    same(p, "a later tightening", [later.status, data(later)?.version], [200, v + 1]);
    const refused = await approve(api, adm2, filed.requestId);
    same(p, "approval of the stale relaxation", codeOf(refused), [409, "POLICY_VERSION_CHANGED"]);
    same(
      p,
      "refusal details",
      [refused.json?.error?.details?.failureCode],
      ["policy_version_changed"],
    );
    const row = (await s.requests()).find((r) => r.id === filed.requestId);
    same(
      p,
      "request failed",
      [row?.status, row?.failureCode, row?.executedAt],
      ["failed", "policy_version_changed", null],
    );
    const now = await getPolicy(api, adm1);
    same(
      p,
      "the later write stands",
      [now.version, now.effective.values.exceptionMaxDays.acceptRisk],
      [v + 1, 20],
    );
    ok(
      p,
      (await s.audit("admin_change.failed")).some(
        (a) =>
          a.targetId === filed.requestId && a.metadata?.failureCode === "policy_version_changed",
      ),
      "no admin_change.failed audit",
    );
    same(p, "approving it again", codeOf(await approve(api, adm2, filed.requestId)), [
      409,
      "ADMIN_CHANGE_NOT_PENDING",
    ]);
    // a requester who lost the key
    const requesterWho = await persona(s, "demoted", [
      "tenant_policy.view",
      "approval_policy.manage",
    ]);
    const second = await fileRelaxation(
      api,
      requesterWho,
      { exceptionMaxDays: { acceptRisk: 60 } },
      v + 1,
    );
    same(p, "the second relaxation is filed", second.res.status, 202);
    await c.db.userRoleAssignment.deleteMany({
      where: { tenantId: s.tenantId, userId: s.id("demoted") },
    });
    const failedForKey = await approve(api, adm2, second.requestId);
    same(p, "approval after the requester lost the key", codeOf(failedForKey), [409, "CONFLICT"]);
    same(
      p,
      "failure code",
      failedForKey.json?.error?.details?.failureCode,
      "requester_lacks_permission",
    );
    same(p, "the policy did not change", (await getPolicy(api, adm1)).version, v + 1);
    // an override whose scope moved
    const ws = await workspaceOf(c, s, "moved");
    const created = await put(api, adm1, { minRationaleChars: 60 }, 0, ws.id);
    same(p, "override created", created.status, 200);
    const relaxOverride = await fileRelaxation(api, adm1, {}, 1, ws.id);
    same(
      p,
      "relaxing an override is a request",
      [
        relaxOverride.res.status,
        data(await api.call(adm2, "GET", `/admin-change-requests/${relaxOverride.requestId}`))
          ?.operation?.scopeType,
      ],
      [202, "workspace"],
    );
    const tighterOverride = await put(api, adm2, { minRationaleChars: 80 }, 1, ws.id);
    same(
      p,
      "the override moved",
      [tighterOverride.status, data(tighterOverride)?.version],
      [200, 2],
    );
    same(
      p,
      "approving against the old override version",
      codeOf(await approve(api, adm2, relaxOverride.requestId)),
      [409, "POLICY_VERSION_CHANGED"],
    );
    same(
      p,
      "the override keeps the later write",
      (await getPolicy(api, adm1, ws.id)).effective.values.minRationaleChars,
      80,
    );
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAP_16 = {
  id: "IAAP-16",
  name: "One-administrator tenant (fresh tenant): a relaxation by the only administrator applies at once and is audited as admin_change.single_admin_waiver (operation policy_relaxation, no privileged key), the policy audit says singleAdminWaiver, no request row exists; as soon as a SECOND administrator exists the same relaxation is a 202 request again",
  async run(c) {
    const p = [];
    const apis = await policyApis(c);
    const s = await scenario(c, { admins: 1, tenant: "fresh" });
    const api = apis.on;
    const adm1 = s.who("adm1");
    const t = await put(api, adm1, { exceptionMaxDays: { acceptRisk: 30 } }, 0);
    same(p, "tightening", [t.status, data(t)?.version], [200, 1]);
    const relax = await put(api, adm1, { exceptionMaxDays: { acceptRisk: 90 } }, 1);
    same(
      p,
      "relaxation by the only administrator",
      [relax.status, data(relax)?.changed, data(relax)?.version],
      [200, true, 2],
    );
    same(
      p,
      "relaxed",
      (await getPolicy(api, adm1)).effective.values.exceptionMaxDays.acceptRisk,
      90,
    );
    const waiver = (await s.audit("admin_change.single_admin_waiver")).at(-1);
    same(
      p,
      "waiver audit",
      [
        waiver?.metadata?.operationType,
        waiver?.metadata?.reason,
        waiver?.metadata?.privilegedKeys,
        waiver?.metadata?.policyDomain,
      ],
      ["policy_relaxation", "no_eligible_approver", [], "approval"],
    );
    same(
      p,
      "policy audit marks the waiver",
      (await policyAudits(s, "policy.approval_updated")).at(-1)?.metadata?.singleAdminWaiver,
      true,
    );
    same(p, "no request row", (await s.requests()).length, 0);
    // a second administrator exists: the relaxation needs them
    await s.person("adm2");
    await s.assign("adm2", s.adminRole);
    const retighten = await put(api, adm1, { exceptionMaxDays: { acceptRisk: 30 } }, 2);
    same(p, "tightening again", retighten.status, 200);
    const needsSecond = await put(api, adm1, { exceptionMaxDays: { acceptRisk: 90 } }, 3);
    same(p, "relaxation with a second administrator", needsSecond.status, 202);
    same(
      p,
      "nothing applied",
      (await getPolicy(api, adm1)).effective.values.exceptionMaxDays.acceptRisk,
      30,
    );
    return p;
  },
};

const IAAP_17 = {
  id: "IAAP-17",
  name: "Workspace overrides: only the overridable fields (A6 and A7 are 400), only STRICTER than the organization's (a looser value is 422 WORKSPACE_WEAKER_THAN_TENANT and nothing is saved), a value equal to the organization's is dropped; the effective policy is the strictest of floor, tenant and workspace with the right source; the tenant policy is untouched; dropping or loosening an override is a relaxation (202); a later tenant tightening beyond the override wins; the override has its own version history; the workspace override routes need the overrides flag (off: identical 404, the explainer then ignores overrides)",
  async run(c) {
    const p = [];
    const { apis, api, s, adm1, adm2 } = await setup(c);
    const ws = await workspaceOf(c, s, "override");
    const other = await workspaceOf(c, s, "inherit");
    await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 60 }, minRationaleChars: 30 },
      (await getPolicy(api, adm1)).version,
    );
    const none = await getPolicy(api, adm1, ws.id);
    same(p, "no override yet", [none.exists, none.version, none.values], [false, 0, {}]);
    const created = await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 30 }, requireApproveComment: true },
      0,
      ws.id,
    );
    same(
      p,
      "create the override",
      [created.status, data(created)?.changed, data(created)?.version, data(created)?.scope],
      [200, true, 1, "workspace"],
    );
    const got = await getPolicy(api, adm1, ws.id);
    same(p, "stored sparsely", got.values, {
      exceptionMaxDays: { acceptRisk: 30 },
      requireApproveComment: true,
    });
    const explained = data(
      await api.call(adm1, "GET", `/policies/effective?domain=approval&workspaceId=${ws.id}`),
    );
    const f = explained.fields;
    same(
      p,
      "acceptRisk provenance",
      [
        f["exceptionMaxDays.acceptRisk"].effective,
        f["exceptionMaxDays.acceptRisk"].source,
        f["exceptionMaxDays.acceptRisk"].floor,
        f["exceptionMaxDays.acceptRisk"].tenant,
        f["exceptionMaxDays.acceptRisk"].workspace,
      ],
      [30, "workspace", 180, 60, 30],
    );
    same(
      p,
      "rationale comes from the tenant",
      [f.minRationaleChars.effective, f.minRationaleChars.source],
      [30, "tenant"],
    );
    same(
      p,
      "the comment flag comes from the workspace",
      [f.requireApproveComment.effective, f.requireApproveComment.source],
      [true, "workspace"],
    );
    same(
      p,
      "an untouched field comes from the floor",
      [f["exceptionMaxDays.suppress"].effective, f["exceptionMaxDays.suppress"].source],
      [365, "floor"],
    );
    same(p, "versions", explained.versions, {
      tenant: (await getPolicy(api, adm1)).version,
      workspace: 1,
    });
    const inherit = data(
      await api.call(adm1, "GET", `/policies/effective?domain=approval&workspaceId=${other.id}`),
    ).fields;
    same(
      p,
      "another workspace inherits the tenant",
      [
        inherit["exceptionMaxDays.acceptRisk"].effective,
        inherit["exceptionMaxDays.acceptRisk"].source,
        inherit.requireApproveComment.effective,
      ],
      [60, "tenant", false],
    );
    const tenantNow = await getPolicy(api, adm1);
    same(p, "the tenant policy is untouched", tenantNow.values, {
      exceptionMaxDays: { acceptRisk: 60 },
      minRationaleChars: 30,
    });
    // looser than the tenant: refused, nothing saved
    const looser = await put(api, adm1, { exceptionMaxDays: { acceptRisk: 90 } }, 1, ws.id);
    same(p, "a looser override", codeOf(looser), [422, "WORKSPACE_WEAKER_THAN_TENANT"]);
    same(
      p,
      "the looser details",
      [
        looser.json?.error?.details?.field,
        looser.json?.error?.details?.tenant,
        looser.json?.error?.details?.value,
      ],
      ["exceptionMaxDays.acceptRisk", 60, 90],
    );
    same(
      p,
      "a looser override on a new workspace",
      codeOf(await put(api, adm1, { minRationaleChars: 20 }, 0, other.id)),
      [422, "WORKSPACE_WEAKER_THAN_TENANT"],
    );
    same(
      p,
      "nothing saved",
      [(await getPolicy(api, adm1, ws.id)).version, (await getPolicy(api, adm1, other.id)).exists],
      [1, false],
    );
    same(
      p,
      "A6 refused for a workspace",
      codeOf(await put(api, adm1, { forbidReviewApproveRoleCombination: true }, 1, ws.id)),
      [400, "VALIDATION_FAILED"],
    );
    // equal to the tenant's value: dropped from the override (that is a relaxation of THIS override)
    const equal = await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 60 }, requireApproveComment: true },
      1,
      ws.id,
    );
    same(p, "an equal value loosens the override", equal.status, 202);
    // a stricter second field is a tightening of the override
    const tighter = await put(
      api,
      adm1,
      {
        exceptionMaxDays: { acceptRisk: 30 },
        requireApproveComment: true,
        minJustificationChars: 100,
      },
      1,
      ws.id,
    );
    same(p, "a further tightening applies", [tighter.status, data(tighter)?.version], [200, 2]);
    // dropping the override is a relaxation; approved, the workspace follows the tenant again
    const dropped = await fileRelaxation(api, adm1, {}, 2, ws.id);
    same(p, "dropping the override", dropped.res.status, 202);
    same(
      p,
      "the second administrator approves",
      (await approve(api, adm2, dropped.requestId)).status,
      200,
    );
    const after = await getPolicy(api, adm1, ws.id);
    same(
      p,
      "the override is empty",
      [after.values, after.version, after.effective.values.exceptionMaxDays.acceptRisk],
      [{}, 3, 60],
    );
    // a later tenant tightening beyond the override wins (strictest of three)
    await put(api, adm1, { exceptionMaxDays: { acceptRisk: 30 } }, 3, ws.id);
    await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 20 }, minRationaleChars: 30 },
      (await getPolicy(api, adm1)).version,
    );
    const strictest = data(
      await api.call(adm1, "GET", `/policies/effective?domain=approval&workspaceId=${ws.id}`),
    ).fields["exceptionMaxDays.acceptRisk"];
    same(
      p,
      "strictest of three",
      [strictest.effective, strictest.source, strictest.tenant, strictest.workspace],
      [20, "tenant", 20, 30],
    );
    // the override has its own history
    const history = (await api.call(adm1, "GET", `${PATH(ws.id)}/versions`)).json?.data ?? [];
    ok(
      p,
      history.length >= 3 &&
        history.every((h) => h.scope === "workspace" && h.workspaceId === ws.id),
      "workspace version history",
    );
    same(
      p,
      "workspace versions are separate from the tenant's",
      (await versionRows(c, s.tenantId, "tenant")).every((r) => r.scopeKey === "tenant"),
      true,
    );
    const wsAudit = (await policyAudits(s, "policy.workspace_override_updated")).at(-1);
    same(
      p,
      "override audit",
      [wsAudit?.targetType, wsAudit?.targetId, wsAudit?.workspaceId],
      ["workspace_policy_override", ws.id, ws.id],
    );
    // the overrides flag
    const off = apis.overridesOff;
    for (const [label, call] of [
      ["GET", () => off.call(adm1, "GET", PATH(ws.id))],
      [
        "PUT",
        () =>
          off.call(adm1, "PUT", PATH(ws.id), { values: {}, expectedVersion: 0, changeNote: NOTE }),
      ],
      ["versions", () => off.call(adm1, "GET", `${PATH(ws.id)}/versions`)],
    ])
      same(p, `${label} with the overrides flag off`, codeOf(await call()), [
        404,
        "RESOURCE_NOT_FOUND",
      ]);
    same(
      p,
      "the tenant routes still work",
      (await off.call(adm1, "GET", "/policies/approval")).status,
      200,
    );
    const ignored = data(
      await off.call(adm1, "GET", `/policies/effective?domain=approval&workspaceId=${ws.id}`),
    ).fields["exceptionMaxDays.acceptRisk"];
    same(
      p,
      "the explainer ignores overrides while the flag is off",
      [ignored.workspace, ignored.source],
      [null, "tenant"],
    );
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAP_18 = {
  id: "IAAP-18",
  name: "Clamp, flag, audit once: a HAND-WRITTEN row weaker than the floor or beyond what the platform honours (accept risk 500, two approvals, a rationale of 3) is clamped on read (the effective values are the floor and 1), flagged in the policy DTO and in the explainer (clamped true, enforced and supported false for A8), audited as policy.clamped (system actor, no user) EXACTLY ONCE per version however often it is read, by the API, the explainer or the internal reader; the next write repairs the row (no relaxation, no request); a new bad version is audited again; an override row is handled the same way",
  async run(c) {
    const p = [];
    const { api, s, adm1 } = await setup(c);
    const ws = await workspaceOf(c, s, "clamp");
    const bad = {
      exceptionMaxDays: { acceptRisk: 500 },
      approvalsRequired: { tpDecision: 2 },
      minRationaleChars: 3,
      requireApproveComment: true,
    };
    await writeRawPolicy(c.db, { tenantId: s.tenantId, userId: s.id("adm1"), values: bad });
    const raw = await c.db.tenantPolicy.findUnique({
      where: { tenantId_domain: { tenantId: s.tenantId, domain: "approval" } },
    });
    const clamps = async (version) =>
      c.db.auditLog.findMany({
        where: {
          tenantId: s.tenantId,
          action: "policy.clamped",
          targetId: s.tenantId,
          metadata: { path: ["version"], equals: version },
        },
      });
    same(p, "no clamp audit before the first read", (await clamps(raw.version)).length, 0);
    const read = await getPolicy(api, adm1);
    same(
      p,
      "effective values are clamped",
      [
        read.effective.values.exceptionMaxDays.acceptRisk,
        read.effective.values.approvalsRequired.tpDecision,
        read.effective.values.minRationaleChars,
        read.effective.values.requireApproveComment,
      ],
      [180, 1, 10, true],
    );
    same(p, "clamped fields listed", [...read.effective.clamped].sort(), [
      "approvalsRequired.tpDecision",
      "exceptionMaxDays.acceptRisk",
      "minRationaleChars",
    ]);
    same(p, "the stored values are shown as stored", sorted(read.values), sorted(bad));
    same(
      p,
      "explainer flags in the policy DTO",
      [
        read.explainer["exceptionMaxDays.acceptRisk"].clamped,
        read.explainer["exceptionMaxDays.acceptRisk"].tenant,
        read.explainer["approvalsRequired.tpDecision"].enforced,
        read.explainer["approvalsRequired.tpDecision"].supported,
        read.explainer.requireApproveComment.clamped,
      ],
      [true, 500, false, false, false],
    );
    const explained = data(await api.call(adm1, "GET", "/policies/effective?domain=approval"));
    same(p, "explainer clamped", [...explained.clamped].sort(), [
      "approvalsRequired.tpDecision",
      "exceptionMaxDays.acceptRisk",
      "minRationaleChars",
    ]);
    // read it many times, through several doors
    await api.call(adm1, "GET", "/policies/approval");
    await api.call(adm1, "GET", "/policies/approval");
    await (
      await policyApis(c)
    ).approvalOff.call(adm1, "GET", "/policies/effective?domain=approval");
    const reader = createPolicyReader({
      repository: createPolicyRepository({ db: c.db }),
      audit: createAuditService({ db: c.db, logger: silent }),
      config: { iaa: { policyApprovalEnabled: true, workspaceOverridesEnabled: true } },
      logger: silent,
    });
    const viaReader = await reader.getEffectiveApprovalPolicy({ tenantId: s.tenantId });
    same(
      p,
      "internal reader clamps too",
      [viaReader.values.exceptionMaxDays.acceptRisk, viaReader.clamped.length, viaReader.versions],
      [180, 3, { tenant: raw.version, workspace: null }],
    );
    const once = await clamps(raw.version);
    same(p, "audited exactly once for the version", once.length, 1);
    same(
      p,
      "the clamp audit",
      [
        once[0]?.actorUserId,
        once[0]?.actorType,
        once[0]?.metadata?.domain,
        once[0]?.metadata?.scopeKey,
        [...(once[0]?.metadata?.fields ?? [])].sort(),
      ],
      [
        null,
        "system",
        "approval",
        "tenant",
        ["approvalsRequired.tpDecision", "exceptionMaxDays.acceptRisk", "minRationaleChars"],
      ],
    );
    // concurrent first reads of a NEW bad version still audit once
    await writeRawPolicy(c.db, {
      tenantId: s.tenantId,
      userId: s.id("adm1"),
      values: { minRationaleChars: 4 },
    });
    const raw2 = await c.db.tenantPolicy.findUnique({
      where: { tenantId_domain: { tenantId: s.tenantId, domain: "approval" } },
    });
    await Promise.all([1, 2, 3, 4].map(() => api.call(adm1, "GET", "/policies/approval")));
    same(
      p,
      "a new bad version is audited again, once, under concurrency",
      [(await clamps(raw2.version)).length, (await clamps(raw.version)).length],
      [1, 1],
    );
    // an override row
    await writeRawPolicy(c.db, {
      tenantId: s.tenantId,
      userId: s.id("adm1"),
      workspaceId: ws.id,
      values: { exceptionMaxDays: { suppress: 9000 } },
    });
    const wsRead = await getPolicy(api, adm1, ws.id);
    same(
      p,
      "override clamped (the tenant row of the same read is still the bad version)",
      [wsRead.effective.values.exceptionMaxDays.suppress, [...wsRead.effective.clamped].sort()],
      [365, ["exceptionMaxDays.suppress", "minRationaleChars"]],
    );
    await getPolicy(api, adm1, ws.id);
    same(
      p,
      "override audited once",
      (
        await c.db.auditLog.findMany({
          where: { tenantId: s.tenantId, action: "policy.clamped", targetId: ws.id },
        })
      ).length,
      1,
    );
    // the next write repairs the row: not a relaxation, no request
    const requestsBefore = (await s.requests()).length;
    const repair = await put(api, adm1, { minRationaleChars: 40 }, raw2.version);
    same(p, "repair", [repair.status, data(repair)?.changed], [200, true]);
    same(p, "no request for a repair", (await s.requests()).length, requestsBefore);
    const repaired = await getPolicy(api, adm1);
    same(
      p,
      "repaired row is clean",
      [repaired.values, repaired.effective.clamped],
      [{ minRationaleChars: 40 }, []],
    );
    // a repair that only cleans: the clamped row is replaced by an empty one without raising a request
    await writeRawPolicy(c.db, {
      tenantId: s.tenantId,
      userId: s.id("adm1"),
      values: { exceptionMaxDays: { acceptRisk: 500 } },
    });
    const rawCurrent = await c.db.tenantPolicy.findUnique({
      where: { tenantId_domain: { tenantId: s.tenantId, domain: "approval" } },
    });
    const cleaned = await put(api, adm1, {}, rawCurrent.version);
    same(
      p,
      "writing {} over a clamped row is a repair, not a relaxation",
      [cleaned.status, data(cleaned)?.changed],
      [200, true],
    );
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAP_19 = {
  id: "IAAP-19",
  name: "The explainer and the DTOs: GET /policies/effective returns, for each of the eleven fields, effective, source, floor, tenant, workspace, clamped, enforced and supported (and the note and supportedMax for A8) with the floor defaults on a fresh tenant; the second approval fields are supported:false enforced:false with the plain note; the policy DTO carries the stored values, the effective policy, the field definitions, the documented floors and the version summary; another domain than approval is the identical 404; no DTO carries an internal or secret-looking field",
  async run(c) {
    const p = [];
    const { api, s, adm1 } = await setup(c);
    const res = await api.call(adm1, "GET", "/policies/effective?domain=approval");
    const d = data(res);
    same(p, "top-level keys", Object.keys(d).sort(), [
      "clamped",
      "domain",
      "fields",
      "versions",
      "workspaceId",
    ]);
    same(p, "field names", Object.keys(d.fields), [
      "exceptionMaxDays.acceptRisk",
      "exceptionMaxDays.suppress",
      "minRationaleChars",
      "minJustificationChars",
      "requireApproveComment",
      "forbidReviewApproveRoleCombination",
      "adminChangeTtlHours",
      "approvalsRequired.tpDecision",
      "approvalsRequired.fpDecision",
      "approvalsRequired.acceptRisk",
      "approvalsRequired.suppress",
    ]);
    for (const [name, field] of Object.entries(d.fields)) {
      for (const key of [
        "effective",
        "source",
        "floor",
        "tenant",
        "workspace",
        "clamped",
        "enforced",
        "supported",
      ])
        ok(p, key in field, `${name}: missing ${key}`);
      ok(
        p,
        field.source === "floor" &&
          field.effective === field.floor &&
          field.tenant === null &&
          field.workspace === null &&
          field.clamped === false,
        `${name}: not the floor default on a fresh policy`,
      );
    }
    for (const name of [
      "approvalsRequired.tpDecision",
      "approvalsRequired.fpDecision",
      "approvalsRequired.acceptRisk",
      "approvalsRequired.suppress",
    ]) {
      const field = d.fields[name];
      same(
        p,
        `${name} support`,
        [
          field.supported,
          field.enforced,
          field.supportedMax,
          /Not available yet/.test(field.note ?? ""),
        ],
        [false, false, 1, true],
      );
    }
    same(
      p,
      "A1 to A5 are enforced and supported",
      [
        "exceptionMaxDays.acceptRisk",
        "exceptionMaxDays.suppress",
        "minRationaleChars",
        "minJustificationChars",
        "requireApproveComment",
      ].map((n) => [d.fields[n].enforced, d.fields[n].supported]),
      Array(5).fill([true, true]),
    );
    same(
      p,
      "A6 and A7 are supported, A7 is enforced, A6 is not enforced yet (wave 2)",
      [
        d.fields.forbidReviewApproveRoleCombination.supported,
        d.fields.forbidReviewApproveRoleCombination.enforced,
        d.fields.adminChangeTtlHours.supported,
        d.fields.adminChangeTtlHours.enforced,
        d.fields.adminChangeTtlHours.floor,
      ],
      [true, false, true, true, 72],
    );
    same(
      p,
      "versions on a policy-less tenant",
      [d.versions, d.workspaceId],
      [{ tenant: d.versions.tenant, workspace: null }, null],
    );
    // the policy DTO
    await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 90 } },
      (await getPolicy(api, adm1)).version,
    );
    const dto = await getPolicy(api, adm1);
    same(p, "policy DTO keys", Object.keys(dto).sort(), [
      "defaults",
      "domain",
      "effective",
      "effectiveFrom",
      "exists",
      "explainer",
      "fields",
      "floors",
      "schemaVersion",
      "scope",
      "updatedAt",
      "updatedBy",
      "values",
      "version",
      "versionSummary",
      "workspaceId",
    ]);
    same(p, "field definitions", dto.fields.length, 11);
    ok(
      p,
      dto.fields.every((f) =>
        [
          "id",
          "field",
          "kind",
          "floorDefault",
          "strictest",
          "workspaceOverride",
          "supported",
          "supportedMax",
          "enforced",
          "enforcedAt",
          "note",
        ].every((k) => k in f),
      ),
      "field definition keys",
    );
    same(p, "updatedBy", dto.updatedBy, { id: s.id("adm1"), name: `adm1 ${s.sfx}` });
    ok(
      p,
      dto.floors.length >= 10 && dto.floors.every((f) => typeof f.reason === "string"),
      "documented floors",
    );
    same(
      p,
      "version summary",
      [dto.versionSummary.latest?.version, dto.versionSummary.latest?.createdBy?.id],
      [dto.version, s.id("adm1")],
    );
    ok(
      p,
      !keysDeep(dto).some((k) => SECRET_WORDS.test(k)),
      `the policy DTO names a secret-looking field: ${keysDeep(dto).filter((k) => SECRET_WORDS.test(k))}`,
    );
    for (const domain of ["access", "scan", "data"])
      same(
        p,
        `domain ${domain}`,
        codeOf(await api.call(adm1, "GET", `/policies/effective?domain=${domain}`)),
        [404, "RESOURCE_NOT_FOUND"],
      );
    same(
      p,
      "unknown domain",
      codeOf(await api.call(adm1, "GET", "/policies/effective?domain=bogus")),
      [400, "VALIDATION_FAILED"],
    );
    same(p, "missing domain", codeOf(await api.call(adm1, "GET", "/policies/effective")), [
      400,
      "VALIDATION_FAILED",
    ]);
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const ROUTES_OFF = [
  ["GET", "/policies/approval"],
  ["PUT", "/policies/approval", (v) => ({ values: {}, expectedVersion: v, changeNote: NOTE })],
  ["POST", "/policies/approval/validate", () => ({ values: {} })],
  ["GET", "/policies/approval/versions"],
  ["GET", "/policies/effective?domain=approval"],
];

const IAAP_20 = {
  id: "IAAP-20",
  name: "Flags: with IAA_POLICY_APPROVAL_ENABLED off (or IAA_ENABLED off) every policy route answers the IDENTICAL 404 of an unknown route (also for an administrator), the workspace routes too, and NOTHING is written (no row, no version, no audit, no event); readers get the floor-default policy WITHOUT touching the policy tables (a repository that throws is never called); with the flag on the same reader reads the rows; policy values stored while the flag was on are ignored by the reader while it is off",
  async run(c) {
    const p = [];
    const { apis, api, s, adm1 } = await setup(c);
    const ws = await workspaceOf(c, s, "flags");
    await put(api, adm1, { minRationaleChars: 40 }, (await getPolicy(api, adm1)).version);
    const rows0 = (await versionRows(c, s.tenantId)).length;
    const audits0 = (await policyAudits(s, "policy.approval_updated")).length;
    const events0 = (await outboxOf(c, s.tenantId)).length;
    const unknown = bare(await api.call(adm1, "GET", "/policies/does-not-exist"));
    for (const [label, off] of [
      ["policy flag off", apis.policyOff],
      ["module off", apis.moduleOff],
    ]) {
      for (const [method, path, body] of ROUTES_OFF)
        same(
          p,
          `${label}: ${method} ${path}`,
          bare(await off.call(adm1, method, path, body ? body(1) : undefined)),
          unknown,
        );
      for (const [method, path, body] of [
        ["GET", PATH(ws.id)],
        ["PUT", PATH(ws.id), () => ({ values: {}, expectedVersion: 0, changeNote: NOTE })],
        ["GET", `${PATH(ws.id)}/versions`],
      ])
        same(
          p,
          `${label}: ${method} ${path}`,
          bare(await off.call(adm1, method, path, body ? body() : undefined)),
          unknown,
        );
    }
    same(
      p,
      "nothing was written while off",
      [
        (await versionRows(c, s.tenantId)).length,
        (await policyAudits(s, "policy.approval_updated")).length,
        (await outboxOf(c, s.tenantId)).length,
      ],
      [rows0, audits0, events0],
    );
    // readers: floor default without touching the tables
    const boom = new Proxy(
      {},
      {
        get: () => () => {
          throw new Error("the policy tables were touched while the flag is off");
        },
      },
    );
    const offReader = createPolicyReader({
      repository: boom,
      audit: null,
      config: { iaa: { policyApprovalEnabled: false, workspaceOverridesEnabled: false } },
      logger: silent,
    });
    const floor = await offReader.getEffectiveApprovalPolicy({
      tenantId: s.tenantId,
      workspaceId: ws.id,
    });
    same(
      p,
      "flag off: the floor default",
      [floor.values.minRationaleChars, floor.enabled, floor.clamped, floor.versions],
      [10, false, [], { tenant: null, workspace: null }],
    );
    const onReader = createPolicyReader({
      repository: createPolicyRepository({ db: c.db }),
      audit: createAuditService({ db: c.db, logger: silent }),
      config: { iaa: { policyApprovalEnabled: true, workspaceOverridesEnabled: false } },
      logger: silent,
    });
    const real = await onReader.getEffectiveApprovalPolicy({
      tenantId: s.tenantId,
      workspaceId: ws.id,
    });
    same(
      p,
      "flag on: the stored policy",
      [real.values.minRationaleChars, real.enabled, real.versions.tenant !== null],
      [40, true, true],
    );
    // a tenant with no row reads the floor default with the flag on too
    const B = await scenario(c, { admins: 1, tenant: "B" });
    await resetPolicies(c.db, B.tenantId);
    const bRead = await onReader.getEffectiveApprovalPolicy({ tenantId: B.tenantId });
    same(p, "a neutral policy reads as the floor default", bRead.values.minRationaleChars, 10);
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAP_21 = {
  id: "IAAP-21",
  name: "Admin-change lifetime (A7) and the internal reader: a request filed under a tenant policy of adminChangeTtlHours 24 expires 24 hours after it was created (72 under the floor default); the internal reader getEffectiveApprovalPolicy returns the effective policy, the versions and the stored rows by primary key for the tenant (and the workspace when overrides are on) and never another tenant's rows",
  async run(c) {
    const p = [];
    const { api, s, adm1 } = await setup(c);
    const hours = (r) => (r.expiresAt.getTime() - r.createdAt.getTime()) / 3_600_000;
    const base = await put(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 30 } },
      (await getPolicy(api, adm1)).version,
    );
    const v = data(base).version;
    const first = await fileRelaxation(api, adm1, { exceptionMaxDays: { acceptRisk: 50 } }, v);
    same(
      p,
      "request under the floor default lifetime",
      Math.round(hours((await s.requests()).find((r) => r.id === first.requestId))),
      72,
    );
    await put(api, adm1, { exceptionMaxDays: { acceptRisk: 30 }, adminChangeTtlHours: 24 }, v);
    const v2 = (await getPolicy(api, adm1)).version;
    const second = await fileRelaxation(
      api,
      adm1,
      { exceptionMaxDays: { acceptRisk: 60 }, adminChangeTtlHours: 24 },
      v2,
    );
    same(
      p,
      "request filed under a 24-hour policy",
      [
        second.res.status,
        Math.round(hours((await s.requests()).find((r) => r.id === second.requestId))),
      ],
      [202, 24],
    );
    // the reader
    const reader = createPolicyReader({
      repository: createPolicyRepository({ db: c.db }),
      audit: createAuditService({ db: c.db, logger: silent }),
      config: { iaa: { policyApprovalEnabled: true, workspaceOverridesEnabled: true } },
      logger: silent,
    });
    const ws = await workspaceOf(c, s, "reader");
    await put(api, adm1, { minRationaleChars: 90 }, 0, ws.id);
    const view = await reader.getEffectiveApprovalPolicy({
      tenantId: s.tenantId,
      workspaceId: ws.id,
    });
    same(
      p,
      "reader values",
      [
        view.values.exceptionMaxDays.acceptRisk,
        view.values.adminChangeTtlHours,
        view.values.minRationaleChars,
      ],
      [30, 24, 90],
    );
    same(p, "reader versions", [view.versions.tenant, view.versions.workspace], [v2, 1]);
    same(
      p,
      "reader rows are the stored rows",
      [view.rows.tenant.tenantId, view.rows.workspace.workspaceId],
      [s.tenantId, ws.id],
    );
    const otherTenant = await scenario(c, { admins: 1, tenant: "B" });
    const foreign = await reader.getEffectiveApprovalPolicy({
      tenantId: otherTenant.tenantId,
      workspaceId: ws.id,
    });
    same(
      p,
      "another tenant never reads this tenant's rows",
      [
        foreign.rows.tenant === null || foreign.rows.tenant.tenantId === otherTenant.tenantId,
        foreign.rows.workspace,
        foreign.values.minRationaleChars,
      ],
      [true, null, 10],
    );
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

const IAAP_22 = {
  id: "IAAP-22",
  name: "Events: policy.updated validates against the catalogue with a STRICT payload (domain, scopeKey tenant or a workspace id, version; an extra field such as the values, a wrong domain and a version of 0 are refused), the workspace event carries the workspace id, and the worker's ownership check accepts the event of the tenant that owns the row and refuses the same event under another tenant, for a workspace of another tenant (named in the envelope or as the scope key) and for a policy that does not exist",
  async run(c) {
    const p = [];
    const { api, s, adm1 } = await setup(c);
    const ws = await workspaceOf(c, s, "events");
    await put(api, adm1, { minRationaleChars: 25 }, (await getPolicy(api, adm1)).version);
    await put(api, adm1, { minRationaleChars: 60 }, 0, ws.id);
    const events = (await outboxOf(c, s.tenantId)).map((r) => r.payload);
    const tenantEvent = events.findLast((e) => e.payload?.scopeKey === "tenant");
    const wsEvent = events.findLast((e) => e.payload?.scopeKey === ws.id);
    ok(p, Boolean(tenantEvent && wsEvent), "events missing");
    for (const e of [tenantEvent, wsEvent]) {
      try {
        parseMessage(e);
      } catch (error) {
        p.push(`an event does not validate: ${String(error.message).slice(0, 160)}`);
      }
    }
    same(
      p,
      "workspace event",
      sorted([
        wsEvent?.workspaceId,
        wsEvent?.payload.domain,
        wsEvent?.payload.version,
        wsEvent?.subject,
      ]),
      sorted([ws.id, "approval", 1, { type: "policy", id: ws.id }]),
    );
    for (const [label, mutate] of [
      [
        "an extra field",
        (e) => ({ ...e, payload: { ...e.payload, values: { minRationaleChars: 25 } } }),
      ],
      ["a wrong domain", (e) => ({ ...e, payload: { ...e.payload, domain: "bogus" } })],
      ["version zero", (e) => ({ ...e, payload: { ...e.payload, version: 0 } })],
      [
        "a scope key that is neither tenant nor an id",
        (e) => ({ ...e, payload: { ...e.payload, scopeKey: "everyone" } }),
      ],
    ]) {
      let refused = false;
      try {
        parseMessage(mutate(tenantEvent));
      } catch {
        refused = true;
      }
      ok(p, refused, `${label}: accepted`);
    }
    // ownership
    const verify = createOwnershipVerifier({ db: c.db });
    const accepts = async (message) => {
      try {
        await verify(message);
        return true;
      } catch {
        return false;
      }
    };
    ok(p, await accepts(tenantEvent), "ownership refused the tenant's own event");
    ok(p, await accepts(wsEvent), "ownership refused the tenant's own workspace event");
    const B = await scenario(c, { admins: 1, tenant: "B" });
    ok(
      p,
      !(await accepts({ ...wsEvent, tenantId: B.tenantId })),
      "ownership accepted another tenant's workspace",
    );
    ok(
      p,
      !(await accepts({ ...wsEvent, tenantId: B.tenantId, workspaceId: undefined })),
      "ownership accepted another tenant's workspace as the scope key",
    );
    ok(
      p,
      !(await accepts({
        ...wsEvent,
        payload: { ...wsEvent.payload, scopeKey: randomUUID() },
        workspaceId: undefined,
      })),
      "ownership accepted a policy that does not exist",
    );
    await resetPolicies(c.db, s.tenantId);
    return p;
  },
};

/** Every API check of part IAAP in registration order. */
export const IAAP_API_CHECKS = [
  IAAP_09,
  IAAP_10,
  IAAP_11,
  IAAP_12,
  IAAP_13,
  IAAP_14,
  IAAP_15,
  IAAP_16,
  IAAP_17,
  IAAP_18,
  IAAP_19,
  IAAP_20,
  IAAP_21,
  IAAP_22,
];
