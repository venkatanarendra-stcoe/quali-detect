import { BUILT_IN_ROLES } from "@qmentisai/shared";
import {
  NOTE,
  PATH,
  accessApis,
  approve,
  auditRows,
  codeOf,
  data,
  freshTenant,
  getAccess,
  ok,
  outboxOf,
  putAccess,
  resetAccess,
  resetAccessPolicy,
  same,
  scenario,
  sorted,
  versionRows,
  writeRawAccessPolicy,
} from "./iaa-aa-world.js";

/**
 * API checks of the Access policy (part IAAA, Phase 4): routes, permission matrix, tenant isolation, validation, optimistic versions, the atomic
 * tightening, relaxation requests, the second administrator, the stale base version, the single-administrator waiver and the reset. The REAL
 * policies, admin-change, roles, groups and role-assignment modules behind the stub authentication chain (permissions come from the database).
 * The shared and B tenants of the IAA scenarios and ONE fresh tenant; the policy is neutralised again at the end of every check.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const ROUTES = [
  ["GET /api/v1/policies/access", "tenant_policy.view", false],
  ["PUT /api/v1/policies/access", "access_policy.manage", true],
  ["POST /api/v1/policies/access/validate", "access_policy.manage", false],
  ["GET /api/v1/policies/access/versions", "tenant_policy.view", false],
  ["POST /api/v1/policies/access/reset", "access_policy.manage", true],
];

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

const IAAA_08 = {
  id: "IAAA-08",
  name: "API surface (owner requirement): the five routes are in the route table with the documented keys (tenant_policy.view for the reads, access_policy.manage for the write, dry run and reset, idempotent only on the write and the reset); for the seven built-in roles AND custom roles every route answers 200 only with its key and 403 otherwise (Manager reads and cannot write: tenant_policy.view only; approval_policy.manage and the workspace policy.manage do NOT open the Access routes; access_policy.manage is Admin only); the explainer GET /policies/effective?domain=access needs tenant_policy.view and a workspace in its query is the identical 404; tenant isolation (a policy of tenant B never shows in tenant A and a write of A never touches B; a tenantId in the body is a 400); validation: unknown field, wrong types, out-of-range numbers, malformed domains (wildcard, leading dot, at sign, no dot, Unicode that is not a name), duplicates after normalisation, more than 50 domains, a short note, a negative version and a credential in the note are 400 and NOTHING is saved; mfaRequired is 422 POLICY_VALUE_NOT_SUPPORTED (even false) with nothing saved and a refusal audit; a link lifetime above the 72-hour floor is 422 POLICY_BELOW_FLOOR; a stale expectedVersion is 409 POLICY_VERSION_CONFLICT; platform settings (password rules, throttling) are not fields and cannot be written",
  async run(c) {
    const p = [];
    const apis = await accessApis(c);
    const api = apis.on;
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const b = await scenario(c, { admins: 1, tenant: "B" });
    const adm1 = s.who("adm1");
    try {
      await resetAccessPolicy(c.db, s.tenantId);
      await resetAccessPolicy(c.db, b.tenantId);
      const table = Object.fromEntries(api.routeTable.map((r) => [`${r.method} ${r.url}`, r]));
      for (const [key, permission, idempotent] of ROUTES) {
        const row = table[key];
        ok(p, Boolean(row), `route missing: ${key}`);
        if (row)
          same(
            p,
            key,
            [row.permission, row.idempotent, row.audience],
            [permission, idempotent, "tenant"],
          );
      }
      const v0 = (await getAccess(api, adm1)).version;
      // ---- the permission matrix ----
      const actors = [];
      for (const role of BUILT_IN_ROLES)
        actors.push({
          label: `built-in ${role.key}`,
          who: await builtIn(c, s, `b-${role.key}`, role.key),
          keys: role.permissions,
        });
      for (const [label, keys] of [
        ["tenant_policy.view only", ["tenant_policy.view"]],
        ["access_policy.manage only", ["access_policy.manage"]],
        ["approval_policy.manage only", ["approval_policy.manage", "tenant_policy.view"]],
        ["workspace policy.manage only", ["policy.manage", "workspace.view", "policy.view"]],
        ["nothing policy related", ["integration.view"]],
      ])
        actors.push({
          label: `custom ${label}`,
          who: await persona(s, `c${actors.length}`, keys),
          keys,
        });
      for (const { label, who, keys } of actors) {
        const view = keys.includes("tenant_policy.view") ? 200 : 403;
        const manage = keys.includes("access_policy.manage") ? 200 : 403;
        for (const [route, response, want] of [
          ["get", await api.call(who, "GET", PATH), view],
          ["versions", await api.call(who, "GET", `${PATH}/versions`), view],
          ["explainer", await api.call(who, "GET", "/policies/effective?domain=access"), view],
          ["put", await putAccess(api, who, {}, v0), manage],
          ["validate", await api.call(who, "POST", `${PATH}/validate`, { values: {} }), manage],
          ["reset", await resetAccess(api, who, v0), manage],
        ])
          if (response.status !== want)
            p.push(
              `${label}: ${route} answered ${response.status} ${response.json?.error?.code ?? ""}, want ${want}`,
            );
      }
      same(
        p,
        "Manager reads",
        (await api.call(actors.find((a) => a.label === "built-in manager").who, "GET", PATH))
          .status,
        200,
      );
      same(
        p,
        "Manager cannot write",
        codeOf(
          await putAccess(api, actors.find((a) => a.label === "built-in manager").who, {}, v0),
        ),
        [403, "FORBIDDEN"],
      );
      same(
        p,
        "a workspace in the explainer query is the identical 404",
        codeOf(
          await api.call(
            adm1,
            "GET",
            `/policies/effective?domain=access&workspaceId=${b.tenantId}`,
          ),
        ),
        [404, "RESOURCE_NOT_FOUND"],
      );
      same(
        p,
        "unknown domains stay 404",
        (await api.call(adm1, "GET", "/policies/effective?domain=scan")).status,
        404,
      );

      // ---- tenant isolation ----
      await writeRawAccessPolicy(c.db, {
        tenantId: b.tenantId,
        userId: b.id("adm1"),
        values: { inviteAllowedEmailDomains: ["b-only.example.com"] },
      });
      const bBefore = await c.db.tenantPolicy.findUnique({
        where: { tenantId_domain: { tenantId: b.tenantId, domain: "access" } },
      });
      const a0 = await getAccess(api, adm1);
      same(
        p,
        "tenant A does not see B's policy",
        [a0.values, a0.effective.values.inviteAllowedEmailDomains],
        [{}, []],
      );
      const bView = await getAccess(api, b.who("adm1"));
      same(p, "tenant B sees its own", bView.values, {
        inviteAllowedEmailDomains: ["b-only.example.com"],
      });
      const aWrite = await putAccess(api, adm1, { credentialLinkTtlHours: 24 }, a0.version);
      same(p, "A writes", aWrite.status, 200);
      const bAfter = await c.db.tenantPolicy.findUnique({
        where: { tenantId_domain: { tenantId: b.tenantId, domain: "access" } },
      });
      same(
        p,
        "B untouched by A's write",
        [bAfter.version, sorted(bAfter.values)],
        [bBefore.version, sorted(bBefore.values)],
      );
      same(
        p,
        "a tenantId in the body",
        codeOf(
          await api.call(adm1, "PUT", PATH, {
            values: {},
            expectedVersion: 1,
            changeNote: NOTE,
            tenantId: b.tenantId,
          }),
        ),
        [400, "VALIDATION_FAILED"],
      );
      same(
        p,
        "versions list is the caller's only",
        (await api.call(adm1, "GET", `${PATH}/versions`)).json?.data?.every?.(
          (v) => v.domain === "access" && v.scope === "tenant",
        ),
        true,
      );
      await resetAccessPolicy(c.db, b.tenantId);

      // ---- validation: nothing is saved ----
      const base = await getAccess(api, adm1);
      const attempts = [
        ["unknown field", { nope: 1 }, [400, "VALIDATION_FAILED"]],
        [
          "a platform setting is not a field",
          { passwordMinLength: 20 },
          [400, "VALIDATION_FAILED"],
        ],
        ["a throttle is not a field", { signInThrottle: 3 }, [400, "VALIDATION_FAILED"]],
        ["a workspace override field", { workspaceId: b.tenantId }, [400, "VALIDATION_FAILED"]],
        ["a string for a number", { credentialLinkTtlHours: "24" }, [400, "VALIDATION_FAILED"]],
        ["a float", { invitationAcceptWithinDays: 1.5 }, [400, "VALIDATION_FAILED"]],
        ["ttl 0", { credentialLinkTtlHours: 0 }, [400, "VALIDATION_FAILED"]],
        ["ttl 169", { credentialLinkTtlHours: 169 }, [400, "VALIDATION_FAILED"]],
        ["accept window 91", { invitationAcceptWithinDays: 91 }, [400, "VALIDATION_FAILED"]],
        ["accept window 0", { invitationAcceptWithinDays: 0 }, [400, "VALIDATION_FAILED"]],
        ["privileged 366", { privilegedAssignmentMaxDays: 366 }, [400, "VALIDATION_FAILED"]],
        ["session 9 hours", { sessionMaxHours: 9 }, [400, "VALIDATION_FAILED"]],
        ["idle 4 minutes", { sessionIdleMinutes: 4 }, [400, "VALIDATION_FAILED"]],
        [
          "a list that is a string",
          { inviteAllowedEmailDomains: "a.com" },
          [400, "VALIDATION_FAILED"],
        ],
        [
          "a wildcard",
          { inviteAllowedEmailDomains: ["*.example.com"] },
          [400, "VALIDATION_FAILED"],
        ],
        [
          "a leading dot",
          { inviteAllowedEmailDomains: [".example.com"] },
          [400, "VALIDATION_FAILED"],
        ],
        ["an at sign", { inviteAllowedEmailDomains: ["@example.com"] }, [400, "VALIDATION_FAILED"]],
        ["no dot", { inviteAllowedEmailDomains: ["localhost"] }, [400, "VALIDATION_FAILED"]],
        [
          "an address",
          { inviteAllowedEmailDomains: ["bob@example.com"] },
          [400, "VALIDATION_FAILED"],
        ],
        ["a path", { inviteAllowedEmailDomains: ["example.com/path"] }, [400, "VALIDATION_FAILED"]],
        ["a number in the list", { inviteAllowedEmailDomains: [42] }, [400, "VALIDATION_FAILED"]],
        [
          "duplicates after normalisation",
          { inviteAllowedEmailDomains: ["Example.com", "example.COM"] },
          [400, "VALIDATION_FAILED"],
        ],
        [
          "51 domains",
          { inviteAllowedEmailDomains: Array.from({ length: 51 }, (_, i) => `d${i}.example.com`) },
          [400, "VALIDATION_FAILED"],
        ],
        ["mfaRequired true", { mfaRequired: true }, [422, "POLICY_VALUE_NOT_SUPPORTED"]],
        [
          "mfaRequired false (the name is reserved)",
          { mfaRequired: false },
          [422, "POLICY_VALUE_NOT_SUPPORTED"],
        ],
        [
          "a link lifetime above the floor",
          { credentialLinkTtlHours: 100 },
          [422, "POLICY_BELOW_FLOOR"],
        ],
      ];
      for (const [label, values, want] of attempts) {
        const r = await putAccess(api, adm1, values, base.version);
        same(p, `PUT ${label}`, codeOf(r), want);
        const d = await api.call(adm1, "POST", `${PATH}/validate`, { values });
        same(
          p,
          `validate ${label}`,
          [d.status, data(d)?.valid, data(d)?.errors?.[0]?.code],
          [200, false, want[1]],
        );
      }
      same(p, "short note", codeOf(await putAccess(api, adm1, {}, base.version, "no")), [
        400,
        "VALIDATION_FAILED",
      ]);
      same(
        p,
        "missing note",
        codeOf(await api.call(adm1, "PUT", PATH, { values: {}, expectedVersion: base.version })),
        [400, "VALIDATION_FAILED"],
      );
      same(p, "negative version", codeOf(await putAccess(api, adm1, {}, -1)), [
        400,
        "VALIDATION_FAILED",
      ]);
      same(
        p,
        "a credential in the note",
        [
          (
            await putAccess(
              api,
              adm1,
              { credentialLinkTtlHours: 12 },
              base.version,
              `rotated ghp_${"A".repeat(36)} yesterday`,
            )
          ).status,
        ],
        [400],
      );
      const after = await getAccess(api, adm1);
      same(
        p,
        "nothing was saved by any refusal",
        [after.version, sorted(after.values)],
        [base.version, sorted(base.values)],
      );
      const refusalAudits = (
        await auditRows(c, s.tenantId, "policy.floor_violation_denied")
      ).filter((r) => r.metadata?.domain === "access");
      ok(
        p,
        refusalAudits.some(
          (r) =>
            r.metadata?.code === "POLICY_VALUE_NOT_SUPPORTED" &&
            r.metadata?.fields?.includes("mfaRequired"),
        ),
        "the mfaRequired refusal is audited",
      );
      ok(
        p,
        refusalAudits.some((r) => r.metadata?.code === "POLICY_BELOW_FLOOR"),
        "the floor refusal is audited",
      );
      ok(
        p,
        !/ghp_|example\.com/.test(JSON.stringify(refusalAudits)),
        "a refusal audit carries a credential or a domain",
      );
      // optimistic concurrency
      same(
        p,
        "a stale version",
        [
          (await putAccess(api, adm1, { credentialLinkTtlHours: 12 }, base.version + 5)).status,
          (await putAccess(api, adm1, { credentialLinkTtlHours: 12 }, 0)).json?.error?.code,
        ],
        [409, "POLICY_VERSION_CONFLICT"],
      );
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
      await resetAccessPolicy(c.db, b.tenantId);
    }
    return p;
  },
};

const IAAA_09 = {
  id: "IAAA-09",
  name: "A tightening commits at once and atomically (the Approval pattern): the row, the policy_versions row (values with the domains NORMALISED to lowercase punycode and sorted, the note, the author), the audit entry policy.access_updated (before and after, the note, the tightened fields, the version) and the outbox event policy.updated (strict payload { domain: access, scopeKey: tenant, version }, never a value) exist together; a failing audit write rolls EVERYTHING back (no row, no version, no event, not a success); writing the same values again, and a floor-default value, are no-ops (200 changed false, no version, no audit, no event); the version list is newest first with the author; the GET DTO mirrors the Approval one (version, values, effective, explainer, defaults, fields with the new kinds, floors, versionSummary) and an effective allow list is an array and a nullable ceiling a number or null",
  async run(c) {
    const p = [];
    const apis = await accessApis(c);
    const api = apis.on;
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const adm1 = s.who("adm1");
    try {
      await resetAccessPolicy(c.db, s.tenantId);
      const start = await getAccess(api, adm1);
      const rows0 = (await versionRows(c, s.tenantId)).length;
      const events0 = (await outboxOf(c, s.tenantId)).length;
      const audits0 = (await auditRows(c, s.tenantId, "policy.access_updated")).length;
      const values = {
        inviteAllowedEmailDomains: ["Zeta.example.com", "bücher.de", "alpha.example.com"],
        credentialLinkTtlHours: 24,
        invitationAcceptWithinDays: 14,
        privilegedAssignmentMaxDays: 30,
        sessionMaxHours: 4,
        sessionIdleMinutes: 15,
      };
      const floorOnly = await putAccess(
        api,
        adm1,
        {
          inviteAllowedEmailDomains: [],
          credentialLinkTtlHours: 72,
          invitationAcceptWithinDays: null,
          privilegedAssignmentMaxDays: null,
          sessionMaxHours: 8,
          sessionIdleMinutes: 60,
        },
        start.version,
      );
      same(
        p,
        "floor-default values (and an empty list, nulls) are no opinion: a no-op",
        [floorOnly.status, data(floorOnly)?.changed, data(floorOnly)?.version],
        [200, false, start.version],
      );
      const res = await putAccess(
        api,
        adm1,
        values,
        start.version,
        "Quarterly tightening for the audit committee",
      );
      same(
        p,
        "status",
        [res.status, data(res)?.changed, data(res)?.version, data(res)?.domain, data(res)?.scope],
        [200, true, start.version + 1, "access", "tenant"],
      );
      same(p, "tightened fields", [...(data(res)?.tightened ?? [])].sort(), [
        "credentialLinkTtlHours",
        "invitationAcceptWithinDays",
        "inviteAllowedEmailDomains",
        "privilegedAssignmentMaxDays",
        "sessionIdleMinutes",
        "sessionMaxHours",
      ]);
      same(p, "no relaxed field", data(res)?.relaxed, []);
      const stored = {
        inviteAllowedEmailDomains: ["alpha.example.com", "xn--bcher-kva.de", "zeta.example.com"],
        credentialLinkTtlHours: 24,
        invitationAcceptWithinDays: 14,
        privilegedAssignmentMaxDays: 30,
        sessionMaxHours: 4,
        sessionIdleMinutes: 15,
      };
      const got = await getAccess(api, adm1);
      same(p, "stored values (normalised, sorted)", sorted(got.values), sorted(stored));
      same(
        p,
        "effective values",
        sorted(got.effective.values),
        sorted({ ...stored, mfaRequired: false }),
      );
      same(
        p,
        "an effective list is an array, nullable ceilings a number",
        [
          Array.isArray(got.effective.values.inviteAllowedEmailDomains),
          got.explainer.invitationAcceptWithinDays.effective,
          got.explainer.inviteAllowedEmailDomains.effective,
        ],
        [true, 14, stored.inviteAllowedEmailDomains],
      );
      same(
        p,
        "DTO keys",
        Object.keys(got).sort(),
        [
          "defaults",
          "domain",
          "effective",
          "effectiveFrom",
          "exists",
          "explainer",
          "fields",
          "floors",
          "platformSettings",
          "schemaVersion",
          "scope",
          "updatedAt",
          "updatedBy",
          "values",
          "version",
          "versionSummary",
          "workspaceId",
        ].sort(),
      );
      same(p, "field kinds", Object.fromEntries(got.fields.map((f) => [f.field, f.kind])), {
        inviteAllowedEmailDomains: "allowList",
        credentialLinkTtlHours: "ceiling",
        invitationAcceptWithinDays: "nullableCeiling",
        privilegedAssignmentMaxDays: "nullableCeiling",
        sessionMaxHours: "ceiling",
        sessionIdleMinutes: "ceiling",
        mfaRequired: "reserved",
      });
      same(
        p,
        "defaults",
        sorted(got.defaults),
        sorted({
          inviteAllowedEmailDomains: [],
          credentialLinkTtlHours: 72,
          invitationAcceptWithinDays: null,
          privilegedAssignmentMaxDays: null,
          sessionMaxHours: 8,
          sessionIdleMinutes: 60,
          mfaRequired: false,
        }),
      );
      same(
        p,
        "summary",
        [got.versionSummary.count >= 1, got.versionSummary.latest?.version, got.updatedBy?.id],
        [true, got.version, s.id("adm1")],
      );
      const versionRow = (await versionRows(c, s.tenantId)).at(-1);
      same(
        p,
        "version row",
        [
          versionRow.version,
          versionRow.changeNote,
          versionRow.createdByUserId,
          versionRow.adminChangeRequestId,
          sorted(versionRow.values),
        ],
        [
          start.version + 1,
          "Quarterly tightening for the audit committee",
          s.id("adm1"),
          null,
          sorted(stored),
        ],
      );
      const audit = (await auditRows(c, s.tenantId, "policy.access_updated")).at(-1);
      same(
        p,
        "audit",
        [
          audit.metadata?.domain,
          audit.metadata?.scopeKey,
          audit.metadata?.version,
          audit.metadata?.changeNote,
          [...(audit.metadata?.tightened ?? [])].sort().length,
          audit.metadata?.relaxed,
          audit.targetType,
        ],
        [
          "access",
          "tenant",
          start.version + 1,
          "Quarterly tightening for the audit committee",
          6,
          [],
          "tenant_policy",
        ],
      );
      same(
        p,
        "audit before and after",
        [sorted(audit.changes?.before), sorted(audit.changes?.after)],
        [sorted(start.values), sorted(stored)],
      );
      const events = await outboxOf(c, s.tenantId);
      same(p, "one event more", events.length, events0 + 1);
      const payload = events.at(-1)?.payload;
      same(
        p,
        "event payload",
        [payload?.type, sorted(payload?.payload), payload?.tenantId],
        [
          "policy.updated",
          sorted({ domain: "access", scopeKey: "tenant", version: start.version + 1 }),
          s.tenantId,
        ],
      );
      ok(p, !/example|bcher/.test(JSON.stringify(payload)), "the event carries a value");
      // no-ops
      const again = await putAccess(api, adm1, values, start.version + 1);
      same(
        p,
        "the same values again",
        [again.status, data(again)?.changed, data(again)?.version],
        [200, false, start.version + 1],
      );
      same(
        p,
        "counts after the no-ops: version rows",
        (await versionRows(c, s.tenantId)).length,
        rows0 + 1,
      );
      same(
        p,
        "counts after the no-ops: audits",
        (await auditRows(c, s.tenantId, "policy.access_updated")).length,
        audits0 + 1,
      );
      // a failing audit write rolls everything back
      await c.db.$executeRawUnsafe(
        `CREATE OR REPLACE FUNCTION iaaa_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'policy.access_updated' AND NEW.tenant_id = '${s.tenantId}'::uuid THEN RAISE EXCEPTION 'iaaa forced audit failure'; END IF; RETURN NEW; END $$`,
      );
      await c.db.$executeRawUnsafe("DROP TRIGGER IF EXISTS iaaa_fail_audit ON audit_logs");
      await c.db.$executeRawUnsafe(
        "CREATE TRIGGER iaaa_fail_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION iaaa_fail_audit()",
      );
      try {
        const failing = await putAccess(
          api,
          adm1,
          { ...values, credentialLinkTtlHours: 12 },
          start.version + 1,
        );
        ok(p, failing.status >= 500, `a failing audit must not be a success (${failing.status})`);
      } finally {
        await c.db.$executeRawUnsafe("DROP TRIGGER IF EXISTS iaaa_fail_audit ON audit_logs");
        await c.db.$executeRawUnsafe("DROP FUNCTION IF EXISTS iaaa_fail_audit()");
      }
      const rolledBack = await getAccess(api, adm1);
      same(
        p,
        "rolled back: version and values",
        [rolledBack.version, sorted(rolledBack.values)],
        [start.version + 1, sorted(stored)],
      );
      same(p, "rolled back: no version row", (await versionRows(c, s.tenantId)).length, rows0 + 1);
      same(p, "rolled back: no event", (await outboxOf(c, s.tenantId)).length, events0 + 1);
      // the list
      const list = await api.call(adm1, "GET", `${PATH}/versions?pageSize=100`);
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
        "list author",
        [items[0]?.createdBy?.id, items[0]?.domain, items[0]?.scope],
        [s.id("adm1"), "access", "tenant"],
      );
      // a further tightening: a smaller list, a lower ceiling
      const more = await putAccess(
        api,
        adm1,
        { ...stored, inviteAllowedEmailDomains: ["alpha.example.com"], credentialLinkTtlHours: 12 },
        start.version + 1,
        "Tightening again for the security check",
      );
      same(
        p,
        "a subset and a lower ceiling are tightenings",
        [
          more.status,
          data(more)?.changed,
          [...(data(more)?.tightened ?? [])].sort(),
          data(more)?.relaxed,
        ],
        [200, true, ["credentialLinkTtlHours", "inviteAllowedEmailDomains"], []],
      );
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
    }
    return p;
  },
};

const IAAA_10 = {
  id: "IAAA-10",
  name: "Relaxation, the second administrator and the reset (the Approval machinery generalised to domain access): adding a domain, clearing the list, raising a ceiling, removing a nullable limit and any mix with a tightening answer 202 with a policy_relaxation request for domain access (base version, next values) and change NOTHING (row, version, history, audit, event); an identical request returns the open one; the requester cannot decide it (403); the approver sees the fields with from and to values (lists as arrays); the second administrator applies it in ONE transaction (values, version+1, a version row linked to the request, audit policy.access_updated with the request and the approver, one event); a holder of access_policy.manage ALONE (not approval_policy.manage) can file and have it executed, and a requester who has lost the key by the time of the approval fails it safely (requester_lacks_permission); a moved version is 409 POLICY_VERSION_CHANGED (request failed, policy untouched); the single administrator of the fresh tenant applies a relaxation at once with the audited waiver; with the approval flag OFF a relaxing PUT is 409 relaxation_requires_admin_change_approval; the reset is a relaxation (202, approved: values {}, audit policy.access_reset, reset true), 200 changed false at the defaults, a direct audited viaFlagOff application with the approval flag off, and works with IAA_POLICY_ACCESS_ENABLED off",
  async run(c) {
    const p = [];
    const apis = await accessApis(c);
    const api = apis.on;
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const adm1 = s.who("adm1");
    const adm2 = s.who("adm2");
    const tight = {
      inviteAllowedEmailDomains: ["a.example.com"],
      credentialLinkTtlHours: 24,
      invitationAcceptWithinDays: 14,
      privilegedAssignmentMaxDays: 30,
    };
    const stateOf = async () => {
      const row = await c.db.tenantPolicy.findUnique({
        where: { tenantId_domain: { tenantId: s.tenantId, domain: "access" } },
      });
      return [row?.version ?? 0, sorted(row?.values ?? {})];
    };
    try {
      await resetAccessPolicy(c.db, s.tenantId);
      // a holder of access_policy.manage ALONE (made before any limit: a privileged assignment is judged once a limit is set)
      await s.person("only");
      await s.assign("only", await s.role("only", ["access_policy.manage", "tenant_policy.view"]));
      let v = (await getAccess(api, adm1)).version;
      const t = await putAccess(api, adm1, tight, v);
      same(p, "tightening", t.status, 200);
      v = data(t).version;
      for (const [label, values] of [
        [
          "adding a domain",
          { ...tight, inviteAllowedEmailDomains: ["a.example.com", "b.example.com"] },
        ],
        [
          "clearing the list",
          {
            credentialLinkTtlHours: 24,
            invitationAcceptWithinDays: 14,
            privilegedAssignmentMaxDays: 30,
          },
        ],
        ["raising a ceiling", { ...tight, credentialLinkTtlHours: 48 }],
        [
          "removing a nullable limit",
          {
            inviteAllowedEmailDomains: ["a.example.com"],
            credentialLinkTtlHours: 24,
            privilegedAssignmentMaxDays: 30,
          },
        ],
        ["raising a nullable limit", { ...tight, privilegedAssignmentMaxDays: 90 }],
        [
          "a mix of tightening and relaxing",
          {
            ...tight,
            credentialLinkTtlHours: 12,
            inviteAllowedEmailDomains: ["a.example.com", "c.example.com"],
          },
        ],
      ]) {
        const [rows0, events0, audits0] = [
          (await versionRows(c, s.tenantId)).length,
          (await outboxOf(c, s.tenantId)).length,
          (await auditRows(c, s.tenantId, "policy.access_updated")).length,
        ];
        const state0 = await stateOf();
        const r = await putAccess(
          api,
          adm1,
          values,
          v,
          `Relaxing for the security check: ${label}`,
        );
        same(
          p,
          `${label}: 202 and a request`,
          [r.status, data(r)?.kind, data(r)?.status],
          [202, "policy_relaxation", "pending"],
        );
        same(
          p,
          `${label}: nothing changed`,
          [
            await stateOf(),
            (await versionRows(c, s.tenantId)).length,
            (await outboxOf(c, s.tenantId)).length,
            (await auditRows(c, s.tenantId, "policy.access_updated")).length,
          ],
          [state0, rows0, events0, audits0],
        );
        const request = await c.db.adminChangeRequest.findUnique({
          where: { tenantId_id: { tenantId: s.tenantId, id: data(r).requestId } },
        });
        same(
          p,
          `${label}: the operation`,
          [
            request.operation.type,
            request.operation.domain,
            request.operation.scopeType,
            request.operation.workspaceId,
            request.operation.baseVersion,
          ],
          ["policy_relaxation", "access", "tenant", null, v],
        );
        const again = await putAccess(
          api,
          adm1,
          values,
          v,
          `Relaxing for the security check: ${label}`,
        );
        same(
          p,
          `${label}: an identical request returns the open one`,
          [again.status, data(again)?.requestId],
          [202, data(r).requestId],
        );
        await api.call(adm1, "POST", `/admin-change-requests/${data(r).requestId}/withdraw`, {});
      }
      // one request in full: add a domain
      const add = { ...tight, inviteAllowedEmailDomains: ["a.example.com", "b.example.com"] };
      const r = await putAccess(api, adm1, add, v, "Adding a second domain for the new subsidiary");
      const requestId = data(r).requestId;
      const view = await api.call(adm2, "GET", `/admin-change-requests/${requestId}`);
      same(
        p,
        "the approver sees the change",
        [
          data(view)?.operation?.change?.relaxed,
          data(view)?.operation?.change?.changes,
          data(view)?.operation?.change?.stale,
          data(view)?.canDecide,
        ],
        [
          ["inviteAllowedEmailDomains"],
          [
            {
              field: "inviteAllowedEmailDomains",
              from: ["a.example.com"],
              to: ["a.example.com", "b.example.com"],
            },
          ],
          false,
          true,
        ],
      );
      same(p, "the requester cannot decide it", codeOf(await approve(api, adm1, requestId)), [
        403,
        "FORBIDDEN",
      ]);
      const events0 = (await outboxOf(c, s.tenantId)).length;
      const done = await approve(api, adm2, requestId);
      same(p, "the second administrator approves", done.status, 200);
      same(p, "applied", await stateOf(), [v + 1, sorted(add)]);
      const vr = (await versionRows(c, s.tenantId)).at(-1);
      same(
        p,
        "version row linked to the request",
        [vr.version, vr.adminChangeRequestId, vr.createdByUserId, vr.changeNote],
        [v + 1, requestId, s.id("adm1"), "Adding a second domain for the new subsidiary"],
      );
      const audit = (await auditRows(c, s.tenantId, "policy.access_updated")).at(-1);
      same(
        p,
        "audit names the request and the approver",
        [
          audit.metadata?.adminChangeRequestId,
          audit.metadata?.approvedByUserId,
          audit.metadata?.relaxed,
        ],
        [requestId, s.id("adm2"), ["inviteAllowedEmailDomains"]],
      );
      same(p, "one event", (await outboxOf(c, s.tenantId)).length, events0 + 1);
      v += 1;

      // a holder of access_policy.manage ALONE files and has the relaxation executed; losing the key before the approval fails it safely
      const only = s.who("only");
      const clear = {
        credentialLinkTtlHours: 24,
        invitationAcceptWithinDays: 14,
        privilegedAssignmentMaxDays: 30,
      };
      const r2 = await putAccess(
        api,
        only,
        clear,
        v,
        "Clearing the list by the access policy owner",
      );
      same(p, "access_policy.manage alone files a relaxation", r2.status, 202);
      same(
        p,
        "and it is executed by the second administrator",
        [(await approve(api, adm2, data(r2).requestId)).status, (await stateOf())[1]],
        [200, sorted(clear)],
      );
      v += 1;
      const r3 = await putAccess(
        api,
        only,
        { ...clear, credentialLinkTtlHours: 48 },
        v,
        "Raising the lifetime by the access policy owner",
      );
      await c.db.userRoleAssignment.deleteMany({
        where: { tenantId: s.tenantId, userId: s.id("only") },
      });
      const lost = await approve(api, adm2, data(r3).requestId);
      same(
        p,
        "a requester who lost the key: the approval fails safely",
        [lost.status, lost.json?.error?.details?.failureCode],
        [409, "requester_lacks_permission"],
      );
      same(p, "policy untouched", (await stateOf())[0], v);

      // a moved version: POLICY_VERSION_CHANGED
      const r4 = await putAccess(
        api,
        adm1,
        { ...clear, credentialLinkTtlHours: 60 },
        v,
        "Raising the lifetime against a base version",
      );
      same(p, "filed", r4.status, 202);
      const move = await putAccess(
        api,
        adm1,
        { ...clear, sessionMaxHours: 6 },
        v,
        "Another tightening moves the version",
      );
      same(p, "the version moves", [move.status, data(move)?.version], [200, v + 1]);
      const stale = await approve(api, adm2, data(r4).requestId);
      same(
        p,
        "approval after a moved version",
        [stale.status, stale.json?.error?.code],
        [409, "POLICY_VERSION_CHANGED"],
      );
      same(p, "policy untouched by the stale approval", (await stateOf())[0], v + 1);
      const failed = await c.db.adminChangeRequest.findUnique({
        where: { tenantId_id: { tenantId: s.tenantId, id: data(r4).requestId } },
      });
      same(
        p,
        "the request is marked failed",
        [failed.status, failed.failureCode],
        ["failed", "policy_version_changed"],
      );
      v += 1;

      // the reset
      const dry = await resetAccess(api, adm1, v - 1);
      same(
        p,
        "reset with a stale version",
        [dry.status, dry.json?.error?.code],
        [409, "POLICY_VERSION_CONFLICT"],
      );
      const rr = await resetAccess(api, adm1, v, "Back to the platform defaults");
      same(
        p,
        "reset is a relaxation request",
        [rr.status, data(rr)?.kind],
        [202, "policy_relaxation"],
      );
      const op = (
        await c.db.adminChangeRequest.findUnique({
          where: { tenantId_id: { tenantId: s.tenantId, id: data(rr).requestId } },
        })
      ).operation;
      same(
        p,
        "reset operation",
        [op.domain, op.nextValues, op.reset, op.baseVersion],
        ["access", {}, true, v],
      );
      same(p, "approved", (await approve(api, adm2, data(rr).requestId)).status, 200);
      same(p, "values empty, version moved", await stateOf(), [v + 1, {}]);
      const resetAudit = (await auditRows(c, s.tenantId, "policy.access_reset")).at(-1);
      same(
        p,
        "reset audit",
        [
          resetAudit.metadata?.reset,
          resetAudit.metadata?.adminChangeRequestId,
          resetAudit.metadata?.version,
        ],
        [true, data(rr).requestId, v + 1],
      );
      same(
        p,
        "no policy.access_updated for a reset",
        (await auditRows(c, s.tenantId, "policy.access_updated")).at(-1).metadata?.version !==
          v + 1,
        true,
      );
      v += 1;
      const noop = await resetAccess(api, adm1, v);
      same(
        p,
        "reset at the defaults",
        [noop.status, data(noop)?.changed, data(noop)?.version],
        [200, false, v],
      );
      same(
        p,
        "after the reset the effective policy is the floor",
        (await getAccess(api, adm1)).effective.values,
        {
          inviteAllowedEmailDomains: [],
          credentialLinkTtlHours: 72,
          invitationAcceptWithinDays: null,
          privilegedAssignmentMaxDays: null,
          sessionMaxHours: 8,
          sessionIdleMinutes: 60,
          mfaRequired: false,
        },
      );

      // the release gate: the flag off, reset still works (needs IAA_ENABLED only)
      await putAccess(api, adm1, tight, v);
      v += 1;
      const off = apis.accessOff;
      const offReset = await resetAccess(off, adm1, v, "Resetting with the flag off");
      same(
        p,
        "reset with the access flag off",
        [offReset.status, data(offReset)?.kind],
        [202, "policy_relaxation"],
      );
      same(
        p,
        "and it is applied by the second administrator",
        [(await approve(off, adm2, data(offReset).requestId)).status, (await stateOf())[1]],
        [200, {}],
      );
      v += 1;
      // the approval flag off: no second administrator exists
      const direct = apis.approvalOff;
      await putAccess(direct, adm1, tight, v);
      v += 1;
      const refused = await putAccess(direct, adm1, { ...tight, credentialLinkTtlHours: 48 }, v);
      same(
        p,
        "approval off: a relaxing PUT",
        [refused.status, refused.json?.error?.code, refused.json?.error?.details?.reason],
        [409, "CONFLICT", "relaxation_requires_admin_change_approval"],
      );
      const via = await resetAccess(direct, adm1, v, "Direct reset with the approval flag off");
      same(
        p,
        "approval off: the reset is direct",
        [via.status, data(via)?.changed, data(via)?.version],
        [200, true, v + 1],
      );
      const viaAudit = (await auditRows(c, s.tenantId, "policy.access_reset")).at(-1);
      same(
        p,
        "audited viaFlagOff",
        [viaAudit.metadata?.viaFlagOff, viaAudit.metadata?.reset],
        [true, true],
      );
      v += 1;
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
      await c.db.userRoleAssignment
        .deleteMany({ where: { tenantId: s.tenantId, userId: s.id("only") } })
        .catch(() => {});
    }

    // ---- the single-administrator waiver on the fresh tenant ----
    const fresh = await freshTenant(c);
    const solo = fresh.who("adm1");
    const count = await c.db.userRoleAssignment.count({
      where: { tenantId: fresh.tenantId, role: { key: "admin" } },
    });
    same(p, "the fresh tenant has exactly one administrator", count, 1);
    if (count === 1) {
      const w0 = await getAccess(api, solo);
      const tighten = await putAccess(api, solo, { credentialLinkTtlHours: 24 }, w0.version);
      same(p, "fresh: tightening", tighten.status, 200);
      const relax = await putAccess(
        api,
        solo,
        {},
        w0.version + 1,
        "The only administrator relaxes",
      );
      same(
        p,
        "fresh: the waiver applies at once",
        [relax.status, data(relax)?.changed, data(relax)?.version],
        [200, true, w0.version + 2],
      );
      const waiver = (await fresh.audit("admin_change.single_admin_waiver")).at(-1);
      same(
        p,
        "fresh: waiver audit",
        [waiver?.metadata?.operationType, waiver?.metadata?.reason, waiver?.metadata?.policyDomain],
        ["policy_relaxation", "no_eligible_approver", "access"],
      );
      const upd = (await fresh.audit("policy.access_updated")).at(-1);
      same(p, "fresh: the policy audit marks the waiver", upd?.metadata?.singleAdminWaiver, true);
      same(p, "fresh: no request row", (await fresh.requests()).length, 0);
    }
    return p;
  },
};

export const IAAA_API_CHECKS = [IAAA_08, IAAA_09, IAAA_10];
