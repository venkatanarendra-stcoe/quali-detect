import { createUserService } from "../../../../src/modules/users/services/index.js";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import { createAuthorization } from "../../../../src/middleware/authorization.js";
import { toUserDto } from "../../../../src/modules/users/mappers/index.js";
import { createUserRepository } from "../../../../src/modules/users/repositories/index.js";
import { platformSettingsOf } from "../../../../src/modules/policies/index.js";
import {
  PATH,
  accessApis,
  actorOf,
  approve,
  auditRows,
  codeOf,
  data,
  getAccess,
  limitsReader,
  ok,
  putAccess,
  resetAccess,
  resetAccessPolicy,
  same,
  scenario,
  silent,
  sorted,
  versionRows,
  writeRawAccessPolicy,
} from "./iaa-aa-world.js";

/**
 * The release gate, the explainer, clamp-flag-audit and the access summary (part IAAA, Phase 4; AS_BUILT_P4A.md). The flags are a RELEASE GATE, not a
 * kill-switch, exactly as for the Approval policy (AS_BUILT_P3D.md): with IAA_POLICY_ACCESS_ENABLED off the policy routes answer the identical 404 and
 * no NEW policy can be written, but a stored policy keeps being enforced at every layer and a tenant with no row is unchanged; the reset works.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const SESSION_NOTE =
  "Saved, but nothing applies it yet: sessions still follow the platform limits.";
const FIELDS = [
  "inviteAllowedEmailDomains",
  "credentialLinkTtlHours",
  "invitationAcceptWithinDays",
  "privilegedAssignmentMaxDays",
  "sessionMaxHours",
  "sessionIdleMinutes",
  "mfaRequired",
];
const DAY = 86_400_000;

const IAAA_11 = {
  id: "IAAA-11",
  name: "The release gate (owner requirement, the Approval pattern): with IAA_POLICY_ACCESS_ENABLED off the five policy routes and the explainer for domain access answer the identical 404 of an unknown route (even for a person with no permission at all, before any permission is looked at) while the Approval routes are unaffected; with IAA_ENABLED off the reset is a 404 too; no NEW policy can be written with the flag off (the stored version does not move); a policy ALREADY stored keeps being enforced with the flag off at every layer: the invite (a reader whose flags are off), the privileged assignment (the HTTP route of the flag-off instance) and the DTO (GET /access/summary shows the effective values); a tenant with NO row is byte for byte unchanged (floor limits, any domain, no expiry needed); the RESET works with the flag off (needs IAA_ENABLED only), a second administrator applies it, and afterwards the invite and the assignment are accepted again",
  async run(c) {
    const p = [];
    const apis = await accessApis(c);
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const b = await scenario(c, { admins: 1, tenant: "B" });
    const adm1 = s.who("adm1");
    const adm2 = s.who("adm2");
    await s.person("nobody");
    const nobody = s.who("nobody");
    try {
      await resetAccessPolicy(c.db, s.tenantId);
      await resetAccessPolicy(c.db, b.tenantId);
      const unknown = await apis.on.call(adm1, "GET", "/policies/does-not-exist");
      const calls = [
        ["GET", PATH, undefined],
        [
          "PUT",
          PATH,
          { values: {}, expectedVersion: 0, changeNote: "Changing the policy for the check" },
        ],
        ["POST", `${PATH}/validate`, { values: {} }],
        ["GET", `${PATH}/versions`, undefined],
        ["GET", "/policies/effective?domain=access", undefined],
      ];
      for (const [name, api, withReset] of [
        ["flag off", apis.accessOff, false],
        ["module off", apis.moduleOff, true],
      ])
        for (const who of [adm1, nobody])
          for (const [method, path, body] of [
            ...calls,
            ...(withReset
              ? [
                  [
                    "POST",
                    `${PATH}/reset`,
                    { expectedVersion: 0, changeNote: "Resetting the policy for the check" },
                  ],
                ]
              : []),
          ]) {
            const r = await api.call(who, method, path, body);
            same(
              p,
              `${name}: ${method} ${path} for ${who === adm1 ? "an administrator" : "nobody"}`,
              codeOf(r),
              codeOf(unknown),
            );
          }
      same(
        p,
        "flag off: the Approval routes are unaffected",
        [
          (await apis.accessOff.call(adm1, "GET", "/policies/approval")).status,
          (await apis.accessOff.call(adm1, "GET", "/policies/effective?domain=approval")).status,
        ],
        [200, 200],
      );
      const v = (await getAccess(apis.on, adm1)).version;
      same(
        p,
        "flag off: the reset route exists",
        (await resetAccess(apis.accessOff, adm1, v)).status,
        200,
      );
      same(
        p,
        "flag off: a person without the key is still refused (403, not 404)",
        (await resetAccess(apis.accessOff, nobody, v)).status,
        403,
      );

      // ---- a tenant with NO row: unchanged ----
      const rowsBefore = await c.db.tenantPolicy.count({
        where: { tenantId: b.tenantId, domain: "access" },
      });
      const floorSummary = await apis.accessOff.call(adm1, "GET", "/access/summary");
      same(p, "no row: the summary shows the floor limits", data(floorSummary)?.accessPolicy, {
        inviteAllowedEmailDomains: [],
        credentialLinkTtlHours: 72,
        invitationAcceptWithinDays: null,
        privilegedAssignmentMaxDays: null,
      });
      same(
        p,
        "no row: reading writes nothing",
        await c.db.tenantPolicy.count({ where: { tenantId: b.tenantId, domain: "access" } }),
        rowsBefore,
      );

      // ---- a stored policy is enforced with the flag off ----
      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: {
          inviteAllowedEmailDomains: ["corp.example.com"],
          credentialLinkTtlHours: 24,
          privilegedAssignmentMaxDays: 30,
        },
      });
      const stored = await c.db.tenantPolicy.findUnique({
        where: { tenantId_domain: { tenantId: s.tenantId, domain: "access" } },
      });
      const attempt = await apis.accessOff.call(adm1, "PUT", PATH, {
        values: { credentialLinkTtlHours: 12 },
        expectedVersion: stored.version,
        changeNote: "Changing the policy for the check",
      });
      same(
        p,
        "flag off: no NEW policy can be written",
        [
          attempt.status,
          (
            await c.db.tenantPolicy.findUnique({
              where: { tenantId_domain: { tenantId: s.tenantId, domain: "access" } },
            })
          ).version,
        ],
        [404, stored.version],
      );
      const summary = await apis.accessOff.call(adm1, "GET", "/access/summary");
      same(p, "flag off: the DTO shows the effective values", data(summary)?.accessPolicy, {
        inviteAllowedEmailDomains: ["corp.example.com"],
        credentialLinkTtlHours: 24,
        invitationAcceptWithinDays: null,
        privilegedAssignmentMaxDays: 30,
      });
      const offUsers = createUserService({
        repository: createUserRepository({ db: c.db }),
        authz: createAuthorization({ db: c.db }).service,
        audit: createAuditService({ db: c.db, logger: silent }),
        entitlements: { assertWithinLimit: async () => {} },
        accessLimits: limitsReader(c.db, { enabled: false, policyAccessEnabled: false }),
      });
      const refused = await offUsers
        .invite(actorOf(s, "adm1"), { email: `off-${s.sfx}@elsewhere.example.net`, name: "Off" })
        .then(
          () => null,
          (e) => e,
        );
      same(
        p,
        "flag off: the invite is still refused",
        [refused?.code, refused?.details],
        ["EMAIL_DOMAIN_NOT_ALLOWED", { reason: "domain_not_allowed" }],
      );
      await s.person("m");
      const privRole = await s.role("gate-priv", ["group.manage"]);
      const post = (api, body) =>
        api.call(adm1, "POST", "/role-assignments", {
          subjectType: "user",
          subjectId: s.id("m"),
          roleId: privRole.id,
          ...body,
        });
      const off = await post(apis.accessOff, {});
      same(
        p,
        "flag off: the privileged assignment still needs an expiry",
        [off.status, off.json?.error?.code, off.json?.error?.details?.reason],
        [409, "POLICY_VIOLATION", "privileged_assignment_expiry_required"],
      );
      same(
        p,
        "flag off: an assignment inside the limit goes on",
        (await post(apis.accessOff, { expiresAt: new Date(Date.now() + 10 * DAY).toISOString() }))
          .status,
        202,
      );
      // another tenant with no row is unaffected by this one's
      const bSummary = await apis.accessOff.call(b.who("adm1"), "GET", "/access/summary");
      same(
        p,
        "another tenant is unaffected",
        data(bSummary)?.accessPolicy?.inviteAllowedEmailDomains,
        [],
      );

      // ---- the reset works with the flag off ----
      const reset = await resetAccess(
        apis.accessOff,
        adm1,
        stored.version,
        "Rolling the access policy back",
      );
      same(
        p,
        "flag off: the reset is a relaxation request",
        [reset.status, data(reset)?.kind],
        [202, "policy_relaxation"],
      );
      same(
        p,
        "it is still enforced until a second administrator applies it",
        await offUsers
          .invite(actorOf(s, "adm1"), { email: `off2-${s.sfx}@elsewhere.example.net`, name: "Off" })
          .then(
            () => "ok",
            (e) => e.code,
          ),
        "EMAIL_DOMAIN_NOT_ALLOWED",
      );
      same(
        p,
        "the second administrator applies it",
        (await approve(apis.accessOff, adm2, data(reset).requestId)).status,
        200,
      );
      await offUsers.invite(actorOf(s, "adm1"), {
        email: `off3-${s.sfx}@elsewhere.example.net`,
        name: "Off",
      });
      same(
        p,
        "after the reset any domain is invited again",
        await c.db.tenantMembership.count({
          where: { tenantId: s.tenantId, user: { email: `off3-${s.sfx}@elsewhere.example.net` } },
        }),
        1,
      );
      const after = await post(apis.accessOff, { subjectId: s.id("adm2") });
      same(
        p,
        "after the reset a privileged grant needs no expiry (filed for the second administrator)",
        after.status,
        202,
      );
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
      await resetAccessPolicy(c.db, b.tenantId);
    }
    return p;
  },
};

const IAAA_12 = {
  id: "IAAA-12",
  name: "The explainer, clamp-flag-audit and the access summary (owner requirement): GET /policies/effective?domain=access answers fields keyed by name with { effective, source, floor, tenant, workspace: null, clamped, enforced, supported, note? } for all seven fields, enforced false for EXACTLY the two session fields and mfaRequired, supported false for mfaRequired only, the plain note on the session fields, the versions block, the clamped list and platformSettings (password rules, throttling and the session limits, read from the real constants and configuration, never secrets, each with its reason; none of them is a field and a write naming one is a 400); an effective allow list is an array and a nullable ceiling a number or null; a hand-written bad row (malformed and uppercase entries, duplicates, a ceiling above the floor, a limit out of range, mfaRequired true, wrong types) reads CLAMPED (malformed entries dropped, values pulled into range, mfaRequired false), is FLAGGED in the explainer and audited policy.clamped (domain access, system actor) EXACTLY ONCE per version however often it is read (explainer, GET, the enforcement readers), a repair through the API clears the flag without a new audit and the next bad version audits once more; GET /access/summary (user.view) gains accessPolicy with exactly the four EFFECTIVE values and nothing else changes; the users DTO keeps its keys",
  async run(c) {
    const p = [];
    const apis = await accessApis(c);
    const api = apis.on;
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const adm1 = s.who("adm1");
    try {
      await resetAccessPolicy(c.db, s.tenantId);
      const ex = await api.call(adm1, "GET", "/policies/effective?domain=access");
      const d = data(ex);
      same(p, "explainer keys", Object.keys(d).sort(), [
        "clamped",
        "domain",
        "fields",
        "platformSettings",
        "versions",
        "workspaceId",
      ]);
      same(
        p,
        "explainer header",
        [d.domain, d.workspaceId, d.clamped, d.versions.workspace],
        ["access", null, [], null],
      );
      same(p, "the seven fields in order", Object.keys(d.fields), FIELDS);
      for (const field of FIELDS)
        same(
          p,
          `${field} keys`,
          Object.keys(d.fields[field])
            .filter((k) => k !== "note")
            .sort(),
          [
            "clamped",
            "effective",
            "enforced",
            "floor",
            "source",
            "supported",
            "tenant",
            "workspace",
          ],
        );
      same(p, "enforced", Object.fromEntries(FIELDS.map((f) => [f, d.fields[f].enforced])), {
        inviteAllowedEmailDomains: true,
        credentialLinkTtlHours: true,
        invitationAcceptWithinDays: true,
        privilegedAssignmentMaxDays: true,
        sessionMaxHours: false,
        sessionIdleMinutes: false,
        mfaRequired: false,
      });
      same(p, "supported", Object.fromEntries(FIELDS.map((f) => [f, d.fields[f].supported])), {
        inviteAllowedEmailDomains: true,
        credentialLinkTtlHours: true,
        invitationAcceptWithinDays: true,
        privilegedAssignmentMaxDays: true,
        sessionMaxHours: true,
        sessionIdleMinutes: true,
        mfaRequired: false,
      });
      same(
        p,
        "the session notes",
        [d.fields.sessionMaxHours.note, d.fields.sessionIdleMinutes.note],
        [SESSION_NOTE, SESSION_NOTE],
      );
      same(
        p,
        "mfaRequired is 'not available yet'",
        [d.fields.mfaRequired.effective, d.fields.mfaRequired.note],
        [false, "Not available yet: the platform has no second factor."],
      );
      same(p, "floor values", Object.fromEntries(FIELDS.map((f) => [f, d.fields[f].effective])), {
        inviteAllowedEmailDomains: [],
        credentialLinkTtlHours: 72,
        invitationAcceptWithinDays: null,
        privilegedAssignmentMaxDays: null,
        sessionMaxHours: 8,
        sessionIdleMinutes: 60,
        mfaRequired: false,
      });
      ok(
        p,
        FIELDS.every((f) => d.fields[f].workspace === null),
        "the Access domain has no workspace layer",
      );
      // platform settings: shape, never a field
      ok(
        p,
        Array.isArray(d.platformSettings) && d.platformSettings.length >= 2,
        "platformSettings missing",
      );
      for (const item of d.platformSettings) {
        same(p, `platform setting ${item.id} keys`, Object.keys(item).sort(), [
          "id",
          "label",
          "reason",
          "value",
        ]);
        ok(
          p,
          item.reason.length > 30 && item.value.length > 5,
          `platform setting ${item.id} has no reason or value`,
        );
        ok(p, !FIELDS.includes(item.id), `platform setting ${item.id} is a policy field`);
      }
      const real = platformSettingsOf({
        auth: {
          throttle: { login: { freeAttempts: 5, baseDelaySeconds: 10, capSeconds: 900 } },
          sessionTtlSeconds: 28800,
          idleTimeoutSeconds: 3600,
          mock: { password: "never-shown" },
        },
      });
      same(
        p,
        "platform settings with the real configuration",
        real.map((x) => x.id),
        ["passwordLength", "passwordChecks", "signInThrottle", "sessionLifetime"],
      );
      ok(
        p,
        /12 to 256 characters/.test(real[0].value) &&
          /5 free attempts.*10 seconds.*900 seconds/.test(real[2].value) &&
          /8 hours.*60 minutes/.test(real[3].value),
        `platform settings values: ${JSON.stringify(real.map((x) => x.value))}`,
      );
      ok(
        p,
        !/never-shown|hash|secret/i.test(JSON.stringify(real)),
        "a platform setting carries a secret",
      );
      for (const name of [
        "passwordMinLength",
        "passwordRules",
        "signInThrottle",
        "platformSettings",
      ])
        same(p, `${name} cannot be written`, codeOf(await putAccess(api, adm1, { [name]: 1 }, 0)), [
          400,
          "VALIDATION_FAILED",
        ]);

      // ---- clamp, flag, audit ----
      const v0 = (await getAccess(api, adm1)).version;
      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: {
          inviteAllowedEmailDomains: ["A.COM", "b.com", 1, "b.com", "*.c.com", "x"],
          credentialLinkTtlHours: 500,
          invitationAcceptWithinDays: 0,
          privilegedAssignmentMaxDays: 9999,
          sessionMaxHours: 99,
          sessionIdleMinutes: "ten",
          mfaRequired: true,
        },
      });
      const bad = v0 + 1;
      const clampAudits = async (version) =>
        (await auditRows(c, s.tenantId, "policy.clamped")).filter(
          (r) => r.metadata?.domain === "access" && r.metadata?.version === version,
        );
      same(p, "before any read: no audit", (await clampAudits(bad)).length, 0);
      const e1 = data(await api.call(adm1, "GET", "/policies/effective?domain=access"));
      same(
        p,
        "effective values are clamped",
        Object.fromEntries(FIELDS.map((f) => [f, e1.fields[f].effective])),
        {
          inviteAllowedEmailDomains: ["b.com"],
          credentialLinkTtlHours: 72,
          invitationAcceptWithinDays: 1,
          privilegedAssignmentMaxDays: 365,
          sessionMaxHours: 8,
          sessionIdleMinutes: 60,
          mfaRequired: false,
        },
      );
      same(p, "every field is flagged", [...e1.clamped].sort(), [...FIELDS].sort());
      same(
        p,
        "the flags per field",
        FIELDS.map((f) => e1.fields[f].clamped),
        FIELDS.map(() => true),
      );
      same(
        p,
        "the stored value is shown as is",
        [e1.fields.credentialLinkTtlHours.tenant, e1.fields.mfaRequired.tenant],
        [500, true],
      );
      for (let i = 0; i < 3; i += 1) {
        await getAccess(api, adm1);
        await api.call(adm1, "GET", "/policies/effective?domain=access");
        await apis.accessOff.call(adm1, "GET", "/access/summary");
        await limitsReader(c.db)({ tenantId: s.tenantId });
      }
      const audits = await clampAudits(bad);
      same(p, "audited exactly once per version", audits.length, 1);
      same(
        p,
        "the audit: system actor, fields, scope",
        [
          audits[0]?.actorUserId,
          [...(audits[0]?.metadata?.fields ?? [])].sort(),
          audits[0]?.metadata?.scopeKey,
          audits[0]?.targetType,
        ],
        [null, [...FIELDS].sort(), "tenant", "tenant_policy"],
      );
      // the summary reads the clamped values
      same(
        p,
        "the summary shows the clamped values",
        data(await apis.accessOff.call(adm1, "GET", "/access/summary"))?.accessPolicy,
        {
          inviteAllowedEmailDomains: ["b.com"],
          credentialLinkTtlHours: 72,
          invitationAcceptWithinDays: 1,
          privilegedAssignmentMaxDays: 365,
        },
      );
      // a repair through the API
      const repair = await putAccess(
        api,
        adm1,
        {
          inviteAllowedEmailDomains: ["b.com"],
          invitationAcceptWithinDays: 1,
          privilegedAssignmentMaxDays: 365,
        },
        bad,
        "Repairing the hand-written access policy",
      );
      same(
        p,
        "repair",
        [repair.status, data(repair)?.changed, data(repair)?.version],
        [200, true, bad + 1],
      );
      const e2 = data(await api.call(adm1, "GET", "/policies/effective?domain=access"));
      same(p, "after the repair nothing is clamped", e2.clamped, []);
      same(
        p,
        "no new clamp audit for the repaired version",
        [(await clampAudits(bad + 1)).length, (await clampAudits(bad)).length],
        [0, 1],
      );
      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: { credentialLinkTtlHours: 500 },
      });
      await getAccess(api, adm1);
      await getAccess(api, adm1);
      same(
        p,
        "the next bad version audits once more",
        [(await clampAudits(bad + 2)).length, (await clampAudits(bad)).length],
        [1, 1],
      );

      // ---- the access summary ----
      await resetAccessPolicy(c.db, s.tenantId);
      const table = Object.fromEntries(api.routeTable.map((r) => [`${r.method} ${r.url}`, r]));
      same(p, "the summary key", table["GET /api/v1/access/summary"]?.permission, "user.view");
      const floorSummary = data(await api.call(adm1, "GET", "/access/summary"));
      same(p, "summary: accessPolicy at the floor", floorSummary.accessPolicy, {
        inviteAllowedEmailDomains: [],
        credentialLinkTtlHours: 72,
        invitationAcceptWithinDays: null,
        privilegedAssignmentMaxDays: null,
      });
      same(p, "summary: its other keys are unchanged", Object.keys(floorSummary).sort(), [
        "accessPolicy",
        "activeMembers",
        "administratorCount",
        "approvalEnabled",
        "approvalKeyHolders",
        "approverCount",
        "otherApproverCount",
        "pendingAdminChanges",
        "pendingInvitations",
        "privilegedHolders",
        "privilegedKeys",
        "singleAdministrator",
      ]);
      ok(
        p,
        floorSummary.privilegedKeys.includes("access_policy.manage"),
        "the privileged keys of the summary miss access_policy.manage",
      );
      const t = await putAccess(
        api,
        adm1,
        {
          inviteAllowedEmailDomains: ["Corp.Example.com"],
          credentialLinkTtlHours: 24,
          invitationAcceptWithinDays: 14,
          privilegedAssignmentMaxDays: 30,
          sessionMaxHours: 4,
        },
        (await getAccess(api, adm1)).version,
      );
      same(p, "summary: a tightening", t.status, 200);
      same(
        p,
        "summary: the effective values (and no session fields)",
        data(await api.call(adm1, "GET", "/access/summary"))?.accessPolicy,
        {
          inviteAllowedEmailDomains: ["corp.example.com"],
          credentialLinkTtlHours: 24,
          invitationAcceptWithinDays: 14,
          privilegedAssignmentMaxDays: 30,
        },
      );
      same(
        p,
        "another administrator reads the summary",
        (await api.call(s.who("adm2"), "GET", "/access/summary")).status,
        200,
      );
      // the users DTO keeps its keys
      same(
        p,
        "users DTO keys",
        Object.keys(
          toUserDto({
            userId: "u",
            user: { email: "e", name: "n", lastLoginAt: null },
            status: "active",
            joinedAt: null,
            createdAt: null,
          }),
        ).sort(),
        [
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
        ],
      );
      void sorted;
      void versionRows;
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
    }
    return p;
  },
};

export const IAAA_ENFORCE_CHECKS = [IAAA_11, IAAA_12];
