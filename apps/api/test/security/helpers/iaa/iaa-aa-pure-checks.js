import {
  ACCESS_FIELDS,
  AVAILABLE_POLICY_DOMAINS,
  BUILT_IN_ROLES,
  CANONICAL_DOMAIN_PATTERN,
  FLOOR_ACCESS_LIMITS,
  MAX_ALLOWED_EMAIL_DOMAINS,
  PERMISSION_CATALOG,
  POLICY_DOMAINS,
  PRIVILEGED_PERMISSION_KEYS,
  PolicyDomainUnavailableError,
  UNGROUPED_PERMISSION_KEYS,
  accessLimitsOf,
  canonicalizeAccessValues,
  classifyChange,
  clampedFieldsOfLayer,
  computeEffectivePolicy,
  effectiveDomainList,
  emailDomainOf,
  findReservedAccessValues,
  invitationWindowElapsed,
  isEmailDomainAllowed,
  isRelaxation,
  isStricter,
  normalizeEmailDomain,
  parseAccessValues,
  privilegedExpiryRefusal,
} from "@qmentisai/shared";
import { inRolledBack, j, ok, same } from "./iaa-aa-world.js";

/**
 * Pure and SQL-equivalence checks of the Access policy (part IAAA, Phase 4; docs/modules/identity-access-admin/AS_BUILT_P4A.md): the new key and
 * its bundle counts, the shared module, THE EQUIVALENCE CHECK between the SQL function `qm_effective_access_limits` and the JS
 * `computeEffectivePolicy`, and the SQL list of privileged keys. A failure of the equivalence check prints the seed (`IAAA_SEED=<seed>`).
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const SEED = Number(process.env.IAAA_SEED) || Date.now() & 0x7fffffff;
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const pick = (r, list) => list[Math.floor(r() * list.length)];

// ---------------------------------------------------------------------------------------------------------------------------------
// IAAA-01 keys and bundles
// ---------------------------------------------------------------------------------------------------------------------------------

const IAAA_01 = {
  id: "IAAA-01",
  name: "Keys and bundles (Phase 4): the catalogue grew from 88 to 89 keys by exactly access_policy.manage (tenant scope; 20 tenant, 40 workspace, 29 platform) and the Admin bundle from 57 to 58 (Admin is every tenant and workspace key but the two approval decisions, so it holds the new key by its own rule); NO other built-in role holds it (Manager keeps tenant_policy.view and policy.view and nothing of the manage keys; the other bundle sizes are unchanged: manager 33, lead 25, security_analyst 14, dev_lead 21, developer 11, viewer 7); the key is a PRIVILEGED key (second administrator) and the list stays frozen; the workspace key policy.manage is still held by Admin only and required by no route; no key is ungrouped in the role picker",
  async run() {
    const p = [];
    same(p, "catalogue size", PERMISSION_CATALOG.length, 89);
    const count = (scope) => PERMISSION_CATALOG.filter((k) => k.scope === scope).length;
    same(p, "scopes", [count("tenant"), count("workspace"), count("platform")], [20, 40, 29]);
    same(
      p,
      "access_policy.manage scope",
      PERMISSION_CATALOG.find((k) => k.key === "access_policy.manage")?.scope,
      "tenant",
    );
    same(
      p,
      "bundle sizes",
      Object.fromEntries(BUILT_IN_ROLES.map((r) => [r.key, r.permissions.length])),
      {
        admin: 58,
        manager: 33,
        lead: 25,
        security_analyst: 14,
        dev_lead: 21,
        developer: 11,
        viewer: 7,
      },
    );
    const holders = (key) =>
      BUILT_IN_ROLES.filter((r) => r.permissions.includes(key)).map((r) => r.key);
    same(p, "access_policy.manage holders", holders("access_policy.manage"), ["admin"]);
    same(p, "approval_policy.manage holders (unchanged)", holders("approval_policy.manage"), [
      "admin",
    ]);
    same(p, "policy.manage holders (unchanged)", holders("policy.manage"), ["admin"]);
    same(p, "tenant_policy.view holders (unchanged)", holders("tenant_policy.view"), [
      "admin",
      "manager",
    ]);
    const manager = BUILT_IN_ROLES.find((r) => r.key === "manager").permissions;
    ok(
      p,
      !manager.includes("access_policy.manage") &&
        !manager.includes("approval_policy.manage") &&
        !manager.includes("policy.manage") &&
        manager.includes("tenant_policy.view") &&
        manager.includes("policy.view"),
      "Manager must hold the two view keys and no policy manage key",
    );
    const admin = BUILT_IN_ROLES.find((r) => r.key === "admin").permissions;
    same(
      p,
      "Admin is every tenant and workspace key but the two approval decisions",
      [...admin].sort(),
      PERMISSION_CATALOG.filter(
        (k) => k.scope !== "platform" && !["approval.approve", "approval.reject"].includes(k.key),
      )
        .map((k) => k.key)
        .sort(),
    );
    ok(
      p,
      PRIVILEGED_PERMISSION_KEYS.includes("access_policy.manage"),
      "access_policy.manage is not privileged",
    );
    same(
      p,
      "the privileged list",
      [...PRIVILEGED_PERMISSION_KEYS],
      [
        "role.manage",
        "role_assignment.manage_tenant",
        "user.manage",
        "group.manage",
        "admin_change.approve",
        "approval_policy.manage",
        "access_policy.manage",
      ],
    );
    ok(p, Object.isFrozen(PRIVILEGED_PERMISSION_KEYS), "the privileged list is not frozen");
    same(p, "ungrouped keys", [...UNGROUPED_PERMISSION_KEYS], []);
    return p;
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// IAAA-02 the shared module
// ---------------------------------------------------------------------------------------------------------------------------------

const eff = (tenantValues) => computeEffectivePolicy({ domain: "access", tenantValues });

const IAAA_02 = {
  id: "IAAA-02",
  name: "The shared Access module: seven fields with the kinds, floor defaults, ranges and enforcement points of the owner's instruction (allowList, ceiling, nullableCeiling, reserved; never a workspace override); the allow-list normaliser (lowercase, Unicode to punycode, no wildcard, no leading dot or @, no trailing dot, valid labels, at least one dot, 253 and 63 limits) and the exact, ASCII-only domain match (a subdomain is another domain, the Kelvin sign never folds onto k); strictest-of-floor-and-tenant, tighten-only, clamping with the clamp flag for every kind (a list over 50, malformed entries, below the floor, above the range, wrong types, an unsupported mfaRequired), relaxation detection (list subset, superset, not nested, clear; nullable ceilings to and from null), the strict values schema (unknown field, wrong type, range, wildcard, duplicates, more than 50, the reserved mfaRequired) and the pure helpers (accept window, privileged expiry, limits)",
  async run() {
    const p = [];
    // ---- the field table ----
    same(
      p,
      "fields",
      ACCESS_FIELDS.map((d) => [
        d.field,
        d.kind,
        d.floorDefault,
        d.declaredMin,
        d.declaredMax,
        d.workspaceOverride,
        d.enforcedAt.length > 0,
        d.supported,
      ]),
      [
        ["inviteAllowedEmailDomains", "allowList", [], 0, 50, false, true, true],
        ["credentialLinkTtlHours", "ceiling", 72, 1, 168, false, true, true],
        ["invitationAcceptWithinDays", "nullableCeiling", null, 1, 90, false, true, true],
        ["privilegedAssignmentMaxDays", "nullableCeiling", null, 1, 365, false, true, true],
        ["sessionMaxHours", "ceiling", 8, 1, 8, false, false, true],
        ["sessionIdleMinutes", "ceiling", 60, 5, 60, false, false, true],
        ["mfaRequired", "reserved", false, 0, 1, false, false, false],
      ],
    );
    ok(p, Object.isFrozen(ACCESS_FIELDS), "the access field table is not frozen");
    same(
      p,
      "enforcement layers",
      Object.fromEntries(ACCESS_FIELDS.map((d) => [d.field, [...d.enforcedAt]])),
      {
        inviteAllowedEmailDomains: ["service", "database", "dto"],
        credentialLinkTtlHours: ["service", "database", "dto"],
        invitationAcceptWithinDays: ["service", "dto"],
        privilegedAssignmentMaxDays: ["service", "database", "dto"],
        sessionMaxHours: [],
        sessionIdleMinutes: [],
        mfaRequired: [],
      },
    );
    ok(
      p,
      ACCESS_FIELDS.filter((d) => d.enforcedAt.length === 0).every(
        (d) => typeof d.note === "string" && d.note.length > 10,
      ),
      "a not-enforced field has no plain note",
    );
    ok(p, AVAILABLE_POLICY_DOMAINS.includes("access"), "access is not an available domain");
    same(p, "the domains", [...POLICY_DOMAINS], ["approval", "access", "scan", "data"]);
    for (const domain of ["scan", "data"]) {
      let thrown = null;
      try {
        computeEffectivePolicy({ domain });
      } catch (e) {
        thrown = e;
      }
      ok(p, thrown instanceof PolicyDomainUnavailableError, `${domain} must stay unavailable`);
    }

    // ---- the normaliser ----
    same(
      p,
      "valid entries",
      [
        "Example.COM",
        "bücher.de",
        "xn--bcher-kva.de",
        "a.b.co",
        "EXAMPLE.org",
        "a1-b2.example.io",
      ].map(normalizeEmailDomain),
      [
        "example.com",
        "xn--bcher-kva.de",
        "xn--bcher-kva.de",
        "a.b.co",
        "example.org",
        "a1-b2.example.io",
      ],
    );
    const label63 = "a".repeat(63);
    same(p, "63-character label", normalizeEmailDomain(`${label63}.com`), `${label63}.com`);
    const bad = [
      "*.example.com",
      ".example.com",
      "@example.com",
      "user@example.com",
      "example",
      "example.com.",
      " example.com",
      "example.com ",
      "exa mple.com",
      "a..b.com",
      "-a.com",
      "a-.com",
      "a_b.com",
      "http://example.com",
      "example.com/path",
      "example.com:8080",
      "",
      `${"a".repeat(64)}.com`,
      `${"a".repeat(50)}.${"b".repeat(50)}.${"c".repeat(50)}.${"d".repeat(50)}.${"e".repeat(50)}.com`,
      "example.com\n",
      42,
      null,
      undefined,
      {},
      ["a.com"],
    ];
    for (const entry of bad)
      ok(p, normalizeEmailDomain(entry) === null, `accepted a bad entry: ${j(entry)}`);
    ok(
      p,
      CANONICAL_DOMAIN_PATTERN.test("a.com") && !CANONICAL_DOMAIN_PATTERN.test("A.com"),
      "the canonical pattern is lowercase only",
    );

    // ---- the match ----
    same(
      p,
      "domain of",
      [emailDomainOf("Bob@Example.COM"), emailDomainOf("nobody"), emailDomainOf(7)],
      ["example.com", "", ""],
    );
    const allowed = ["example.com", "corp.example.org"];
    same(
      p,
      "match",
      [
        isEmailDomainAllowed("a@example.com", allowed),
        isEmailDomainAllowed("a@EXAMPLE.COM", allowed),
        isEmailDomainAllowed("a@mail.example.com", allowed),
        isEmailDomainAllowed("a@example.com.evil.io", allowed),
        isEmailDomainAllowed("a@xexample.com", allowed),
        isEmailDomainAllowed("a@corp.example.org", allowed),
        isEmailDomainAllowed("a@example.org", allowed),
        isEmailDomainAllowed("nobody", allowed),
        isEmailDomainAllowed("a@anything.at.all", []),
        isEmailDomainAllowed("nobody", []),
        // the Kelvin sign (U+212A) lowercases to k in Unicode but is NOT an ASCII letter: it never folds onto an allowed domain
        isEmailDomainAllowed("a@Kmart.com", ["kmart.com"]),
        isEmailDomainAllowed("a@Kmart.com", ["kmart.com"]),
      ],
      [true, true, false, false, false, true, false, false, true, true, false, true],
    );

    // ---- strictest of floor and tenant, clamping and the clamp flag ----
    const floor = computeEffectivePolicy({ domain: "access" });
    same(p, "floor defaults", floor.values, {
      inviteAllowedEmailDomains: [],
      credentialLinkTtlHours: 72,
      invitationAcceptWithinDays: null,
      privilegedAssignmentMaxDays: null,
      sessionMaxHours: 8,
      sessionIdleMinutes: 60,
      mfaRequired: false,
    });
    same(p, "no clamp at the floor", floor.clamped, []);
    same(p, "provenance shape", Object.keys(floor.provenance.credentialLinkTtlHours).sort(), [
      "clamped",
      "effective",
      "enforced",
      "floor",
      "source",
      "supported",
      "tenant",
      "workspace",
    ]);
    const tight = eff({
      inviteAllowedEmailDomains: ["b.com", "a.com"],
      credentialLinkTtlHours: 24,
      invitationAcceptWithinDays: 14,
      privilegedAssignmentMaxDays: 30,
      sessionMaxHours: 4,
      sessionIdleMinutes: 15,
    });
    same(p, "a tight policy", tight.values, {
      inviteAllowedEmailDomains: ["a.com", "b.com"],
      credentialLinkTtlHours: 24,
      invitationAcceptWithinDays: 14,
      privilegedAssignmentMaxDays: 30,
      sessionMaxHours: 4,
      sessionIdleMinutes: 15,
      mfaRequired: false,
    });
    same(
      p,
      "tight sources",
      Object.values(tight.provenance).map((x) => x.source),
      ["tenant", "tenant", "tenant", "tenant", "tenant", "tenant", "floor"],
    );
    same(p, "a tight policy is not clamped", tight.clamped, []);
    // a workspace layer is IGNORED for the Access domain
    same(
      p,
      "workspace ignored",
      computeEffectivePolicy({
        domain: "access",
        tenantValues: {},
        workspaceValues: { credentialLinkTtlHours: 1 },
      }).values.credentialLinkTtlHours,
      72,
    );
    const many = Array.from({ length: 60 }, (_, i) => `d${String(i).padStart(2, "0")}.example.com`);
    const clamped = eff({
      inviteAllowedEmailDomains: [...many, "A.COM", "*.x.com", 7, null, many[0]],
      credentialLinkTtlHours: 100,
      invitationAcceptWithinDays: 0,
      privilegedAssignmentMaxDays: 1_000,
      sessionMaxHours: 0,
      sessionIdleMinutes: 2,
      mfaRequired: true,
    });
    same(
      p,
      "clamping",
      [
        clamped.values.inviteAllowedEmailDomains.length,
        clamped.values.inviteAllowedEmailDomains.every((d) => many.includes(d)),
        clamped.values.credentialLinkTtlHours,
        clamped.values.invitationAcceptWithinDays,
        clamped.values.privilegedAssignmentMaxDays,
        clamped.values.sessionMaxHours,
        clamped.values.sessionIdleMinutes,
        clamped.values.mfaRequired,
      ],
      [MAX_ALLOWED_EMAIL_DOMAINS, true, 72, 1, 365, 1, 5, false],
    );
    same(
      p,
      "clamped fields",
      [...clamped.clamped].sort(),
      [
        "credentialLinkTtlHours",
        "inviteAllowedEmailDomains",
        "invitationAcceptWithinDays",
        "mfaRequired",
        "privilegedAssignmentMaxDays",
        "sessionIdleMinutes",
        "sessionMaxHours",
      ].sort(),
    );
    same(
      p,
      "mfaRequired provenance",
      [
        clamped.provenance.mfaRequired.effective,
        clamped.provenance.mfaRequired.supported,
        clamped.provenance.mfaRequired.enforced,
        clamped.provenance.mfaRequired.tenant,
      ],
      [false, false, false, true],
    );
    same(
      p,
      "wrong types are ignored and flagged",
      clampedFieldsOfLayer("access", {
        inviteAllowedEmailDomains: "a.com",
        credentialLinkTtlHours: "72",
        invitationAcceptWithinDays: 1.5,
        privilegedAssignmentMaxDays: true,
        sessionMaxHours: {},
        sessionIdleMinutes: [],
        mfaRequired: "yes",
      }),
      ACCESS_FIELDS.map((d) => d.field),
    );
    same(
      p,
      "null, absent, false and the empty list are no opinion",
      clampedFieldsOfLayer("access", {
        inviteAllowedEmailDomains: [],
        credentialLinkTtlHours: null,
        invitationAcceptWithinDays: null,
        mfaRequired: false,
      }),
      [],
    );
    same(
      p,
      "effectiveDomainList drops, dedupes, cuts and sorts",
      effectiveDomainList(["b.com", "a.com", "b.com", "C.com", 3]),
      ["a.com", "b.com"],
    );
    // never weaker than the floor, whatever is stored
    for (const stored of [
      { credentialLinkTtlHours: 9999 },
      { credentialLinkTtlHours: -5 },
      { sessionMaxHours: 99 },
      { invitationAcceptWithinDays: 1e300 },
      { privilegedAssignmentMaxDays: -1 },
    ]) {
      const e = eff(stored).values;
      ok(
        p,
        e.credentialLinkTtlHours <= 72 && e.credentialLinkTtlHours >= 1,
        `ttl out of range for ${j(stored)}`,
      );
      ok(p, e.sessionMaxHours <= 8, `session above the platform for ${j(stored)}`);
      ok(
        p,
        e.invitationAcceptWithinDays === null ||
          (e.invitationAcceptWithinDays >= 1 && e.invitationAcceptWithinDays <= 90),
        `accept window out of range for ${j(stored)}`,
      );
      ok(
        p,
        e.privilegedAssignmentMaxDays === null ||
          (e.privilegedAssignmentMaxDays >= 1 && e.privilegedAssignmentMaxDays <= 365),
        `privileged max out of range for ${j(stored)}`,
      );
    }

    // ---- isStricter and relaxation detection ----
    const list = ACCESS_FIELDS[0];
    same(
      p,
      "isStricter allowList",
      [
        isStricter(list, ["a.com"], []),
        isStricter(list, [], ["a.com"]),
        isStricter(list, ["a.com"], ["a.com", "b.com"]),
        isStricter(list, ["a.com", "b.com"], ["a.com"]),
        isStricter(list, ["a.com"], ["b.com"]),
        isStricter(list, ["a.com"], ["a.com"]),
        isStricter(list, [], []),
      ],
      [true, false, true, false, false, false, false],
    );
    const cases = [
      [
        "empty to one domain",
        {},
        { inviteAllowedEmailDomains: ["a.com"] },
        false,
        ["inviteAllowedEmailDomains"],
        [],
      ],
      [
        "removing a domain",
        { inviteAllowedEmailDomains: ["a.com", "b.com"] },
        { inviteAllowedEmailDomains: ["a.com"] },
        false,
        ["inviteAllowedEmailDomains"],
        [],
      ],
      [
        "adding a domain",
        { inviteAllowedEmailDomains: ["a.com"] },
        { inviteAllowedEmailDomains: ["a.com", "b.com"] },
        true,
        [],
        ["inviteAllowedEmailDomains"],
      ],
      [
        "clearing the list",
        { inviteAllowedEmailDomains: ["a.com"] },
        {},
        true,
        [],
        ["inviteAllowedEmailDomains"],
      ],
      [
        "replacing a domain (not nested)",
        { inviteAllowedEmailDomains: ["a.com"] },
        { inviteAllowedEmailDomains: ["b.com"] },
        true,
        [],
        ["inviteAllowedEmailDomains"],
      ],
      [
        "same list in another order",
        { inviteAllowedEmailDomains: ["a.com", "b.com"] },
        { inviteAllowedEmailDomains: ["b.com", "a.com"] },
        false,
        [],
        [],
      ],
      [
        "null to a limit (nullable)",
        {},
        { privilegedAssignmentMaxDays: 30 },
        false,
        ["privilegedAssignmentMaxDays"],
        [],
      ],
      [
        "limit to null",
        { privilegedAssignmentMaxDays: 30 },
        {},
        true,
        [],
        ["privilegedAssignmentMaxDays"],
      ],
      [
        "limit raised",
        { invitationAcceptWithinDays: 7 },
        { invitationAcceptWithinDays: 14 },
        true,
        [],
        ["invitationAcceptWithinDays"],
      ],
      [
        "limit lowered",
        { invitationAcceptWithinDays: 14 },
        { invitationAcceptWithinDays: 7 },
        false,
        ["invitationAcceptWithinDays"],
        [],
      ],
      [
        "link lifetime shortened",
        {},
        { credentialLinkTtlHours: 24 },
        false,
        ["credentialLinkTtlHours"],
        [],
      ],
      [
        "link lifetime back to the default",
        { credentialLinkTtlHours: 24 },
        {},
        true,
        [],
        ["credentialLinkTtlHours"],
      ],
      [
        "a mix of tightening and relaxing",
        { credentialLinkTtlHours: 24 },
        {
          credentialLinkTtlHours: 12,
          privilegedAssignmentMaxDays: null,
          invitationAcceptWithinDays: 90,
        },
        false,
        ["credentialLinkTtlHours", "invitationAcceptWithinDays"],
        [],
      ],
      [
        "tightening one and relaxing another",
        { credentialLinkTtlHours: 24, privilegedAssignmentMaxDays: 10 },
        { credentialLinkTtlHours: 12 },
        true,
        ["credentialLinkTtlHours"],
        ["privilegedAssignmentMaxDays"],
      ],
      ["a session field tightened", {}, { sessionMaxHours: 4 }, false, ["sessionMaxHours"], []],
      ["a value the floor overrides anyway", {}, { credentialLinkTtlHours: 72 }, false, [], []],
    ];
    for (const [label, a, b, relaxation, tightened, relaxed] of cases) {
      const got = classifyChange(a, b, { domain: "access" });
      same(
        p,
        `classify: ${label}`,
        [got.relaxation, got.tightened, got.relaxed],
        [relaxation, tightened, relaxed],
      );
      same(p, `isRelaxation: ${label}`, isRelaxation(a, b, { domain: "access" }), relaxation);
    }

    // ---- the strict values schema ----
    const parse = (v) => parseAccessValues(v);
    const kind = (v) => {
      const r = parse(v);
      return r.ok ? "ok" : r.kind;
    };
    same(
      p,
      "valid body",
      parse({
        inviteAllowedEmailDomains: ["Example.COM", "bücher.de"],
        credentialLinkTtlHours: 24,
        invitationAcceptWithinDays: null,
        privilegedAssignmentMaxDays: 30,
        sessionMaxHours: 4,
        sessionIdleMinutes: 15,
      }).values,
      {
        inviteAllowedEmailDomains: ["example.com", "xn--bcher-kva.de"],
        credentialLinkTtlHours: 24,
        invitationAcceptWithinDays: null,
        privilegedAssignmentMaxDays: 30,
        sessionMaxHours: 4,
        sessionIdleMinutes: 15,
      },
    );
    for (const [label, body, want] of [
      ["unknown field", { nope: 1 }, "invalid"],
      ["a tenantId", { tenantId: "x" }, "invalid"],
      ["a string for a number", { credentialLinkTtlHours: "24" }, "invalid"],
      ["a float", { credentialLinkTtlHours: 24.5 }, "invalid"],
      ["ttl 0", { credentialLinkTtlHours: 0 }, "invalid"],
      ["ttl 169", { credentialLinkTtlHours: 169 }, "invalid"],
      ["ttl above the floor default (100)", { credentialLinkTtlHours: 100 }, "below_floor"],
      ["accept 0", { invitationAcceptWithinDays: 0 }, "invalid"],
      ["accept 91", { invitationAcceptWithinDays: 91 }, "invalid"],
      ["privileged 366", { privilegedAssignmentMaxDays: 366 }, "invalid"],
      ["session 9 hours", { sessionMaxHours: 9 }, "invalid"],
      ["idle 4 minutes", { sessionIdleMinutes: 4 }, "invalid"],
      ["idle 61 minutes", { sessionIdleMinutes: 61 }, "invalid"],
      ["a list that is not a list", { inviteAllowedEmailDomains: "a.com" }, "invalid"],
      ["a wildcard", { inviteAllowedEmailDomains: ["*.a.com"] }, "invalid"],
      ["a leading dot", { inviteAllowedEmailDomains: [".a.com"] }, "invalid"],
      ["an at sign", { inviteAllowedEmailDomains: ["@a.com"] }, "invalid"],
      ["no dot", { inviteAllowedEmailDomains: ["localhost"] }, "invalid"],
      [
        "duplicates after normalisation",
        { inviteAllowedEmailDomains: ["a.com", "A.COM"] },
        "invalid",
      ],
      [
        "51 domains",
        { inviteAllowedEmailDomains: Array.from({ length: 51 }, (_, i) => `d${i}.example.com`) },
        "invalid",
      ],
      [
        "50 domains",
        { inviteAllowedEmailDomains: Array.from({ length: 50 }, (_, i) => `d${i}.example.com`) },
        "ok",
      ],
      ["mfaRequired true", { mfaRequired: true }, "unsupported"],
      ["mfaRequired false (the name itself is reserved)", { mfaRequired: false }, "unsupported"],
      [
        "null limits",
        { invitationAcceptWithinDays: null, privilegedAssignmentMaxDays: null },
        "ok",
      ],
      ["an empty body", {}, "ok"],
    ])
      same(p, `parse: ${label}`, kind(body), want);
    same(
      p,
      "findReservedAccessValues (the shared validator)",
      findReservedAccessValues({ mfaRequired: true }),
      [{ field: "mfaRequired", reason: "not_supported_yet", supported: false }],
    );
    same(
      p,
      "canonical form",
      canonicalizeAccessValues({
        inviteAllowedEmailDomains: ["b.com", "a.com", "a.com"],
        credentialLinkTtlHours: 72,
        invitationAcceptWithinDays: null,
        privilegedAssignmentMaxDays: 30,
        sessionMaxHours: 8,
        sessionIdleMinutes: 30,
      }),
      {
        inviteAllowedEmailDomains: ["a.com", "b.com"],
        privilegedAssignmentMaxDays: 30,
        sessionIdleMinutes: 30,
      },
    );
    same(
      p,
      "an empty list is not stored",
      canonicalizeAccessValues({ inviteAllowedEmailDomains: [] }),
      {},
    );

    // ---- pure helpers ----
    const now = new Date("2026-12-01T00:00:00Z");
    const ago = (days, extraMs = 0) => new Date(now.getTime() - days * 86_400_000 - extraMs);
    same(
      p,
      "accept window",
      [
        invitationWindowElapsed({ invitedAt: ago(100), now, withinDays: null }),
        invitationWindowElapsed({ invitedAt: ago(7), now, withinDays: 7 }),
        invitationWindowElapsed({ invitedAt: ago(7, 1), now, withinDays: 7 }),
        invitationWindowElapsed({ invitedAt: ago(1), now, withinDays: 7 }),
      ],
      [false, false, true, false],
    );
    const at = (days, extraMs = 0) => new Date(now.getTime() + days * 86_400_000 + extraMs);
    same(
      p,
      "privileged expiry",
      [
        privilegedExpiryRefusal({ privileged: true, expiresAt: null, now, maxDays: null }),
        privilegedExpiryRefusal({ privileged: false, expiresAt: null, now, maxDays: 30 }),
        privilegedExpiryRefusal({ privileged: true, expiresAt: null, now, maxDays: 30 }),
        privilegedExpiryRefusal({ privileged: true, expiresAt: at(30), now, maxDays: 30 }),
        privilegedExpiryRefusal({ privileged: true, expiresAt: at(30, 1), now, maxDays: 30 }),
      ],
      [
        null,
        null,
        { reason: "privileged_assignment_expiry_required", limit: 30 },
        null,
        { reason: "privileged_assignment_expiry_too_long", limit: 30 },
      ],
    );
    same(p, "limits of a floor policy", accessLimitsOf(floor.values), {
      ...FLOOR_ACCESS_LIMITS,
      inviteAllowedEmailDomains: [],
    });
    same(p, "limits of nothing", accessLimitsOf({}), {
      inviteAllowedEmailDomains: [],
      credentialLinkTtlHours: 72,
      invitationAcceptWithinDays: null,
      privilegedAssignmentMaxDays: null,
    });
    return p;
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// IAAA-03 THE EQUIVALENCE CHECK
// ---------------------------------------------------------------------------------------------------------------------------------

const VALID_DOMAINS = [
  "a.com",
  "b.example.org",
  "xn--bcher-kva.de",
  "sub.a.com",
  "example.com",
  "corp.example.com",
  "x1.y2.z3.io",
  "a-b.co.uk",
  "0.0.example",
  `${"a".repeat(63)}.com`,
  `${"b".repeat(61)}.${"c".repeat(61)}.${"d".repeat(61)}.${"e".repeat(61)}.com`.slice(0, 253),
];
const BAD_DOMAINS = [
  "A.COM",
  "Example.com",
  "bücher.de",
  "*.a.com",
  ".a.com",
  "a.com.",
  "@a.com",
  "a@b.com",
  "localhost",
  "a..b.com",
  "-a.com",
  "a-.com",
  "a_b.com",
  "a b.com",
  "a.com\n",
  " a.com",
  "",
  "http://a.com",
  `${"a".repeat(64)}.com`,
  `${"a".repeat(60)}.${"b".repeat(60)}.${"c".repeat(60)}.${"d".repeat(60)}.${"e".repeat(20)}.com`,
  "Kmart.com",
  "ａ.com",
];
const FOREIGN = [1, 0, null, true, false, {}, [], ["a.com"], 1.5];

function randomList(r) {
  const size = pick(r, [0, 0, 1, 1, 2, 3, 5, 10, 49, 50, 51, 60]);
  const out = [];
  for (let i = 0; i < size; i += 1) {
    const roll = r();
    if (roll < 0.55) out.push(size > 10 ? `gen${i}.example.com` : pick(r, VALID_DOMAINS));
    else if (roll < 0.8) out.push(pick(r, BAD_DOMAINS));
    else if (roll < 0.9) out.push(pick(r, FOREIGN));
    else if (out.length > 0)
      out.push(out[Math.floor(r() * out.length)]); // a duplicate
    else out.push(pick(r, VALID_DOMAINS));
  }
  return out;
}

const numberPool = (def) => {
  const floor = def.kind === "nullableCeiling" ? 90 : def.floorDefault;
  return [
    null,
    0,
    1,
    2,
    5,
    -1,
    floor - 1,
    floor,
    floor + 1,
    def.declaredMax,
    def.declaredMax + 1,
    def.declaredMin,
    def.declaredMin - 1,
    def.strictest ?? 1,
    1_000_000,
    1e15,
    1e300,
    1.5,
    "7",
    true,
    {},
    [],
  ];
};

function randomLayer(r) {
  const out = {};
  for (const def of ACCESS_FIELDS) {
    if (r() < 0.2) continue; // absent
    if (def.kind === "allowList") out[def.field] = r() < 0.12 ? pick(r, FOREIGN) : randomList(r);
    else if (def.kind === "reserved") out[def.field] = pick(r, [true, false, null, 1, "true", {}]);
    else out[def.field] = pick(r, numberPool(def));
  }
  return out;
}

const COLUMNS = Object.freeze({
  credentialLinkTtlHours: "credential_link_ttl_hours",
  invitationAcceptWithinDays: "invitation_accept_within_days",
  privilegedAssignmentMaxDays: "privileged_assignment_max_days",
  sessionMaxHours: "session_max_hours",
  sessionIdleMinutes: "session_idle_minutes",
});

const IAAA_03 = {
  id: "IAAA-03",
  name: "THE EQUIVALENCE CHECK (owner requirement): for 500 seeded random stored Access policies, written as REAL rows (allow lists of 0 to 60 entries mixing valid names, duplicates, uppercase, Unicode, wildcard-looking, leading and trailing dots, at-signs, spaces, newlines, over-long labels and non-string entries; every number field at its boundaries, null, zero, one, the floor, the range edges, huge and wrong types; mfaRequired in every shape), the SQL function qm_effective_access_limits and the JS computeEffectivePolicy return IDENTICAL effective values for every field AND the same set of clamped (flagged) fields and the same row version; a malformed stored entry is dropped in both; with no row both return the floor defaults; qm_privileged_permission_keys() EQUALS PRIVILEGED_PERMISSION_KEYS (adding a privileged key without updating the SQL fails this check); the seed is printed on a failure",
  async run(c) {
    const p = [];
    const r = rng(SEED);
    const tenantId = c.B.tenant.id;
    const userId = c.B.user.id;
    let mismatches = 0;
    let compared = 0;
    const fail = (message) => {
      if (mismatches++ < 12) p.push(`${message} (seed ${SEED})`);
    };
    await inRolledBack(c.db, async (tx) => {
      await tx.tenantMembership.upsert({
        where: { tenantId_userId: { tenantId, userId } },
        create: { tenantId, userId, status: "active", joinedAt: new Date() },
        update: {},
      });
      const read = async () =>
        (await tx.$queryRaw`SELECT * FROM qm_effective_access_limits(${tenantId}::uuid)`)[0];
      const compare = (label, row, policy, version) => {
        compared += 1;
        const v = policy.values;
        const sqlList = row.allowed_email_domains ?? [];
        if (j(sqlList) !== j(v.inviteAllowedEmailDomains))
          fail(`${label} allowed domains: SQL ${j(sqlList)} JS ${j(v.inviteAllowedEmailDomains)}`);
        if ((row.allowed_email_domains === null) !== (v.inviteAllowedEmailDomains.length === 0))
          fail(`${label} allowed domains: NULL means any`);
        for (const [field, column] of Object.entries(COLUMNS))
          if ((row[column] ?? null) !== v[field])
            fail(`${label} ${field}: SQL ${j(row[column])} JS ${j(v[field])}`);
        if (j([...(row.clamped_fields ?? [])].sort()) !== j([...policy.clamped].sort()))
          fail(`${label} clamped: SQL ${j(row.clamped_fields)} JS ${j(policy.clamped)}`);
        if ((row.tenant_policy_version ?? null) !== version)
          fail(`${label} version: SQL ${row.tenant_policy_version} JS ${version}`);
      };
      compare("no row", await read(), computeEffectivePolicy({ domain: "access" }), null);
      let version = 0;
      const put = async (values) => {
        const json = JSON.stringify(values);
        if (version === 0) {
          await tx.$executeRaw`INSERT INTO tenant_policies (tenant_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, 'access', ${json}::jsonb, ${userId}::uuid)`;
          version = 1;
        } else {
          await tx.$executeRaw`UPDATE tenant_policies SET "values" = ${json}::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid AND domain = 'access'`;
          version += 1;
        }
      };
      // hand-picked rows first: the cases the owner named
      const fixed = [
        {},
        { inviteAllowedEmailDomains: [] },
        { inviteAllowedEmailDomains: ["A.COM", "a.com", "a.com", "*.a.com", "b.com"] },
        { inviteAllowedEmailDomains: ["bücher.de", "xn--bcher-kva.de"] },
        { inviteAllowedEmailDomains: Array.from({ length: 50 }, (_, i) => `d${i}.example.com`) },
        { inviteAllowedEmailDomains: Array.from({ length: 51 }, (_, i) => `d${i}.example.com`) },
        {
          inviteAllowedEmailDomains: Array.from({ length: 60 }, (_, i) => `d${59 - i}.example.com`),
        },
        { inviteAllowedEmailDomains: ["a.com\n", "b.com "] },
        { inviteAllowedEmailDomains: "a.com" },
        { inviteAllowedEmailDomains: ["Kmart.com", "kmart.com"] },
        {
          credentialLinkTtlHours: 72,
          invitationAcceptWithinDays: 90,
          privilegedAssignmentMaxDays: 365,
        },
        {
          credentialLinkTtlHours: 1,
          invitationAcceptWithinDays: 1,
          privilegedAssignmentMaxDays: 1,
        },
        {
          credentialLinkTtlHours: 0,
          invitationAcceptWithinDays: 0,
          privilegedAssignmentMaxDays: 0,
        },
        {
          credentialLinkTtlHours: 73,
          invitationAcceptWithinDays: 91,
          privilegedAssignmentMaxDays: 366,
        },
        {
          credentialLinkTtlHours: 1e300,
          invitationAcceptWithinDays: 1e300,
          privilegedAssignmentMaxDays: -1e300,
        },
        { sessionMaxHours: 9, sessionIdleMinutes: 61 },
        { sessionMaxHours: 0, sessionIdleMinutes: 4 },
        { mfaRequired: true },
        { mfaRequired: false },
        { mfaRequired: null },
      ];
      for (const [index, values] of fixed.entries()) {
        await put(values);
        compare(
          `fixed ${index}`,
          await read(),
          computeEffectivePolicy({ domain: "access", tenantValues: values }),
          version,
        );
      }
      for (let round = 0; round < 500; round += 1) {
        const values = randomLayer(r);
        await put(values);
        compare(
          `round ${round} ${j(values).slice(0, 160)}`,
          await read(),
          computeEffectivePolicy({ domain: "access", tenantValues: values }),
          version,
        );
      }
    });
    ok(p, compared >= 520, `only ${compared} comparisons ran`);
    // the SQL list of privileged keys equals the JS one
    const sql = (await c.db.$queryRaw`SELECT qm_privileged_permission_keys() AS keys`)[0].keys;
    same(p, "qm_privileged_permission_keys() equals PRIVILEGED_PERMISSION_KEYS", sql, [
      ...PRIVILEGED_PERMISSION_KEYS,
    ]);
    // the privileged keys are held by roles in the same way in SQL: every key exists in the catalogue
    const known = new Set(PERMISSION_CATALOG.map((k) => k.key));
    for (const key of sql)
      ok(p, known.has(key), `SQL privileged key ${key} is not in the catalogue`);
    return p;
  },
};

export const IAAA_PURE_CHECKS = [IAAA_01, IAAA_02, IAAA_03];
