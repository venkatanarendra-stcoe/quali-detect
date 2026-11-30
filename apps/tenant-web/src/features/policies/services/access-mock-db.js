import { ApiError } from "@/lib/api/index.js";
import { directionOf, domainProblem, MAX_DOMAINS } from "./policy-mapper.js";

/**
 * In-repo development mock of the ACCESS policy API (`VITE_IAA_MOCK=true`; never in production). It answers the PINNED CONTRACT of backend
 * wave 4a (same DTOs as the Approval policy; tenant only, no workspace overrides). `@qmentisai/shared` has no Access functions yet, so the
 * same rules are implemented here (direction of a change through `directionOf`, the one rule the screens also use); nothing here is a
 * source of truth and the lead's walk against the real API is the check.
 *
 * Scenario from `?mockiaa=<name>` (default `default`): `default` (nothing stored), `tightened` (domains set, link lifetime 24 hours,
 * privileged access 30 days, a stored session length), `unsupported` (a PUT answers 422 POLICY_VALUE_NOT_SUPPORTED), `clamped` (a stored
 * value above the platform maximum), `forbidden` (every call 403), `error` (every call 500), `off` (every call 404), `relaxation202` (as
 * default: a loosening always answers 202), `versionconflict` (a PUT answers 409 POLICY_VERSION_CONFLICT), `slow`, `resetdirect` (a reset
 * applies at once).
 */

const DAY = 86_400_000;
const iso = (offsetMs) => new Date(Date.now() + offsetMs).toISOString();
const MIRA = { id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", name: "Mira Keller" };
const JON = { id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", name: "Jon Okafor" };

let scenario = "default";
if (typeof window !== "undefined") {
  const asked = new URLSearchParams(window.location.search).get("mockiaa");
  if (asked) scenario = asked;
}

const NOT_ENFORCED_NOTE = "Stored for later. No part of the platform applies it yet.";

/** The field definitions of the pinned contract (the shape of `fields[]` of `GET /policies/access`). */
export const ACCESS_FIELD_DEFINITIONS = [
  {
    id: "access.inviteAllowedEmailDomains",
    field: "inviteAllowedEmailDomains",
    kind: "allowList",
    floorDefault: [],
    strictest: [],
    max: MAX_DOMAINS,
    workspaceOverride: false,
    supported: true,
    enforced: true,
    enforcedAt: ["invitations"],
    note: null,
  },
  {
    id: "access.credentialLinkTtlHours",
    field: "credentialLinkTtlHours",
    kind: "ceiling",
    floorDefault: 72,
    strictest: 1,
    min: 1,
    max: 168,
    workspaceOverride: false,
    supported: true,
    enforced: true,
    enforcedAt: ["credential_links"],
    note: null,
  },
  {
    id: "access.invitationAcceptWithinDays",
    field: "invitationAcceptWithinDays",
    kind: "nullableCeiling",
    floorDefault: null,
    strictest: 1,
    min: 1,
    max: 90,
    workspaceOverride: false,
    supported: true,
    enforced: true,
    enforcedAt: ["invitations"],
    note: null,
  },
  {
    id: "access.privilegedAssignmentMaxDays",
    field: "privilegedAssignmentMaxDays",
    kind: "nullableCeiling",
    floorDefault: null,
    strictest: 1,
    min: 1,
    max: 365,
    workspaceOverride: false,
    supported: true,
    enforced: true,
    enforcedAt: ["role_assignments"],
    note: null,
  },
  {
    id: "access.sessionMaxHours",
    field: "sessionMaxHours",
    kind: "ceiling",
    floorDefault: 8,
    strictest: 1,
    min: 1,
    max: 8,
    workspaceOverride: false,
    supported: true,
    enforced: false,
    enforcedAt: [],
    note: NOT_ENFORCED_NOTE,
  },
  {
    id: "access.sessionIdleMinutes",
    field: "sessionIdleMinutes",
    kind: "ceiling",
    floorDefault: 60,
    strictest: 5,
    min: 5,
    max: 60,
    workspaceOverride: false,
    supported: true,
    enforced: false,
    enforcedAt: [],
    note: NOT_ENFORCED_NOTE,
  },
  {
    id: "access.mfaRequired",
    field: "mfaRequired",
    kind: "mustBool",
    floorDefault: false,
    strictest: true,
    workspaceOverride: false,
    supported: false,
    enforced: false,
    enforcedAt: [],
    note: "Not available yet: sign-in with a second factor does not exist yet.",
  },
];
const DEFS = new Map(ACCESS_FIELD_DEFINITIONS.map((d) => [d.field, d]));
const defaultOf = (def) => (Array.isArray(def.floorDefault) ? [] : def.floorDefault);

const PLATFORM_SETTINGS = [
  {
    id: "passwordRules",
    label: "Password rules",
    value: "12 to 128 characters",
    reason:
      "Password quality is set by the platform for every organization so that no tenant can weaken it.",
  },
  {
    id: "signInThrottling",
    label: "Sign-in throttling",
    value: "Repeated failures slow further attempts",
    reason: "Throttling protects every account and is not configurable per organization.",
  },
];

/** @type {{ tenant: any | null, versions: any[], requests: number }} */
let db;
function reset() {
  db = { tenant: null, versions: [], requests: 0 };
  const push = (version, values, who, note, ago) =>
    db.versions.push({
      version,
      scope: "tenant",
      workspaceId: null,
      domain: "access",
      schemaVersion: 1,
      values,
      createdAt: iso(-ago * DAY),
      createdBy: who,
      changeNote: note,
      adminChangeRequestId: null,
    });
  if (scenario === "tightened") {
    const v1 = { inviteAllowedEmailDomains: ["acme.com"], credentialLinkTtlHours: 48 };
    const v2 = {
      inviteAllowedEmailDomains: ["acme.com", "acme.io"],
      credentialLinkTtlHours: 24,
      privilegedAssignmentMaxDays: 30,
    };
    const v3 = { ...v2, invitationAcceptWithinDays: 14, sessionMaxHours: 6 };
    push(1, v1, MIRA, "Only our own domain may be invited.", 30);
    push(2, v2, JON, "Shorter links and a time limit on privileged access.", 12);
    push(3, v3, MIRA, "Invitations lapse after two weeks. Session length noted for later.", 2);
    db.tenant = { values: v3, version: 3, updatedAt: iso(-2 * DAY), updatedBy: MIRA };
  } else if (scenario === "clamped") {
    const weak = { credentialLinkTtlHours: 500, privilegedAssignmentMaxDays: 30 };
    push(1, weak, MIRA, "Imported from a script.", 20);
    db.tenant = { values: weak, version: 1, updatedAt: iso(-20 * DAY), updatedBy: MIRA };
  }
}
reset();

const fail = (status, code, message, details) => {
  throw new ApiError({ status, code, message, details, correlationId: `mock-${status}` });
};
async function gate() {
  await new Promise((resolve) => setTimeout(resolve, scenario === "slow" ? 1500 : 60));
  if (scenario === "forbidden") fail(403, "FORBIDDEN", "You do not have permission to do this.");
  if (scenario === "error") fail(500, "INTERNAL_ERROR", "Something went wrong on our side.");
  if (scenario === "off") fail(404, "RESOURCE_NOT_FOUND", "Not found.");
}
const person = (p) => (p ? { id: p.id, name: p.name } : null);

/** The effective policy of a set of stored values: a stored value beyond the platform maximum is clamped and flagged. */
function compute(values) {
  const stored = values ?? {};
  const effective = {};
  const provenance = {};
  const clamped = [];
  for (const def of ACCESS_FIELD_DEFINITIONS) {
    const own = Object.hasOwn(stored, def.field) && def.supported;
    let value = own ? stored[def.field] : defaultOf(def);
    let wasClamped = false;
    if (own && typeof value === "number" && typeof def.max === "number" && value > def.max) {
      value = def.max;
      wasClamped = true;
      clamped.push(def.field);
    }
    effective[def.field] = value;
    const differs = own && JSON.stringify(value) !== JSON.stringify(defaultOf(def));
    provenance[def.field] = {
      effective: value,
      source: differs || wasClamped ? "tenant" : "floor",
      floor: defaultOf(def),
      tenant: own ? stored[def.field] : null,
      workspace: null,
      clamped: wasClamped,
      enforced: def.enforced,
      supported: def.supported,
      ...(def.note ? { note: def.note } : {}),
    };
  }
  return { values: effective, provenance, clamped };
}

const explainerOf = (policy) => policy.provenance;

function policyDto() {
  const row = db.tenant;
  const policy = compute(row?.values);
  const latest = db.versions.at(-1) ?? null;
  return {
    domain: "access",
    scope: "tenant",
    workspaceId: null,
    exists: Boolean(row),
    version: row?.version ?? 0,
    schemaVersion: 1,
    values: row?.values ?? {},
    effectiveFrom: row?.updatedAt ?? null,
    updatedAt: row?.updatedAt ?? null,
    updatedBy: row ? person(row.updatedBy) : null,
    effective: { values: policy.values, clamped: policy.clamped },
    explainer: explainerOf(policy),
    defaults: Object.fromEntries(
      ACCESS_FIELD_DEFINITIONS.filter((d) => d.supported).map((d) => [d.field, defaultOf(d)]),
    ),
    fields: ACCESS_FIELD_DEFINITIONS,
    floors: [],
    platformSettings: PLATFORM_SETTINGS,
    versionSummary: {
      count: db.versions.length,
      latest: latest
        ? { version: latest.version, createdAt: latest.createdAt, createdBy: latest.createdBy }
        : null,
    },
  };
}

/** The checks of the service in their order: structure (400), unsupported (422), range (422), then the direction of the change. */
function evaluate(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    fail(400, "VALIDATION_FAILED", "The request is not valid.", { issues: [{ path: "values" }] });
  const next = {};
  for (const [field, value] of Object.entries(raw)) {
    const def = DEFS.get(field);
    if (!def)
      fail(400, "VALIDATION_FAILED", "The request is not valid.", { issues: [{ path: field }] });
    if (!def.supported)
      fail(422, "POLICY_VALUE_NOT_SUPPORTED", "A value in this policy is not available yet.", {
        reason: "not_supported_yet",
        field,
      });
    if (def.kind === "allowList") {
      const ok =
        Array.isArray(value) &&
        value.length <= MAX_DOMAINS &&
        value.every(
          (d, i) => typeof d === "string" && domainProblem(d, value.slice(0, i)) === null,
        );
      if (!ok)
        fail(400, "VALIDATION_FAILED", "The request is not valid.", { issues: [{ path: field }] });
      if (value.length > 0) next[field] = [...value];
      continue;
    }
    if (value === null && def.kind === "nullableCeiling") continue; // null is the default
    if (!Number.isInteger(value))
      fail(400, "VALIDATION_FAILED", "The request is not valid.", { issues: [{ path: field }] });
    if (value < def.min || value > def.max)
      fail(
        422,
        "POLICY_BELOW_FLOOR",
        "A value in this policy is outside what the platform allows.",
        {
          reason: "below_floor",
          field,
          floor: def.floorDefault ?? def.max,
        },
      );
    if (JSON.stringify(value) !== JSON.stringify(defaultOf(def))) next[field] = value;
  }
  const current = db.tenant;
  const before = compute(current?.values).values;
  const after = compute(next);
  const tightened = [];
  const relaxed = [];
  for (const def of ACCESS_FIELD_DEFINITIONS.filter((d) => d.supported)) {
    const dir = directionOf(
      { kind: def.kind, baseline: before[def.field] },
      after.values[def.field],
    );
    if (dir === "tighter") tightened.push(def.field);
    if (dir === "looser") relaxed.push(def.field);
  }
  const noop = JSON.stringify(current?.values ?? {}) === JSON.stringify(next);
  return {
    current,
    next,
    after,
    tightened,
    relaxed,
    relaxation: relaxed.length > 0,
    noop,
    currentVersion: current?.version ?? 0,
  };
}

const effectiveBlock = (after) => ({ values: after.values, clamped: after.clamped });
const BASE = { domain: "access", scope: "tenant", workspaceId: null };
const requestId = () => `00000000-0000-4000-8000-${String(++db.requests).padStart(12, "0")}`;
const pending = () => ({
  requestId: requestId(),
  kind: "policy_relaxation",
  status: "pending",
  expiresAt: iso(3 * DAY),
});
const conflict = (currentVersion, expectedVersion) =>
  fail(409, "POLICY_VERSION_CONFLICT", "The policy was changed by someone else: reload it.", {
    currentVersion: currentVersion + (scenario === "versionconflict" ? 1 : 0),
    expectedVersion,
  });

/** The transport of the mock: the same function names and DTO shapes as the real Access transport. */
export function createMockAccessTransport() {
  const apply = (values, note) => {
    const version = (db.tenant?.version ?? 0) + 1;
    const stamp = iso(0);
    db.tenant = { values, version, updatedAt: stamp, updatedBy: MIRA };
    db.versions.push({
      version,
      scope: "tenant",
      workspaceId: null,
      domain: "access",
      schemaVersion: 1,
      values,
      createdAt: stamp,
      createdBy: MIRA,
      changeNote: note,
      adminChangeRequestId: null,
    });
    return version;
  };
  return {
    get: async () => (await gate(), policyDto()),
    effective: async () => {
      await gate();
      const policy = compute(db.tenant?.values);
      return {
        domain: "access",
        workspaceId: null,
        fields: explainerOf(policy),
        platformSettings: PLATFORM_SETTINGS,
        clamped: policy.clamped,
        versions: { tenant: db.tenant?.version ?? null, workspace: null },
      };
    },
    versions: async ({ page = 1, pageSize = 25 } = {}) => {
      await gate();
      const all = [...db.versions].sort((a, b) => b.version - a.version);
      const number = Math.max(1, Number(page) || 1);
      const size = Math.max(1, Number(pageSize) || 25);
      return {
        items: all.slice((number - 1) * size, number * size),
        pagination: {
          page: number,
          pageSize: size,
          totalItems: all.length,
          totalPages: Math.ceil(all.length / size),
        },
      };
    },
    put: async (body) => {
      await gate();
      if (scenario === "unsupported")
        fail(422, "POLICY_VALUE_NOT_SUPPORTED", "A value in this policy is not available yet.", {
          reason: "not_supported_yet",
          field: "mfaRequired",
        });
      const e = evaluate(body.values);
      if (scenario === "versionconflict" || body.expectedVersion !== e.currentVersion)
        conflict(e.currentVersion, body.expectedVersion);
      if (e.noop)
        return {
          ...BASE,
          changed: false,
          version: e.currentVersion,
          values: e.next,
          effective: effectiveBlock(e.after),
          tightened: [],
          relaxed: [],
        };
      if (e.relaxation) return pending();
      const version = apply(e.next, body.changeNote);
      return {
        ...BASE,
        changed: true,
        version,
        values: e.next,
        effective: effectiveBlock(e.after),
        tightened: e.tightened,
        relaxed: e.relaxed,
      };
    },
    reset: async (body) => {
      await gate();
      const current = db.tenant;
      const currentVersion = current?.version ?? 0;
      if (scenario === "versionconflict" || body.expectedVersion !== currentVersion)
        conflict(currentVersion, body.expectedVersion);
      if (JSON.stringify(current?.values ?? {}) === "{}")
        return {
          ...BASE,
          changed: false,
          version: currentVersion,
          values: {},
          effective: effectiveBlock(compute({})),
          tightened: [],
          relaxed: [],
        };
      if (scenario !== "resetdirect") return pending();
      const version = apply({}, body.changeNote);
      return {
        ...BASE,
        changed: true,
        version,
        values: {},
        effective: effectiveBlock(compute({})),
        tightened: [],
        relaxed: [],
      };
    },
    validate: async (body) => {
      await gate();
      try {
        const e = evaluate(body.values);
        const relaxation = e.relaxation && !e.noop;
        return {
          valid: true,
          errors: [],
          scope: "tenant",
          workspaceId: null,
          currentVersion: e.currentVersion,
          versionMatches:
            body.expectedVersion === undefined ? null : body.expectedVersion === e.currentVersion,
          changed: !e.noop,
          relaxation,
          requiresSecondAdministrator: relaxation,
          wouldRespond: relaxation ? 202 : 200,
          satisfiable: true,
          tightened: e.tightened,
          relaxed: e.relaxed,
          values: e.next,
          effective: effectiveBlock(e.after),
        };
      } catch (error) {
        if (error instanceof ApiError && error.status !== 404)
          return {
            valid: false,
            errors: [{ code: error.code, message: error.message, details: error.details ?? null }],
          };
        throw error;
      }
    },
  };
}

/** The effective access limits the users screens read from `GET /access/summary` (`accessPolicy`): the same stored scenario. */
export function mockAccessPolicySummary() {
  const v = compute(db.tenant?.values).values;
  return {
    inviteAllowedEmailDomains: v.inviteAllowedEmailDomains,
    credentialLinkTtlHours: v.credentialLinkTtlHours,
    invitationAcceptWithinDays: v.invitationAcceptWithinDays,
    privilegedAssignmentMaxDays: v.privilegedAssignmentMaxDays,
  };
}

if (typeof window !== "undefined") {
  window.__accessPolicyMock = {
    setScenario: (name) => {
      scenario = name;
      reset();
    },
  };
}
