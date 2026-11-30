/**
 * The Access policy (Phase 4 of the Identity and Access Administration module): field definitions, the strict Zod schema of the stored values,
 * the allow-list domain normaliser and the validation helpers (docs/modules/identity-access-admin/SPEC.md 6.2 Access, IAA-095 to IAA-105;
 * AS_BUILT_P4A.md). It mirrors `approval.js` and reuses its helpers; there is NO workspace override in this domain (identity, sessions and
 * invitations are tenant-wide, SPEC 6.3).
 *
 * Shape of the stored `values` (flat; a row stores only the fields it sets; a field equal to its floor default means "no opinion" and is
 * not stored; an absent field means the floor default):
 *
 *   { inviteAllowedEmailDomains: string[], credentialLinkTtlHours, invitationAcceptWithinDays, privilegedAssignmentMaxDays,
 *     sessionMaxHours, sessionIdleMinutes }            (`mfaRequired` is RESERVED: refused 422 while no MFA exists)
 *
 * Field kinds (what "stricter" means, so the composition and the relaxation test):
 *  - `allowList`: a list of exact email domains an invitation may use; EMPTY = any domain (the weakest). A non-empty list is stricter than
 *    the empty one, a strict subset is stricter than its superset; two lists that are not nested are NOT comparable and a change between
 *    them is treated as a relaxation (a domain was added);
 *  - `ceiling`: lower is stricter (the floor default is the weakest the platform allows), as in Approval;
 *  - `nullableCeiling`: like a ceiling but `null` ("never", "no limit") is the weakest value and the floor default;
 *  - `reserved`: a field that exists in the contract and cannot be honoured (no MFA): never effective, always refused on write.
 * The SQL function `qm_effective_access_limits` (migration 20261204100000_iaa_policy_access) is the second implementation of the four
 * ENFORCED fields; the security suite compares both (IAAA equivalence check), so a change here needs the same change there.
 */
import { z } from "zod";
import { findReservedAccessValues } from "./access-reserved.js";
import { readValue } from "./approval.js";

/** Version of the stored value layout (column `schema_version`). */
export const ACCESS_POLICY_SCHEMA_VERSION = 1;

/** The most domains an allow list may hold (a longer stored list is clamped to its first 50 distinct valid entries). */
export const MAX_ALLOWED_EMAIL_DOMAINS = 50;
/** Longest domain (RFC 1035). */
export const MAX_EMAIL_DOMAIN_LENGTH = 253;

/** Floor defaults of the Access fields (today's behaviour; the weakest the platform allows). Hard-coded in `qm_effective_access_limits` too. */
export const CREDENTIAL_LINK_TTL_HOURS_FLOOR = 72;
/** The database CHECK of `credential_setup_tokens` refuses a lifetime above 7 days: the platform ceiling of `credentialLinkTtlHours`. */
export const CREDENTIAL_LINK_TTL_HOURS_MAX = 168;
export const INVITATION_ACCEPT_WITHIN_DAYS_MAX = 90;
export const PRIVILEGED_ASSIGNMENT_MAX_DAYS_MAX = 365;
/** The platform's own session limits (config `SESSION_TTL_SECONDS` 28800 and `SESSION_IDLE_TIMEOUT_SECONDS` 3600): floors of the stored-only fields. */
export const SESSION_MAX_HOURS_FLOOR = 8;
export const SESSION_IDLE_MINUTES_FLOOR = 60;

// ---- the domain normaliser ----------------------------------------------------------------------------------------------------

/**
 * The CANONICAL form of an allow-list entry: lowercase ASCII, dot separated labels of 1 to 63 letters, digits and inner hyphens, at least one
 * dot, at most 253 characters; punycode (`xn--...`) is canonical, Unicode is not. A stored entry that is not canonical is DROPPED by every
 * reader (and reported as clamped): the SQL function applies this same pattern, so the two implementations agree on a hand-written row.
 */
export const CANONICAL_DOMAIN_PATTERN =
  /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
/** The same pattern as a PostgreSQL regular expression body (kept next to the JS one; the migration uses this text). */
export const CANONICAL_DOMAIN_SQL_PATTERN =
  "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$";

/** Whether `value` is a canonical allow-list entry (a string in canonical form). @param {unknown} value */
export const isCanonicalDomain = (value) =>
  typeof value === "string" &&
  value.length <= MAX_EMAIL_DOMAIN_LENGTH &&
  CANONICAL_DOMAIN_PATTERN.test(value);

/**
 * Normalises the text of one allow-list entry from a REQUEST: lowercase, Unicode to punycode (`domainToASCII`), then the canonical check
 * (no wildcard, no leading dot or `@`, no whitespace, no trailing dot, valid labels, at least one dot).
 * @param {unknown} input
 * @returns {string | null} the canonical domain or null when the entry is malformed
 */
export function normalizeEmailDomain(input) {
  // only letters, digits, dots and hyphens in ASCII, and any non-ASCII character (an IDN): the URL host parser behind `domainToASCII` would
  // otherwise quietly drop a path, a newline or a port and turn "example.com/x" into "example.com"
  if (typeof input !== "string" || input.length === 0 || input.length > 1000) return null;
  if (!/^[A-Za-z0-9.\-\u0080-\uffff]+$/.test(input)) return null;
  // the WHATWG URL host parser (the same in Node and in the browser, so the screens and the API normalise alike) does the Unicode to punycode step
  let ascii = "";
  try {
    ascii = new URL(`http://${input.toLowerCase()}/`).hostname;
  } catch {
    return null;
  }
  return isCanonicalDomain(ascii) ? ascii : null;
}

/** ASCII-only lowercase: a domain written with a lookalike letter (the Kelvin sign) is a DIFFERENT domain and never folds onto an allowed one. @param {string} text */
const asciiLower = (text) =>
  text.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));

/**
 * The domain part of an email address as the allow list sees it: the text after the first `@`, up to a second `@` (the SQL twin is
 * `translate(split_part(email, '@', 2), 'A-Z', 'a-z')`), ASCII-lowercased. An address without `@` has the empty domain.
 * @param {unknown} email
 * @returns {string}
 */
export const emailDomainOf = (email) =>
  typeof email === "string" ? asciiLower(email.split("@")[1] ?? "") : "";

/**
 * Whether an invitation to `email` is allowed by an effective allow list: an EMPTY list allows any address; otherwise the domain must be
 * EXACTLY one of the entries (a subdomain is a different domain). The one definition used by the services and the suite.
 * @param {unknown} email @param {readonly string[]} allowed
 */
export const isEmailDomainAllowed = (email, allowed) =>
  allowed.length === 0 || allowed.includes(emailDomainOf(email));

/**
 * The effective form of a STORED allow list: entries that are not canonical strings are dropped, duplicates removed (first occurrence
 * wins), the list cut to its first MAX_ALLOWED_EMAIL_DOMAINS, then sorted (code unit order = SQL `COLLATE "C"`).
 * @param {unknown[]} stored
 * @returns {string[]}
 */
export function effectiveDomainList(stored) {
  const seen = new Set();
  const kept = [];
  for (const entry of stored) {
    if (!isCanonicalDomain(entry) || seen.has(entry)) continue;
    seen.add(entry);
    kept.push(entry);
    if (kept.length === MAX_ALLOWED_EMAIL_DOMAINS) break;
  }
  return kept.sort();
}

// ---- field definitions ----------------------------------------------------------------------------------------------------------

/**
 * @typedef {"allowList" | "ceiling" | "nullableCeiling" | "reserved"} AccessFieldKind
 * @typedef {{ id: string, field: string, path: readonly string[], kind: AccessFieldKind, floorDefault: number | boolean | null | readonly string[],
 *   strictest: number | boolean | null, declaredMin: number, declaredMax: number, workspaceOverride: false, supportedMax: null, supported: boolean,
 *   enforcedAt: readonly string[], note: string | null }} AccessFieldDefinition
 */

const NOT_ENFORCED_NOTE =
  "Saved, but nothing applies it yet: sessions still follow the platform limits.";

/** @returns {Readonly<AccessFieldDefinition>} */
const define = (id, field, kind, floorDefault, strictest, bounds, options) =>
  Object.freeze({
    id,
    field,
    path: Object.freeze([field]),
    kind,
    floorDefault: Array.isArray(floorDefault) ? Object.freeze([...floorDefault]) : floorDefault,
    strictest,
    declaredMin: bounds[0],
    declaredMax: bounds[1],
    workspaceOverride: /** @type {const} */ (false),
    supportedMax: null,
    supported: options.supported ?? true,
    enforcedAt: Object.freeze([...options.enforcedAt]),
    note: options.note ?? null,
  });

/**
 * The adjustable fields of the Access domain, in storage order. `enforcedAt` lists the layers that enforce the value TODAY (an empty list
 * means "stored, shown by the explainer, enforced nowhere": `enforced: false` end to end).
 * @type {ReadonlyArray<Readonly<AccessFieldDefinition>>}
 */
export const ACCESS_FIELDS = Object.freeze([
  define(
    "AC1",
    "inviteAllowedEmailDomains",
    "allowList",
    [],
    null,
    [0, MAX_ALLOWED_EMAIL_DOMAINS],
    {
      enforcedAt: ["service", "database", "dto"],
      note: "An invitation to an address on any other domain is refused, now and when it is accepted. The match is exact: a subdomain is a different domain. Empty means any domain.",
    },
  ),
  define(
    "AC2",
    "credentialLinkTtlHours",
    "ceiling",
    CREDENTIAL_LINK_TTL_HOURS_FLOOR,
    1,
    [1, CREDENTIAL_LINK_TTL_HOURS_MAX],
    {
      enforcedAt: ["service", "database", "dto"],
      note: "Applies to invitation links issued after the change; a link already issued keeps its expiry.",
    },
  ),
  define(
    "AC3",
    "invitationAcceptWithinDays",
    "nullableCeiling",
    null,
    1,
    [1, INVITATION_ACCEPT_WITHIN_DAYS_MAX],
    {
      enforcedAt: ["service", "dto"],
      note: "Checked when an invitation is accepted, counted from when the person was invited: an older pending invitation can no longer be accepted. Empty means it never expires.",
    },
  ),
  define(
    "AC4",
    "privilegedAssignmentMaxDays",
    "nullableCeiling",
    null,
    1,
    [1, PRIVILEGED_ASSIGNMENT_MAX_DAYS_MAX],
    {
      enforcedAt: ["service", "database", "dto"],
      note: "A role assignment that holds a privileged permission must expire within this many days. Assignments that already exist are not shortened.",
    },
  ),
  define(
    "AC5",
    "sessionMaxHours",
    "ceiling",
    SESSION_MAX_HOURS_FLOOR,
    1,
    [1, SESSION_MAX_HOURS_FLOOR],
    {
      enforcedAt: [],
      note: NOT_ENFORCED_NOTE,
    },
  ),
  define(
    "AC6",
    "sessionIdleMinutes",
    "ceiling",
    SESSION_IDLE_MINUTES_FLOOR,
    5,
    [5, SESSION_IDLE_MINUTES_FLOOR],
    { enforcedAt: [], note: NOT_ENFORCED_NOTE },
  ),
  define("AC7", "mfaRequired", "reserved", false, false, [0, 1], {
    enforcedAt: [],
    supported: false,
    note: "Not available yet: the platform has no second factor.",
  }),
]);

/** The field definition by name, or undefined. @param {string} field */
export const accessFieldByName = (field) => ACCESS_FIELDS.find((f) => f.field === field);

/** The fields a request may SET (everything but the reserved one, which is refused with its own code). */
const SETTABLE = ACCESS_FIELDS.filter((def) => def.kind !== "reserved");

// ---- the strict Zod schema of the values ----------------------------------------------------------------------------------------

/** Strict structural shape (400 on a violation): types and declared ranges. Floors and support are checked after. */
const structuralShape = () => {
  /** @type {Record<string, z.ZodTypeAny>} */
  const shape = {};
  for (const def of SETTABLE) {
    if (def.kind === "allowList")
      shape[def.field] = z
        .array(z.string().min(1).max(1000))
        .max(def.declaredMax, `at most ${def.declaredMax} domains`)
        .optional();
    else {
      const base = z
        .number({ invalid_type_error: "must be a whole number" })
        .int()
        .min(def.declaredMin)
        .max(def.declaredMax);
      shape[def.field] = (def.kind === "nullableCeiling" ? base.nullable() : base).optional();
    }
  }
  // the reserved name parses (so the refusal is the typed 422, not a vague 400) and is refused below
  shape.mfaRequired = z.unknown().optional();
  return shape;
};

/** Structural schema of the tenant values (every field optional; unknown fields are a 400). */
export const accessValuesStructureSchema = z.object(structuralShape()).strict();

/**
 * Entries of the allow list that are not valid domains, or that repeat after normalisation (a 400 with the entry index, never the entry).
 * @param {unknown} list
 * @returns {Array<{ index: number, reason: "malformed" | "duplicate" }>}
 */
export function findDomainListIssues(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const issues = [];
  list.forEach((entry, index) => {
    const normal = normalizeEmailDomain(entry);
    if (normal === null) issues.push({ index, reason: /** @type {const} */ ("malformed") });
    else if (seen.has(normal)) issues.push({ index, reason: /** @type {const} */ ("duplicate") });
    else seen.add(normal);
  });
  return issues;
}

/**
 * Values weaker than the floor default of their field (a ceiling above it). `null` and the empty list are "no opinion", never a violation.
 * @param {unknown} values
 * @returns {Array<{ field: string, floor: number, value: number }>}
 */
export function findAccessFloorViolations(values) {
  const out = [];
  for (const def of ACCESS_FIELDS) {
    if (def.kind !== "ceiling") continue;
    const raw = readValue(values, def.path);
    if (Number.isInteger(raw) && raw > /** @type {number} */ (def.floorDefault))
      out.push({ field: def.field, floor: /** @type {number} */ (def.floorDefault), value: raw });
  }
  return out;
}

/**
 * The one entry point for a body's `values`: structure (400, including malformed and duplicate domains), then unsupported values (422), then
 * floors (422). The returned values have the domains NORMALISED (punycode, lowercase).
 * @param {unknown} input
 * @returns {{ ok: true, values: Record<string, any> }
 *   | { ok: false, kind: "invalid", issues: Array<{ path: string, code: string, message: string }> }
 *   | { ok: false, kind: "unsupported", issues: ReturnType<typeof findReservedAccessValues> }
 *   | { ok: false, kind: "below_floor", issues: ReturnType<typeof findAccessFloorViolations> }}
 */
export function parseAccessValues(input) {
  const structure = accessValuesStructureSchema.safeParse(input);
  if (!structure.success)
    return {
      ok: false,
      kind: "invalid",
      issues: structure.error.issues.map((i) => ({
        path: i.path.join("."),
        code: i.code,
        message: i.message,
      })),
    };
  const listIssues = findDomainListIssues(structure.data.inviteAllowedEmailDomains);
  if (listIssues.length > 0)
    return {
      ok: false,
      kind: "invalid",
      issues: listIssues.map((i) => ({
        path: `inviteAllowedEmailDomains.${i.index}`,
        code: "custom",
        message:
          i.reason === "duplicate"
            ? "This domain is listed twice."
            : "Enter a plain domain such as example.com: no wildcard, no @, no leading dot.",
      })),
    };
  const unsupported = findReservedAccessValues(structure.data);
  if (unsupported.length > 0) return { ok: false, kind: "unsupported", issues: unsupported };
  const below = findAccessFloorViolations(structure.data);
  if (below.length > 0) return { ok: false, kind: "below_floor", issues: below };
  const values = { ...structure.data };
  if (Array.isArray(values.inviteAllowedEmailDomains))
    values.inviteAllowedEmailDomains = values.inviteAllowedEmailDomains.map(normalizeEmailDomain);
  return { ok: true, values };
}

/**
 * The canonical stored form: only the fields that differ from their floor default, in storage order. A domain list is sorted; an empty list
 * and a `null` are "no opinion" and not stored. Equal inputs give equal outputs, so "nothing changed" is a plain comparison.
 * @param {unknown} values
 * @returns {Record<string, any>}
 */
export function canonicalizeAccessValues(values) {
  /** @type {Record<string, any>} */
  const out = {};
  for (const def of SETTABLE) {
    const raw = readValue(values, def.path);
    if (def.kind === "allowList") {
      if (Array.isArray(raw)) {
        const list = [...new Set(raw.filter(isCanonicalDomain))].sort();
        if (list.length > 0) out[def.field] = list;
      }
    } else if (Number.isInteger(raw) && raw !== def.floorDefault) out[def.field] = raw;
  }
  return out;
}

/** The floor-default policy as a values object (every field at its floor default): what a reader gets for a tenant with no row. */
export const ACCESS_FLOOR_DEFAULT_VALUES = (() => {
  /** @type {Record<string, any>} */
  const out = {};
  for (const def of ACCESS_FIELDS) out[def.field] = def.floorDefault;
  return Object.freeze(out);
})();

/**
 * The four ENFORCED effective values of an Access policy in the shape the services and the access summary use.
 * @typedef {{ inviteAllowedEmailDomains: string[], credentialLinkTtlHours: number, invitationAcceptWithinDays: number | null,
 *   privilegedAssignmentMaxDays: number | null }} AccessLimits
 * @param {Record<string, any>} values the `values` of an effective Access policy
 * @returns {AccessLimits}
 */
export const accessLimitsOf = (values) => ({
  inviteAllowedEmailDomains: [...(values.inviteAllowedEmailDomains ?? [])],
  credentialLinkTtlHours: values.credentialLinkTtlHours ?? CREDENTIAL_LINK_TTL_HOURS_FLOOR,
  invitationAcceptWithinDays: values.invitationAcceptWithinDays ?? null,
  privilegedAssignmentMaxDays: values.privilegedAssignmentMaxDays ?? null,
});

/** The limits of a tenant with no Access policy (today's behaviour). @type {Readonly<AccessLimits>} */
export const FLOOR_ACCESS_LIMITS = Object.freeze({
  inviteAllowedEmailDomains: Object.freeze([]),
  credentialLinkTtlHours: CREDENTIAL_LINK_TTL_HOURS_FLOOR,
  invitationAcceptWithinDays: null,
  privilegedAssignmentMaxDays: null,
});

/**
 * Whether a pending invitation is too old to be accepted under `invitationAcceptWithinDays`: older than N days (N x 24 absolute hours) from
 * the invitation (the membership's last write while it is pending: its creation, or the latest re-invite). `null` = never expires.
 * @param {{ invitedAt: Date, now: Date, withinDays: number | null }} input
 */
export const invitationWindowElapsed = ({ invitedAt, now, withinDays }) =>
  withinDays !== null && now.getTime() - invitedAt.getTime() > withinDays * 86_400_000;

/**
 * The privileged assignment expiry rule (IAA-105): while `privilegedAssignmentMaxDays` is set, an ACTIVE assignment of a role that holds a
 * privileged key needs an `expiresAt` no later than `now + N x 24 hours`. Returns the refusal (`required` or `too_long`, with the limit in days)
 * or null. The one definition used by the role-assignment service, the executor path and the suite.
 * @param {{ privileged: boolean, expiresAt: Date | null | undefined, now: Date, maxDays: number | null }} input
 * @returns {{ reason: "privileged_assignment_expiry_required" | "privileged_assignment_expiry_too_long", limit: number } | null}
 */
export function privilegedExpiryRefusal({ privileged, expiresAt, now, maxDays }) {
  if (!privileged || maxDays === null) return null;
  if (!expiresAt) return { reason: "privileged_assignment_expiry_required", limit: maxDays };
  if (expiresAt.getTime() > now.getTime() + maxDays * 86_400_000)
    return { reason: "privileged_assignment_expiry_too_long", limit: maxDays };
  return null;
}
