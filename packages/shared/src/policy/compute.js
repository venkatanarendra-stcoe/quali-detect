/**
 * The effective policy: ONE pure function, no I/O, used by every reader (services, the explainer, the Findings enforcement of wave 2).
 * The SQL function `qm_effective_approval_limits` (migration 20261202100000_iaa_policy_approval) is its second implementation; the security
 * suite compares both on randomised inputs (IAAP equivalence check), so a change here needs the same change there.
 *
 * Composition is platform floor default, then tenant, then workspace, and the result is the STRICTEST of the three per field, never "last
 * writer wins": ceilings take the minimum, minimums the maximum, must-flags the logical or. A stored value that is weaker than the floor or
 * beyond what the platform can honour is CLAMPED into the honourable range and reported; a stored value of the wrong type is ignored and
 * reported; `null` and an absent field mean "no opinion" (not reported).
 */
import { ACCESS_FIELDS, effectiveDomainList } from "./access.js";
import { APPROVAL_FIELDS, isFieldSupported, readValue } from "./approval.js";

/** The field definitions of a built domain, or a `PolicyDomainUnavailableError`. @param {string} domain */
export function fieldsOfDomain(domain) {
  if (domain === "approval") return APPROVAL_FIELDS;
  if (domain === "access") return ACCESS_FIELDS;
  throw new PolicyDomainUnavailableError(String(domain));
}

/** Whether two effective values are equal (numbers, booleans, null and domain lists). @param {unknown} a @param {unknown} b */
export const sameEffectiveValue = (a, b) =>
  Array.isArray(a) && Array.isArray(b)
    ? a.length === b.length && a.every((entry, index) => entry === b[index])
    : a === b;

/** Thrown for a domain whose policy is not built in this release. */
export class PolicyDomainUnavailableError extends Error {
  /** @param {string} domain */
  constructor(domain) {
    super(`The "${domain}" policy domain is not available in this release.`);
    this.name = "PolicyDomainUnavailableError";
    this.code = "POLICY_DOMAIN_UNAVAILABLE";
    this.domain = domain;
  }
}

/**
 * One stored layer value of one field, made safe: the value to compose (or null for "no opinion") and whether it was clamped or ignored.
 * @param {import("./approval.js").PolicyFieldDefinition | import("./access.js").AccessFieldDefinition} def
 * @param {unknown} raw
 * @returns {{ value: number | boolean | string[] | null, clamped: boolean, stored: number | boolean | string[] | null }}
 */
export function normalizeLayerValue(def, raw) {
  if (raw === undefined || raw === null) return { value: null, clamped: false, stored: null };
  if (def.kind === "mustBool") {
    if (typeof raw === "boolean") return { value: raw, clamped: false, stored: raw };
    return { value: null, clamped: true, stored: null };
  }
  if (def.kind === "reserved") {
    // never honoured: `false` is "no opinion", anything else is reported and ignored
    if (raw === false) return { value: null, clamped: false, stored: false };
    return { value: null, clamped: true, stored: raw === true ? true : null };
  }
  if (def.kind === "allowList") {
    if (!Array.isArray(raw)) return { value: null, clamped: true, stored: null };
    // malformed and non-canonical entries are dropped, duplicates removed, the list cut to 50 (the SQL function does the same)
    const list = effectiveDomainList(raw);
    return {
      value: list.length > 0 ? list : null,
      clamped: list.length !== raw.length,
      stored: list,
    };
  }
  if (typeof raw !== "number" || !Number.isInteger(raw))
    return { value: null, clamped: true, stored: null };
  if (def.kind === "nullableCeiling") {
    // the honourable range runs from the strictest value (1 day) to the declared maximum; null is the floor default
    const value = Math.min(Math.max(raw, /** @type {number} */ (def.strictest)), def.declaredMax);
    return { value, clamped: value !== raw, stored: raw };
  }
  // the honourable range runs from the strictest value the platform can honour to the floor default
  const [lo, hi] =
    def.kind === "ceiling" ? [def.strictest, def.floorDefault] : [def.floorDefault, def.strictest];
  const value = Math.min(Math.max(raw, /** @type {number} */ (lo)), /** @type {number} */ (hi));
  return { value, clamped: value !== raw, stored: raw };
}

/**
 * Whether `a` is strictly stricter than `b` for the field (both defined: a "no opinion" is never compared). Allow lists: a non-empty list
 * beats the empty one, a strict subset beats its superset, lists that are not nested are NOT comparable (false both ways).
 * @param {{ kind: string }} def
 */
export function isStricter(def, a, b) {
  if (def.kind === "ceiling") return /** @type {number} */ (a) < /** @type {number} */ (b);
  if (def.kind === "minimum") return /** @type {number} */ (a) > /** @type {number} */ (b);
  if (def.kind === "nullableCeiling")
    return a !== null && (b === null || /** @type {number} */ (a) < /** @type {number} */ (b));
  if (def.kind === "allowList") {
    const x = /** @type {string[]} */ (a);
    const y = /** @type {string[]} */ (b);
    if (x.length === 0) return false;
    if (y.length === 0) return true;
    return x.length < y.length && x.every((entry) => y.includes(entry));
  }
  if (def.kind === "reserved") return false;
  return a === true && b === false;
}

/** @param {Record<string, any>} target @param {readonly string[]} path @param {unknown} value */
function setPath(target, path, value) {
  let cursor = target;
  path.slice(0, -1).forEach((key) => {
    cursor[key] ??= {};
    cursor = cursor[key];
  });
  cursor[path.at(-1)] = value;
}

/**
 * @typedef {{ effective: number | boolean | string[] | null, source: "floor" | "tenant" | "workspace", floor: number | boolean | string[] | null,
 *   tenant: number | boolean | string[] | null, workspace: number | boolean | null, clamped: boolean, enforced: boolean, supported: boolean }} FieldProvenance
 * @typedef {{ domain: string, values: Record<string, any>, provenance: Record<string, FieldProvenance>, clamped: string[] }} EffectivePolicy
 */

/**
 * The effective policy of a domain for a tenant (and one workspace).
 * @param {{ domain: string, tenantValues?: unknown, workspaceValues?: unknown }} input `tenantValues` is the stored `values` of the tenant row
 *   (absent row: undefined or null), `workspaceValues` the stored `values` of the workspace override row (absent: undefined or null)
 * @returns {EffectivePolicy}
 */
export function computeEffectivePolicy({ domain, tenantValues, workspaceValues }) {
  const fields = fieldsOfDomain(domain);
  /** @type {Record<string, any>} */
  const values = {};
  /** @type {Record<string, FieldProvenance>} */
  const provenance = {};
  /** @type {string[]} */
  const clamped = [];
  for (const def of fields) {
    const tenant = normalizeLayerValue(def, readValue(tenantValues, def.path));
    // the Access domain has NO workspace override (identity, sessions and invitations are tenant-wide)
    const workspace =
      domain === "access"
        ? { value: null, clamped: false, stored: null }
        : normalizeLayerValue(def, readValue(workspaceValues, def.path));
    let effective = Array.isArray(def.floorDefault) ? [...def.floorDefault] : def.floorDefault;
    /** @type {"floor" | "tenant" | "workspace"} */
    let source = "floor";
    if (tenant.value !== null && isStricter(def, tenant.value, effective)) {
      effective = tenant.value;
      source = "tenant";
    }
    if (workspace.value !== null && isStricter(def, workspace.value, effective)) {
      effective = workspace.value;
      source = "workspace";
    }
    const wasClamped = tenant.clamped || workspace.clamped;
    if (wasClamped) clamped.push(def.field);
    setPath(values, def.path, effective);
    const supported = isFieldSupported(def);
    provenance[def.field] = {
      effective,
      source,
      floor: Array.isArray(def.floorDefault) ? [...def.floorDefault] : def.floorDefault,
      tenant: tenant.stored,
      workspace: workspace.stored,
      clamped: wasClamped,
      enforced: supported && def.enforcedAt.length > 0,
      supported,
    };
  }
  return { domain, values, provenance, clamped };
}

/**
 * The fields of ONE stored layer that are clamped or ignored (weaker than the floor, beyond what the platform honours, wrong type).
 * @param {string} domain @param {unknown} values the stored `values` of one row
 * @returns {string[]}
 */
export function clampedFieldsOfLayer(domain, values) {
  return fieldsOfDomain(domain)
    .filter((def) => normalizeLayerValue(def, readValue(values, def.path)).clamped)
    .map((def) => def.field);
}

/**
 * The canonical stored form of a WORKSPACE override against the tenant's effective policy: only the fields strictly tighter than the
 * tenant's effective value are kept; a value equal to it is dropped (nothing to say); a value weaker than it is reported in `weaker`.
 * @param {unknown} workspaceValues canonical (sparse) values of the override
 * @param {EffectivePolicy} tenantEffective
 * @returns {{ values: Record<string, any>, weaker: Array<{ field: string, tenant: number | boolean, value: number | boolean }> }}
 */
export function tightenAgainstTenant(workspaceValues, tenantEffective) {
  /** @type {Record<string, any>} */
  const values = {};
  const weaker = [];
  for (const def of APPROVAL_FIELDS) {
    const raw = readValue(workspaceValues, def.path);
    if (raw === undefined || raw === null) continue;
    const tenant = tenantEffective.provenance[def.field].effective;
    if (isStricter(def, raw, tenant)) setPath(values, def.path, raw);
    else if (raw !== tenant) weaker.push({ field: def.field, tenant, value: raw });
  }
  return { values, weaker };
}

/** The floor-default effective policy (what every reader gets with the flag off, and for a tenant with no row). @param {string} [domain] */
export const floorDefaultPolicy = (domain = "approval") =>
  computeEffectivePolicy({ domain, tenantValues: undefined, workspaceValues: undefined });

/** The flat `{ "a.b": effective }` map of an effective policy (what the explainer and the comparisons use). @param {EffectivePolicy} policy */
export const effectiveFlat = (policy) =>
  Object.fromEntries(Object.entries(policy.provenance).map(([field, p]) => [field, p.effective]));
