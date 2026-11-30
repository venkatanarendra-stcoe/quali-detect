/**
 * The Approval and segregation-of-duties policy: field definitions A1 to A8, the strict Zod schema of the stored values and the
 * validation helpers (docs/modules/identity-access-admin/APPROVAL_SOD_DESIGN.md sections 2 and 5; SPEC 6.2).
 *
 * Shape of the stored `values` (a row stores only the fields it sets; a field equal to its floor default means "no opinion" and is not
 * stored; an absent field means the floor default):
 *
 *   { exceptionMaxDays: { acceptRisk, suppress }, minRationaleChars, minJustificationChars, requireApproveComment,
 *     forbidReviewApproveRoleCombination, adminChangeTtlHours,
 *     approvalsRequired: { tpDecision, fpDecision, acceptRisk, suppress } }
 *
 * Three kinds of field decide what "stricter" means (and so the composition and the relaxation test):
 *  - `ceiling`: lower is stricter (A1, A2, A7); effective = the MINIMUM of floor default, tenant and workspace;
 *  - `minimum`: higher is stricter (A3, A4, A8); effective = the MAXIMUM;
 *  - `mustBool`: true is stricter (A5, A6); effective = the logical OR.
 * `floorDefault` is both today's behaviour and the weakest value the platform allows. `strictest` is the strictest value the platform can
 * honour (a ceiling of 0 days or a rationale minimum above the stored maximum would make every request impossible; a second approval
 * is not supported yet); a stored value beyond it is clamped on read.
 */
import { z } from "zod";
import {
  ACCEPT_RISK_MAX_DAYS_FLOOR,
  ADMIN_CHANGE_TTL_DEFAULT_HOURS,
  ADMIN_CHANGE_TTL_MAX_HOURS,
  MAX_JUSTIFICATION_CHARS,
  MAX_RATIONALE_CHARS,
  MFA_AVAILABLE,
  MIN_APPROVALS,
  MIN_JUSTIFICATION_CHARS_FLOOR,
  MIN_RATIONALE_CHARS_FLOOR,
  SUPPORTED_MAX_APPROVALS,
  SUPPRESS_MAX_DAYS_FLOOR,
} from "./floors.js";

/** Version of the stored value layout (column `schema_version`). */
export const APPROVAL_POLICY_SCHEMA_VERSION = 1;
/** The declared (documented) upper bound of `approvalsRequired.*`; values above `SUPPORTED_MAX_APPROVALS` are refused as not supported. */
export const APPROVALS_REQUIRED_DECLARED_MAX = 5;

/**
 * @typedef {"ceiling" | "minimum" | "mustBool"} PolicyFieldKind
 * @typedef {{ id: string, field: string, path: readonly string[], kind: PolicyFieldKind, floorDefault: number | boolean,
 *   strictest: number | boolean, declaredMin: number, declaredMax: number, workspaceOverride: boolean, supportedMax: number | null,
 *   enforcedAt: readonly string[], note: string | null }} PolicyFieldDefinition
 */

/** @returns {Readonly<PolicyFieldDefinition>} */
const define = (id, path, kind, floorDefault, strictest, bounds, options) =>
  Object.freeze({
    id,
    field: path.join("."),
    path: Object.freeze([...path]),
    kind,
    floorDefault,
    strictest,
    declaredMin: bounds[0],
    declaredMax: bounds[1],
    workspaceOverride: options.workspaceOverride,
    supportedMax: options.supportedMax ?? null,
    enforcedAt: Object.freeze([...options.enforcedAt]),
    note: options.note ?? null,
  });

/**
 * The adjustable fields of the Approval domain, in storage order. `enforcedAt` lists the layers that enforce the value TODAY (an empty
 * list means "stored, effective in the explainer, enforced nowhere yet": the field reports `enforced: false`).
 * @type {ReadonlyArray<Readonly<PolicyFieldDefinition>>}
 */
export const APPROVAL_FIELDS = Object.freeze([
  define(
    "A1",
    ["exceptionMaxDays", "acceptRisk"],
    "ceiling",
    ACCEPT_RISK_MAX_DAYS_FLOOR,
    1,
    [1, 10_000],
    { workspaceOverride: true, enforcedAt: ["service", "database", "dto"] },
  ),
  define(
    "A2",
    ["exceptionMaxDays", "suppress"],
    "ceiling",
    SUPPRESS_MAX_DAYS_FLOOR,
    1,
    [1, 10_000],
    { workspaceOverride: true, enforcedAt: ["service", "database", "dto"] },
  ),
  define(
    "A3",
    ["minRationaleChars"],
    "minimum",
    MIN_RATIONALE_CHARS_FLOOR,
    MAX_RATIONALE_CHARS,
    [1, MAX_RATIONALE_CHARS],
    { workspaceOverride: true, enforcedAt: ["service", "database", "dto"] },
  ),
  define(
    "A4",
    ["minJustificationChars"],
    "minimum",
    MIN_JUSTIFICATION_CHARS_FLOOR,
    MAX_JUSTIFICATION_CHARS,
    [1, MAX_JUSTIFICATION_CHARS],
    { workspaceOverride: true, enforcedAt: ["service", "database", "dto"] },
  ),
  define("A5", ["requireApproveComment"], "mustBool", false, true, [0, 1], {
    workspaceOverride: true,
    enforcedAt: ["service", "database", "dto"],
  }),
  define("A6", ["forbidReviewApproveRoleCombination"], "mustBool", false, true, [0, 1], {
    workspaceOverride: false,
    // Wave 1 stored and explained it (`enforced: false`); wave 2 (Phase 3b) enforces it in the role service (create, clone, edit of a CUSTOM role).
    enforcedAt: ["service"],
    note: "Governs role editing (custom roles); tenant-wide, so a workspace cannot override it. Refuses a custom role that would hold finding.review together with approval.approve or approval.reject; existing roles and the built-in roles are not edited.",
  }),
  define(
    "A7",
    ["adminChangeTtlHours"],
    "ceiling",
    ADMIN_CHANGE_TTL_DEFAULT_HOURS,
    1,
    [1, ADMIN_CHANGE_TTL_MAX_HOURS],
    {
      workspaceOverride: false,
      enforcedAt: ["service"],
      note: "Applies to admin-change requests filed after the change; tenant-wide.",
    },
  ),
  ...["tpDecision", "fpDecision", "acceptRisk", "suppress"].map((name, index) =>
    define(
      `A8${"abcd"[index]}`,
      ["approvalsRequired", name],
      "minimum",
      MIN_APPROVALS,
      SUPPORTED_MAX_APPROVALS,
      [MIN_APPROVALS, APPROVALS_REQUIRED_DECLARED_MAX],
      {
        workspaceOverride: true,
        supportedMax: SUPPORTED_MAX_APPROVALS,
        enforcedAt: [],
        note: "Not available yet: the platform cannot require a second approval.",
      },
    ),
  ),
]);

/** The field definition by dotted path (`exceptionMaxDays.acceptRisk`), or undefined. @param {string} field */
export const approvalFieldByName = (field) => APPROVAL_FIELDS.find((f) => f.field === field);

/** Whether `field` can be honoured at the given value today (`supported` of the explainer): false for a second approval. @param {Readonly<PolicyFieldDefinition>} def */
export const isFieldSupported = (def) =>
  def.supported !== false && (def.supportedMax === null || def.supportedMax > def.floorDefault);

/** A6: the permission that reviews a finding, and the permissions that decide a review (the combination the policy may forbid). */
export const ROLE_COMBINATION_REVIEW_KEY = "finding.review";
export const ROLE_COMBINATION_DECISION_KEYS = Object.freeze([
  "approval.approve",
  "approval.reject",
]);

/**
 * The keys of a role that make the forbidden review-and-approve combination (A6, SPEC IAA-049): `finding.review` together with
 * `approval.approve` or `approval.reject`. Returns the conflicting keys (sorted) or an empty array: ONE definition for the role service and the checks.
 * @param {Iterable<string>} keys
 * @returns {string[]}
 */
export function reviewApproveCombination(keys) {
  const set = new Set(keys);
  if (!set.has(ROLE_COMBINATION_REVIEW_KEY)) return [];
  const decisions = ROLE_COMBINATION_DECISION_KEYS.filter((key) => set.has(key));
  return decisions.length > 0 ? [ROLE_COMBINATION_REVIEW_KEY, ...decisions].sort() : [];
}

/** @param {unknown} value */
const isPlainObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/**
 * Reads the value at `path` of a stored object (own properties only; anything that is not an object on the way means absent).
 * @param {unknown} values @param {readonly string[]} path
 * @returns {unknown}
 */
export function readValue(values, path) {
  let cursor = values;
  for (const key of path) {
    if (!isPlainObject(cursor) || !Object.hasOwn(cursor, key)) return undefined;
    cursor = /** @type {Record<string, unknown>} */ (cursor)[key];
  }
  return cursor;
}

/** Sets `value` at `path`, creating the objects on the way (used for canonical output only). */
function writeValue(target, path, value) {
  let cursor = target;
  path.slice(0, -1).forEach((key) => {
    cursor[key] ??= {};
    cursor = cursor[key];
  });
  cursor[path.at(-1)] = value;
}

/** The layer values of a policy as a flat `{ "a.b": value }` map of the fields that are present with a valid type. @param {unknown} values */
export function flattenApprovalValues(values) {
  /** @type {Record<string, number | boolean>} */
  const flat = {};
  for (const def of APPROVAL_FIELDS) {
    const raw = readValue(values, def.path);
    if (def.kind === "mustBool" ? typeof raw === "boolean" : Number.isInteger(raw))
      flat[def.field] = /** @type {number | boolean} */ (raw);
  }
  return flat;
}

// ---- the strict Zod schema of the values ------------------------------------------------------------------------------------------

const intField = (def) => {
  const base = z
    .number({ invalid_type_error: "must be a whole number" })
    .int()
    .min(def.declaredMin)
    .max(def.declaredMax);
  return base.optional();
};
const boolField = () => z.boolean().optional();

/** Strict structural schema (400 on a violation): types and the declared ranges. Floors and support are checked after (see below). */
const structuralShape = (workspace) => {
  const pick = (def) => (def.kind === "mustBool" ? boolField() : intField(def));
  const allowed = APPROVAL_FIELDS.filter((def) => !workspace || def.workspaceOverride);
  const root = {};
  for (const def of allowed) {
    if (def.path.length === 1) root[def.path[0]] = pick(def);
  }
  const nested = {};
  for (const def of allowed) {
    if (def.path.length === 2) (nested[def.path[0]] ??= {})[def.path[1]] = pick(def);
  }
  for (const [name, shape] of Object.entries(nested))
    root[name] = z.object(shape).strict().optional();
  // the Access-domain field is a RESERVED name: it parses (so the refusal is the typed 422, not a vague 400) and is refused below
  root.mfaRequired = z.unknown().optional();
  return root;
};

/** Structural schema of the tenant values (every adjustable field optional; unknown fields are a 400). */
export const approvalValuesStructureSchema = z.object(structuralShape(false)).strict();
/** Structural schema of a workspace override (only the fields with `workspaceOverride`). */
export const workspaceApprovalValuesStructureSchema = z.object(structuralShape(true)).strict();

/**
 * Values that are well formed but cannot be honoured today: `approvalsRequired.* > SUPPORTED_MAX_APPROVALS` and any `mfaRequired`.
 * @param {unknown} values the structurally valid values
 * @returns {Array<{ field: string, reason: "not_supported_yet", supportedMax?: number, supported?: boolean }>}
 */
export function findUnsupportedValues(values) {
  const issues = [];
  for (const def of APPROVAL_FIELDS) {
    if (def.supportedMax === null) continue;
    const raw = readValue(values, def.path);
    if (typeof raw === "number" && raw > def.supportedMax)
      issues.push({
        field: def.field,
        reason: "not_supported_yet",
        supportedMax: def.supportedMax,
      });
  }
  const mfa = isPlainObject(values) && Object.hasOwn(values, "mfaRequired");
  if (mfa && !MFA_AVAILABLE)
    issues.push({ field: "mfaRequired", reason: "not_supported_yet", supported: false });
  return issues;
}

/**
 * Values weaker than the floor default of their field (ceiling above it, minimum or must-flag below it). `mustBool` false is "no opinion",
 * never a violation.
 * @param {unknown} values
 * @returns {Array<{ field: string, floor: number | boolean, value: number | boolean }>}
 */
export function findFloorViolations(values) {
  const out = [];
  for (const def of APPROVAL_FIELDS) {
    const raw = readValue(values, def.path);
    if (def.kind === "mustBool" || !Number.isInteger(raw)) continue;
    const weaker = def.kind === "ceiling" ? raw > def.floorDefault : raw < def.floorDefault;
    if (weaker) out.push({ field: def.field, floor: def.floorDefault, value: raw });
  }
  return out;
}

/**
 * The Zod schema of the stored values with the unsupported-value refinement: a well formed value that the platform cannot honour yields a
 * custom issue whose `params` carry `{ policyCode: "POLICY_VALUE_NOT_SUPPORTED", field, reason, supportedMax | supported }`, which the API
 * maps to `422 POLICY_VALUE_NOT_SUPPORTED` (anything else is a 400). The floor check is a separate function (`findFloorViolations`) because
 * a value below the floor is a 422 of its own code.
 */
export const approvalValuesSchema = approvalValuesStructureSchema.superRefine((values, ctx) => {
  for (const issue of findUnsupportedValues(values))
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: issue.field.split("."),
      message: "Not available yet.",
      params: { policyCode: "POLICY_VALUE_NOT_SUPPORTED", ...issue },
    });
});

/**
 * The one entry point for a body's `values`: structure (400), then unsupported values (422), then floors (422).
 * @param {unknown} input
 * @param {{ workspace?: boolean }} [options] `workspace: true` accepts only the fields a workspace may override
 * @returns {{ ok: true, values: Record<string, any> }
 *   | { ok: false, kind: "invalid", issues: Array<{ path: string, code: string, message: string }> }
 *   | { ok: false, kind: "unsupported", issues: ReturnType<typeof findUnsupportedValues> }
 *   | { ok: false, kind: "below_floor", issues: ReturnType<typeof findFloorViolations> }}
 */
export function parseApprovalValues(input, { workspace = false } = {}) {
  const structure = (
    workspace ? workspaceApprovalValuesStructureSchema : approvalValuesStructureSchema
  ).safeParse(input);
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
  const unsupported = findUnsupportedValues(structure.data);
  if (unsupported.length > 0) return { ok: false, kind: "unsupported", issues: unsupported };
  const below = findFloorViolations(structure.data);
  if (below.length > 0) return { ok: false, kind: "below_floor", issues: below };
  return { ok: true, values: structure.data };
}

/**
 * The canonical stored form: only the fields that differ from their floor default, in storage order, nested as in the schema. Equal inputs
 * give equal outputs, so "nothing changed" is a plain comparison.
 * @param {unknown} values
 * @returns {Record<string, any>}
 */
export function canonicalizeApprovalValues(values) {
  const out = {};
  const flat = flattenApprovalValues(values);
  for (const def of APPROVAL_FIELDS)
    if (def.field in flat && flat[def.field] !== def.floorDefault)
      writeValue(out, def.path, flat[def.field]);
  return out;
}

/** The floor-default policy as a values object (every field at its floor default): what a reader gets with the flag off. */
export const APPROVAL_FLOOR_DEFAULT_VALUES = (() => {
  const out = {};
  for (const def of APPROVAL_FIELDS) writeValue(out, def.path, def.floorDefault);
  for (const value of Object.values(out)) if (typeof value === "object") Object.freeze(value);
  return Object.freeze(out);
})();
