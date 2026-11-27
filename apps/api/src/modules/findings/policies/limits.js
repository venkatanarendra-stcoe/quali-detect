import {
  EXPIRY_DAY_MS,
  FINDINGS_LIMITS,
  beyondExpiryWindow,
  floorDefaultPolicy,
} from "@qmentisai/shared";

/**
 * The effective Approval-policy limits Findings enforces and shows (docs/modules/identity-access-admin/APPROVAL_SOD_DESIGN.md 4 and 6, SPEC 6.2):
 * pure helpers plus a small adapter over the internal reader of the `policies` module. ONE definition of every comparison, so the services
 * (authoritative), the DTO mappers and the Approvals queue cannot drift from each other, and the SQL triggers of the database (the backstop,
 * `guard_finding_exception_policy`) say the same thing: a request is refused only when the effective limit is STRICTER than the static floor.
 */

/**
 * @typedef {object} EffectiveLimits the `effectiveLimits` field of the finding detail DTO
 * @property {{ acceptRisk: number, suppress: number }} exceptionMaxDays
 * @property {number} minRationaleChars
 * @property {number} minJustificationChars
 * @property {boolean} requireApproveComment
 * @property {number | null} policyVersion the tenant policy row version in force (null: no row, or the policy flag is off)
 * @property {number | null} workspacePolicyVersion the workspace override row version in force (null: none)
 */

/** The floor days per kind: a ceiling below it is the only case a policy refuses anything. */
const FLOOR_DAYS = Object.freeze({
  accept_risk: FINDINGS_LIMITS.acceptRiskMaxDays,
  suppress: FINDINGS_LIMITS.suppressMaxDays,
});

/**
 * Projects an effective policy (the reader's answer) to the Findings limits.
 * @param {{ values: any, versions?: { tenant: number | null, workspace: number | null } }} policy
 * @returns {EffectiveLimits}
 */
export function limitsOfPolicy(policy) {
  const v = policy.values;
  return Object.freeze({
    exceptionMaxDays: Object.freeze({
      acceptRisk: v.exceptionMaxDays.acceptRisk,
      suppress: v.exceptionMaxDays.suppress,
    }),
    minRationaleChars: v.minRationaleChars,
    minJustificationChars: v.minJustificationChars,
    requireApproveComment: v.requireApproveComment === true,
    policyVersion: policy.versions?.tenant ?? null,
    workspacePolicyVersion: policy.versions?.workspace ?? null,
  });
}

/** The floor-default limits (the flag off, no reader, a tenant with no policy): 180, 365, 10, 20, false, null, null. */
export const FLOOR_LIMITS = limitsOfPolicy(floorDefaultPolicy("approval"));

/**
 * The adapter the Findings services and the read service hold. `reader` is `createPoliciesFromApp(app).reader` (or null: the floor defaults,
 * as with the flag off, which is also what a harness that wires no policy module gets).
 * @param {{ getEffectiveApprovalPolicy: Function } | null | undefined} reader
 */
export function createLimitsSource(reader) {
  return Object.freeze({
    /**
     * The effective limits of ONE workspace of a tenant. Pass the write's transaction as `client` so the policy read and the write see one snapshot.
     * @param {{ tenantId: string, workspaceId: string, client?: any }} input
     * @returns {Promise<EffectiveLimits>}
     */
    async forWorkspace({ tenantId, workspaceId, client }) {
      if (!reader) return FLOOR_LIMITS;
      return limitsOfPolicy(
        await reader.getEffectiveApprovalPolicy({ tenantId, workspaceId, client }),
      );
    },
  });
}

/** The ceiling in days of an exception kind. @param {EffectiveLimits} limits @param {"accept_risk" | "suppress"} kind */
export const ceilingDaysOf = (limits, kind) =>
  kind === "accept_risk" ? limits.exceptionMaxDays.acceptRisk : limits.exceptionMaxDays.suppress;

/**
 * Whether an expiry is beyond the policy ceiling of its kind (the SAME rule as the database trigger): only a ceiling STRICTER than the static
 * floor refuses anything (the Zod and CHECK floors answer the rest, unchanged); then the expiry must exist and not be later than
 * `createdAt + ceiling days`. Equality is allowed, one millisecond more is refused.
 * @param {{ kind: "accept_risk" | "suppress", createdAt: Date, expiresAt: Date | null, limits: EffectiveLimits }} input
 */
export function exceedsExpiryCeiling({ kind, createdAt, expiresAt, limits }) {
  const days = ceilingDaysOf(limits, kind);
  if (days >= FLOOR_DAYS[kind]) return false;
  if (!expiresAt) return true;
  return beyondExpiryWindow(createdAt.getTime(), expiresAt.getTime(), days);
}

/** Whole days (rounded up) between a request's creation and its expiry, or null when it has none. @param {Date} createdAt @param {Date | null} expiresAt */
export const requestedDaysOf = (createdAt, expiresAt) =>
  expiresAt ? Math.ceil((expiresAt.getTime() - createdAt.getTime()) / EXPIRY_DAY_MS) : null;

/**
 * Whether a text is shorter than the effective minimum. Like the trigger it counts code points (`char_length`) and refuses only when the
 * minimum is ABOVE the floor (below that the Zod floor and the CHECK answer, unchanged).
 * @param {string} text @param {number} minimum @param {number} floor
 */
export const tooShort = (text, minimum, floor) =>
  minimum > floor && [...String(text ?? "")].length < minimum;

/**
 * Whether a decision lacks the comment the policy requires (the trigger's rule: absent, or blank after trimming).
 * @param {string | null | undefined} comment @param {EffectiveLimits} limits
 */
export const commentMissing = (comment, limits) =>
  limits.requireApproveComment && (typeof comment !== "string" || comment.trim() === "");

/** The static floors the text rules compare against. */
export const TEXT_FLOORS = Object.freeze({
  rationale: FINDINGS_LIMITS.rationaleMin,
  justification: FINDINGS_LIMITS.justificationMin,
});
