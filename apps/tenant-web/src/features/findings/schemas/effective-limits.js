import { FINDINGS_LIMITS } from "@qmentisai/shared";

/**
 * The limits in force for a finding's workspace (the Approval policy), read from the finding DTO's `effectiveLimits`:
 * `{ exceptionMaxDays: { acceptRisk, suppress }, minRationaleChars, minJustificationChars, requireApproveComment, policyVersion,
 * workspacePolicyVersion }`. A server that does not send them yet (or an old cached finding) gets the platform floor, which is what
 * applied before the policy existed (180 / 365 days, 10 / 20 characters, no required comment). The UI explains and bounds; the server
 * enforces.
 */
export const FLOOR_LIMITS = Object.freeze({
  exceptionMaxDays: Object.freeze({
    acceptRisk: FINDINGS_LIMITS.acceptRiskMaxDays,
    suppress: FINDINGS_LIMITS.suppressMaxDays,
  }),
  minRationaleChars: FINDINGS_LIMITS.rationaleMin,
  minJustificationChars: FINDINGS_LIMITS.justificationMin,
  requireApproveComment: false,
  policyVersion: null,
  workspacePolicyVersion: null,
});

const whole = (value, fallback) => (Number.isInteger(value) && value > 0 ? value : fallback);

/** @param {any} finding a finding DTO (or anything carrying `effectiveLimits`) */
export function effectiveLimitsOf(finding) {
  const e = finding?.effectiveLimits;
  if (!e || typeof e !== "object") return FLOOR_LIMITS;
  return {
    exceptionMaxDays: {
      acceptRisk: whole(e.exceptionMaxDays?.acceptRisk, FLOOR_LIMITS.exceptionMaxDays.acceptRisk),
      suppress: whole(e.exceptionMaxDays?.suppress, FLOOR_LIMITS.exceptionMaxDays.suppress),
    },
    minRationaleChars: whole(e.minRationaleChars, FLOOR_LIMITS.minRationaleChars),
    minJustificationChars: whole(e.minJustificationChars, FLOOR_LIMITS.minJustificationChars),
    requireApproveComment: e.requireApproveComment === true,
    policyVersion: e.policyVersion ?? null,
    workspacePolicyVersion: e.workspacePolicyVersion ?? null,
  };
}

/**
 * The last day the date picker offers: the server allows an expiry of at most the limit in days from ITS clock with no slack, and
 * the picker stores the END of the chosen local day, so the last offered date is one day short of the limit.
 * @param {ReturnType<typeof effectiveLimitsOf>} limits @param {"accept_risk" | "suppress"} kind
 */
export const pickerMaxDays = (limits, kind) =>
  Math.max(1, limits.exceptionMaxDays[kind === "suppress" ? "suppress" : "acceptRisk"] - 1);

/**
 * "Decided under policy v3" / "Submitted under policy v3" (and the workspace override version when there is one), or null when the server
 * sent no version (a tenant with no policy, or a row from before the stamp: nothing is shown).
 * @param {{ policyVersion?: number | null, workspacePolicyVersion?: number | null } | null | undefined} row
 * @param {"Decided" | "Submitted"} [verb]
 */
export function policyStamp(row, verb = "Decided") {
  if (!row || !Number.isInteger(row.policyVersion)) return null;
  return `${verb} under policy v${row.policyVersion}${
    Number.isInteger(row.workspacePolicyVersion)
      ? ` (workspace override v${row.workspacePolicyVersion})`
      : ""
  }`;
}
