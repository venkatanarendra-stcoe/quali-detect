import { ERROR_CODES } from "@qmentisai/contracts";
import { AppError } from "../../../errors/app-error.js";
import { DB_POLICY_PREFIXES } from "../constants/index.js";

/**
 * The stable reason a database policy trigger refused an INSERT (`policy_expiry_too_long`, `policy_text_too_short`, `policy_comment_required`),
 * or null when the error is anything else. The triggers raise `restrict_violation` with the prefix at the start of the message; Prisma carries
 * the text in `error.meta.message` (raw queries) or in `error.message`. The Findings write layer calls `toPolicyViolation` where it catches a write.
 * @param {unknown} error
 * @returns {string | null}
 */
export function policyReasonOf(error) {
  const text = `${error?.meta?.message ?? ""} ${error?.message ?? ""}`;
  return DB_POLICY_PREFIXES.find((prefix) => text.includes(`${prefix}:`)) ?? null;
}

/**
 * `409 POLICY_VIOLATION` with `details: { reason, limit, field }`: THE one constructor of this error, used by the Findings services (which
 * answer first) and by `toPolicyViolation` (the database backstop), so both give the same shape.
 * @param {{ reason: string, limit: number | boolean | null, field: string }} input
 */
export const policyViolation = ({ reason, limit, field }) =>
  new AppError(ERROR_CODES.POLICY_VIOLATION, "The organization's approval policy refuses this.", {
    details: { reason, limit, field },
  });

/**
 * `409 POLICY_TIGHTENED` with `details: { reason: "policy_expiry_too_long", limit, requestedDays }`: a pending exception whose expiry now exceeds
 * the effective ceiling cannot be approved (reject and withdraw remain; the requester files again).
 * @param {{ limit: number, requestedDays: number | null }} input
 */
export const policyTightened = ({ limit, requestedDays }) =>
  new AppError(
    ERROR_CODES.POLICY_TIGHTENED,
    "The organization's approval policy changed: this request now exceeds the maximum.",
    { details: { reason: "policy_expiry_too_long", limit, requestedDays } },
  );

/** The text field a `policy_text_too_short` trigger message names (`the justification needs ...`, `the rationale needs ...`). */
const textFieldOf = (text) => (text.includes("rationale") ? "rationale" : "justification");

/**
 * `409 EMAIL_DOMAIN_NOT_ALLOWED` with `details: { reason: "domain_not_allowed" }`: the invitee's email domain is not on the organization's
 * allow list. The message and details NEVER carry the allow list or the domain (an administrator learns nothing about the policy from a refusal).
 */
export const emailDomainNotAllowed = () =>
  new AppError(
    ERROR_CODES.EMAIL_DOMAIN_NOT_ALLOWED,
    "This email address is not on a domain the organization allows for invitations.",
    { details: { reason: "domain_not_allowed" } },
  );

/**
 * `409 POLICY_VIOLATION` for an assignment of a privileged role without a valid expiry: `details: { reason: "privileged_assignment_expiry_required" |
 * "privileged_assignment_expiry_too_long", limit: <days>, field: "expiresAt" }`. ONE constructor for the service and the trigger backstop.
 * @param {{ required: boolean, limit: number | null }} input
 */
export const privilegedExpiryViolation = ({ required, limit }) =>
  policyViolation({
    reason: required
      ? "privileged_assignment_expiry_required"
      : "privileged_assignment_expiry_too_long",
    limit,
    field: "expiresAt",
  });

/**
 * The API error a database policy refusal maps to: `409 POLICY_VIOLATION` with `details: { reason, limit, field }` (the limit is the number in the
 * trigger's own message, `true` for the comment rule). It is the BACKSTOP answer: the Findings services pre-check the effective policy and answer
 * first with the same shape; this is what a path that forgot the pre-check gets. Returns null for any other error (rethrow it).
 * @param {unknown} error
 * @returns {AppError | null}
 */
export function toPolicyViolation(error) {
  const reason = policyReasonOf(error);
  if (!reason) return null;
  const text = `${error?.meta?.message ?? ""} ${error?.message ?? ""}`;
  const start = text.indexOf(`${reason}:`) + reason.length + 1;
  const after = text.slice(start, start + 80);
  const number = Number.parseInt(/\d+/.exec(after)?.[0] ?? "", 10);
  if (reason === "policy_email_domain_not_allowed")
    return withCause(emailDomainNotAllowed(), error);
  if (reason === "policy_privileged_expiry")
    return withCause(
      privilegedExpiryViolation({
        required: after.includes("is required"),
        limit: Number.isFinite(number) ? number : null,
      }),
      error,
    );
  if (reason === "policy_link_ttl_too_long")
    return withCause(
      policyViolation({
        reason,
        limit: Number.isFinite(number) ? number : null,
        field: "expiresAt",
      }),
      error,
    );
  if (reason === "policy_comment_required")
    return withCause(policyViolation({ reason, limit: true, field: "comment" }), error);
  return withCause(
    policyViolation({
      reason,
      limit: Number.isFinite(number) ? number : null,
      field: reason === "policy_expiry_too_long" ? "expiresAt" : textFieldOf(after),
    }),
    error,
  );
}

/** Keeps the original error as the cause (for the server log; never rendered). */
function withCause(appError, cause) {
  appError.cause = cause;
  return appError;
}
