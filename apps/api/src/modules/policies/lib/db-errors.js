import { ERROR_CODES } from "@qmentisai/contracts";
import { AppError } from "../../../errors/app-error.js";
import { DB_POLICY_PREFIXES } from "../constants/index.js";

/**
 * The stable reason a database policy trigger refused an INSERT (`policy_expiry_too_long`, `policy_text_too_short`, `policy_comment_required`),
 * or null when the error is anything else. The triggers raise `restrict_violation` with the prefix at the start of the message; Prisma carries
 * the text in `error.meta.message` (raw queries) or in `error.message`. Wave 2 calls this where it catches a Findings write.
 * @param {unknown} error
 * @returns {string | null}
 */
export function policyReasonOf(error) {
  const text = `${error?.meta?.message ?? ""} ${error?.message ?? ""}`;
  return DB_POLICY_PREFIXES.find((prefix) => text.includes(`${prefix}:`)) ?? null;
}

/**
 * The API error a database policy refusal maps to: `409 POLICY_VIOLATION` with `details.reason` = the prefix. It is the BACKSTOP answer: the
 * Findings services pre-check the effective policy and answer their own stable codes first; this is what a path that forgot the pre-check gets.
 * Returns null for any other error (rethrow it).
 * @param {unknown} error
 * @returns {AppError | null}
 */
export function toPolicyViolation(error) {
  const reason = policyReasonOf(error);
  return reason
    ? new AppError(
        ERROR_CODES.POLICY_VIOLATION,
        "The organization's approval policy refuses this.",
        {
          details: { reason },
          cause: error,
        },
      )
    : null;
}
