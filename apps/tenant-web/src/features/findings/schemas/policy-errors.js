import { isApiError } from "@/lib/api/index.js";
import { POLICY_TIGHTENED_TEXT, VIOLATION_TEXT } from "@/features/policies/constants/index.js";

/** The form field each policy refusal belongs to (`policy_text_too_short` names its own field in `details.field`). */
const FIELD_OF = Object.freeze({
  policy_expiry_too_long: "expiresAt",
  policy_comment_required: "comment",
});

/**
 * The Approval-policy refusals of a Findings write, in plain words that quote the limit: 409 `POLICY_VIOLATION`
 * (`details: { reason: policy_expiry_too_long | policy_text_too_short | policy_comment_required, limit, field }`) and 409
 * `POLICY_TIGHTENED` (`details: { reason, limit, requestedDays }`). Returns `{ text, field?, conflict? }` or null for any other error.
 * @param {unknown} error
 */
export function describePolicyRefusal(error) {
  if (!isApiError(error) || error.status !== 409) return null;
  if (error.code === "POLICY_TIGHTENED")
    return { text: POLICY_TIGHTENED_TEXT, conflict: "policy_tightened" };
  if (error.code !== "POLICY_VIOLATION") return null;
  const reason = error.details?.reason;
  const say = VIOLATION_TEXT[reason];
  if (!say) return null;
  const field = FIELD_OF[reason] ?? error.details?.field;
  return { text: say(error.details), ...(field ? { field } : {}) };
}
