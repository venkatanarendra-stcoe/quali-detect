import { describeError, isApiError } from "@/lib/api/index.js";
import { FIELD_META, NOT_AVAILABLE_YET, POLICY_MESSAGES } from "../constants/index.js";

/**
 * A failed policy read or write in plain words. Returns `{ text, kind, field }`; `kind` is `stale` (the policy changed: offer Reload),
 * `off` (the module is not turned on), `forbidden` or `refused` (a value was refused). Never a permission key, never a stack.
 * @param {unknown} error
 */
export function describePolicyError(error, domain = "approval") {
  if (!isApiError(error)) return { text: describeError(error), kind: "error" };
  const details = error.details ?? {};
  const label = FIELD_META[details.field]?.label;
  const named = label ? `${label}: ` : "";
  switch (error.code) {
    case "POLICY_VERSION_CONFLICT":
      return { text: POLICY_MESSAGES.stale, kind: "stale" };
    case "POLICY_VALUE_NOT_SUPPORTED":
      return {
        text: `${named}${NOT_AVAILABLE_YET}. The platform cannot honour this value yet, so nothing was saved.`,
        kind: "refused",
        field: details.field,
      };
    case "POLICY_BELOW_FLOOR":
      return {
        text: `${named}this is weaker than the platform allows${details.floor !== undefined ? ` (the platform limit is ${details.floor})` : ""}. Nothing was saved.`,
        kind: "refused",
        field: details.field,
      };
    case "WORKSPACE_WEAKER_THAN_TENANT":
      return {
        text: `${named}a workspace can only be stricter than the organization${details.tenant !== undefined ? ` (the organization uses ${details.tenant})` : ""}. Nothing was saved.`,
        kind: "refused",
        field: details.field,
      };
    case "POLICY_UNSATISFIABLE":
      return {
        text: "There are not enough eligible approvers to meet this policy, so it was not saved.",
        kind: "refused",
      };
    default:
  }
  if (error.status === 409 && details.reason === "relaxation_requires_admin_change_approval")
    return { text: POLICY_MESSAGES.approvalMechanismOff, kind: "refused" };
  if (error.status === 404)
    return {
      text: domain === "access" ? POLICY_MESSAGES.moduleOffAccess : POLICY_MESSAGES.moduleOff,
      kind: "off",
    };
  if (error.status === 403)
    return { text: "You don't have permission to change this policy.", kind: "forbidden" };
  return { text: describeError(error), kind: "error" };
}
