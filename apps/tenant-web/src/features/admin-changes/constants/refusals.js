import { describeError, isApiError } from "@/lib/api/index.js";
import { MESSAGES } from "./index.js";

/**
 * The Access policy refusal of a privileged assignment (409 `POLICY_VIOLATION`, `details: { reason, limit, field: "expiresAt" }`): the
 * limit is quoted, never the policy.
 * @param {{ reason?: string, limit?: number }} details
 */
export function describePrivilegedAssignment(details) {
  const days = Number.isInteger(details?.limit)
    ? `${details.limit} ${details.limit === 1 ? "day" : "days"}`
    : "the number of days your organization allows";
  return details?.reason === "privileged_assignment_expiry_too_long"
    ? `This role gives privileged access, which this organization limits to ${days}. Choose an expiry date no more than ${days} from today.`
    : `This role gives privileged access, which must expire within ${days} in this organization. Choose an expiry date.`;
}

/**
 * A refusal of the identity and access API in the wording of SCREENS 5 (stable codes and `details.reason`; the server never names a
 * permission key and neither does this text). Everything else falls back to the shared client-safe description.
 * @param {unknown} error
 * @param {{ context?: "user" | "group" | "role" | "invite" }} [options]
 */
export function describeRefusal(error, { context } = {}) {
  if (!isApiError(error)) return describeError(error);
  const reason = error.details?.reason;
  if (error.code === "LAST_TENANT_ADMIN")
    return context === "user" ? MESSAGES.lastAdministratorUser : MESSAGES.lastAdministrator;
  if (error.code === "ROLE_ESCALATION") {
    const count = error.details?.missingCount;
    return Number.isInteger(count) && count > 0
      ? `${MESSAGES.escalation} ${count} ${count === 1 ? "permission is" : "permissions are"} not available to you.`
      : MESSAGES.escalation;
  }
  if (error.code === "FORBIDDEN" && reason) {
    if (reason === "cannot_modify_self") return MESSAGES.ownAccount;
    if (reason === "cannot_remove_own_administrator") return MESSAGES.ownAdministrator;
    if (reason === "separation_of_duties") return MESSAGES.sod;
    if (reason === "self_escalation") return MESSAGES.selfGrant;
  }
  if (error.code === "ENTITLEMENT_REQUIRED" || error.code === "QUOTA_EXCEEDED")
    return context === "invite" ? "Your plan has no free seats." : describeError(error);
  if (error.code === "EMAIL_DOMAIN_NOT_ALLOWED")
    return context === "invite"
      ? "This address is not at a domain your organization allows. The allowed domains are listed above."
      : "This email domain is not allowed by your organization's access policy.";
  if (
    error.code === "POLICY_VIOLATION" &&
    error.details?.reason?.startsWith("privileged_assignment_")
  )
    return describePrivilegedAssignment(error.details);
  if (error.code === "ADMIN_CHANGE_NOT_PENDING")
    return "This request is no longer pending, so it cannot be decided.";
  if (error.code === "ADMIN_CHANGE_EXPIRED") return "This request expired and had no effect.";
  if (error.code === "CONFLICT" && context === "invite")
    return "This person already has access or a pending invitation.";
  if (error.code === "CONFLICT" && context === "group")
    return "This person is already in the group, or the group name is taken.";
  return describeError(error);
}
