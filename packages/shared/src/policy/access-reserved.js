/**
 * Reserved Access-domain values (docs/modules/identity-access-admin/APPROVAL_SOD_DESIGN.md section 5, SPEC 6.2 Access): fields that exist
 * in the contract but cannot be honoured yet. The validator is shared and reusable: the Approval write path refuses `mfaRequired` through it
 * today and the Access policy of Phase 4 will use it for its own body.
 */
import { MFA_AVAILABLE } from "./floors.js";

/**
 * Reserved values found in a body that the platform cannot honour yet.
 * @param {unknown} body a policy values object
 * @returns {Array<{ field: string, reason: "not_supported_yet", supported: false }>}
 */
export function findReservedAccessValues(body) {
  const issues = [];
  if (
    !MFA_AVAILABLE &&
    body !== null &&
    typeof body === "object" &&
    !Array.isArray(body) &&
    Object.hasOwn(body, "mfaRequired")
  )
    issues.push({ field: "mfaRequired", reason: "not_supported_yet", supported: false });
  return issues;
}
