import { ERROR_CODES } from "@qmentisai/contracts";
import { findExemptedKeys, findUngrantableKeys, partitionPermissionKeys } from "@qmentisai/shared";
import { AUDIT_ACTIONS } from "../audit/actions.js";
import { AppError } from "../errors/app-error.js";

/**
 * Escalation guard (docs/AUTHORIZATION.md §5.6, §6.2, SOD-3; owner ruling 2026-11-26): refuses with 403 ROLE_ESCALATION when
 * `actorPermissions` do not cover every key of a role being created, edited or handed out. The ONLY exemption is the closed list
 * `ADMIN_GRANTABLE_WITHOUT_HOLDING` (`approval.approve`, `approval.reject`) for a tenant administrator, never for themselves.
 * Key names are logged by callers, not returned (whether 403 bodies may name permissions is Open, Q13); the response carries only
 * the number of missing keys.
 * @param {object} actorPermissions PermissionSet of the actor
 * @param {readonly string[]} keys Permission keys of the role (or of the keys being added)
 * @param {{ scope: "tenant" } | { scope: "workspace", workspaceId: string }} target Where the keys take effect
 * @param {{ self?: boolean }} [options] `self`: the actor is granting to themselves (or to a group they belong to)
 * @returns {string[]} the keys that were allowed ONLY by the administrator exemption (callers audit a non-empty result)
 */
export function assertCanGrant(actorPermissions, keys, target, { self = false } = {}) {
  const { tenantKeys, workspaceKeys } = partitionPermissionKeys(keys);
  const missing = findUngrantableKeys(actorPermissions, { tenantKeys, workspaceKeys }, target, {
    self,
  });
  if (missing.length > 0) {
    throw new AppError(
      ERROR_CODES.ROLE_ESCALATION,
      "You cannot grant permissions that you do not hold.",
      {
        details: { missingCount: missing.length, reason: self ? "self_escalation" : "escalation" },
      },
    );
  }
  return findExemptedKeys(actorPermissions, { tenantKeys, workspaceKeys }, target, { self });
}

/**
 * Audits the use of the administrator exemption: one `authz.grant_exemption_used` entry per grant that handed out a closed-list key the
 * actor does not hold, written in the SAME transaction (`tx`) as the grant (if the audit write fails the grant rolls back). Call it only
 * when the grant is actually applied (not when it is parked as a pending admin change: the exemption is used at execution). Metadata:
 * the exempted keys and the path; never anything else.
 * @param {{ audit: any, tx: any, actor: { tenantId: string, userId: string, requestId?: string, ip?: string }, exempted: readonly string[],
 *   via: string, subject?: { type: string, id: string | null }, workspaceId?: string, extra?: Record<string, unknown> }} input
 * @returns {Promise<void>}
 */
export async function recordGrantExemption({
  audit,
  tx,
  actor,
  exempted,
  via,
  subject,
  workspaceId,
  extra,
}) {
  if (exempted.length === 0) return;
  await audit.tenant.record(
    {
      tenantId: actor.tenantId,
      actorUserId: actor.userId,
      action: AUDIT_ACTIONS.AUTHZ_GRANT_EXEMPTION_USED,
      targetType: subject?.type ?? "grant",
      targetId: subject?.id ?? undefined,
      workspaceId,
      correlationId: actor.requestId,
      ipAddress: actor.ip,
      metadata: { exemptedKeys: [...exempted], via, grantsApprovalKeys: true, ...extra },
    },
    { tx },
  );
}

/** The escalation target of an assignment. @param {{ scopeType: "tenant" | "workspace", workspaceId?: string | null }} assignment */
export const targetOfAssignment = (assignment) =>
  assignment.scopeType === "tenant"
    ? { scope: "tenant" }
    : { scope: "workspace", workspaceId: assignment.workspaceId };
