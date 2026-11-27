import { ERROR_CODES } from "@qmentisai/contracts";
import { findUngrantableKeys, partitionPermissionKeys } from "@qmentisai/shared";
import { AUDIT_ACTIONS } from "../audit/actions.js";
import { assertCanGrant } from "./escalation.js";

/**
 * Refusal auditing (docs/AUTHORIZATION.md 14 "escalation attempts refused and audited"; SPEC identity-access-admin R7, IAA-S04).
 *
 * A grant-changing service wraps its whole operation in `guard(actor, base, fn)` and calls `grant(keys, target, options)` instead of
 * `assertCanGrant(actor.permissions, ...)`. When the operation fails with an escalation refusal (403 ROLE_ESCALATION) or a last-administrator
 * refusal (409 LAST_TENANT_ADMIN, or the workspace twin), the refusal is written to the tenant audit log AFTER the failed transaction
 * rolled back, in its OWN write (`recordSafe`, never the refused transaction), and the original error is rethrown unchanged: same status,
 * same body. A failed audit write is logged and swallowed, so the audit can never change the response.
 *
 * Gated by `enabled` (IAA_ENABLED): with the flag off nothing is written and `grant` is plain `assertCanGrant`.
 * Metadata is ids, the operation name, reason codes and the refused permission KEY NAMES (the response never names them, Q13; the audit
 * log is readable only by audit-log viewers). Never a secret.
 * @param {{ audit: any, enabled?: boolean }} deps
 */
export function createRefusalAudit({ audit, enabled = false }) {
  const refusedKeys = (attempt, reason) => {
    if (!attempt) return [];
    const { tenantKeys, workspaceKeys } = partitionPermissionKeys(attempt.keys);
    return findUngrantableKeys(attempt.permissions, { tenantKeys, workspaceKeys }, attempt.target, {
      self: reason === "self_escalation" || attempt.options?.self === true,
    });
  };
  function describe(error) {
    if (error?.code === ERROR_CODES.ROLE_ESCALATION)
      return {
        action: AUDIT_ACTIONS.USER_ESCALATION_REFUSED,
        reason: error.details?.reason ?? "escalation",
      };
    if (error?.code === ERROR_CODES.LAST_TENANT_ADMIN)
      return {
        action: AUDIT_ACTIONS.TENANT_LAST_ADMIN_REFUSED,
        reason: "last_tenant_administrator",
      };
    if (error?.details?.reason === "last_workspace_administrator")
      return {
        action: AUDIT_ACTIONS.TENANT_LAST_ADMIN_REFUSED,
        reason: "last_workspace_administrator",
      };
    return null;
  }
  return Object.freeze({
    enabled,
    /**
     * @template T
     * @param {any} actor the acting principal (`tenantId`, `userId`, `permissions`, `requestId`, `ip`)
     * @param {{ operation: string, targetType: string, targetId?: string, workspaceId?: string, metadata?: Record<string, unknown> }} base what was attempted (ids only)
     * @param {(helpers: { grant: (permissions: any, keys: readonly string[], target: any, options?: { self?: boolean }) => string[] }) => Promise<T>} fn
     * @returns {Promise<T>}
     */
    async guard(actor, base, fn) {
      const attempts = [];
      // Same signature and result as `assertCanGrant`; the permissions are the ones the caller judged with (inside `grantTransaction`: the
      // re-read ones), so the refused key names are computed against what the refusal was based on.
      const grant = (permissions, keys, target, options) => {
        attempts.push({ permissions, keys, target, options });
        return assertCanGrant(permissions, keys, target, options);
      };
      try {
        return await fn({ grant });
      } catch (error) {
        const kind = enabled ? describe(error) : null;
        if (kind) {
          const escalation = kind.action === AUDIT_ACTIONS.USER_ESCALATION_REFUSED;
          const last = attempts.at(-1);
          await audit.tenant.recordSafe({
            tenantId: actor.tenantId,
            actorUserId: actor.userId,
            action: kind.action,
            targetType: base.targetType,
            targetId: base.targetId,
            workspaceId: base.workspaceId,
            correlationId: actor.requestId,
            ipAddress: actor.ip,
            metadata: {
              ...base.metadata,
              operation: base.operation,
              reason: kind.reason,
              ...(escalation
                ? {
                    refusedKeys: refusedKeys(last, kind.reason),
                    scope: last?.target?.scope ?? null,
                  }
                : {}),
            },
          });
        }
        throw error;
      }
    },
  });
}

/** The recorder used when a service is built without one: no audit, plain `assertCanGrant`. */
export const noRefusalAudit = createRefusalAudit({ audit: null, enabled: false });
