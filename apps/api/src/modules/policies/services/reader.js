import {
  clampedFieldsOfLayer,
  computeEffectivePolicy,
  floorDefaultPolicy,
} from "@qmentisai/shared";
import { AUDIT_ACTIONS } from "../../../audit/actions.js";
import { APPROVAL_DOMAIN, TENANT_SCOPE_KEY } from "../constants/index.js";

/** Largest number of `(tenant, scope, domain, version)` keys remembered as "clamp already audited" (a memory guard, not a correctness one). */
const SEEN_LIMIT = 5000;

/**
 * The internal reader of the effective Approval policy: what the Findings services (wave 2), the admin-change gate and the explainer call.
 * It reads the two rows by PRIMARY KEY (tenant row, optional workspace override row), composes them with the pure shared function and, when a
 * stored row is weaker than the floor or beyond what the platform honours, audits `policy.clamped` ONCE per version (system actor; a lock
 * and a lookup make it exactly-once across processes, a small in-memory set spares the lookup afterwards). There is NO cache in this phase:
 * two primary-key reads per call are cheap, and a cache would add a staleness window to a security control (SPEC 6.3 allows one later).
 * With the flag off nothing is read and every caller gets the floor-default policy.
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createPolicyRepository>, audit: any, config: any, logger?: { error: Function } }} deps
 */
export function createPolicyReader({ repository, audit, config, logger }) {
  const seen = new Set();
  const enabled = () => config?.iaa?.policyApprovalEnabled === true;
  const overridesEnabled = () => config?.iaa?.workspaceOverridesEnabled === true;

  /** Audits `policy.clamped` once per version for one stored row. */
  async function auditClampOnce({ tenantId, row, scopeType, workspaceId, fields }) {
    const key = `${tenantId}:${scopeType === "tenant" ? TENANT_SCOPE_KEY : workspaceId}:${row.domain}:${row.version}`;
    if (seen.has(key)) return;
    const targetType = scopeType === "tenant" ? "tenant_policy" : "workspace_policy_override";
    const targetId = scopeType === "tenant" ? tenantId : workspaceId;
    await repository.transaction(async (tx) => {
      await repository.lockClampAudit({ tenantId, key }, tx);
      const already = await repository.hasClampAudit(
        { tenantId, targetType, targetId, domain: row.domain, version: row.version },
        tx,
      );
      if (already) return;
      await audit.tenant.record(
        {
          tenantId,
          action: AUDIT_ACTIONS.POLICY_CLAMPED,
          targetType,
          targetId,
          ...(scopeType === "workspace" ? { workspaceId } : {}),
          metadata: {
            domain: row.domain,
            scopeKey: scopeType === "tenant" ? TENANT_SCOPE_KEY : workspaceId,
            version: row.version,
            fields,
          },
        },
        { tx },
      );
    });
    if (seen.size >= SEEN_LIMIT) seen.clear();
    seen.add(key);
  }

  /** Reports every clamped stored row (a failure to audit never breaks the read). */
  async function reportClamped({ tenantId, workspaceId, tenantRow, workspaceRow }) {
    for (const [row, scopeType] of [
      [tenantRow, "tenant"],
      [workspaceRow, "workspace"],
    ]) {
      if (!row) continue;
      const fields = clampedFieldsOfLayer(row.domain, row.values);
      if (fields.length === 0) continue;
      try {
        await auditClampOnce({ tenantId, row, scopeType, workspaceId, fields });
      } catch (error) {
        logger?.error({ err: error }, "Could not audit a clamped policy row");
      }
    }
  }

  /**
   * The effective Approval policy of a tenant (and one workspace of it).
   * @param {{ tenantId: string, workspaceId?: string | null, client?: any }} input `client`: a transaction client to read through (optional)
   * @returns {Promise<import("@qmentisai/shared").EffectivePolicy & { enabled: boolean, versions: { tenant: number | null, workspace: number | null }, rows: { tenant: any, workspace: any } }>}
   */
  async function getEffectiveApprovalPolicy({ tenantId, workspaceId = null, client }) {
    if (!enabled())
      return {
        ...floorDefaultPolicy(APPROVAL_DOMAIN),
        enabled: false,
        versions: { tenant: null, workspace: null },
        rows: { tenant: null, workspace: null },
      };
    const tenantRow = await repository.findTenantRow({ tenantId, domain: APPROVAL_DOMAIN }, client);
    const workspaceRow =
      workspaceId && overridesEnabled()
        ? await repository.findWorkspaceRow(
            { tenantId, workspaceId, domain: APPROVAL_DOMAIN },
            client,
          )
        : null;
    const policy = computeEffectivePolicy({
      domain: APPROVAL_DOMAIN,
      tenantValues: tenantRow?.values,
      workspaceValues: workspaceRow?.values,
    });
    if (policy.clamped.length > 0)
      await reportClamped({ tenantId, workspaceId, tenantRow, workspaceRow });
    return {
      ...policy,
      enabled: true,
      versions: { tenant: tenantRow?.version ?? null, workspace: workspaceRow?.version ?? null },
      rows: { tenant: tenantRow, workspace: workspaceRow },
    };
  }

  return Object.freeze({ enabled, overridesEnabled, getEffectiveApprovalPolicy, reportClamped });
}
