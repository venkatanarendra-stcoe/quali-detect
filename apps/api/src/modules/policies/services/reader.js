import { clampedFieldsOfLayer, computeEffectivePolicy } from "@qmentisai/shared";
import { AUDIT_ACTIONS } from "../../../audit/actions.js";
import { ACCESS_DOMAIN, APPROVAL_DOMAIN, TENANT_SCOPE_KEY } from "../constants/index.js";

/** Largest number of `(tenant, scope, domain, version)` keys remembered as "clamp already audited" (a memory guard, not a correctness one). */
const SEEN_LIMIT = 5000;

/**
 * The internal reader of the effective Approval policy: what the Findings services (wave 2), the admin-change gate and the explainer call.
 * It reads the two rows by PRIMARY KEY (tenant row, optional workspace override row), composes them with the pure shared function and, when a
 * stored row is weaker than the floor or beyond what the platform honours, audits `policy.clamped` ONCE per version (system actor; a lock
 * and a lookup make it exactly-once across processes, a small in-memory set spares the lookup afterwards). There is NO cache in this phase:
 * two primary-key reads per call are cheap, and a cache would add a staleness window to a security control (SPEC 6.3 allows one later).
 * THE FLAGS ARE A RELEASE GATE, NOT A KILL-SWITCH (IAA Phase 3D fix 1, AS_BUILT_P3D.md): the reader reads and enforces the stored rows
 * whether `IAA_POLICY_APPROVAL_ENABLED` and `IAA_WORKSPACE_OVERRIDES_ENABLED` are on or off, exactly as the database triggers do (they do not
 * know the flags). A tenant with NO rows gets the floor defaults, so with the flags off the behaviour of a tenant that never set a policy is
 * unchanged; a tenant WITH rows keeps them enforced at the service, the trigger and the DTO. The flags gate only the ROUTES (nothing new can
 * be written while they are off) and the `enabled` field below. The way back from a policy is the reset (`POST /policies/approval/reset`).
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createPolicyRepository>, audit: any, config: any, logger?: { error: Function } }} deps
 */
export function createPolicyReader({ repository, audit, config, logger }) {
  const seen = new Set();
  const enabled = () => config?.iaa?.policyApprovalEnabled === true;
  const overridesEnabled = () => config?.iaa?.workspaceOverridesEnabled === true;
  const accessEnabled = () => config?.iaa?.policyAccessEnabled === true;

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
    const tenantRow = await repository.findTenantRow({ tenantId, domain: APPROVAL_DOMAIN }, client);
    const workspaceRow = workspaceId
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
      enabled: enabled(),
      versions: { tenant: tenantRow?.version ?? null, workspace: workspaceRow?.version ?? null },
      rows: { tenant: tenantRow, workspace: workspaceRow },
    };
  }

  /**
   * The effective ACCESS policy of a tenant (tenant scope only: the domain has no workspace override). Same release-gate semantics as the
   * Approval reader: it reads the stored row whether `IAA_POLICY_ACCESS_ENABLED` is on or off (a tenant with no row gets the floor defaults),
   * and audits `policy.clamped` once per version when the stored row is weaker than the floor or malformed.
   * @param {{ tenantId: string, client?: any }} input
   * @returns {Promise<import("@qmentisai/shared").EffectivePolicy & { enabled: boolean, versions: { tenant: number | null, workspace: null }, rows: { tenant: any, workspace: null } }>}
   */
  async function getEffectiveAccessPolicy({ tenantId, client }) {
    const tenantRow = await repository.findTenantRow({ tenantId, domain: ACCESS_DOMAIN }, client);
    const policy = computeEffectivePolicy({
      domain: ACCESS_DOMAIN,
      tenantValues: tenantRow?.values,
    });
    if (policy.clamped.length > 0)
      await reportClamped({ tenantId, workspaceId: null, tenantRow, workspaceRow: null });
    return {
      ...policy,
      enabled: accessEnabled(),
      versions: { tenant: tenantRow?.version ?? null, workspace: null },
      rows: { tenant: tenantRow, workspace: null },
    };
  }

  return Object.freeze({
    enabled,
    accessEnabled,
    overridesEnabled,
    getEffectiveApprovalPolicy,
    getEffectiveAccessPolicy,
    reportClamped,
  });
}
