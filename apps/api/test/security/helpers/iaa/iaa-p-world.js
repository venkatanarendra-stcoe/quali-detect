import { adminChangesModule } from "../../../../src/modules/admin-changes/index.js";
import { groupsModule } from "../../../../src/modules/groups/index.js";
import { policiesModule } from "../../../../src/modules/policies/index.js";
import { roleAssignmentsModule } from "../../../../src/modules/role-assignments/index.js";
import { rolesModule } from "../../../../src/modules/roles/index.js";
import { startApi } from "./iaa-a2-world.js";

export { hex, j, ok, same, scenario, silent } from "./iaa-a2-world.js";

const MODULES = [
  roleAssignmentsModule,
  groupsModule,
  rolesModule,
  adminChangesModule,
  policiesModule,
];

const ALL_ON = Object.freeze({
  enabled: true,
  rolesEnabled: true,
  adminChangeApprovalEnabled: true,
  policyApprovalEnabled: true,
  workspaceOverridesEnabled: true,
});

/**
 * The API instances of the Approval policy checks (part IAAP): the REAL policies, admin-change, roles, groups and role-assignment modules
 * behind the stub authentication chain of `iaa-a2-world.js` (permissions are resolved from the DATABASE by the real engine). They differ only
 * in configuration: `on` (everything on), `overridesOff` (policy on, workspace overrides off), `policyOff` (module on, policy flag off),
 * `moduleOff` (IAA_ENABLED off) and `approvalOff` (policy on, second-administrator approval off).
 * @param {any} c the suite context
 */
export function policyApis(c) {
  c.__iaaPolicyApis ??= (async () => ({
    on: await startApi(c.db, ALL_ON, MODULES),
    overridesOff: await startApi(c.db, { ...ALL_ON, workspaceOverridesEnabled: false }, MODULES),
    policyOff: await startApi(
      c.db,
      { ...ALL_ON, policyApprovalEnabled: false, workspaceOverridesEnabled: false },
      MODULES,
    ),
    moduleOff: await startApi(
      c.db,
      {
        enabled: false,
        rolesEnabled: false,
        adminChangeApprovalEnabled: false,
        policyApprovalEnabled: false,
        workspaceOverridesEnabled: false,
      },
      MODULES,
    ),
    approvalOff: await startApi(c.db, { ...ALL_ON, adminChangeApprovalEnabled: false }, MODULES),
  }))();
  return c.__iaaPolicyApis;
}

/**
 * Makes every stored Approval policy row of a tenant neutral (`{}`: floor defaults) the way an operator could: a direct SQL update that
 * moves each row's version up by one (the database guard allows nothing else). The version history is insert-only and keeps its rows.
 * @param {any} db @param {string} tenantId
 */
export async function resetPolicies(db, tenantId) {
  await db.$executeRaw`UPDATE tenant_policies SET "values" = '{}'::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid`;
  await db.$executeRaw`UPDATE workspace_policy_overrides SET "values" = '{}'::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid`;
}

/**
 * Hand-writes a policy row (the way a hand edit or an older release could): creates it at version 1 or moves it up by one.
 * @param {any} db @param {{ tenantId: string, userId: string, workspaceId?: string | null, values: object }} input
 */
export async function writeRawPolicy(db, { tenantId, userId, workspaceId = null, values }) {
  const json = JSON.stringify(values);
  if (workspaceId) {
    const n =
      await db.$executeRaw`UPDATE workspace_policy_overrides SET "values" = ${json}::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid AND workspace_id = ${workspaceId}::uuid AND domain = 'approval'`;
    if (n === 0)
      await db.$executeRaw`INSERT INTO workspace_policy_overrides (tenant_id, workspace_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, ${workspaceId}::uuid, 'approval', ${json}::jsonb, ${userId}::uuid)`;
    return;
  }
  const n =
    await db.$executeRaw`UPDATE tenant_policies SET "values" = ${json}::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid AND domain = 'approval'`;
  if (n === 0)
    await db.$executeRaw`INSERT INTO tenant_policies (tenant_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, 'approval', ${json}::jsonb, ${userId}::uuid)`;
}
