import { accessLimitsOf } from "@qmentisai/shared";
import { createGateFromApp } from "../admin-changes/services/gate.js";
import { API_PREFIX, MODULE_NAME } from "./constants/index.js";
import { createPolicyController } from "./controllers/index.js";
import { createPolicyRepository } from "./repositories/index.js";
import { policyRoutes } from "./routes/index.js";
import { createPolicyReader } from "./services/reader.js";
import { createAccessPolicyService } from "./services/access.js";
import { createPolicyService } from "./services/index.js";

export { MODULE_NAME };
export { createPolicyReader } from "./services/reader.js";
export { createPolicyService } from "./services/index.js";
export { createAccessPolicyService, platformSettingsOf } from "./services/access.js";
export { createPolicyRepository } from "./repositories/index.js";
export {
  emailDomainNotAllowed,
  privilegedExpiryViolation,
  policyReasonOf,
  policyTightened,
  policyViolation,
  toPolicyViolation,
} from "./lib/db-errors.js";

/**
 * Builds the policy service and reader from the application context (`app`): the INTERNAL surface other modules call without HTTP. The
 * Findings module (wave 2) builds it in its plugin and calls `getEffectiveApprovalPolicy({ tenantId, workspaceId, client })`.
 * @param {import("../../runtime/modules.js").ModuleContext} app
 */
export function createPoliciesFromApp(app) {
  const repository = createPolicyRepository({ db: app.infra.db });
  const reader = createPolicyReader({
    repository,
    audit: app.audit,
    config: app.config,
    logger: app.log,
  });
  const common = {
    repository,
    reader,
    audit: app.audit,
    authz: app.authz.service,
    outbox: app.outbox,
    gate: createGateFromApp(app),
    config: app.config,
  };
  const approval = createPolicyService(common);
  const access = createAccessPolicyService(common);
  // The admin-change service executes and describes a `policy_relaxation` of EITHER domain: this facade dispatches on the operation's domain.
  const service = Object.freeze({
    ...approval,
    getEffectiveAccessPolicy: access.getEffectiveAccessPolicy,
    applyApproved: (actor, operation, tx, context) =>
      (operation.domain === "access" ? access : approval).applyApproved(
        actor,
        operation,
        tx,
        context,
      ),
    describeRelaxation: (tenantId, operation, client) =>
      (operation.domain === "access" ? access : approval).describeRelaxation(
        tenantId,
        operation,
        client,
      ),
  });
  return Object.freeze({ repository, reader, service, accessService: access });
}

/**
 * The reader of the EFFECTIVE Access limits the enforcement points call (users, credential setup, invitation acceptance, role assignments, the
 * access summary): `({ tenantId, client }) => AccessLimits`. It reads the stored row whatever `IAA_POLICY_ACCESS_ENABLED` says (the flag is a
 * release gate, not a kill-switch), so a tenant with no row gets the floor limits and a tenant with a row keeps it enforced.
 * @param {import("../../runtime/modules.js").ModuleContext} app
 * @returns {(input: { tenantId: string, client?: any }) => Promise<import("@qmentisai/shared").AccessLimits>}
 */
export function createAccessLimitsFromApp(app) {
  const reader = createPolicyReader({
    repository: createPolicyRepository({ db: app.infra.db }),
    audit: app.audit,
    config: app.config,
    logger: app.log,
  });
  return async ({ tenantId, client }) =>
    accessLimitsOf((await reader.getEffectiveAccessPolicy({ tenantId, client })).values);
}

/** @param {import("../../runtime/modules.js").ModuleContext} app */
async function policiesPlugin(app) {
  const { service, accessService } = createPoliciesFromApp(app);
  await app.register(
    policyRoutes({
      controller: createPolicyController({ service, accessService }),
      authz: app.authz,
      config: app.config,
    }),
  );
}

/**
 * The Approval and segregation-of-duties policy (docs/modules/identity-access-admin/SPEC.md 6, APPROVAL_SOD_DESIGN.md, Phase 3 wave 1). Off while
 * `IAA_ENABLED` or `IAA_POLICY_APPROVAL_ENABLED` is false: every route answers the identical 404 and every reader gets the floor-default policy.
 * @type {import("../../runtime/modules.js").ApiModule}
 */
export const policiesModule = {
  name: MODULE_NAME,
  description:
    "Approval and segregation-of-duties policy: floors, tenant policy, workspace overrides, versions and the effective-policy explainer.",
  prefix: API_PREFIX,
  plugin: policiesPlugin,
};
