import { createGroupRepository } from "../groups/repositories/index.js";
import { createGroupService } from "../groups/services/index.js";
import { createRoleAssignmentRepository } from "../role-assignments/repositories/index.js";
import { createAccessLimitsFromApp, createPoliciesFromApp } from "../policies/index.js";
import { createRoleAssignmentService } from "../role-assignments/services/index.js";
import { createRoleRepository } from "../roles/repositories/index.js";
import { createRoleService } from "../roles/services/index.js";
import { API_PREFIX, MODULE_NAME } from "./constants/index.js";
import { createAdminChangeController } from "./controllers/index.js";
import { createAdminChangeRepository } from "./repositories/index.js";
import { adminChangeRoutes } from "./routes/index.js";
import { createOperationExecutors } from "./services/executors.js";
import { createGateFromApp } from "./services/gate.js";
import { createAdminChangeService } from "./services/index.js";

export { MODULE_NAME };

/** @param {import("../../runtime/modules.js").ModuleContext} app */
async function adminChangesPlugin(app) {
  const db = app.infra.db;
  const repository = createAdminChangeRepository({ db });
  const gate = createGateFromApp(app);
  const { service: policies } = createPoliciesFromApp(app);
  // the real grant paths, used to EXECUTE an approved request (their own approval gate is skipped per call)
  const roleRepository = createRoleRepository({ db });
  const common = { authz: app.authz.service, audit: app.audit };
  // the executed grant goes through the SAME Access policy check as the direct one (an approved request that no longer satisfies it fails safely)
  const accessLimits = createAccessLimitsFromApp(app);
  const executors = createOperationExecutors({
    assignments: createRoleAssignmentService({
      repository: createRoleAssignmentRepository({ db }),
      ...common,
      accessLimits,
    }),
    groups: createGroupService({ repository: createGroupRepository({ db }), ...common }),
    roles: createRoleService({
      repository: roleRepository,
      ...common,
      rolesEnabled: app.config?.iaa?.rolesEnabled === true,
    }),
    roleRepository,
    policies,
  });
  const service = createAdminChangeService({
    repository,
    gate,
    authz: app.authz.service,
    audit: app.audit,
    executors,
    policies,
  });
  await app.register(
    adminChangeRoutes({
      controller: createAdminChangeController({ service }),
      authz: app.authz,
      config: app.config,
    }),
  );
}

/**
 * Second-administrator approval of privileged grants (docs/modules/identity-access-admin/SPEC.md 7.2, 9.4, Phase 1 part A2) and the
 * read-only access summary. Off while `IAA_ENABLED=false`; the request routes also need `IAA_ADMIN_CHANGE_APPROVAL_ENABLED=true`.
 * @type {import("../../runtime/modules.js").ApiModule}
 */
export const adminChangesModule = {
  name: MODULE_NAME,
  description:
    "Second-administrator approval of privileged grants (admin change requests) and the access summary.",
  prefix: API_PREFIX,
  plugin: adminChangesPlugin,
};
