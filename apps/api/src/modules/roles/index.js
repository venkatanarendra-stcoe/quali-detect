import { createIaaKit } from "../../authz/iaa-kit.js";
import { createGateFromApp } from "../admin-changes/services/gate.js";
import { API_PREFIX, MODULE_NAME } from "./constants/index.js";
import { createRoleController } from "./controllers/index.js";
import { createRoleRepository } from "./repositories/index.js";
import { roleRoutes } from "./routes/index.js";
import { createRoleService } from "./services/index.js";

/** @type {import("../../../lib/route-kit.js").RouteRegistrarFn} */
async function rolesPlugin(app) {
  const repository = createRoleRepository({ db: app.infra.db });
  const rolesEnabled = app.config?.iaa?.rolesEnabled === true;
  const service = createRoleService({
    repository,
    authz: app.authz.service,
    audit: app.audit,
    ...createIaaKit(app),
    gate: createGateFromApp(app),
    rolesEnabled,
  });
  await app.register(
    roleRoutes(createRoleController({ service, rolesEnabled }), app.authz, app.config),
  );
}

/** @type {import("../../runtime/modules.js").ApiModule} */
export const rolesModule = {
  name: MODULE_NAME,
  description: "Permission catalog and custom roles (built-in roles are read-only).",
  prefix: API_PREFIX,
  plugin: rolesPlugin,
};
