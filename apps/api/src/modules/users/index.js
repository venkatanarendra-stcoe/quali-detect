import { createIaaKit } from "../../authz/iaa-kit.js";
import { createIdentityAdminRepository } from "../identity-admin/repositories/index.js";
import { createMembershipEndRevoker } from "../identity-admin/services/credential-setup.js";
import { createAccessLimitsFromApp } from "../policies/index.js";
import { API_PREFIX, MODULE_NAME } from "./constants/index.js";
import { createUserController } from "./controllers/index.js";
import { createUserRepository } from "./repositories/index.js";
import { userRoutes } from "./routes/index.js";
import { createUserService } from "./services/index.js";

/** @type {import("../../../lib/route-kit.js").RouteRegistrarFn} */
async function usersPlugin(app) {
  const repository = createUserRepository({ db: app.infra.db });
  const service = createUserService({
    repository,
    authz: app.authz.service,
    audit: app.audit,
    entitlements: app.entitlements,
    sessions: app.auth.sessions.tenant,
    // suspend and remove end the pending setup links of the member in THIS tenant (the credential service's own hook)
    credentialTokens: createMembershipEndRevoker({
      repository: createIdentityAdminRepository({ db: app.infra.db }),
      outbox: app.outbox,
    }),
    accessLimits: createAccessLimitsFromApp(app),
    ...createIaaKit(app),
  });
  await app.register(
    userRoutes(createUserController({ service }), app.authz, {
      iaaEnabled: app.config?.iaa?.enabled === true,
    }),
  );
}

/** @type {import("../../runtime/modules.js").ApiModule} */
export const usersModule = {
  name: MODULE_NAME,
  description:
    "Tenant members: invite, suspend, reactivate, remove, end sessions and explain effective permissions.",
  prefix: API_PREFIX,
  plugin: usersPlugin,
};
