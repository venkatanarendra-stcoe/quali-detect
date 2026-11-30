import { createLoginThrottle } from "../../auth/login-throttle.js";
import { createDefaultIdentityProviderRegistry } from "../../auth/providers/registry.js";
import { createMemoryRateLimiter } from "../../lib/memory-rate-limiter.js";
import { createAccessLimitsFromApp } from "../policies/index.js";
import { API_PREFIX, MODULE_NAME, REDEEM_THROTTLE } from "./constants/index.js";
import { identityAdminRoutes } from "./routes/index.js";
import { createInvitationTransport } from "./transports/index.js";

export { MODULE_NAME };

/** @param {import("../../runtime/modules.js").ModuleContext} app */
async function identityAdminPlugin(app) {
  const limiter = app.infra.rateLimiter ?? createMemoryRateLimiter();
  await app.register(
    identityAdminRoutes({
      db: app.infra.db,
      config: app.config,
      authz: app.authz,
      audit: app.audit,
      outbox: app.outbox,
      log: app.log,
      accessLimits: createAccessLimitsFromApp(app),
      throttle: createLoginThrottle({ limiter, ...REDEEM_THROTTLE }),
      transport: createInvitationTransport({ config: app.config, log: app.log }),
      registry: createDefaultIdentityProviderRegistry({ config: app.config }),
    }),
  );
}

/**
 * Identity and Access Administration, Phase 1 part A1 (docs/modules/identity-access-admin/AS_BUILT_P1A1.md): the identity-provider seam,
 * the credential setup links and the set-password redeem. Every route is gated by IAA_ENABLED (and IAA_LOCAL_CREDENTIALS_ENABLED for the
 * credential routes), both default OFF.
 * @type {import("../../runtime/modules.js").ApiModule}
 */
export const identityAdminModule = {
  name: MODULE_NAME,
  description:
    "Identity providers (the Local provider), one-time credential setup links and the set-password redeem for invited people.",
  prefix: API_PREFIX,
  plugin: identityAdminPlugin,
};
