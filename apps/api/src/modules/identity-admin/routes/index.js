import { NotFoundError } from "../../../errors/app-error.js";
import { OPENAPI_TAG } from "../constants/index.js";
import { createIdentityAdminController } from "../controllers/index.js";
import { createIdentityAdminRepository } from "../repositories/index.js";
import {
  emptyBodySchema,
  identityProvidersResponseSchema,
  issueResponseSchema,
  redeemBodySchema,
  redeemResponseSchema,
  revokeResponseSchema,
  userParamsSchema,
} from "../schemas/index.js";
import { createCredentialSetupService } from "../services/credential-setup.js";
import { createIdentityProvidersService } from "../services/identity-providers.js";

/**
 * @typedef {object} IdentityAdminRouteDeps
 * @property {any} db
 * @property {any} config
 * @property {{ authorize: Function }} authz
 * @property {any} audit
 * @property {any} outbox
 * @property {any} log
 * @property {any} throttle progressive throttle of the redeem route (a `createLoginThrottle`)
 * @property {import("../transports/index.js").InvitationTransport} transport
 * @property {ReturnType<typeof import("../../../auth/providers/registry.js").createIdentityProviderRegistry>} registry
 * @property {() => Date} [clock]
 * @property {(input: { tenantId: string, client?: any }) => Promise<import("@qmentisai/shared").AccessLimits>} [accessLimits] the reader of the effective Access limits (absent: the floor)
 */

/**
 * Identity administration routes (docs/modules/identity-access-admin/AS_BUILT_P1A1.md):
 *
 * | route | who | gate |
 * |---|---|---|
 * | `GET /identity-providers` | `user.view` | IAA_ENABLED |
 * | `POST /users/:userId/invitation/resend` (issues the first link and every later one) | `user.manage` | IAA_ENABLED + IAA_LOCAL_CREDENTIALS_ENABLED |
 * | `POST /users/:userId/invitation/revoke` | `user.manage` | same |
 * | `POST /auth/credential-setup/redeem` | public, authorised by the token | same |
 *
 * While a gate is closed the route answers the identical 404 of an unknown id and nothing is read or written (the gate runs before
 * authorization, so a caller without the permission cannot tell the module exists either). NONE of these routes sets `idempotent`: the
 * Idempotency-Key store would persist a link-bearing response body and replay it, and a link must never be stored (a security check
 * asserts `idempotent === false` in the route table and that a repeated key yields a different link).
 * @param {IdentityAdminRouteDeps} deps
 * @returns {import("../../../lib/route-kit.js").RouteRegistrarFn}
 */
export const identityAdminRoutes = (deps) =>
  async function identityAdmin(app) {
    const credentials = createCredentialSetupService({
      repository: createIdentityAdminRepository({ db: deps.db }),
      audit: deps.audit,
      outbox: deps.outbox,
      throttle: deps.throttle,
      transport: deps.transport,
      config: deps.config,
      log: deps.log,
      clock: deps.clock,
      ...(deps.accessLimits ? { accessLimits: deps.accessLimits } : {}),
    });
    const controller = createIdentityAdminController({
      credentials,
      providers: createIdentityProvidersService({ registry: deps.registry }),
    });
    const gate = (flag) =>
      Object.assign(
        async function identityAdminGate(_req, _res, next) {
          if (deps.config?.iaa?.[flag] !== true) throw new NotFoundError();
          next();
        },
        { permission: null },
      );
    const moduleOn = gate("enabled");
    const credentialsOn = gate("localCredentialsEnabled");
    const tag = [OPENAPI_TAG];
    const tenant = { audience: "tenant" };
    const manage = deps.authz.authorize("user.manage");
    const view = deps.authz.authorize("user.view");

    app.get(
      "/identity-providers",
      {
        config: tenant,
        rateLimit: "read",
        preHandler: [moduleOn, view],
        schema: {
          tags: tag,
          summary:
            "The identity providers available to the tenant (read-only; the Local provider today)",
          response: { 200: identityProvidersResponseSchema },
        },
      },
      controller.listProviders,
    );
    app.post(
      "/users/:userId/invitation/resend",
      {
        config: tenant,
        rateLimit: "write",
        preHandler: [credentialsOn, manage],
        schema: {
          tags: tag,
          summary:
            "Issue a new one-time setup link for a pending invitation (shown once, the previous link is revoked; never replayed from the idempotency store)",
          params: userParamsSchema,
          body: emptyBodySchema,
          response: { 201: issueResponseSchema },
        },
      },
      controller.issueLink,
    );
    app.post(
      "/users/:userId/invitation/revoke",
      {
        config: tenant,
        rateLimit: "write",
        preHandler: [credentialsOn, manage],
        schema: {
          tags: tag,
          summary: "End the pending setup link of a member (the membership is unchanged)",
          params: userParamsSchema,
          body: emptyBodySchema,
          response: { 200: revokeResponseSchema },
        },
      },
      controller.revokeLink,
    );
    app.post(
      "/auth/credential-setup/redeem",
      {
        config: { audience: "public" },
        rateLimit: "auth",
        preHandler: [credentialsOn],
        schema: {
          tags: tag,
          summary:
            "Redeem a one-time setup link: set the first password and accept the invitation of the link's tenant (no session is created; every invalid link is the same 400)",
          body: redeemBodySchema,
          response: { 200: redeemResponseSchema },
        },
      },
      controller.redeem,
    );
  };
