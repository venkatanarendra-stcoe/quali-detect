import { NotFoundError } from "../../../errors/app-error.js";
import { OPENAPI_TAG } from "../constants/index.js";
import {
  emptyBodySchema,
  sessionsRevokedResponseSchema,
  effectivePermissionsQuerySchema,
  effectivePermissionsResponseSchema,
  inviteUserBodySchema,
  listUsersQuerySchema,
  removedResponseSchema,
  updateUserBodySchema,
  userListResponseSchema,
  userParamsSchema,
  userResponseSchema,
} from "../schemas/index.js";

/**
 * `user.view` / `user.manage` are tenant permissions: callers without them get 403.
 * @param {ReturnType<typeof import("../controllers/index.js").createUserController>} controller
 * @param {{ authorize: Function }} authz
 * @param {{ iaaEnabled?: boolean }} [options] `iaaEnabled`: IAA_ENABLED, which gates `POST /users/:userId/sessions/revoke`
 * @returns {import("../../../lib/route-kit.js").RouteRegistrarFn}
 */
export const userRoutes = (controller, authz, options = {}) =>
  async function users(app) {
    const tag = [OPENAPI_TAG];
    const config = { audience: "tenant" };
    const view = authz.authorize("user.view");
    const manage = authz.authorize("user.manage");
    app.get(
      "/users",
      {
        config,
        preHandler: view,
        schema: {
          tags: tag,
          summary: "List the tenant's members",
          querystring: listUsersQuerySchema,
          response: { 200: userListResponseSchema },
        },
      },
      controller.list,
    );
    app.post(
      "/users",
      {
        rateLimit: "write",
        idempotent: true,
        config,
        preHandler: manage,
        schema: {
          tags: tag,
          summary:
            "Invite a person to the tenant (counts against the seat limit; needs their acceptance)",
          body: inviteUserBodySchema,
          response: { 201: userResponseSchema },
        },
      },
      controller.invite,
    );
    app.get(
      "/users/:userId",
      {
        config,
        preHandler: view,
        schema: {
          tags: tag,
          summary: "Get a member",
          params: userParamsSchema,
          response: { 200: userResponseSchema },
        },
      },
      controller.get,
    );
    app.patch(
      "/users/:userId",
      {
        config,
        preHandler: manage,
        schema: {
          tags: tag,
          summary: "Suspend or reactivate a member",
          params: userParamsSchema,
          body: updateUserBodySchema,
          response: { 200: userResponseSchema },
        },
      },
      controller.update,
    );
    app.delete(
      "/users/:userId",
      {
        config,
        preHandler: manage,
        schema: {
          tags: tag,
          summary: "Remove a member (or cancel an invitation) and everything it granted",
          params: userParamsSchema,
          response: { 200: removedResponseSchema },
        },
      },
      controller.remove,
    );
    // IAA_ENABLED gate first: while it is closed the identical 404 of an unknown route and nothing is read or written
    const iaaOn = Object.assign(
      async function usersIaaGate(_req, _res, next) {
        if (options.iaaEnabled !== true) throw new NotFoundError();
        next();
      },
      { permission: null },
    );
    app.post(
      "/users/:userId/sessions/revoke",
      {
        rateLimit: "write",
        idempotent: true,
        config,
        preHandler: [iaaOn, manage],
        schema: {
          tags: tag,
          summary:
            "End the member's sessions and sockets in THIS organization only (never their sessions elsewhere); idempotent, returns the count",
          params: userParamsSchema,
          body: emptyBodySchema,
          response: { 200: sessionsRevokedResponseSchema },
        },
      },
      controller.revokeSessions,
    );
    app.get(
      "/users/:userId/effective-permissions",
      {
        config,
        preHandler: view,
        schema: {
          tags: tag,
          summary: "Explain a member's effective permissions and the assignments behind them",
          params: userParamsSchema,
          querystring: effectivePermissionsQuerySchema,
          response: { 200: effectivePermissionsResponseSchema },
        },
      },
      controller.effectivePermissions,
    );
  };
