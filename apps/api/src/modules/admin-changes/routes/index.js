import { can } from "@qmentisai/shared";
import { ForbiddenError, NotFoundError } from "../../../errors/app-error.js";
import { OPENAPI_TAG } from "../constants/index.js";
import {
  accessSummaryResponseSchema,
  adminChangeListResponseSchema,
  adminChangeParamsSchema,
  adminChangeResponseSchema,
  approveBodySchema,
  createAdminChangeBodySchema,
  listAdminChangesQuerySchema,
  noQuerySchema,
  rejectBodySchema,
  withdrawBodySchema,
} from "../schemas/index.js";

/** Keys with which a person can ASK for a privileged change (they must also hold what they hand out: the service checks). */
export const REQUESTER_KEYS = Object.freeze([
  "role_assignment.manage_tenant",
  "group.manage",
  "role.manage",
]);

/**
 * Admin change routes and the access summary (SPEC 9.4). Tenant scope, the tenant from the session only. While the module is off
 * (`IAA_ENABLED`) the summary answers the identical 404 of any unknown route; the request routes also need the approval flag
 * (`IAA_ADMIN_CHANGE_APPROVAL_ENABLED`). Permissions: approve and reject need `admin_change.approve`; list, read and file need
 * `admin_change.approve` OR a key with which a person can ask (an approver sees every request, a requester only their own, and a
 * request of someone else is a 404 for them); withdraw is the requester's own (403 for a visible request of someone else, 404 when
 * the caller cannot see it); the summary needs `user.view`.
 * @param {{ controller: ReturnType<typeof import("../controllers/index.js").createAdminChangeController>, authz: any, config: any }} deps
 * @returns {import("../../../lib/route-kit.js").RouteRegistrarFn}
 */
export const adminChangeRoutes = ({ controller, authz, config }) =>
  async function adminChanges(app) {
    const tags = [OPENAPI_TAG];
    const routeConfig = { audience: "tenant" };
    const moduleOn = Object.assign(
      async function iaaEnabled(_req, _res, next) {
        if (config?.iaa?.enabled !== true) throw new NotFoundError();
        next();
      },
      { permission: null },
    );
    const approvalOn = Object.assign(
      async function adminChangeApprovalEnabled(_req, _res, next) {
        if (config?.iaa?.adminChangeApprovalEnabled !== true) throw new NotFoundError();
        next();
      },
      { permission: null },
    );
    /** Any of the keys (approver or a person who can ask); the 403 never names a key. */
    const approverOrRequester = Object.assign(
      async function approverOrRequesterAuthorize(req, _res, next) {
        const permissions = await authz.loadPermissions(req);
        if (![...REQUESTER_KEYS, "admin_change.approve"].some((key) => can(permissions, key)))
          throw new ForbiddenError();
        next();
      },
      { permission: "admin_change.approve" },
    );
    const approve = authz.authorize("admin_change.approve");

    app.get(
      "/access/summary",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [moduleOn, authz.authorize("user.view")],
        schema: {
          tags,
          summary:
            "Read-only access summary: who holds the privileged keys (directly, through a role or a group), the administrator and approver counts",
          querystring: noQuerySchema,
          response: { 200: accessSummaryResponseSchema },
        },
      },
      controller.accessSummary,
    );
    app.get(
      "/admin-change-requests",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [moduleOn, approvalOn, approverOrRequester],
        schema: {
          tags,
          summary:
            "List admin change requests (an approver sees all, a requester only their own); due requests are expired first",
          querystring: listAdminChangesQuerySchema,
          response: { 200: adminChangeListResponseSchema },
        },
      },
      controller.list,
    );
    app.post(
      "/admin-change-requests",
      {
        config: routeConfig,
        rateLimit: "write",
        idempotent: true,
        preHandler: [moduleOn, approvalOn, approverOrRequester],
        schema: {
          tags,
          summary:
            "File a privileged-grant request explicitly (validated as the approval will validate it; 202). Other kinds are not available yet",
          body: createAdminChangeBodySchema,
          response: { 202: adminChangeResponseSchema },
        },
      },
      controller.create,
    );
    app.get(
      "/admin-change-requests/:requestId",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [moduleOn, approvalOn, approverOrRequester],
        schema: {
          tags,
          summary: "One admin change request, with the caller's canDecide and cannotDecideReason",
          params: adminChangeParamsSchema,
          querystring: noQuerySchema,
          response: { 200: adminChangeResponseSchema },
        },
      },
      controller.get,
    );
    app.post(
      "/admin-change-requests/:requestId/approve",
      {
        config: routeConfig,
        rateLimit: "write",
        idempotent: true,
        preHandler: [moduleOn, approvalOn, approve],
        schema: {
          tags,
          summary:
            "Approve a request: bound to the operation hash, re-validated and executed in one transaction (403 separation_of_duties for the requester or the grantee)",
          params: adminChangeParamsSchema,
          body: approveBodySchema,
          response: { 200: adminChangeResponseSchema },
        },
      },
      controller.approve,
    );
    app.post(
      "/admin-change-requests/:requestId/reject",
      {
        config: routeConfig,
        rateLimit: "write",
        idempotent: true,
        preHandler: [moduleOn, approvalOn, approve],
        schema: {
          tags,
          summary: "Reject a request (a comment is required)",
          params: adminChangeParamsSchema,
          body: rejectBodySchema,
          response: { 200: adminChangeResponseSchema },
        },
      },
      controller.reject,
    );
    app.post(
      "/admin-change-requests/:requestId/withdraw",
      {
        config: routeConfig,
        rateLimit: "write",
        idempotent: true,
        preHandler: [moduleOn, approvalOn, approverOrRequester],
        schema: {
          tags,
          summary: "The requester withdraws their own pending request",
          params: adminChangeParamsSchema,
          body: withdrawBodySchema,
          response: { 200: adminChangeResponseSchema },
        },
      },
      controller.withdraw,
    );
  };
