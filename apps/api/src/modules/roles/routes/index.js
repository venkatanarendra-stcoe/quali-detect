import { NotFoundError } from "../../../errors/app-error.js";
import { pendingApprovalResponseSchema } from "../../admin-changes/schemas/index.js";
import { OPENAPI_TAG } from "../constants/index.js";
import {
  cloneRoleBodySchema,
  createRoleBodySchema,
  deletedResponseSchema,
  impactBodySchema,
  impactResponseSchema,
  listRolesQuerySchema,
  permissionCatalogResponseSchema,
  reassignAndDeleteBodySchema,
  reassignedResponseSchema,
  reassignPreviewBodySchema,
  reassignPreviewResponseSchema,
  revisionListResponseSchema,
  revisionsQuerySchema,
  roleListResponseSchema,
  roleParamsSchema,
  roleResponseSchema,
  updateRoleBodySchema,
} from "../schemas/index.js";

/**
 * `role.view` / `role.manage` are tenant permissions: callers without them get 403. The routes of the custom-role module (Phase 2: clone,
 * impact, revisions, reassign-and-delete) answer the identical 404 of an unknown route while `IAA_ROLES_ENABLED` (and `IAA_ENABLED`) is off.
 * @param {ReturnType<typeof import("../controllers/index.js").createRoleController>} controller
 * @param {{ authorize: Function }} authz
 * @param {{ iaa?: { rolesEnabled?: boolean } }} [appConfig]
 * @returns {import("../../../lib/route-kit.js").RouteRegistrarFn}
 */
export const roleRoutes = (controller, authz, appConfig) =>
  async function roles(app) {
    const tag = [OPENAPI_TAG];
    const config = { audience: "tenant" };
    const view = authz.authorize("role.view");
    const manage = authz.authorize("role.manage");
    const assignManage = authz.authorize("role_assignment.manage_tenant");
    const rolesOn = Object.assign(
      async function rolesModuleEnabled(_req, _res, next) {
        if (appConfig?.iaa?.rolesEnabled !== true) throw new NotFoundError();
        next();
      },
      { permission: null },
    );
    app.get(
      "/permissions",
      {
        config,
        preHandler: view,
        schema: {
          tags: tag,
          summary: "Permission catalog (tenant and workspace scope)",
          response: { 200: permissionCatalogResponseSchema },
        },
      },
      controller.permissions,
    );
    app.get(
      "/roles",
      {
        config,
        preHandler: view,
        schema: {
          tags: tag,
          summary: "List built-in and custom roles",
          querystring: listRolesQuerySchema,
          response: { 200: roleListResponseSchema },
        },
      },
      controller.list,
    );
    app.post(
      "/roles",
      {
        rateLimit: "write",
        idempotent: true,
        config,
        preHandler: manage,
        schema: {
          tags: tag,
          summary: "Create a custom role (from scratch or by cloning; escalation-checked)",
          body: createRoleBodySchema,
          response: { 201: roleResponseSchema },
        },
      },
      controller.create,
    );
    app.get(
      "/roles/:roleId",
      {
        config,
        preHandler: view,
        schema: {
          tags: tag,
          summary: "Get a role",
          params: roleParamsSchema,
          response: { 200: roleResponseSchema },
        },
      },
      controller.get,
    );
    app.patch(
      "/roles/:roleId",
      {
        config,
        preHandler: manage,
        schema: {
          tags: tag,
          summary:
            "Update a custom role (applies to all holders immediately; 202 with a request, nothing changed, when it adds a privileged key to a role in use and a second administrator must approve)",
          params: roleParamsSchema,
          body: updateRoleBodySchema,
          response: { 200: roleResponseSchema, 202: pendingApprovalResponseSchema },
        },
      },
      controller.update,
    );
    app.delete(
      "/roles/:roleId",
      {
        config,
        preHandler: manage,
        schema: {
          tags: tag,
          summary: "Delete an unassigned custom role",
          params: roleParamsSchema,
          response: { 200: deletedResponseSchema },
        },
      },
      controller.delete,
    );
    app.post(
      "/roles/:roleId/clone",
      {
        rateLimit: "write",
        idempotent: true,
        config,
        preHandler: [rolesOn, manage],
        schema: {
          tags: tag,
          summary:
            "Clone a built-in or custom role into a new custom role (refused with the missing key names when the caller cannot grant every key)",
          params: roleParamsSchema,
          body: cloneRoleBodySchema,
          response: { 201: roleResponseSchema },
        },
      },
      controller.clone,
    );
    app.post(
      "/roles/:roleId/impact",
      {
        rateLimit: "read",
        config,
        preHandler: [rolesOn, view],
        schema: {
          tags: tag,
          summary:
            "Impact preview (read-only): who is affected by a proposed key set, the keys added and removed, who would gain a privileged key",
          params: roleParamsSchema,
          body: impactBodySchema,
          response: { 200: impactResponseSchema },
        },
      },
      controller.impact,
    );
    app.get(
      "/roles/:roleId/revisions",
      {
        rateLimit: "read",
        config,
        preHandler: [rolesOn, view],
        schema: {
          tags: tag,
          summary:
            "Revision history of a custom role, newest first, with the key diff of each revision (outlives the role)",
          params: roleParamsSchema,
          querystring: revisionsQuerySchema,
          response: { 200: revisionListResponseSchema },
        },
      },
      controller.revisions,
    );
    app.post(
      "/roles/:roleId/reassign-preview",
      {
        rateLimit: "read",
        config,
        preHandler: [rolesOn, manage, assignManage],
        schema: {
          tags: tag,
          summary:
            "Reassign-and-delete preview (read-only, nothing written, not audited): the assignments that would move, the NAMED affected members, who would gain a privileged key and the refusal the action would answer with",
          params: roleParamsSchema,
          body: reassignPreviewBodySchema,
          response: { 200: reassignPreviewResponseSchema },
        },
      },
      controller.reassignPreview,
    );
    app.post(
      "/roles/:roleId/reassign-and-delete",
      {
        rateLimit: "write",
        idempotent: true,
        config,
        preHandler: [rolesOn, manage, assignManage],
        schema: {
          tags: tag,
          summary:
            "Move every assignment of a custom role to a replacement role and delete the role, in one transaction (202 with a request when the replacement newly confers a privileged key)",
          params: roleParamsSchema,
          body: reassignAndDeleteBodySchema,
          response: { 200: reassignedResponseSchema, 202: pendingApprovalResponseSchema },
        },
      },
      controller.reassignAndDelete,
    );
  };
