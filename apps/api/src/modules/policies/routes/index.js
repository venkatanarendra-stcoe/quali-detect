import { NotFoundError } from "../../../errors/app-error.js";
import { pendingApprovalResponseSchema } from "../../admin-changes/schemas/index.js";
import { OPENAPI_TAG } from "../constants/index.js";
import {
  effectiveQuerySchema,
  explainerResponseSchema,
  noQuerySchema,
  policyResponseSchema,
  putPolicyBodySchema,
  resetPolicyBodySchema,
  roleScanResponseSchema,
  validateAccessPolicyBodySchema,
  validatePolicyBodySchema,
  validateResponseSchema,
  versionListResponseSchema,
  versionsQuerySchema,
  workspaceParamsSchema,
  writeResponseSchema,
} from "../schemas/index.js";

/**
 * The workspace of `GET /policies/effective?workspaceId=`: loaded by id AND the session's tenant (another tenant's workspace and a missing one
 * are the same 404), then checked against the caller's `policy.view` in that workspace like any workspace-scoped route.
 */
const queryWorkspaceScope = Object.freeze({
  scopeType: "workspace",
  async resolve(request, { tenantId, db }) {
    const workspace = await db.workspace.findFirst({
      where: { tenantId, id: request.query.workspaceId },
      select: { id: true },
    });
    return workspace
      ? { scope: { type: "workspace", workspaceId: workspace.id }, resource: workspace }
      : null;
  },
});

/**
 * Approval policy routes (SPEC 9.3, Phase 3 wave 1). Tenant audience, the tenant from the session only. While `IAA_POLICY_APPROVAL_ENABLED`
 * (with `IAA_ENABLED`) is off every route answers the identical 404 of an unknown route, before any permission is looked at; the workspace
 * override routes also need `IAA_WORKSPACE_OVERRIDES_ENABLED`. Keys: reads `tenant_policy.view` (tenant) or the workspace `policy.view`;
 * writes and the dry run `approval_policy.manage` (tenant key, also for a workspace override: the workspace key policy.manage is not
 * used by any route).
 * @param {{ controller: ReturnType<typeof import("../controllers/index.js").createPolicyController>, authz: any, config: any }} deps
 * @returns {import("../../../lib/route-kit.js").RouteRegistrarFn}
 */
export const policyRoutes = ({ controller, authz, config }) =>
  async function policies(app) {
    const tags = [OPENAPI_TAG];
    const routeConfig = { audience: "tenant" };
    const flag = (name, enabled) =>
      Object.assign(
        async function policyFlag(_req, _res, next) {
          if (!enabled()) throw new NotFoundError();
          next();
        },
        { permission: null, flagName: name },
      );
    // the RESET is the way out of a policy and works while the policy flag is off (it needs IAA_ENABLED only): see AS_BUILT_P3D.md
    const moduleOn = flag("iaa", () => config?.iaa?.enabled === true);
    const policyOn = flag("policy", () => config?.iaa?.policyApprovalEnabled === true);
    const accessOn = flag("policyAccess", () => config?.iaa?.policyAccessEnabled === true);
    /** The explainer serves two domains, each behind its own flag; any other domain is the identical 404. */
    const effectiveOn = Object.assign(
      async function policyEffectiveFlag(req, _res, next) {
        const domain = req.query?.domain;
        const on =
          domain === "access"
            ? config?.iaa?.policyAccessEnabled === true
            : config?.iaa?.policyApprovalEnabled === true;
        if (!on) throw new NotFoundError();
        next();
      },
      { permission: null, flagName: "policyEffective" },
    );
    const overridesOn = flag("overrides", () => config?.iaa?.workspaceOverridesEnabled === true);
    const view = authz.authorize("tenant_policy.view");
    const manage = authz.authorize("approval_policy.manage");
    const manageAccess = authz.authorize("access_policy.manage");
    const workspaceView = authz.authorize("policy.view", authz.scopes.workspace());
    const effectiveWorkspaceView = authz.authorize("policy.view", queryWorkspaceScope);
    /** The explainer: the workspace `policy.view` when a workspace is named, else `tenant_policy.view`. */
    const effectiveAccess = Object.assign(
      async function effectiveAccessAuthorize(req, res, next) {
        return req.query?.workspaceId
          ? effectiveWorkspaceView(req, res, next)
          : view(req, res, next);
      },
      { permission: "tenant_policy.view" },
    );

    app.get(
      "/policies/approval",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [policyOn, view],
        schema: {
          tags,
          summary:
            "The Approval and segregation-of-duties policy of the organization: stored values, effective policy, field definitions, floors and the version summary",
          querystring: noQuerySchema,
          response: { 200: policyResponseSchema },
        },
      },
      controller.get,
    );
    app.put(
      "/policies/approval",
      {
        config: routeConfig,
        rateLimit: "write",
        idempotent: true,
        preHandler: [policyOn, manage],
        schema: {
          tags,
          summary:
            "Write the Approval policy (expectedVersion required). A tightening applies at once (200); a relaxation, or a change that mixes both, files a second-administrator request and changes nothing (202); 422 for a value below the floor or not available yet",
          body: putPolicyBodySchema,
          response: { 200: writeResponseSchema, 202: pendingApprovalResponseSchema },
        },
      },
      controller.put,
    );
    app.post(
      "/policies/approval/validate",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [policyOn, manage],
        schema: {
          tags,
          summary:
            "Dry run of a policy write: valid or the refusal code, relaxation yes or no, the response a write would give; writes nothing",
          body: validatePolicyBodySchema,
          response: { 200: validateResponseSchema },
        },
      },
      controller.validate,
    );
    app.get(
      "/policies/approval/versions",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [policyOn, view],
        schema: {
          tags,
          summary: "Version history of the organization's Approval policy, newest first",
          querystring: versionsQuerySchema,
          response: { 200: versionListResponseSchema },
        },
      },
      controller.versions,
    );
    app.post(
      "/policies/approval/reset",
      {
        config: routeConfig,
        rateLimit: "write",
        idempotent: true,
        preHandler: [moduleOn, manage],
        schema: {
          tags,
          summary:
            "Reset the organization's Approval policy to the floor defaults (the way back from a policy; works while IAA_POLICY_APPROVAL_ENABLED is off). Undoing a tightening is a relaxation: 202 files a second-administrator request, 200 applies it (waiver, or the approval flag is off), 200 changed:false when already at the defaults",
          body: resetPolicyBodySchema,
          response: { 200: writeResponseSchema, 202: pendingApprovalResponseSchema },
        },
      },
      controller.reset,
    );
    app.get(
      "/policies/approval/role-combination-scan",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [policyOn, view],
        schema: {
          tags,
          summary:
            "Read-only: the roles (custom and built-in) that already combine finding.review with approval.approve or approval.reject, with their assignment counts (at most 100). Never changes anything",
          querystring: noQuerySchema,
          response: { 200: roleScanResponseSchema },
        },
      },
      controller.roleCombinationScan,
    );
    // ---- the Access policy (Phase 4, tenant scope only: no workspace override) ----
    app.get(
      "/policies/access",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [accessOn, view],
        schema: {
          tags,
          summary:
            "The Access policy of the organization (invitation email domains, link and invitation lifetimes, privileged assignment expiry, session limits): stored values, effective policy, field definitions, floors, the read-only platform settings and the version summary",
          querystring: noQuerySchema,
          response: { 200: policyResponseSchema },
        },
      },
      controller.getAccess,
    );
    app.put(
      "/policies/access",
      {
        config: routeConfig,
        rateLimit: "write",
        idempotent: true,
        preHandler: [accessOn, manageAccess],
        schema: {
          tags,
          summary:
            "Write the Access policy (expectedVersion required). A tightening applies at once (200); a relaxation, or a change that mixes both, files a second-administrator request and changes nothing (202); 422 for a value below the floor or not available yet (mfaRequired)",
          body: putPolicyBodySchema,
          response: { 200: writeResponseSchema, 202: pendingApprovalResponseSchema },
        },
      },
      controller.putAccess,
    );
    app.post(
      "/policies/access/validate",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [accessOn, manageAccess],
        schema: {
          tags,
          summary:
            "Dry run of an Access policy write: valid or the refusal code, relaxation yes or no, the response a write would give; writes nothing",
          body: validateAccessPolicyBodySchema,
          response: { 200: validateResponseSchema },
        },
      },
      controller.validateAccess,
    );
    app.get(
      "/policies/access/versions",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [accessOn, view],
        schema: {
          tags,
          summary: "Version history of the organization's Access policy, newest first",
          querystring: versionsQuerySchema,
          response: { 200: versionListResponseSchema },
        },
      },
      controller.accessVersions,
    );
    app.post(
      "/policies/access/reset",
      {
        config: routeConfig,
        rateLimit: "write",
        idempotent: true,
        preHandler: [moduleOn, manageAccess],
        schema: {
          tags,
          summary:
            "Reset the organization's Access policy to the floor defaults (the way back from a policy; works while IAA_POLICY_ACCESS_ENABLED is off). Undoing a tightening is a relaxation: 202 files a second-administrator request, 200 applies it (waiver, or the approval flag is off), 200 changed:false when already at the defaults",
          body: resetPolicyBodySchema,
          response: { 200: writeResponseSchema, 202: pendingApprovalResponseSchema },
        },
      },
      controller.resetAccess,
    );
    app.get(
      "/policies/effective",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [effectiveOn, effectiveAccess],
        schema: {
          tags,
          summary:
            "The effective-policy explainer: per field the effective value, its source (floor, tenant or workspace), the floor, the tenant and workspace values, clamped, enforced and supported",
          querystring: effectiveQuerySchema,
          response: { 200: explainerResponseSchema },
        },
      },
      controller.effective,
    );
    app.get(
      "/workspaces/:workspaceId/policies/approval",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [policyOn, overridesOn, workspaceView],
        schema: {
          tags,
          summary: "The Approval policy override of one workspace and its effective policy",
          params: workspaceParamsSchema,
          querystring: noQuerySchema,
          response: { 200: policyResponseSchema },
        },
      },
      controller.getWorkspace,
    );
    app.put(
      "/workspaces/:workspaceId/policies/approval",
      {
        config: routeConfig,
        rateLimit: "write",
        idempotent: true,
        preHandler: [policyOn, overridesOn, manage],
        schema: {
          tags,
          summary:
            "Write the Approval policy override of a workspace of this organization (only the fields a workspace may override, only stricter than the organization's; a looser change is a relaxation)",
          params: workspaceParamsSchema,
          body: putPolicyBodySchema,
          response: { 200: writeResponseSchema, 202: pendingApprovalResponseSchema },
        },
      },
      controller.putWorkspace,
    );
    app.post(
      "/workspaces/:workspaceId/policies/approval/reset",
      {
        config: routeConfig,
        rateLimit: "write",
        idempotent: true,
        preHandler: [moduleOn, manage],
        schema: {
          tags,
          summary:
            "Reset the Approval policy override of a workspace to the floor defaults (same rules as the organization reset; works while the policy and override flags are off)",
          params: workspaceParamsSchema,
          body: resetPolicyBodySchema,
          response: { 200: writeResponseSchema, 202: pendingApprovalResponseSchema },
        },
      },
      controller.resetWorkspace,
    );
    app.get(
      "/workspaces/:workspaceId/policies/approval/versions",
      {
        config: routeConfig,
        rateLimit: "read",
        preHandler: [policyOn, overridesOn, workspaceView],
        schema: {
          tags,
          summary: "Version history of a workspace's Approval policy override, newest first",
          params: workspaceParamsSchema,
          querystring: versionsQuerySchema,
          response: { 200: versionListResponseSchema },
        },
      },
      controller.workspaceVersions,
    );
  };
