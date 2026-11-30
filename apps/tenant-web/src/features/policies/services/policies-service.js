import { api } from "@/lib/api/index.js";
import { POLICIES_MOCK_ENABLED } from "../constants/index.js";
import { createMockAccessTransport } from "./access-mock-db.js";
import { createMockPoliciesTransport } from "./policies-mock-db.js";
import { toEffectiveView, toPolicyView, toVersionRows } from "./policy-mapper.js";

/**
 * Approval policy (docs/modules/identity-access-admin/APPROVAL_SOD_DESIGN.md; AS_BUILT_P3A.md). EVERY path, request body and response
 * shape below is the REAL one, read from `apps/api/src/modules/policies` (routes, schemas, mappers, controller) and
 * `packages/shared/src/policy`; the tenant is always the session's and no tenant id is ever sent.
 *
 * Reads (`tenant_policy.view`, or the workspace `policy.view` for the workspace routes and `?workspaceId=`):
 * - `GET /policies/approval` -> `{ domain, scope, workspaceId, exists, version, schemaVersion, values (sparse stored), effectiveFrom,
 *   updatedAt, updatedBy, effective: { values, clamped[] }, explainer{field}, defaults, fields[], floors[], versionSummary }`
 * - `GET /policies/effective?domain=approval[&workspaceId]` -> `{ domain, workspaceId, fields{field: { effective, source, floor, tenant,
 *   workspace, clamped, enforced, supported, note?, supportedMax? }}, clamped[], versions }`
 * - `GET /policies/approval/versions` and `GET /workspaces/{id}/policies/approval/versions` -> a page of `{ version, scope, values,
 *   createdAt, createdBy, changeNote, adminChangeRequestId }`
 * - `GET /workspaces/{id}/policies/approval` -> the policy DTO of the override (workspace routes need the overrides flag: 404 when off).
 * Writes (`approval_policy.manage`): `PUT` body `{ values, expectedVersion, changeNote }` (values REPLACE the stored values) answers
 * `200 { changed, version, values, effective, tightened[], relaxed[] }` or `202 { requestId, kind: "policy_relaxation", status, expiresAt }`;
 * `POST /policies/approval/validate` body `{ values, expectedVersion?, changeNote?, workspaceId? }` answers `200 { valid, errors[], ... }`.
 * `POST /policies/approval/reset` and `POST /workspaces/{id}/policies/approval/reset` (`approval_policy.manage`, work with the policy flag OFF) body
 * `{ expectedVersion, changeNote }`: the stored values go back to the platform defaults; answers `202 { requestId, ... }` (a second administrator
 * must approve), `200 { changed: true, ... }` (applied: single administrator, or approval of administrator changes is off) or
 * `200 { changed: false }` (already at the defaults).
 * `GET /policies/approval/role-combination-scan` (`tenant_policy.view`) -> `{ ruleEnabled, reviewApproveRoles: [{ roleId, name, kind: "custom" | "built_in",
 * keys[], assignmentCount }], total, truncated }`; a `PUT` that turns the review-and-approve rule on answers `200 { ..., warnings: { reviewApproveRoles[], truncated } }`.
 * Refusals: 409 `POLICY_VERSION_CONFLICT`, 422 `POLICY_VALUE_NOT_SUPPORTED | POLICY_BELOW_FLOOR | WORKSPACE_WEAKER_THAN_TENANT`, 409
 * `POLICY_UNSATISFIABLE`, 409 with `details.reason: relaxation_requires_admin_change_approval`, 404 while the module is off.
 *
 * The functions return what the screens read: the explainer and the policy as views (`policy-mapper.js`), writes as the raw DTO.
 */
const realTransport = {
  get: ({ signal } = {}) => api.get("/policies/approval", { signal }),
  effective: ({ workspaceId = null, signal } = {}) =>
    api.get("/policies/effective", {
      query: { domain: "approval", ...(workspaceId ? { workspaceId } : {}) },
      signal,
    }),
  versions: (params, { signal } = {}) =>
    api.getPage("/policies/approval/versions", { query: params, signal }),
  put: (body) => api.put("/policies/approval", body),
  validate: (body) => api.post("/policies/approval/validate", body),
  reset: (body) => api.post("/policies/approval/reset", body),
  resetWorkspace: (workspaceId, body) =>
    api.post(`/workspaces/${workspaceId}/policies/approval/reset`, body),
  roleScan: ({ signal } = {}) => api.get("/policies/approval/role-combination-scan", { signal }),
  getWorkspace: (workspaceId, { signal } = {}) =>
    api.get(`/workspaces/${workspaceId}/policies/approval`, { signal }),
  putWorkspace: (workspaceId, body) =>
    api.put(`/workspaces/${workspaceId}/policies/approval`, body),
  workspaceVersions: (workspaceId, params, { signal } = {}) =>
    api.getPage(`/workspaces/${workspaceId}/policies/approval/versions`, {
      query: params,
      signal,
    }),
};

/**
 * Access policy (docs AS_BUILT_P4B.md): the same routes as Approval under `/policies/access` (tenant only: NO workspace overrides, no role
 * scan), `GET /policies/effective?domain=access` for the explainer. Writes need `access_policy.manage`, reads `tenant_policy.view`.
 */
const realAccessTransport = {
  get: ({ signal } = {}) => api.get("/policies/access", { signal }),
  effective: ({ signal } = {}) =>
    api.get("/policies/effective", { query: { domain: "access" }, signal }),
  versions: (params, { signal } = {}) =>
    api.getPage("/policies/access/versions", { query: params, signal }),
  put: (body) => api.put("/policies/access", body),
  validate: (body) => api.post("/policies/access/validate", body),
  reset: (body) => api.post("/policies/access/reset", body),
};

/** The mapper layer over a transport that answers the REAL DTOs (the real API or the mock). */
const withViews = (t) => ({
  /** @returns {Promise<ReturnType<typeof toPolicyView>>} */
  get: async (options) => toPolicyView(await t.get(options)),
  /** @param {{ workspaceId?: string | null, signal?: AbortSignal }} [options] */
  effective: async (options) => toEffectiveView(await t.effective(options)),
  /** @param {{ page?: number, pageSize?: number }} params */
  versions: async (params, options) => {
    const page = await t.versions(params, options);
    return { ...page, items: toVersionRows(page.items) };
  },
  /** @param {{ values: object, expectedVersion: number, changeNote: string }} body */
  put: (body) => t.put(body),
  /** @param {{ values: object, expectedVersion?: number, changeNote?: string, workspaceId?: string }} body */
  validate: (body) => t.validate(body),
  /** @param {{ expectedVersion: number, changeNote: string }} body */
  reset: (body) => t.reset(body),
  /** @param {string} workspaceId @param {{ expectedVersion: number, changeNote: string }} body */
  resetWorkspace: (workspaceId, body) => t.resetWorkspace(workspaceId, body),
  roleScan: (options) => t.roleScan(options),
  getWorkspace: async (workspaceId, options) =>
    toPolicyView(await t.getWorkspace(workspaceId, options)),
  /** @param {string} workspaceId @param {{ values: object, expectedVersion: number, changeNote: string }} body */
  putWorkspace: (workspaceId, body) => t.putWorkspace(workspaceId, body),
  workspaceVersions: async (workspaceId, params, options) => {
    const page = await t.workspaceVersions(workspaceId, params, options);
    return { ...page, items: toVersionRows(page.items) };
  },
});

export const policiesApi = withViews(realTransport);
export const accessPolicyApi = withViews(realAccessTransport);

/** The real API unless `VITE_IAA_MOCK=true` in development. Same function names and shapes on both sides. */
export const policiesService = POLICIES_MOCK_ENABLED
  ? withViews(createMockPoliciesTransport())
  : policiesApi;
export const accessPolicyService = POLICIES_MOCK_ENABLED
  ? withViews(createMockAccessTransport())
  : accessPolicyApi;

/** The service of a domain (`approval` or `access`). @param {string} [domain] */
export const serviceFor = (domain = "approval") =>
  domain === "access" ? accessPolicyService : policiesService;
