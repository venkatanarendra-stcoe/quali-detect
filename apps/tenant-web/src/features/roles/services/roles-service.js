import { api } from "@/lib/api/index.js";
import { IAA_MOCK_ENABLED } from "@/features/admin-changes/constants/index.js";
import * as db from "./roles-mock-db.js";

/**
 * Custom roles (docs/modules/identity-access-admin/SPEC.md 9.2; AS_BUILT_P2.md). Every request and response shape here is the REAL one,
 * read from `apps/api/src/modules/roles` (routes, schemas, mapper), not from the SPEC. The tenant is always the session's: no tenant id is
 * ever sent. Each function returns the unwrapped `data`; `list` and `revisions` return `{ items, pagination }`.
 *
 * - `get`, `list`: the role DTO, with `version`, `keyCount`, `groupCount`, `userAssignmentCount`, `workspaceAssignmentCount`,
 *   `memberCount` while the module is on (they are absent when it is off).
 * - `update` and `reassignAndDelete` may answer `202 { requestId, kind, status: "pending", expiresAt }` instead of executing.
 * - Refusals: `409 ROLE_VERSION_CONFLICT` (`details.currentVersion`), `409 ROLE_NAME_TAKEN | ROLE_NAME_RESERVED`, `409 ROLE_IN_USE`
 *   (`details` = the counts), `403 ROLE_ESCALATION` (`details.missingCount`; a clone also `details.missingKeys`), `409 LAST_TENANT_ADMIN`,
 *   `422 PREVIEW_TOO_LARGE`.
 * - The five routes after `remove` answer 404 while the module is off (the screens then say it is not turned on).
 */
export const rolesApi = {
  list: (params, { signal } = {}) => api.getPage("/roles", { query: params, signal }),
  get: (roleId, { signal } = {}) => api.get(`/roles/${roleId}`, { signal }),
  /** @param {{ name: string, description: string, permissions: string[] }} body */
  create: (body) => api.post("/roles", body),
  /** @param {string} roleId @param {{ name: string, description?: string }} body */
  clone: (roleId, body) => api.post(`/roles/${roleId}/clone`, body),
  /** @param {string} roleId @param {{ expectedVersion: number, name?: string, description?: string, permissions?: string[], reason?: string }} body */
  update: (roleId, body) => api.patch(`/roles/${roleId}`, body),
  remove: (roleId) => api.delete(`/roles/${roleId}`),
  /** Read-only. @param {string} roleId @param {{ permissions?: string[] }} body */
  impact: (roleId, body, { signal } = {}) => api.post(`/roles/${roleId}/impact`, body, { signal }),
  revisions: (roleId, params, { signal } = {}) =>
    api.getPage(`/roles/${roleId}/revisions`, { query: params, signal }),
  /**
   * Read-only, `role.manage` + `role_assignment.manage_tenant` (names people). What reassign-and-delete WOULD do: `moves`, the named
   * `members` (at most 200; `total`, `truncated`), `gainingPrivileged`, `outcome` ("ready" | "needs_approval" | "refused") and the
   * `refusal` ({ status, code, reason, message, missingKeys? }) the action would answer with.
   * @param {string} roleId @param {{ replacementRoleId: string }} body
   */
  reassignPreview: (roleId, body, { signal } = {}) =>
    api.post(`/roles/${roleId}/reassign-preview`, body, { signal }),
  /** @param {string} roleId @param {{ replacementRoleId: string, expectedVersion?: number, reason?: string }} body */
  reassignAndDelete: (roleId, body) => api.post(`/roles/${roleId}/reassign-and-delete`, body),
};

const mockApi = {
  list: async (params) => (await db.gate(), db.listRoles(params)),
  get: async (id) => (await db.gate(), db.getRole(id)),
  create: async (body) => (await db.gate(), db.createRole(body)),
  clone: async (id, body) => (await db.gate({ newEndpoint: true }), db.cloneRole(id, body)),
  update: async (id, body) => (await db.gate(), db.updateRole(id, body)),
  remove: async (id) => (await db.gate(), db.deleteRole(id)),
  impact: async (id, body) => (await db.gate({ newEndpoint: true }), db.impact(id, body)),
  revisions: async (id, params) => (await db.gate({ newEndpoint: true }), db.revisions(id, params)),
  reassignPreview: async (id, body) => (
    await db.gate({ newEndpoint: true }),
    db.reassignPreview(id, body)
  ),
  reassignAndDelete: async (id, body) => (
    await db.gate({ newEndpoint: true }),
    db.reassignAndDelete(id, body)
  ),
};

/** The real API unless `VITE_IAA_MOCK=true` in development. Same function names and shapes on both sides. */
export const rolesService = IAA_MOCK_ENABLED ? mockApi : rolesApi;
