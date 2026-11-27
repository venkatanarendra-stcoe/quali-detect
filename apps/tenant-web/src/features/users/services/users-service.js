import { api } from "@/lib/api/index.js";
import { IAA_MOCK_ENABLED } from "@/features/admin-changes/constants/index.js";
import * as db from "./iaa-mock-db.js";

/**
 * Users, invitations, assignments and the one public redeem call (SPEC identity-access-admin 9.1, 9.2). The tenant is always the
 * session's: no tenant id is ever sent. `invite` and `resendInvitation` answer a one-time link and must NOT carry an Idempotency-Key
 * (the server does not replay them); the redeem is public. Each function returns the unwrapped `data`; lists return `{ items, pagination }`.
 */
export const usersApi = {
  list: (params, { signal } = {}) => api.getPage("/users", { query: params, signal }),
  get: (userId, { signal } = {}) => api.get(`/users/${userId}`, { signal }),
  /** @param {{ email: string, name: string }} body @returns {Promise<{ user: object, invitation: { setupLink: string, expiresAt: string, kind: string } }>} */
  invite: (body) => api.post("/users", body),
  resendInvitation: (userId) => api.post(`/users/${userId}/invitation/resend`),
  revokeInvitation: (userId) => api.post(`/users/${userId}/invitation/revoke`),
  /** @param {string} userId @param {"active" | "suspended"} status */
  setStatus: (userId, status) => api.patch(`/users/${userId}`, { status }),
  remove: (userId) => api.delete(`/users/${userId}`),
  revokeSessions: (userId) => api.post(`/users/${userId}/sessions/revoke`),
  effectivePermissions: (userId, { signal } = {}) =>
    api.get(`/users/${userId}/effective-permissions`, { signal }),
  summary: ({ signal } = {}) => api.get("/access/summary", { signal }),
  /** Roles the viewer can see (`role.view`). */
  roles: ({ signal } = {}) =>
    api.getPage("/roles", { query: { pageSize: 100, sort: "name:asc" }, signal }),
  assignments: (query, { signal } = {}) => api.getPage("/role-assignments", { query, signal }),
  /** May answer `202 { requestId, status: "pending" }` instead of the assignment (privileged grant). */
  createAssignment: (body) => api.post("/role-assignments", body),
  revokeAssignment: (assignmentId) => api.delete(`/role-assignments/${assignmentId}`),
  /** Public. `{ token, password }`; every failure is the one generic 400 `INVITATION_INVALID`. @returns {Promise<{ ok: true }>} */
  redeemInvitation: (body) =>
    api.post("/auth/credential-setup/redeem", body, { skipUnauthenticatedHandler: true }),
};

const mockApi = {
  list: async (params) => (await db.gate(), db.listUsers(params)),
  get: async (id) => (await db.gate(), db.getUser(id)),
  invite: async (body) => (await db.gate(), db.invite(body)),
  resendInvitation: async (id) => (await db.gate(), db.resendInvitation(id)),
  revokeInvitation: async (id) => (await db.gate(), db.revokeInvitation(id)),
  setStatus: async (id, status) => (await db.gate(), db.setStatus(id, status)),
  remove: async (id) => (await db.gate(), db.removeUser(id)),
  revokeSessions: async (id) => (await db.gate(), db.revokeSessions(id)),
  effectivePermissions: async (id) => (await db.gate(), db.effectivePermissions(id)),
  summary: async () => (await db.gate({ newEndpoint: true }), db.accessSummary()),
  roles: async () => (await db.gate(), db.page(db.listRoles(), { pageSize: 100 })),
  assignments: async (query) => {
    await db.gate();
    return db.page(db.listAssignments(query), { pageSize: 100 });
  },
  createAssignment: async (body) => (await db.gate(), db.createAssignment(body)),
  revokeAssignment: async (id) => (await db.gate(), db.revokeAssignment(id)),
  redeemInvitation: async (body) => (await db.gate(), db.redeem(body)),
};

/** The real API unless `VITE_IAA_MOCK=true` in development. Same function names and shapes on both sides. */
export const usersService = IAA_MOCK_ENABLED ? mockApi : usersApi;
