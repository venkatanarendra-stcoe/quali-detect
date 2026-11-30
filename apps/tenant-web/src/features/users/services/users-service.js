import { api, isApiError } from "@/lib/api/index.js";
import { IAA_MOCK_ENABLED } from "@/features/admin-changes/constants/index.js";
import * as db from "./iaa-mock-db.js";

/**
 * Users, invitations, assignments and the one public redeem call (SPEC identity-access-admin 9.1, 9.2). The tenant is always the
 * session's: no tenant id is ever sent. `invite` and `resendInvitation` answer a one-time link and must NOT carry an Idempotency-Key
 * (the server does not replay them); the redeem is public. Each function returns the unwrapped `data`; lists return `{ items, pagination }`.
 */
/**
 * The EFFECTIVE Access policy limits of `GET /access/summary` (`accessPolicy`), defensively: absent or malformed means no limits (the
 * server still enforces; these only explain and pre-check). Usability only.
 * @param {any} p
 */
export function toAccessPolicyLimits(p) {
  const positive = (n) => (Number.isInteger(n) && n > 0 ? n : null);
  return {
    inviteAllowedEmailDomains: Array.isArray(p?.inviteAllowedEmailDomains)
      ? p.inviteAllowedEmailDomains.filter((d) => typeof d === "string" && d !== "")
      : [],
    credentialLinkTtlHours: positive(p?.credentialLinkTtlHours),
    invitationAcceptWithinDays: positive(p?.invitationAcceptWithinDays),
    privilegedAssignmentMaxDays: positive(p?.privilegedAssignmentMaxDays),
  };
}

/**
 * The real `GET /access/summary` (AS_BUILT_P1A2.md) mapped to the shape the strip reads. Tiles the server does not compute (no access
 * assigned, ending soon, not signed in) stay undefined and are not drawn: a missing number is never shown as zero.
 * @param {any} s
 */
export function toAccessSummary(s) {
  const holders = Array.isArray(s?.privilegedHolders) ? s.privilegedHolders : [];
  return {
    counts: { active: s?.activeMembers ?? 0, invited: s?.pendingInvitations ?? 0 },
    singleAdministrator: Boolean(s?.singleAdministrator),
    accessPolicy: toAccessPolicyLimits(s?.accessPolicy),
    privilegedHolders: {
      count: holders.length,
      users: holders.map((h) => ({ userId: h.userId, name: h.name })),
    },
  };
}

export const usersApi = {
  list: (params, { signal } = {}) => api.getPage("/users", { query: params, signal }),
  get: (userId, { signal } = {}) => api.get(`/users/${userId}`, { signal }),
  /** @param {{ email: string, name: string }} body @returns {Promise<{ user: object, invitation: { setupLink: string, expiresAt: string, kind: string } }>} */
  async invite(body) {
    const user = await api.post("/users", body);
    // `POST /users` records the invited member; the one-time link comes from the resend route (AS_BUILT_P1A1.md). Its 404 means the
    // credential flow is not turned on: the member is invited and there is simply no link to show.
    try {
      const issued = await api.post(`/users/${user.userId}/invitation/resend`);
      return { user, invitation: issued?.invitation ?? null };
    } catch (error) {
      if (isApiError(error) && error.status === 404) return { user, invitation: null };
      throw error;
    }
  },
  resendInvitation: (userId) => api.post(`/users/${userId}/invitation/resend`),
  revokeInvitation: (userId) => api.post(`/users/${userId}/invitation/revoke`),
  /** @param {string} userId @param {"active" | "suspended"} status */
  setStatus: (userId, status) => api.patch(`/users/${userId}`, { status }),
  remove: (userId) => api.delete(`/users/${userId}`),
  /** Ends the person's sessions and sockets in THIS organization only (`user.manage`). @returns {Promise<{ revoked: number }>} */
  revokeSessions: (userId) => api.post(`/users/${userId}/sessions/revoke`),
  effectivePermissions: (userId, { signal } = {}) =>
    api.get(`/users/${userId}/effective-permissions`, { signal }),
  summary: async ({ signal } = {}) => toAccessSummary(await api.get("/access/summary", { signal })),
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
