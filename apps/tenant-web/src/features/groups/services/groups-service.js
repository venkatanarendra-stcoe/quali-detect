import { api } from "@/lib/api/index.js";
import { IAA_MOCK_ENABLED } from "@/features/admin-changes/constants/index.js";
import * as db from "@/features/users/services/iaa-mock-db.js";

/** Groups, members and group role assignments (SPEC identity-access-admin 9.2). Tenant from the session only. */
export const groupsApi = {
  list: (params, { signal } = {}) => api.getPage("/groups", { query: params, signal }),
  get: (groupId, { signal } = {}) => api.get(`/groups/${groupId}`, { signal }),
  create: (body) => api.post("/groups", body),
  update: (groupId, body) => api.patch(`/groups/${groupId}`, body),
  remove: (groupId) => api.delete(`/groups/${groupId}`),
  members: (groupId, { signal } = {}) =>
    api.getPage(`/groups/${groupId}/members`, { query: { pageSize: 100 }, signal }),
  /** May answer `202 { requestId, status: "pending" }` when the group carries privileged access. */
  addMember: (groupId, userId) => api.put(`/groups/${groupId}/members/${userId}`),
  removeMember: (groupId, userId) => api.delete(`/groups/${groupId}/members/${userId}`),
  assignments: (groupId, { signal } = {}) =>
    api.getPage("/role-assignments", {
      query: { subjectType: "group", subjectId: groupId, pageSize: 100 },
      signal,
    }),
  createAssignment: (body) => api.post("/role-assignments", body),
  revokeAssignment: (assignmentId) => api.delete(`/role-assignments/${assignmentId}`),
};

const mockApi = {
  list: async (params) => (await db.gate(), db.listGroups(params)),
  get: async (id) => (await db.gate(), db.getGroup(id)),
  create: async (body) => (await db.gate(), db.createGroup(body)),
  update: async (id, body) => (await db.gate(), db.updateGroup(id, body)),
  remove: async (id) => (await db.gate(), db.deleteGroup(id)),
  members: async (id) => (await db.gate(), db.page(db.listMembers(id), { pageSize: 100 })),
  addMember: async (id, userId) => (await db.gate(), db.addMember(id, userId)),
  removeMember: async (id, userId) => (await db.gate(), db.removeMember(id, userId)),
  assignments: async (id) => {
    await db.gate();
    return db.page(db.listAssignments({ subjectType: "group", subjectId: id }), { pageSize: 100 });
  },
  createAssignment: async (body) => (await db.gate(), db.createAssignment(body)),
  revokeAssignment: async (id) => (await db.gate(), db.revokeAssignment(id)),
};

export const groupsService = IAA_MOCK_ENABLED ? mockApi : groupsApi;
