import { api } from "@/lib/api/index.js";
import * as db from "@/features/users/services/iaa-mock-db.js";
import { IAA_MOCK_ENABLED } from "../constants/index.js";

/**
 * Admin-change requests (SPEC identity-access-admin 9.4). Each row carries `canDecide` and `cannotDecideReason` for the caller; the UI
 * never re-derives them. A 404 of the list means the module is not turned on for this deployment.
 */
export const adminChangesApi = {
  list: (query, { signal } = {}) => api.getPage("/admin-change-requests", { query, signal }),
  get: (id, { signal } = {}) => api.get(`/admin-change-requests/${id}`, { signal }),
  /** @param {string} id @param {{ comment?: string }} [body] */
  approve: (id, body) => api.post(`/admin-change-requests/${id}/approve`, body ?? {}),
  /** @param {string} id @param {{ comment: string }} body a comment is required */
  reject: (id, body) => api.post(`/admin-change-requests/${id}/reject`, body),
  withdraw: (id) => api.post(`/admin-change-requests/${id}/withdraw`, {}),
};

const mockApi = {
  list: async (query) => (await db.gate({ newEndpoint: true }), db.listChanges(query)),
  get: async (id) => (await db.gate({ newEndpoint: true }), db.getChange(id)),
  approve: async (id, body) => (
    await db.gate({ newEndpoint: true }),
    db.approveChange(id, body?.comment)
  ),
  reject: async (id, body) => (
    await db.gate({ newEndpoint: true }),
    db.rejectChange(id, body?.note ?? body?.comment)
  ),
  withdraw: async (id) => (await db.gate({ newEndpoint: true }), db.withdrawChange(id)),
};

export const adminChangesService = IAA_MOCK_ENABLED ? mockApi : adminChangesApi;
