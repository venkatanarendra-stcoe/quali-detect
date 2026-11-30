import { api } from "@/lib/api/index.js";
import * as db from "@/features/users/services/iaa-mock-db.js";
import { IAA_MOCK_ENABLED } from "../constants/index.js";

/**
 * Admin-change requests (SPEC identity-access-admin 9.4). Each row carries `canDecide` and `cannotDecideReason` for the caller; the UI
 * never re-derives them. A 404 of the list means the module is not turned on for this deployment.
 */
/** One sentence naming what a request would do, from the resolved names of its operation (the server stores ids, enums and key names). @param {any} op */
export function describeOperation(op) {
  const n = (v, fallback) => v ?? fallback;
  switch (op?.type) {
    case "assign_role":
      return `Assign the role ${n(op.roleName, "(unknown role)")} to ${n(op.subjectName, "(unknown)")}`;
    case "group_member_add":
      return `Add ${n(op.userName, "(unknown user)")} to the group ${n(op.groupName, "(unknown group)")}`;
    case "role_keys_add":
      return `Add ${op.addedKeys?.length ?? 0} permission(s) to the role ${n(op.roleName, "(unknown role)")}, which people already hold`;
    case "role_reassign_delete":
      return `Move every assignment of the role ${n(op.roleName, "(unknown role)")} to ${n(op.replacementRoleName, "(unknown role)")} and delete it`;
    case "policy_relaxation":
      return op.domain === "access"
        ? op.reset === true
          ? "Reset the Access policy of the organization to the platform defaults"
          : "Loosen the Access policy of the organization"
        : `Loosen the Approval policy of ${op.scopeType === "workspace" ? n(op.workspaceName, "a workspace") : "the organization"}`;
    default:
      return "A change that needs a second administrator";
  }
}

/**
 * The real request DTO (AS_BUILT_P1A2.md: `createdAt`, `decisionNote`, `failureCode`, a structured `operation`, no sentence and no history)
 * mapped to the shape the screens read. The history is derived from the timestamps the server keeps; nothing is invented.
 * @param {any} dto
 */
export function toRequestView(dto) {
  if (!dto || typeof dto !== "object") return dto;
  const summary = describeOperation(dto.operation);
  const history = [
    {
      at: dto.createdAt,
      action: "requested",
      actor: dto.requestedBy?.name ?? null,
      note: dto.reason ?? null,
    },
  ];
  if (dto.decidedAt)
    history.push({
      at: dto.decidedAt,
      action:
        dto.status === "approved" || dto.status === "failed"
          ? "approved"
          : dto.status === "rejected"
            ? "rejected"
            : dto.status,
      actor: dto.decidedBy?.name ?? null,
      note: dto.decisionNote ?? null,
    });
  if (dto.status === "failed")
    history.push({
      at: dto.executedAt ?? dto.decidedAt ?? dto.createdAt,
      action: "failed",
      actor: null,
      note: null,
    });
  else if (["withdrawn", "expired"].includes(dto.status) && !dto.decidedAt)
    history.push({
      at: dto.executedAt ?? dto.expiresAt,
      action: dto.status,
      actor: null,
      note: null,
    });
  return {
    ...dto,
    summary,
    requestedAt: dto.createdAt,
    decisionComment: dto.decisionNote ?? null,
    failureReason: dto.failureCode ?? null,
    operation: { ...dto.operation, description: summary },
    history,
  };
}

export const adminChangesApi = {
  list: async (query, { signal } = {}) => {
    const page = await api.getPage("/admin-change-requests", { query, signal });
    return { ...page, items: page.items.map(toRequestView) };
  },
  get: async (id, { signal } = {}) =>
    toRequestView(await api.get(`/admin-change-requests/${id}`, { signal })),
  /** The API binds an approval to the exact operation: `{ operationHash }` of the request. @param {string} id @param {{ operationHash: string }} body */
  approve: (id, body) => api.post(`/admin-change-requests/${id}/approve`, body),
  /** @param {string} id @param {{ note: string }} body a note is required */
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
