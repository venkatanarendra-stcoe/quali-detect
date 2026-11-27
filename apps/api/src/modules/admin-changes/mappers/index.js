import { privilegedKeysIn } from "@qmentisai/shared";

/** The answer of a grant endpoint that filed a request instead of executing (`202`). @param {any} row */
export const toPendingApprovalDto = (row) => ({
  requestId: row.id,
  kind: row.kind,
  status: row.status,
  expiresAt: row.expiresAt,
});

const person = (member) => (member ? { id: member.userId, name: member.user?.name ?? null } : null);

/**
 * A request as the API shows it (allow-listed: no Prisma model leaves the module). `names` holds the resolved display names of the
 * objects the operation names; `decision` is the caller's computed `{ canDecide, cannotDecideReason }` (the client never re-implements
 * the rule). The operation carries ids, enums and key names only: no secret exists in it.
 * @param {any} row request with `requestedBy`, `subject` and `decidedBy` memberships loaded
 * @param {{ operation: object, decision: { canDecide: boolean, cannotDecideReason: string | null }, isRequester: boolean }} view
 */
export const toAdminChangeDto = (row, { operation, decision, isRequester }) => ({
  id: row.id,
  kind: row.kind,
  status: row.status,
  requestedBy: person(row.requestedBy),
  subject: person(row.subject),
  operation,
  operationHash: row.operationHash,
  reason: row.reason,
  createdAt: row.createdAt,
  expiresAt: row.expiresAt,
  decidedBy: person(row.decidedBy),
  decidedAt: row.decidedAt,
  decisionNote: row.decisionNote,
  executedAt: row.executedAt,
  failureCode: row.failureCode,
  isRequester,
  canDecide: decision.canDecide,
  cannotDecideReason: decision.cannotDecideReason,
});

/** Display form of a stored operation: the stored fields plus the names resolved by the caller. @param {any} operation @param {Record<string, any>} names */
export const toOperationSummary = (operation, names) => {
  switch (operation.type) {
    case "assign_role":
      return {
        ...operation,
        subjectName: names.subjectName ?? null,
        roleName: names.roleName ?? null,
        privilegedKeys: names.privilegedKeys ?? [],
      };
    case "group_member_add":
      return {
        ...operation,
        groupName: names.groupName ?? null,
        userName: names.userName ?? null,
        privilegedKeys: names.privilegedKeys ?? [],
      };
    case "role_keys_add":
      return {
        ...operation,
        roleName: names.roleName ?? null,
        privilegedKeys: privilegedKeysIn(operation.addedKeys),
      };
    case "policy_relaxation":
      return {
        ...operation,
        workspaceName: names.policyChange?.workspaceName ?? null,
        change: names.policyChange
          ? {
              currentVersion: names.policyChange.currentVersion,
              stale: names.policyChange.stale,
              relaxed: names.policyChange.relaxed,
              tightened: names.policyChange.tightened,
              changes: names.policyChange.changes,
            }
          : null,
        privilegedKeys: [],
      };
    case "role_reassign_delete":
      return {
        ...operation,
        roleName: names.roleName ?? null,
        replacementRoleName: names.replacementRoleName ?? null,
        privilegedKeys: names.privilegedKeys ?? [],
      };
    default:
      return { type: "unknown" };
  }
};

/** @param {{ requestedBy: any, subject: any, decidedBy: any }} row */
export const involvedUserIds = (row) =>
  [row.requestedByUserId, row.subjectUserId, row.decidedByUserId].filter(Boolean);
