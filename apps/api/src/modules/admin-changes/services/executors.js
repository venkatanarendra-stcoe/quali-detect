import { NotFoundError } from "../../../errors/app-error.js";

const TENANT = Object.freeze({ scopeType: "tenant" });

/**
 * What an approved (or probed) operation does, one function per operation type. Each runs the REAL grant path of the module that owns
 * it, inside the caller's transaction (`tx`), as the REQUESTER with their permissions re-resolved now (`actor`), with the approval
 * gate skipped (the second administrator IS the approval) and the request id recorded in the audit metadata. Every guard of that path
 * therefore applies again at execution time: the escalation guard (the requester must still hold what they hand out, the closed
 * exemption included), the grant lock, the last-administrator invariant, existence and expiry of the objects.
 * `policy_relaxation` (Phase 3) runs the policy module's `applyApproved`, which re-validates the base version, the floors and the tenant
 * bound in the same transaction and refuses a stale or invalid relaxation with a stable code (`policy_version_changed`, `policy_invalid`).
 * @param {{ assignments: { create: Function }, groups: { addMember: Function }, roles: { update: Function, reassignAndDelete: Function },
 *   roleRepository: { findVisible: Function }, policies?: { applyApproved: Function } }} deps
 * @returns {Record<string, (actor: any, operation: any, tx: any, context: { requestId: string | null, approvedByUserId: string | null }) => Promise<unknown>>}
 */
export function createOperationExecutors({ assignments, groups, roles, roleRepository, policies }) {
  return Object.freeze({
    assign_role: (actor, op, tx, context) =>
      assignments.create(
        actor,
        TENANT,
        {
          subjectType: op.subjectType,
          subjectId: op.subjectId,
          roleId: op.roleId,
          expiresAt: op.expiresAt ? new Date(op.expiresAt) : null,
        },
        { tx, skipApproval: true, approval: context },
      ),
    group_member_add: (actor, op, tx, context) =>
      groups.addMember(actor, op.groupId, op.userId, { tx, skipApproval: true, approval: context }),
    role_keys_add: async (actor, op, tx, context) => {
      const role = await roleRepository.findVisible(
        { tenantId: actor.tenantId, id: op.roleId },
        tx,
      );
      if (!role) throw new NotFoundError();
      const current = role.permissions.map((p) => p.permissionKey);
      return roles.update(
        actor,
        op.roleId,
        { permissions: [...new Set([...current, ...op.addedKeys])] },
        { tx, skipApproval: true, approval: context },
      );
    },
    policy_relaxation: (actor, op, tx, context) => policies.applyApproved(actor, op, tx, context),
    role_reassign_delete: (actor, op, tx, context) =>
      roles.reassignAndDelete(
        actor,
        op.roleId,
        { replacementRoleId: op.replacementRoleId },
        { tx, skipApproval: true, approval: context },
      ),
  });
}
