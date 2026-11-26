import { ConflictError, NotFoundError } from "../../../errors/app-error.js";
import { AUDIT_ACTIONS } from "../../../audit/actions.js";
import { privilegedKeysIn } from "@qmentisai/shared";
import {
  assertCanGrant,
  recordGrantExemption,
  targetOfAssignment,
} from "../../../authz/escalation.js";
import { toPendingApprovalDto } from "../../admin-changes/mappers/index.js";
import { PENDING_APPROVAL } from "../../admin-changes/services/gate.js";
import { isUniqueViolation, toPage } from "../../../lib/http.js";
import { toGroupDto, toGroupMemberDto } from "../mappers/index.js";

/**
 * Group use cases. Groups are flat and grant nothing by themselves; adding a member hands them the group's role
 * assignments, so it is subject to the escalation guard, runs under the tenant grant lock with the actor's permissions re-read inside it,
 * and, when the group's live tenant-scope assignments confer a PRIVILEGED key, goes through the second-administrator gate (`gate`).
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createGroupRepository>, authz: any, audit: any, gate?: ReturnType<typeof import("../../admin-changes/services/gate.js").createAdminChangeGate>, clock?: () => Date }} deps
 */
export function createGroupService({ repository, authz, audit, gate, clock = () => new Date() }) {
  const entry = (actor, action, groupId, extra = {}) => ({
    tenantId: actor.tenantId,
    actorUserId: actor.userId,
    action,
    targetType: "group",
    targetId: groupId,
    correlationId: actor.requestId,
    ipAddress: actor.ip,
    ...extra,
  });
  const nameTaken = () =>
    new ConflictError("A group with this name already exists.", { details: { field: "name" } });
  const requireGroup = async (actor, groupId, client) => {
    const group = await repository.findById({ tenantId: actor.tenantId, id: groupId }, client);
    if (!group) throw new NotFoundError();
    return group;
  };

  return Object.freeze({
    async list(actor, query) {
      const page = await repository.list({ tenantId: actor.tenantId, ...query });
      return toPage({ items: page.items.map(toGroupDto), totalItems: page.totalItems }, query);
    },
    async get(actor, groupId) {
      return toGroupDto(await requireGroup(actor, groupId));
    },
    async create(actor, input) {
      try {
        return toGroupDto(
          await authz.transaction(async (tx) => {
            const group = await repository.create({ tenantId: actor.tenantId, data: input }, tx);
            await audit.tenant.record(
              entry(actor, AUDIT_ACTIONS.GROUP_CREATED, group.id, {
                changes: { after: { name: group.name, description: group.description } },
              }),
              { tx },
            );
            return group;
          }),
        );
      } catch (error) {
        throw isUniqueViolation(error) ? nameTaken() : error;
      }
    },
    async update(actor, groupId, patch) {
      try {
        return toGroupDto(
          await authz.transaction(async (tx) => {
            const before = await requireGroup(actor, groupId, tx);
            const after = await repository.update(
              { tenantId: actor.tenantId, id: groupId, data: patch },
              tx,
            );
            const fields = Object.keys(patch);
            const pick = (g) => Object.fromEntries(fields.map((f) => [f, g[f]]));
            await audit.tenant.record(
              entry(actor, AUDIT_ACTIONS.GROUP_UPDATED, groupId, {
                changes: { before: pick(before), after: pick(after) },
              }),
              { tx },
            );
            return after;
          }),
        );
      } catch (error) {
        throw isUniqueViolation(error) ? nameTaken() : error;
      }
    },
    /** Deleting a group removes the roles its members inherited, so the tenant must keep an administrator. */
    async delete(actor, groupId) {
      return authz.transactionKeepingAdministrator(actor.tenantId, async (tx) => {
        const group = await requireGroup(actor, groupId, tx);
        await repository.delete({ tenantId: actor.tenantId, id: groupId }, tx);
        await audit.tenant.record(
          entry(actor, AUDIT_ACTIONS.GROUP_DELETED, groupId, {
            changes: { before: { name: group.name, memberCount: group._count.members } },
          }),
          { tx },
        );
        return { deleted: true };
      });
    },
    async listMembers(actor, groupId, query) {
      await requireGroup(actor, groupId);
      const page = await repository.listMembers({ tenantId: actor.tenantId, groupId, ...query });
      return toPage(
        { items: page.items.map(toGroupMemberDto), totalItems: page.totalItems },
        query,
      );
    },
    /**
     * Idempotent. The user must have an active tenant membership; the actor must be able to grant the group's roles.
     * @param {any} actorIn @param {string} groupId @param {string} userId
     * @param {{ tx?: any, skipApproval?: boolean, reason?: string, approval?: { requestId: string | null, approvedByUserId: string | null } }} [options] `tx` + `skipApproval`: executed by the admin-change service inside its own transaction
     */
    async addMember(actorIn, groupId, userId, options = {}) {
      const run = options.tx
        ? (fn) => fn(options.tx, actorIn)
        : (fn) => authz.grantTransaction(actorIn, fn);
      const result = await run(async (tx, actor) => {
        await requireGroup(actor, groupId, tx);
        if (!(await repository.findActiveMembership({ tenantId: actor.tenantId, userId }, tx)))
          throw new NotFoundError();
        const assignments = await repository.listLiveAssignments(
          { tenantId: actor.tenantId, groupId, now: clock() },
          tx,
        );
        const exempted = new Set();
        for (const a of assignments)
          for (const key of assertCanGrant(
            actor.permissions,
            a.permissionKeys,
            targetOfAssignment(a),
            { self: userId === actor.userId },
          ))
            exempted.add(key);
        // Second administrator (SPEC 7.2): joining a group whose tenant-scope assignments confer a privileged key is filed, not executed.
        const privileged = privilegedKeysIn(
          assignments.filter((a) => a.scopeType === "tenant").flatMap((a) => a.permissionKeys),
        );
        if (gate && !options.skipApproval && privileged.length > 0) {
          const screened = await gate.screen({
            tx,
            actor,
            privilegedKeys: privileged,
            reason: options.reason,
            operation: { type: "group_member_add", groupId, userId },
          });
          if (screened.mode === "pending")
            return { [PENDING_APPROVAL]: toPendingApprovalDto(screened.request) };
        }
        const member = await repository.upsertMember(
          { tenantId: actor.tenantId, groupId, userId, addedByUserId: actor.userId },
          tx,
        );
        await audit.tenant.record(
          entry(actor, AUDIT_ACTIONS.GROUP_MEMBER_ADDED, groupId, {
            metadata: {
              userId,
              ...(options.approval?.requestId
                ? {
                    adminChangeRequestId: options.approval.requestId,
                    approvedByUserId: options.approval.approvedByUserId,
                  }
                : {}),
            },
          }),
          { tx },
        );
        await recordGrantExemption({
          audit,
          tx,
          actor,
          exempted: [...exempted].sort(),
          via: "group_member",
          subject: { type: "group", id: groupId },
        });
        return member;
      });
      return result[PENDING_APPROVAL] ? result : toGroupMemberDto(result);
    },
    async removeMember(actor, groupId, userId) {
      return authz.transactionKeepingAdministrator(actor.tenantId, async (tx) => {
        await requireGroup(actor, groupId, tx);
        if (
          (await repository.removeMember({ tenantId: actor.tenantId, groupId, userId }, tx)) === 0
        )
          throw new NotFoundError();
        await audit.tenant.record(
          entry(actor, AUDIT_ACTIONS.GROUP_MEMBER_REMOVED, groupId, { metadata: { userId } }),
          { tx },
        );
        return { removed: true };
      });
    },
  });
}
