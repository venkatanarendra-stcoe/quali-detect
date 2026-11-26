import { ConflictError, NotFoundError } from "../../../errors/app-error.js";
import { AUDIT_ACTIONS } from "../../../audit/actions.js";
import { targetOfAssignment } from "../../../authz/escalation.js";
import { noIdentityEvents } from "../../../authz/identity-events.js";
import { noRefusalAudit } from "../../../authz/refusal-audit.js";
import { IDENTITY_EVENT_TYPES } from "../../identity/events/index.js";
import { isUniqueViolation, toPage } from "../../../lib/http.js";
import { toGroupDto, toGroupMemberDto } from "../mappers/index.js";

/**
 * Group use cases. Groups are flat and grant nothing by themselves; adding a member hands them the group's role
 * assignments, so it is subject to the escalation guard.
 * `events` writes the identity.* outbox rows in the mutation's transaction and `refusals` audits refusals (both gated by IAA_ENABLED).
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createGroupRepository>, authz: any, audit: any, clock?: () => Date, events?: ReturnType<typeof import("../../../authz/identity-events.js").createIdentityEvents>, refusals?: ReturnType<typeof import("../../../authz/refusal-audit.js").createRefusalAudit> }} deps
 */
export function createGroupService({
  repository,
  authz,
  audit,
  clock = () => new Date(),
  events = noIdentityEvents,
  refusals = noRefusalAudit,
}) {
  const emit = (tx, actor, type, groupId, payload = { groupId }) =>
    events.emit(tx, actor, { type, subject: { type: "group", id: groupId }, payload });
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
            await emit(tx, actor, IDENTITY_EVENT_TYPES.GROUP_CREATED, group.id);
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
            await emit(tx, actor, IDENTITY_EVENT_TYPES.GROUP_UPDATED, groupId);
            return after;
          }),
        );
      } catch (error) {
        throw isUniqueViolation(error) ? nameTaken() : error;
      }
    },
    /** Deleting a group removes the roles its members inherited, so the tenant must keep an administrator. */
    async delete(actor, groupId) {
      const base = { operation: "group.delete", targetType: "group", targetId: groupId };
      return refusals.guard(actor, base, () =>
        authz.transactionKeepingAdministrator(actor.tenantId, async (tx) => {
          const group = await requireGroup(actor, groupId, tx);
          await repository.delete({ tenantId: actor.tenantId, id: groupId }, tx);
          await audit.tenant.record(
            entry(actor, AUDIT_ACTIONS.GROUP_DELETED, groupId, {
              changes: { before: { name: group.name, memberCount: group._count.members } },
            }),
            { tx },
          );
          await emit(tx, actor, IDENTITY_EVENT_TYPES.GROUP_DELETED, groupId);
          return { deleted: true };
        }),
      );
    },
    async listMembers(actor, groupId, query) {
      await requireGroup(actor, groupId);
      const page = await repository.listMembers({ tenantId: actor.tenantId, groupId, ...query });
      return toPage(
        { items: page.items.map(toGroupMemberDto), totalItems: page.totalItems },
        query,
      );
    },
    /** Idempotent. The user must have an active tenant membership; the actor must be able to grant the group's roles. */
    async addMember(actor, groupId, userId) {
      const base = {
        operation: "group.add_member",
        targetType: "group",
        targetId: groupId,
        metadata: { userId },
      };
      return toGroupMemberDto(
        await refusals.guard(actor, base, ({ grant }) =>
          // The tenant grant lock (IAA-023): the checks below and the write cannot interleave with another grant change of the tenant.
          authz.transactionLockingGrants(actor.tenantId, async (tx) => {
            await requireGroup(actor, groupId, tx);
            if (!(await repository.findActiveMembership({ tenantId: actor.tenantId, userId }, tx)))
              throw new NotFoundError();
            const assignments = await repository.listLiveAssignments(
              { tenantId: actor.tenantId, groupId, now: clock() },
              tx,
            );
            for (const a of assignments)
              grant(a.permissionKeys, targetOfAssignment(a), { self: userId === actor.userId });
            const member = await repository.upsertMember(
              { tenantId: actor.tenantId, groupId, userId, addedByUserId: actor.userId },
              tx,
            );
            await audit.tenant.record(
              entry(actor, AUDIT_ACTIONS.GROUP_MEMBER_ADDED, groupId, { metadata: { userId } }),
              { tx },
            );
            await emit(tx, actor, IDENTITY_EVENT_TYPES.GROUP_MEMBER_ADDED, groupId, {
              groupId,
              userId,
            });
            return member;
          }),
        ),
      );
    },
    async removeMember(actor, groupId, userId) {
      const base = {
        operation: "group.remove_member",
        targetType: "group",
        targetId: groupId,
        metadata: { userId },
      };
      return refusals.guard(actor, base, () =>
        authz.transactionKeepingAdministrator(actor.tenantId, async (tx) => {
          await requireGroup(actor, groupId, tx);
          if (
            (await repository.removeMember({ tenantId: actor.tenantId, groupId, userId }, tx)) === 0
          )
            throw new NotFoundError();
          await audit.tenant.record(
            entry(actor, AUDIT_ACTIONS.GROUP_MEMBER_REMOVED, groupId, { metadata: { userId } }),
            { tx },
          );
          await emit(tx, actor, IDENTITY_EVENT_TYPES.GROUP_MEMBER_REMOVED, groupId, {
            groupId,
            userId,
          });
          return { removed: true };
        }),
      );
    },
  });
}
