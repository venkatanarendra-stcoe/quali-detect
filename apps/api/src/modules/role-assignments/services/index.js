import {
  FLOOR_ACCESS_LIMITS,
  partitionPermissionKeys,
  privilegedExpiryRefusal,
  privilegedKeysIn,
} from "@qmentisai/shared";
import { ConflictError, NotFoundError, ValidationError } from "../../../errors/app-error.js";
import { AUDIT_ACTIONS } from "../../../audit/actions.js";
import { recordGrantExemption } from "../../../authz/escalation.js";
import { noIdentityEvents } from "../../../authz/identity-events.js";
import { noRefusalAudit } from "../../../authz/refusal-audit.js";
import { IDENTITY_EVENT_TYPES } from "../../identity/events/index.js";
import { toPendingApprovalDto } from "../../admin-changes/mappers/index.js";
import { PENDING_APPROVAL } from "../../admin-changes/services/gate.js";
import { isUniqueViolation, toPage } from "../../../lib/http.js";
import { toAssignmentDto } from "../mappers/index.js";
import { privilegedExpiryViolation } from "../../policies/lib/db-errors.js";
import { roleAssignmentPolicy } from "../policies/index.js";

/**
 * Role assignment use cases for tenant scope and workspace scope (docs/AUTHORIZATION.md §5.7, §6.2). Creating or
 * re-enabling an assignment is subject to the escalation guard; revoking must leave the tenant (or workspace) an
 * administrator. `scope` is `{ scopeType: "tenant" }` or `{ scopeType: "workspace", workspace }` (the loaded workspace).
 * Creating an assignment that confers a PRIVILEGED key at tenant scope goes through the second-administrator gate (`gate`, optional): with
 * the approval flag on it answers `{ [PENDING_APPROVAL]: request }` instead of executing (docs/modules/identity-access-admin/SPEC.md 7.2).
 * Every grant runs under the tenant grant lock with the actor's permissions re-read inside it (SPEC 7.4); the closed exemption list
 * (`approval.approve`, `approval.reject`, to others only) is audited at every use.
 * Stepping down (revoking or expiring one's OWN administrator assignment) is allowed while another active tenant administrator remains:
 * the last-administrator guard under the tenant lock is the floor. `events` writes the identity.* outbox rows in the mutation's transaction
 * and `refusals` audits refusals after the rollback (both gated by IAA_ENABLED).
 * THE Access policy (AS_BUILT_P4A.md): while `privilegedAssignmentMaxDays` is set, creating, reactivating or extending an assignment of a role that holds a
 * privileged key (`PRIVILEGED_PERMISSION_KEYS`) needs an expiry within N days (`409 POLICY_VIOLATION`, also for an approved request executed through the
 * admin-change service); existing assignments are never shortened. `accessLimits` reads the effective limits (absent: no limit, today's behaviour).
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createRoleAssignmentRepository>, authz: any, audit: any, accessLimits?: (input: { tenantId: string, client?: any }) => Promise<import("@qmentisai/shared").AccessLimits>, gate?: ReturnType<typeof import("../../admin-changes/services/gate.js").createAdminChangeGate>, clock?: () => Date, events?: ReturnType<typeof import("../../../authz/identity-events.js").createIdentityEvents>, refusals?: ReturnType<typeof import("../../../authz/refusal-audit.js").createRefusalAudit> }} deps
 */
export function createRoleAssignmentService({
  repository,
  authz,
  audit,
  gate,
  clock = () => new Date(),
  events = noIdentityEvents,
  refusals = noRefusalAudit,
  accessLimits = async () => FLOOR_ACCESS_LIMITS,
}) {
  /** Refuses an ACTIVE assignment of a privileged role whose expiry the Access policy does not allow (nothing is written yet). */
  async function assertPrivilegedExpiry({ tenantId, keys, expiresAt, now, tx }) {
    const privileged = privilegedKeysIn(keys).length > 0;
    if (!privileged) return;
    const limits = await accessLimits({ tenantId, client: tx });
    const refusal = privilegedExpiryRefusal({
      privileged,
      expiresAt,
      now,
      maxDays: limits.privilegedAssignmentMaxDays,
    });
    if (refusal)
      throw privilegedExpiryViolation({
        required: refusal.reason === "privileged_assignment_expiry_required",
        limit: refusal.limit,
      });
  }
  const emit = (tx, actor, scope, type, assignmentId, kind, row) =>
    events.emit(tx, actor, {
      type,
      subject: { type: "role_assignment", id: assignmentId },
      workspaceId: scope.workspace?.id,
      payload: {
        assignmentId,
        subjectType: kind,
        subjectId: kind === "user" ? row.userId : row.groupId,
        roleId: row.roleId,
        scopeType: row.scopeType,
        workspaceId: row.workspaceId ?? null,
      },
    });
  const base = (scope, operation, id) => ({
    operation,
    targetType: "role_assignment",
    targetId: id,
    workspaceId: scope.workspace?.id,
  });
  const where = (actor, scope) => ({
    tenantId: actor.tenantId,
    scopeType: scope.scopeType,
    workspaceId: scope.workspace?.id,
  });
  const target = (scope) =>
    scope.scopeType === "tenant"
      ? { scope: "tenant" }
      : { scope: "workspace", workspaceId: scope.workspace.id };
  const keysOf = (role) => role.permissions.map((p) => p.permissionKey);
  const entry = (actor, scope, action, id, extra = {}) => ({
    tenantId: actor.tenantId,
    actorUserId: actor.userId,
    action,
    targetType: "role_assignment",
    targetId: id,
    workspaceId: scope.workspace?.id,
    correlationId: actor.requestId,
    ipAddress: actor.ip,
    ...extra,
  });
  const summary = (kind, row) => ({
    subjectType: kind,
    subjectId: kind === "user" ? row.userId : row.groupId,
    roleId: row.roleId,
    role: row.role.name,
    scopeType: row.scopeType,
    workspaceId: row.workspaceId,
    status: row.status,
    expiresAt: row.expiresAt,
  });
  /** Grant lock + fresh permissions + the administrator invariant of the scope (tenant or workspace). `fn(tx, freshActor)`. */
  const guarded = (actor, scope, fn) =>
    authz.grantTransaction(
      actor,
      fn,
      scope.scopeType === "tenant"
        ? { keepAdministrator: true }
        : { keepWorkspaceAdministrator: scope.workspace.id },
    );
  async function requireAssignment(actor, scope, id, client) {
    const found = await repository.findById({ ...where(actor, scope), id }, client);
    if (!found) throw new NotFoundError();
    return found;
  }
  /** Whether the assignment would reach the actor themselves (their own user, or a group they belong to). */
  async function reachesActor(actor, kind, subjectId, client) {
    return kind === "user"
      ? subjectId === actor.userId
      : repository.isGroupMember(
          { tenantId: actor.tenantId, groupId: subjectId, userId: actor.userId },
          client,
        );
  }

  return Object.freeze({
    async list(actor, scope, query) {
      const page = await repository.list({ ...where(actor, scope), ...query });
      return toPage(
        {
          items: page.items.map(({ kind, row }) => toAssignmentDto(kind, row)),
          totalItems: page.totalItems,
        },
        query,
      );
    },

    /**
     * @param {any} actorIn @param {any} scope @param {{ subjectType: "user" | "group", subjectId: string, roleId: string, expiresAt?: Date | null, reason?: string }} input
     * @param {{ tx?: any, skipApproval?: boolean, approval?: { requestId: string | null, approvedByUserId: string | null } }} [options] `tx` + `skipApproval`: the admin-change service executes an approved request inside its own transaction (`actorIn` is then the requester with permissions re-resolved)
     */
    async create(actorIn, scope, input, options = {}) {
      if (scope.workspace) roleAssignmentPolicy.assertWorkspaceMutable(scope.workspace);
      const createdAt = clock();
      roleAssignmentPolicy.assertFutureExpiry(input.expiresAt, createdAt);
      const { subjectType: kind, subjectId } = input;
      const run = options.tx
        ? (fn) => fn(options.tx, actorIn)
        : (fn) => authz.grantTransaction(actorIn, fn);
      try {
        const created = await refusals.guard(
          actorIn,
          {
            ...base(scope, "role_assignment.create"),
            metadata: { subjectType: kind, subjectId, roleId: input.roleId },
          },
          ({ grant }) =>
            run(async (tx, actor) => {
              const role = await repository.findVisibleRole(
                { tenantId: actor.tenantId, id: input.roleId },
                tx,
              );
              if (!role) throw new NotFoundError();
              const keys = keysOf(role);
              if (
                scope.scopeType === "workspace" &&
                partitionPermissionKeys(keys).workspaceKeys.length === 0
              ) {
                throw new ValidationError(
                  [
                    {
                      path: "roleId",
                      code: "invalid_role",
                      message:
                        "This role has no workspace-scope permissions to assign in a workspace.",
                    },
                  ],
                  { source: "body" },
                );
              }
              const subjectExists =
                kind === "user"
                  ? await repository.findActiveMembership(
                      { tenantId: actor.tenantId, userId: subjectId },
                      tx,
                    )
                  : await repository.findGroup({ tenantId: actor.tenantId, id: subjectId }, tx);
              if (!subjectExists) throw new NotFoundError();
              const exempted = grant(actor.permissions, keys, target(scope), {
                self: await reachesActor(actor, kind, subjectId, tx),
              });
              await assertPrivilegedExpiry({
                tenantId: actor.tenantId,
                keys,
                expiresAt: input.expiresAt,
                now: createdAt,
                tx,
              });
              // Second administrator (SPEC 7.2): a tenant-scope assignment that confers a privileged key is filed, not executed.
              const privileged = scope.scopeType === "tenant" ? privilegedKeysIn(keys) : [];
              if (gate && !options.skipApproval && privileged.length > 0) {
                const screened = await gate.screen({
                  tx,
                  actor,
                  privilegedKeys: privileged,
                  reason: input.reason,
                  operation: {
                    type: "assign_role",
                    subjectType: kind,
                    subjectId,
                    roleId: role.id,
                    scopeType: "tenant",
                    expiresAt: input.expiresAt ? input.expiresAt.toISOString() : null,
                  },
                });
                if (screened.mode === "pending")
                  return { [PENDING_APPROVAL]: toPendingApprovalDto(screened.request) };
              }
              const row = await repository.create(
                {
                  kind,
                  tenantId: actor.tenantId,
                  subjectId,
                  roleId: role.id,
                  scopeType: scope.scopeType,
                  workspaceId: scope.workspace?.id,
                  expiresAt: input.expiresAt ?? null,
                  createdByUserId: actor.userId,
                  createdAt,
                },
                tx,
              );
              if (kind === "user" && scope.workspace) {
                await repository.ensureWorkspaceMember(
                  {
                    tenantId: actor.tenantId,
                    workspaceId: scope.workspace.id,
                    userId: subjectId,
                    addedByUserId: actor.userId,
                  },
                  tx,
                );
              }
              await audit.tenant.record(
                entry(actor, scope, AUDIT_ACTIONS.ROLE_ASSIGNMENT_CREATED, row.id, {
                  changes: { after: summary(kind, row) },
                  ...(options.approval?.requestId
                    ? {
                        metadata: {
                          adminChangeRequestId: options.approval.requestId,
                          approvedByUserId: options.approval.approvedByUserId,
                        },
                      }
                    : {}),
                }),
                { tx },
              );
              await recordGrantExemption({
                audit,
                tx,
                actor,
                exempted,
                via: "role_assignment",
                subject: { type: kind, id: subjectId },
                workspaceId: scope.workspace?.id,
              });
              await emit(
                tx,
                actor,
                scope,
                IDENTITY_EVENT_TYPES.ROLE_ASSIGNMENT_CREATED,
                row.id,
                kind,
                row,
              );
              return { kind, row };
            }),
        );
        if (created[PENDING_APPROVAL]) return created;
        return toAssignmentDto(created.kind, created.row);
      } catch (error) {
        if (isUniqueViolation(error))
          throw new ConflictError("This role is already assigned to the subject in this scope.");
        throw error;
      }
    },

    /** Change status (suspend/reactivate) or expiry. Anything that grants more (reactivate, extend) is escalation-checked again. */
    async update(actorIn, scope, id, patch) {
      if (scope.workspace) roleAssignmentPolicy.assertWorkspaceMutable(scope.workspace);
      if (patch.expiresAt) roleAssignmentPolicy.assertFutureExpiry(patch.expiresAt, clock());
      const updated = await refusals.guard(
        actorIn,
        base(scope, "role_assignment.update", id),
        ({ grant }) =>
          guarded(actorIn, scope, async (tx, actor) => {
            const { kind, row } = await requireAssignment(actor, scope, id, tx);
            const extends_ =
              (patch.status === "active" && row.status !== "active") ||
              (patch.expiresAt === null && row.expiresAt !== null) ||
              (patch.expiresAt && row.expiresAt && patch.expiresAt > row.expiresAt);
            if (extends_) {
              const subjectId = kind === "user" ? row.userId : row.groupId;
              const exempted = grant(actor.permissions, keysOf(row.role), target(scope), {
                self: await reachesActor(actor, kind, subjectId, tx),
              });
              // THE Access policy: the state AFTER this change (reactivated and/or extended) must satisfy the privileged expiry limit
              const nextStatus = patch.status ?? row.status;
              if (nextStatus === "active")
                await assertPrivilegedExpiry({
                  tenantId: actor.tenantId,
                  keys: keysOf(row.role),
                  expiresAt: "expiresAt" in patch ? patch.expiresAt : row.expiresAt,
                  now: clock(),
                  tx,
                });
              await recordGrantExemption({
                audit,
                tx,
                actor,
                exempted,
                via: "role_assignment_update",
                subject: { type: kind, id: subjectId },
                workspaceId: scope.workspace?.id,
              });
            }
            const next = await repository.update(
              {
                kind,
                tenantId: actor.tenantId,
                id,
                data: {
                  ...(patch.status ? { status: patch.status } : {}),
                  ...("expiresAt" in patch ? { expiresAt: patch.expiresAt } : {}),
                },
              },
              tx,
            );
            await audit.tenant.record(
              entry(actor, scope, AUDIT_ACTIONS.ROLE_ASSIGNMENT_UPDATED, id, {
                changes: {
                  before: { status: row.status, expiresAt: row.expiresAt },
                  after: { status: next.status, expiresAt: next.expiresAt },
                },
              }),
              { tx },
            );
            await emit(
              tx,
              actor,
              scope,
              IDENTITY_EVENT_TYPES.ROLE_ASSIGNMENT_UPDATED,
              id,
              kind,
              next,
            );
            return { kind, row: next };
          }),
      );
      return toAssignmentDto(updated.kind, updated.row);
    },

    async revoke(actorIn, scope, id) {
      if (scope.workspace) roleAssignmentPolicy.assertWorkspaceMutable(scope.workspace);
      return refusals.guard(actorIn, base(scope, "role_assignment.revoke", id), () =>
        guarded(actorIn, scope, async (tx, actor) => {
          const { kind, row } = await requireAssignment(actor, scope, id, tx);
          await repository.delete({ kind, tenantId: actor.tenantId, id }, tx);
          await audit.tenant.record(
            entry(actor, scope, AUDIT_ACTIONS.ROLE_ASSIGNMENT_REVOKED, id, {
              changes: { before: summary(kind, row) },
            }),
            { tx },
          );
          await emit(tx, actor, scope, IDENTITY_EVENT_TYPES.ROLE_ASSIGNMENT_REVOKED, id, kind, row);
          return { revoked: true };
        }),
      );
    },
  });
}
