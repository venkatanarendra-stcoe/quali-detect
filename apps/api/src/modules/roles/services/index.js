import { PERMISSION_CATALOG, partitionPermissionKeys, privilegedKeysIn } from "@qmentisai/shared";
import { ERROR_CODES } from "@qmentisai/contracts";
import {
  AppError,
  ConflictError,
  NotFoundError,
  ValidationError,
} from "../../../errors/app-error.js";
import { AUDIT_ACTIONS, diffKeys } from "../../../audit/actions.js";
import { recordGrantExemption } from "../../../authz/escalation.js";
import { noIdentityEvents } from "../../../authz/identity-events.js";
import { noRefusalAudit } from "../../../authz/refusal-audit.js";
import { IDENTITY_EVENT_TYPES } from "../../identity/events/index.js";
import { toPendingApprovalDto } from "../../admin-changes/mappers/index.js";
import { PENDING_APPROVAL } from "../../admin-changes/services/gate.js";
import { isUniqueViolation, toPage } from "../../../lib/http.js";
import { toPermissionDto, toRoleDto } from "../mappers/index.js";
import { rolePolicy } from "../policies/index.js";

const slugify = (name) =>
  name
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60) || "role";

/**
 * Custom role use cases (docs/AUTHORIZATION.md §5.6, §6.3). A role holds catalog keys of tenant and workspace scope only;
 * the author may include only keys they hold (tenant administrators may include any), nobody may add keys to a role they
 * themselves hold unless they already have them (SOD-3), and every change is audited with a key diff.
 * Grant-only-what-you-hold with the closed exemption (`approval.approve`, `approval.reject`, to others only, audited) holds on create,
 * clone and edit; every change runs under the tenant grant lock with the actor's permissions re-read inside it; adding a PRIVILEGED key
 * to a role in use goes through the second-administrator gate (`gate`).
 * `events` writes the identity.* outbox rows in the mutation's transaction and `refusals` audits refusals after the rollback (both gated by IAA_ENABLED).
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createRoleRepository>, authz: any, audit: any, gate?: ReturnType<typeof import("../../admin-changes/services/gate.js").createAdminChangeGate>, clock?: () => Date, events?: ReturnType<typeof import("../../../authz/identity-events.js").createIdentityEvents>, refusals?: ReturnType<typeof import("../../../authz/refusal-audit.js").createRefusalAudit> }} deps
 */
export function createRoleService({
  repository,
  authz,
  audit,
  gate,
  clock = () => new Date(),
  events = noIdentityEvents,
  refusals = noRefusalAudit,
}) {
  const emit = (tx, actor, type, roleId) =>
    events.emit(tx, actor, { type, subject: { type: "role", id: roleId }, payload: { roleId } });
  const entry = (actor, action, roleId, extra = {}) => ({
    tenantId: actor.tenantId,
    actorUserId: actor.userId,
    action,
    targetType: "role",
    targetId: roleId,
    correlationId: actor.requestId,
    ipAddress: actor.ip,
    ...extra,
  });
  const keysOf = (role) => role.permissions.map((p) => p.permissionKey).sort();
  const nameTaken = () =>
    new ConflictError("A role with this name already exists.", { details: { field: "name" } });
  function validateKeys(keys) {
    const { platformKeys, unknownKeys } = partitionPermissionKeys(keys);
    if (platformKeys.length > 0 || unknownKeys.length > 0) {
      throw new ValidationError(
        [
          {
            path: "permissions",
            code: "invalid_permission",
            message: "Roles may only contain tenant and workspace permissions from the catalog.",
          },
        ],
        { source: "body" },
      );
    }
    if (keys.length === 0) {
      throw new ValidationError(
        [
          {
            path: "permissions",
            code: "too_small",
            message: "A role needs at least one permission.",
          },
        ],
        { source: "body" },
      );
    }
  }
  async function requireVisible(actor, roleId, client) {
    const role = await repository.findVisible({ tenantId: actor.tenantId, id: roleId }, client);
    if (!role) throw new NotFoundError();
    return role;
  }

  return Object.freeze({
    /** Read-only permission catalog for role editors (platform permissions are never exposed here). */
    listPermissions: () =>
      PERMISSION_CATALOG.filter((p) => p.scope !== "platform").map(toPermissionDto),

    async list(actor, query) {
      const page = await repository.list({ tenantId: actor.tenantId, ...query });
      return toPage({ items: page.items.map(toRoleDto), totalItems: page.totalItems }, query);
    },
    async get(actor, roleId) {
      return toRoleDto(await requireVisible(actor, roleId));
    },

    /** @param {any} actorIn @param {{ name: string, description: string, permissions?: string[], cloneFromRoleId?: string }} input */
    async create(actorIn, input) {
      const base = { operation: "role.create", targetType: "role" };
      try {
        const role = await refusals.guard(actorIn, base, ({ grant }) =>
          authz.grantTransaction(actorIn, async (tx, actor) => {
            const source = input.cloneFromRoleId
              ? await requireVisible(actor, input.cloneFromRoleId, tx)
              : null;
            const keys = [...new Set(input.permissions ?? (source ? keysOf(source) : []))].sort();
            validateKeys(keys);
            const exempted = grant(actor.permissions, keys, { scope: "tenant" });
            const created = await repository.create(
              {
                tenantId: actor.tenantId,
                createdByUserId: actor.userId,
                key: slugify(input.name),
                name: input.name,
                description: input.description,
                permissionKeys: keys,
              },
              tx,
            );
            await audit.tenant.record(
              entry(actor, AUDIT_ACTIONS.ROLE_CREATED, created.id, {
                changes: {
                  after: { name: created.name, permissions: keys },
                  clonedFrom: source?.id ?? null,
                },
              }),
              { tx },
            );
            await recordGrantExemption({
              audit,
              tx,
              actor,
              exempted,
              via: source ? "role_clone" : "role_create",
              subject: { type: "role", id: created.id },
            });
            await emit(tx, actor, IDENTITY_EVENT_TYPES.ROLE_CREATED, created.id);
            return created;
          }),
        );
        return toRoleDto(role);
      } catch (error) {
        throw isUniqueViolation(error) ? nameTaken() : error;
      }
    },

    /**
     * Edits apply to every holder immediately; removing the last administrator capability is refused (409). Adding a PRIVILEGED key to a
     * role in use is a privileged grant: with the approval flag on nothing is changed and `{ [PENDING_APPROVAL]: request }` is returned.
     * @param {any} actorIn @param {string} roleId @param {any} patch
     * @param {{ tx?: any, skipApproval?: boolean, approval?: { requestId: string | null, approvedByUserId: string | null } }} [options] `tx` + `skipApproval`: executed by the admin-change service inside its own transaction
     */
    async update(actorIn, roleId, patch, options = {}) {
      const run = options.tx
        ? (fn) => fn(options.tx, actorIn)
        : (fn) => authz.grantTransaction(actorIn, fn, { keepAdministrator: true });
      const base = { operation: "role.update", targetType: "role", targetId: roleId };
      try {
        const updated = await refusals.guard(actorIn, base, ({ grant }) =>
          run(async (tx, actor) => {
            const role = await requireVisible(actor, roleId, tx);
            rolePolicy.assertCustom(role);
            const before = keysOf(role);
            const after = patch.permissions ? [...new Set(patch.permissions)].sort() : before;
            let exempted = [];
            if (patch.permissions) {
              validateKeys(after);
              const { added } = diffKeys(before, after);
              if (added.length > 0) {
                exempted = grant(actor.permissions, added, { scope: "tenant" });
                // Adding keys to a role you hold would raise your own access: you must already hold them, with NO exemption.
                if (
                  await repository.userHoldsRole({
                    tenantId: actor.tenantId,
                    userId: actor.userId,
                    roleId,
                    now: clock(),
                  })
                ) {
                  grant(actor.permissions, added, { scope: "tenant" }, { self: true });
                }
                const privileged = privilegedKeysIn(added);
                if (
                  gate &&
                  !options.skipApproval &&
                  privileged.length > 0 &&
                  (await repository.countAssignments({ tenantId: actor.tenantId, roleId }, tx)) > 0
                ) {
                  const screened = await gate.screen({
                    tx,
                    actor,
                    privilegedKeys: privileged,
                    reason: patch.reason,
                    operation: { type: "role_keys_add", roleId, addedKeys: added },
                  });
                  if (screened.mode === "pending")
                    return { [PENDING_APPROVAL]: toPendingApprovalDto(screened.request) };
                }
              }
            }
            const data = {
              ...(patch.name ? { name: patch.name } : {}),
              ...(patch.description ? { description: patch.description } : {}),
            };
            const next = await repository.update(
              {
                tenantId: actor.tenantId,
                id: roleId,
                data,
                permissionKeys: patch.permissions ? after : undefined,
              },
              tx,
            );
            if (!next) throw new NotFoundError();
            await audit.tenant.record(
              entry(actor, AUDIT_ACTIONS.ROLE_UPDATED, roleId, {
                changes: {
                  ...(patch.name || patch.description
                    ? {
                        before: { name: role.name, description: role.description },
                        after: { name: next.name, description: next.description },
                      }
                    : {}),
                  permissions: diffKeys(before, after),
                },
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
              via: "role_update",
              subject: { type: "role", id: roleId },
            });
            await emit(tx, actor, IDENTITY_EVENT_TYPES.ROLE_UPDATED, roleId);
            return next;
          }),
        );
        return updated[PENDING_APPROVAL] ? updated : toRoleDto(updated);
      } catch (error) {
        throw isUniqueViolation(error) ? nameTaken() : error;
      }
    },

    /** Blocked with 409 ROLE_IN_USE while any assignment exists. */
    async delete(actor, roleId) {
      const role = await requireVisible(actor, roleId);
      rolePolicy.assertCustom(role);
      const inUse = () =>
        new AppError(
          ERROR_CODES.ROLE_IN_USE,
          "The role is still assigned. Reassign or revoke the assignments first.",
        );
      try {
        return await authz.transaction(async (tx) => {
          if ((await repository.countAssignments({ tenantId: actor.tenantId, roleId }, tx)) > 0)
            throw inUse();
          await repository.delete({ tenantId: actor.tenantId, id: roleId }, tx);
          await audit.tenant.record(
            entry(actor, AUDIT_ACTIONS.ROLE_DELETED, roleId, {
              changes: { before: { name: role.name, permissions: keysOf(role) } },
            }),
            { tx },
          );
          await emit(tx, actor, IDENTITY_EVENT_TYPES.ROLE_DELETED, roleId);
          return { deleted: true };
        });
      } catch (error) {
        // An assignment created after the count hits the foreign key (ON DELETE RESTRICT).
        throw error?.code === "P2003" ? inUse() : error;
      }
    },
  });
}
