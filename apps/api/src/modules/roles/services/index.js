import {
  ADMIN_CHANGE_REASONS,
  PERMISSION_CATALOG,
  PERMISSION_GROUPS,
  can,
  findUngrantableKeys,
  isReservedRoleName,
  normalizeRoleName,
  partitionPermissionKeys,
  privilegedKeysIn,
  reviewApproveCombination,
  roleKeyWarnings,
  roleNameSchema,
} from "@qmentisai/shared";
import { ERROR_CODES } from "@qmentisai/contracts";
import {
  AppError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from "../../../errors/app-error.js";
import { AUDIT_ACTIONS, diffKeys } from "../../../audit/actions.js";
import { assertCanGrant, recordGrantExemption } from "../../../authz/escalation.js";
import { noIdentityEvents } from "../../../authz/identity-events.js";
import { noRefusalAudit } from "../../../authz/refusal-audit.js";
import { IDENTITY_EVENT_TYPES } from "../../identity/events/index.js";
import { toPendingApprovalDto } from "../../admin-changes/mappers/index.js";
import { PENDING_APPROVAL } from "../../admin-changes/services/gate.js";
import { isUniqueViolation, toPage } from "../../../lib/http.js";
import {
  toImpactDto,
  toPermissionDto,
  toReassignPreviewDto,
  toRevisionDto,
  toRoleDto,
} from "../mappers/index.js";
import { rolePolicy } from "../policies/index.js";
import {
  MAX_PREVIEW_ASSIGNMENTS,
  MAX_PREVIEW_MEMBERS,
  MAX_REASSIGN_ASSIGNMENTS,
} from "../constants/index.js";

const slugify = (name) =>
  name
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60) || "role";

const validation = (path, code, message) =>
  new ValidationError([{ path, code, message }], { source: "body" });

/**
 * Custom role use cases (docs/AUTHORIZATION.md 5.6, 6.3; docs/modules/identity-access-admin/SPEC.md 4.3, 7.3, 16 D1). A role holds catalog keys of
 * tenant and workspace scope only; the author may include only keys they hold (a tenant administrator may hand the closed list of two
 * approval keys to others, never to themselves, every use audited), nobody may add keys to a role they themselves hold unless they hold
 * them with no exemption, and every change is audited with a key diff.
 * Every change runs under the tenant grant lock with the actor's permissions re-read inside it; adding a PRIVILEGED key to a role in use
 * (and a reassign-and-delete whose replacement newly confers one) goes through the second-administrator gate (`gate`).
 * `events` writes the identity.* outbox rows in the mutation's transaction and `refusals` audits refusals after the rollback (both gated by IAA_ENABLED).
 * `rolesEnabled` (IAA_ROLES_ENABLED, Phase 2) turns on: versions and optimistic concurrency, the immutable revision rows, the name rules
 * (3 to 64 characters, normalised uniqueness, reserved names), in-use counts and the clone, impact, revisions and reassign-and-delete use
 * cases. With it off the service behaves as before the phase.
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createRoleRepository>, authz: any, audit: any, gate?: ReturnType<typeof import("../../admin-changes/services/gate.js").createAdminChangeGate>, clock?: () => Date, events?: ReturnType<typeof import("../../../authz/identity-events.js").createIdentityEvents>, refusals?: ReturnType<typeof import("../../../authz/refusal-audit.js").createRefusalAudit>, rolesEnabled?: boolean, policies?: { getEffectiveApprovalPolicy: Function } | null }} deps `policies` is the internal reader of the effective Approval policy (A6: the review-and-approve role combination); null: no check
 */
export function createRoleService({
  repository,
  authz,
  audit,
  gate,
  clock = () => new Date(),
  events = noIdentityEvents,
  refusals = noRefusalAudit,
  rolesEnabled = false,
  policies = null,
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
    rolesEnabled
      ? new AppError(ERROR_CODES.ROLE_NAME_TAKEN, "A role with this name already exists.", {
          details: { field: "name" },
        })
      : new ConflictError("A role with this name already exists.", { details: { field: "name" } });
  const nameReserved = () =>
    new AppError(ERROR_CODES.ROLE_NAME_RESERVED, "This name is reserved for a built-in role.", {
      details: { field: "name" },
    });
  const inUse = (counts) =>
    new AppError(
      ERROR_CODES.ROLE_IN_USE,
      "The role is still assigned. Reassign or revoke the assignments first.",
      counts ? { details: counts } : undefined,
    );

  /**
   * A6 (SPEC IAA-049): with the effective TENANT policy `forbidReviewApproveRoleCombination` on, a custom role that would hold `finding.review`
   * together with `approval.approve` or `approval.reject` is refused `409 POLICY_VIOLATION` (`details.reason: role_combination_forbidden`, `keys`
   * = the conflicting key names). It is the ONE helper of create, clone and edit and runs INSIDE the grant transaction (the policy is read through
   * it). An edit of an EXISTING role that already combines the keys is refused only when it ADDS a key of the combination (existing roles are not
   * edited by the policy; the built-in roles are immutable anyway). The policy flag is a release gate, not a kill-switch: a stored rule is enforced with the flag off too (a tenant with no policy row gets the floor defaults: nothing is checked).
   * @param {any} tx @param {{ tenantId: string }} actor @param {{ keys: readonly string[], before?: readonly string[], added?: readonly string[] }} input
   */
  async function assertCombinationAllowed(tx, actor, { keys, before = [], added = keys }) {
    if (!policies) return;
    const conflict = reviewApproveCombination(keys);
    if (conflict.length === 0) return;
    if (reviewApproveCombination(before).length > 0 && !added.some((key) => conflict.includes(key)))
      return;
    const policy = await policies.getEffectiveApprovalPolicy({
      tenantId: actor.tenantId,
      client: tx,
    });
    if (policy.values.forbidReviewApproveRoleCombination !== true) return;
    throw new AppError(
      ERROR_CODES.POLICY_VIOLATION,
      "The organization's approval policy does not allow one role to review findings and approve or reject them.",
      { details: { reason: "role_combination_forbidden", keys: conflict } },
    );
  }

  /** Display name and comparison form of a name; with the module on, the shared name rules and the reserved list apply. */
  function checkName(name, { currentNormalized } = {}) {
    if (!rolesEnabled) return { name, normalized: normalizeRoleName(name) };
    const parsed = roleNameSchema.safeParse(name);
    if (!parsed.success)
      throw validation("name", "invalid_name", parsed.error.issues[0]?.message ?? "Invalid name.");
    const normalized = normalizeRoleName(parsed.data);
    if (normalized !== currentNormalized && isReservedRoleName(parsed.data)) throw nameReserved();
    return { name: parsed.data, normalized };
  }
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
  /** A slug that is free for the tenant: the name's slug, then `-2`, `-3`... (two different names can share a slug). */
  async function freeKey(tenantId, name, tx) {
    const base = slugify(name);
    for (let n = 1; n < 50; n += 1) {
      const key = n === 1 ? base : `${base.slice(0, 55)}-${n}`;
      if (!(await repository.keyExists({ tenantId, key }, tx))) return key;
    }
    throw nameTaken();
  }
  /** A role that existed before the module was turned on has no revision yet: record its state first so the history has a start. */
  async function ensureBaseline(tx, role) {
    if ((await repository.countRevisions({ tenantId: role.tenantId, roleId: role.id }, tx)) > 0)
      return;
    await repository.insertRevision(
      {
        tenantId: role.tenantId,
        roleId: role.id,
        version: role.version,
        name: role.name,
        description: role.description,
        permissionKeys: keysOf(role),
        changeKind: "baseline",
        userId: role.createdByUserId,
      },
      tx,
    );
  }
  const usageCounts = (usage) => ({
    assignmentCount: usage.assignmentCount,
    userAssignmentCount: usage.userAssignmentCount,
    groupCount: usage.groupCount,
    workspaceAssignmentCount: usage.workspaceAssignmentCount,
    memberCount: usage.memberCount,
  });
  async function withUsage(actor, roles) {
    if (!rolesEnabled) return roles.map((role) => toRoleDto(role));
    const usage = await repository.usage({
      tenantId: actor.tenantId,
      roleIds: roles.map((r) => r.id),
      now: clock(),
    });
    return roles.map((role) => toRoleDto(role, usage.get(role.id)));
  }
  const mapUniqueViolation = (error) => {
    if (!isUniqueViolation(error)) return error;
    return nameTaken();
  };

  // ---- reassign-and-delete: ONE implementation of its rules, used by the action and by `reassignPreview` (read-only) --------------------

  const reassignOperation = (roleId, replacementRoleId) => ({
    type: "role_reassign_delete",
    roleId,
    replacementRoleId,
  });
  /** Privileged keys the replacement confers that the source role did not. */
  const newlyPrivilegedOf = (role, replacementKeys) => {
    const sourceKeys = new Set(keysOf(role));
    return privilegedKeysIn(replacementKeys.filter((k) => !sourceKeys.has(k)));
  };
  /**
   * Preconditions in the action's order: assignment authority, the role is visible and custom, the replacement is a different visible role,
   * the version (action only), the assignments of the role.
   * @returns {Promise<{ role: any, replacement: any, assignments: any[] }>}
   */
  async function loadReassignContext(actor, roleId, input, client, { checkVersion }) {
    // moving assignments is assignment authority: checked again here (the route checks it too) because an approved request runs this path
    if (!can(actor.permissions, "role_assignment.manage_tenant")) throw new ForbiddenError();
    const role = await requireVisible(actor, roleId, client);
    rolePolicy.assertCustom(role);
    if (input.replacementRoleId === roleId)
      throw validation("replacementRoleId", "same_role", "Choose a different role.");
    const replacement = await requireVisible(actor, input.replacementRoleId, client);
    if (
      checkVersion &&
      input.expectedVersion !== undefined &&
      input.expectedVersion !== role.version
    )
      throw new AppError(
        ERROR_CODES.ROLE_VERSION_CONFLICT,
        "This role changed since you loaded it. Reload it and try again.",
        { details: { currentVersion: role.version } },
      );
    const assignments = await repository.listAssignments(
      { tenantId: actor.tenantId, roleId },
      client,
    );
    return { role, replacement, assignments };
  }
  /** At most `MAX_REASSIGN_ASSIGNMENTS` assignments move in one step (422). */
  function assertReassignCap(assignments) {
    if (assignments.length > MAX_REASSIGN_ASSIGNMENTS)
      throw new AppError(
        ERROR_CODES.PREVIEW_TOO_LARGE,
        "This role has too many assignments to reassign in one step. Revoke some first.",
        { details: { assignmentCount: assignments.length } },
      );
  }
  /**
   * The grant rule for every subject (nothing is written by it): the actor must be allowed to grant every key of the replacement to every
   * subject (self rules included); a workspace assignment needs `workspace.manage_members` there and workspace-capable replacement keys.
   * `grant` is the refusal-auditing grant (action) or a naming one (preview).
   * @returns {Promise<{ replacementKeys: string[], exemptions: { a: any, exempted: string[] }[] }>}
   */
  async function assertReassignGrantable({ actor, replacement, assignments, grant, client }) {
    const replacementKeys = keysOf(replacement);
    const { workspaceKeys: replacementWorkspaceKeys } = partitionPermissionKeys(replacementKeys);
    const exemptions = [];
    for (const a of assignments) {
      const workspace = a.row.scopeType === "workspace";
      if (workspace) {
        if (
          !can(actor.permissions, "workspace.manage_members", {
            type: "workspace",
            workspaceId: a.row.workspaceId,
          })
        )
          throw new ForbiddenError();
        if (replacementWorkspaceKeys.length === 0)
          throw validation(
            "replacementRoleId",
            "invalid_role",
            "The replacement has no workspace-scope permissions to assign in a workspace.",
          );
      }
      const self =
        a.kind === "user"
          ? a.subjectId === actor.userId
          : await repository.isGroupMember(
              { tenantId: actor.tenantId, groupId: a.subjectId, userId: actor.userId },
              client,
            );
      const exempted = grant(
        actor.permissions,
        replacementKeys,
        workspace ? { scope: "workspace", workspaceId: a.row.workspaceId } : { scope: "tenant" },
        { self },
      );
      if (exempted.length > 0) exemptions.push({ a, exempted });
    }
    return { replacementKeys, exemptions };
  }
  /**
   * Prediction of the last-administrator floor (`grantTransaction` with `keepAdministrator`) for a reassign-and-delete: the tenant has
   * administrators now and, once the role is deleted, none of them holds the administration pair through ANOTHER role while the replacement
   * does not carry the pair for the moved tenant-scope assignments either.
   */
  async function leavesNoAdministrator(tenantId, roleId, replacementKeys) {
    const before = await authz.findAdministratorIds(tenantId);
    if (before.size === 0) return false;
    const pair = ["role.manage", "role_assignment.manage_tenant"];
    if (pair.every((k) => replacementKeys.includes(k))) return false;
    const others = await authz.findAdministratorIds(tenantId, undefined, { excludeRoleId: roleId });
    return others.size === 0;
  }
  /** People who hold the role at tenant scope and would newly hold a privileged key of the replacement (not held through another live role). */
  async function usersGaining({ tenantId, roleId, keys }) {
    if (keys.length === 0) return new Set();
    const now = clock();
    const { userIds } = await repository.liveHolders({
      tenantId,
      roleId,
      now,
      scopeType: "tenant",
    });
    const held = await repository.keysHeldElsewhere({ tenantId, roleId, userIds, keys, now });
    return new Set([...userIds].filter((id) => keys.some((k) => !held.get(id).has(k))));
  }

  /** The grant rule of the PREVIEW: the very same check, but a refusal also carries the key names (only a `role.manage` holder reaches it). */
  const namingGrant = (permissions, keys, target, options) => {
    try {
      return assertCanGrant(permissions, keys, target, options);
    } catch (error) {
      if (error?.code !== ERROR_CODES.ROLE_ESCALATION) throw error;
      const { tenantKeys, workspaceKeys } = partitionPermissionKeys(keys);
      const missingKeys = findUngrantableKeys(permissions, { tenantKeys, workspaceKeys }, target, {
        self: options?.self === true,
      });
      throw new AppError(error.code, error.message, {
        details: { ...error.details, missingKeys },
      });
    }
  };

  const service = Object.freeze({
    /** Read-only permission catalog for role editors (platform permissions are never exposed here). With the module on it carries group, privileged flag and hints. */
    listPermissions() {
      const rows = PERMISSION_CATALOG.filter((p) => p.scope !== "platform");
      if (!rolesEnabled) return rows.map(toPermissionDto);
      const byKey = new Map();
      for (const group of PERMISSION_GROUPS)
        for (const k of group.keys) byKey.set(k.key, { group: group.id, k });
      return rows.map((p) =>
        toPermissionDto({
          ...p,
          group: byKey.get(p.key)?.group,
          privileged: byKey.get(p.key)?.k.privileged,
          hints: byKey.get(p.key)?.k.hints,
        }),
      );
    },

    /** The grouped catalogue for the picker (module on). */
    listPermissionGroups: () => PERMISSION_GROUPS,

    async list(actor, query) {
      const page = await repository.list({ tenantId: actor.tenantId, ...query });
      return toPage(
        { items: await withUsage(actor, page.items), totalItems: page.totalItems },
        query,
      );
    },
    async get(actor, roleId) {
      const [dto] = await withUsage(actor, [await requireVisible(actor, roleId)]);
      return dto;
    },

    /**
     * Creates a custom role from keys, or (`cloneFromRoleId`) from a visible role's keys. `strictClone`: a clone whose source holds keys the
     * author may not grant is refused with the NAMES of the missing keys (never silently dropped).
     * @param {any} actorIn @param {{ name: string, description?: string, permissions?: string[], cloneFromRoleId?: string }} input
     * @param {{ strictClone?: boolean }} [options]
     */
    async create(actorIn, input, { strictClone = false } = {}) {
      const base = {
        operation: strictClone ? "role.clone" : "role.create",
        targetType: "role",
        ...(input.cloneFromRoleId ? { metadata: { clonedFromRoleId: input.cloneFromRoleId } } : {}),
      };
      try {
        const role = await refusals.guard(actorIn, base, ({ grant }) =>
          authz.grantTransaction(actorIn, async (tx, actor) => {
            const source = input.cloneFromRoleId
              ? await requireVisible(actor, input.cloneFromRoleId, tx)
              : null;
            const keys = [...new Set(input.permissions ?? (source ? keysOf(source) : []))].sort();
            validateKeys(keys);
            const checked = checkName(input.name);
            let exempted;
            try {
              exempted = grant(actor.permissions, keys, { scope: "tenant" });
            } catch (error) {
              if (strictClone && error?.code === ERROR_CODES.ROLE_ESCALATION) {
                const { tenantKeys, workspaceKeys } = partitionPermissionKeys(keys);
                const missing = findUngrantableKeys(
                  actor.permissions,
                  { tenantKeys, workspaceKeys },
                  { scope: "tenant" },
                );
                throw new AppError(error.code, error.message, {
                  details: { ...error.details, reason: "clone_missing_keys", missingKeys: missing },
                });
              }
              throw error;
            }
            await assertCombinationAllowed(tx, actor, { keys });
            const created = await repository.create(
              {
                tenantId: actor.tenantId,
                createdByUserId: actor.userId,
                key: rolesEnabled
                  ? await freeKey(actor.tenantId, checked.name, tx)
                  : slugify(input.name),
                name: checked.name,
                nameNormalized: checked.normalized,
                description: input.description ?? source?.description ?? "",
                permissionKeys: keys,
              },
              tx,
            );
            if (rolesEnabled)
              await repository.insertRevision(
                {
                  tenantId: actor.tenantId,
                  roleId: created.id,
                  version: created.version,
                  name: created.name,
                  description: created.description,
                  permissionKeys: keys,
                  changeKind: source ? "cloned" : "created",
                  clonedFromRoleId: source?.id,
                  userId: actor.userId,
                },
                tx,
              );
            await audit.tenant.record(
              entry(
                actor,
                rolesEnabled && source ? AUDIT_ACTIONS.ROLE_CLONED : AUDIT_ACTIONS.ROLE_CREATED,
                created.id,
                {
                  changes: {
                    after: { name: created.name, permissions: keys },
                    clonedFrom: source?.id ?? null,
                  },
                  ...(rolesEnabled
                    ? {
                        metadata: {
                          version: created.version,
                          clonedFromRoleId: source?.id ?? null,
                        },
                      }
                    : {}),
                },
              ),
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
        return toRoleDto(role, rolesEnabled ? zeroUsage : undefined);
      } catch (error) {
        throw mapUniqueViolation(error);
      }
    },

    /** `POST /roles/{id}/clone` (module on): the keys are the source role's; refused with the missing key names when the author cannot grant them all. */
    clone: (actor, sourceRoleId, input) =>
      service.create(
        actor,
        { name: input.name, description: input.description, cloneFromRoleId: sourceRoleId },
        { strictClone: true },
      ),

    /**
     * Edits apply to every holder immediately; removing the last administrator capability is refused (409). Adding a PRIVILEGED key to a
     * role in use is a privileged grant: with the approval flag on nothing is changed and `{ [PENDING_APPROVAL]: request }` is returned.
     * With the module on, `expectedVersion` (when given) must equal the stored version (409 ROLE_VERSION_CONFLICT), the version is
     * incremented, an immutable revision row is written and the audit entry carries the before and after key sets.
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
            if (
              rolesEnabled &&
              patch.expectedVersion !== undefined &&
              patch.expectedVersion !== role.version
            )
              throw new AppError(
                ERROR_CODES.ROLE_VERSION_CONFLICT,
                "This role changed since you loaded it. Reload it and apply your change again.",
                { details: { currentVersion: role.version } },
              );
            const before = keysOf(role);
            const after = patch.permissions ? [...new Set(patch.permissions)].sort() : before;
            const checked =
              patch.name !== undefined
                ? checkName(patch.name, { currentNormalized: role.nameNormalized })
                : null;
            let exempted = [];
            if (patch.permissions) {
              validateKeys(after);
              const { added } = diffKeys(before, after);
              await assertCombinationAllowed(tx, actor, { keys: after, before, added });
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
            const keyDiff = diffKeys(before, after);
            const nameChanged = checked && checked.name !== role.name;
            const descriptionChanged =
              patch.description !== undefined && patch.description !== (role.description ?? "");
            if (
              rolesEnabled &&
              !nameChanged &&
              !descriptionChanged &&
              keyDiff.added.length === 0 &&
              keyDiff.removed.length === 0
            )
              return role; // nothing to change: no new version, no revision, no audit entry
            const data = {
              ...(checked ? { name: checked.name } : {}),
              ...(patch.description !== undefined ? { description: patch.description } : {}),
            };
            if (rolesEnabled) await ensureBaseline(tx, role);
            const next = await repository.update(
              {
                tenantId: actor.tenantId,
                id: roleId,
                data,
                nameNormalized: checked?.normalized,
                permissionKeys: patch.permissions ? after : undefined,
                expectedVersion: rolesEnabled ? role.version : undefined,
              },
              tx,
            );
            if (!next) throw new NotFoundError();
            if (rolesEnabled)
              await repository.insertRevision(
                {
                  tenantId: actor.tenantId,
                  roleId,
                  version: next.version,
                  name: next.name,
                  description: next.description,
                  permissionKeys: after,
                  changeKind: "updated",
                  userId: actor.userId,
                },
                tx,
              );
            const renamedOnly =
              rolesEnabled &&
              nameChanged &&
              !descriptionChanged &&
              keyDiff.added.length === 0 &&
              keyDiff.removed.length === 0;
            await audit.tenant.record(
              entry(
                actor,
                renamedOnly ? AUDIT_ACTIONS.ROLE_RENAMED : AUDIT_ACTIONS.ROLE_UPDATED,
                roleId,
                {
                  changes: {
                    ...(patch.name || patch.description !== undefined
                      ? {
                          before: { name: role.name, description: role.description },
                          after: { name: next.name, description: next.description },
                        }
                      : {}),
                    permissions: keyDiff,
                    ...(rolesEnabled ? { keysBefore: before, keysAfter: after } : {}),
                  },
                  ...(rolesEnabled || options.approval?.requestId
                    ? {
                        metadata: {
                          ...(rolesEnabled
                            ? { versionBefore: role.version, versionAfter: next.version }
                            : {}),
                          ...(options.approval?.requestId
                            ? {
                                adminChangeRequestId: options.approval.requestId,
                                approvedByUserId: options.approval.approvedByUserId,
                              }
                            : {}),
                        },
                      }
                    : {}),
                },
              ),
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
        if (updated[PENDING_APPROVAL]) return updated;
        return (await withUsage(actorIn, [updated]))[0];
      } catch (error) {
        throw mapUniqueViolation(error);
      }
    },

    /** Blocked with 409 ROLE_IN_USE while any assignment exists (module on: with the counts, under the grant lock, with a revision row). */
    async delete(actorIn, roleId) {
      if (!rolesEnabled) {
        const role = await requireVisible(actorIn, roleId);
        rolePolicy.assertCustom(role);
        try {
          return await authz.transaction(async (tx) => {
            if ((await repository.countAssignments({ tenantId: actorIn.tenantId, roleId }, tx)) > 0)
              throw inUse();
            await repository.delete({ tenantId: actorIn.tenantId, id: roleId }, tx);
            await audit.tenant.record(
              entry(actorIn, AUDIT_ACTIONS.ROLE_DELETED, roleId, {
                changes: { before: { name: role.name, permissions: keysOf(role) } },
              }),
              { tx },
            );
            await emit(tx, actorIn, IDENTITY_EVENT_TYPES.ROLE_DELETED, roleId);
            return { deleted: true };
          });
        } catch (error) {
          // An assignment created after the count hits the foreign key (ON DELETE RESTRICT).
          throw error?.code === "P2003" ? inUse() : error;
        }
      }
      try {
        return await authz.grantTransaction(actorIn, async (tx, actor) => {
          const role = await requireVisible(actor, roleId, tx);
          rolePolicy.assertCustom(role);
          const usage = (
            await repository.usage(
              { tenantId: actor.tenantId, roleIds: [roleId], now: clock() },
              tx,
            )
          ).get(roleId);
          if (usage.assignmentCount > 0) throw inUse(usageCounts(usage));
          await ensureBaseline(tx, role);
          await repository.insertRevision(
            {
              tenantId: actor.tenantId,
              roleId,
              version: role.version + 1,
              name: role.name,
              description: role.description,
              permissionKeys: keysOf(role),
              changeKind: "deleted",
              userId: actor.userId,
            },
            tx,
          );
          await repository.delete({ tenantId: actor.tenantId, id: roleId }, tx);
          await audit.tenant.record(
            entry(actor, AUDIT_ACTIONS.ROLE_DELETED, roleId, {
              changes: { before: { name: role.name, permissions: keysOf(role) } },
              metadata: { versionBefore: role.version },
            }),
            { tx },
          );
          await emit(tx, actor, IDENTITY_EVENT_TYPES.ROLE_DELETED, roleId);
          return { deleted: true };
        });
      } catch (error) {
        throw error?.code === "P2003" ? inUse() : error;
      }
    },

    /**
     * Impact preview (read-only): who is affected by replacing the role's keys with `permissions` (the current set when absent), which keys
     * are added and removed, which people would GAIN a privileged key or LOSE a key they hold only through this role, and whether the
     * change needs a second administrator. Counts and key names only; nothing is written. Bounded by 10,000 assignment rows.
     * @param {any} actor @param {string} roleId @param {{ permissions?: string[] }} input
     */
    async impact(actor, roleId, input) {
      const role = await requireVisible(actor, roleId);
      rolePolicy.assertCustom(role);
      const tenantId = actor.tenantId;
      const rows = await repository.countAssignmentRows({ tenantId, roleId });
      if (rows > MAX_PREVIEW_ASSIGNMENTS)
        throw new AppError(
          ERROR_CODES.PREVIEW_TOO_LARGE,
          "This role has too many assignments to preview.",
          { details: { assignmentCount: rows } },
        );
      const before = keysOf(role);
      const after = input.permissions ? [...new Set(input.permissions)].sort() : before;
      validateKeys(after);
      const { added, removed } = diffKeys(before, after);
      const now = clock();
      const { userIds, groupIds } = await repository.liveHolders({ tenantId, roleId, now });
      const privilegedAdded = privilegedKeysIn(added);
      const heldPrivileged = await repository.keysHeldElsewhere({
        tenantId,
        roleId,
        userIds,
        keys: privilegedAdded,
        now,
      });
      const gaining = [...userIds].filter((id) =>
        privilegedAdded.some((k) => !heldPrivileged.get(id).has(k)),
      ).length;
      const heldRemoved = await repository.keysHeldElsewhere({
        tenantId,
        roleId,
        userIds,
        keys: removed,
        now,
      });
      const losing = [...userIds].filter((id) =>
        removed.some((k) => !heldRemoved.get(id).has(k)),
      ).length;
      const { tenantKeys, workspaceKeys } = partitionPermissionKeys(added);
      const notGrantable = findUngrantableKeys(
        actor.permissions,
        { tenantKeys, workspaceKeys },
        { scope: "tenant" },
      );
      return toImpactDto({
        role,
        affected: { users: userIds.size, groups: groupIds.length },
        added,
        removed,
        privilegedAdded,
        gaining,
        losing,
        notGrantable,
        requiresApproval: privilegedAdded.length > 0 && rows > 0 && (gate?.enabled?.() ?? false),
        warnings: roleKeyWarnings(after),
      });
    },

    /** Revision history, newest first, each row with the keys added and removed against the revision before it. A deleted role's history is still readable. */
    async revisions(actor, roleId, query) {
      const tenantId = actor.tenantId;
      const role = await repository.findVisible({ tenantId, id: roleId });
      if (!role && (await repository.countRevisions({ tenantId, roleId })) === 0)
        throw new NotFoundError();
      const { rows, totalItems } = await repository.listRevisions({
        tenantId,
        roleId,
        page: query.page,
        pageSize: query.pageSize,
      });
      const items = rows
        .slice(0, query.pageSize)
        .map((row, index) => toRevisionDto(row, rows[index + 1]));
      return toPage({ items, totalItems }, query);
    },

    /**
     * Moves every assignment of the role (direct, through groups, tenant and workspace scope) to `replacementRoleId`, then deletes the
     * role, in ONE transaction under the tenant grant lock. The actor must be allowed to grant every key of the replacement to every
     * subject (the grant rule, self rules included); the last administrator stays (409 LAST_TENANT_ADMIN); a replacement that newly
     * confers a privileged key is filed for a second administrator instead (`{ [PENDING_APPROVAL]: request }`, nothing changed).
     * @param {any} actorIn @param {string} roleId @param {{ replacementRoleId: string, expectedVersion?: number, reason?: string }} input
     * @param {{ tx?: any, skipApproval?: boolean, approval?: { requestId: string | null, approvedByUserId: string | null } }} [options]
     */
    async reassignAndDelete(actorIn, roleId, input, options = {}) {
      const run = options.tx
        ? (fn) => fn(options.tx, actorIn)
        : (fn) => authz.grantTransaction(actorIn, fn, { keepAdministrator: true });
      const base = {
        operation: "role.reassign_delete",
        targetType: "role",
        targetId: roleId,
        metadata: { replacementRoleId: input.replacementRoleId },
      };
      const result = await refusals.guard(actorIn, base, ({ grant }) =>
        run(async (tx, actor) => {
          // the SAME preconditions, cap and grant rule as `reassignPreview` (one implementation: they cannot drift)
          const { role, replacement, assignments } = await loadReassignContext(
            actor,
            roleId,
            input,
            tx,
            { checkVersion: true },
          );
          assertReassignCap(assignments);
          const { replacementKeys, exemptions } = await assertReassignGrantable({
            actor,
            replacement,
            assignments,
            grant,
            client: tx,
          });
          // second administrator (SPEC 7.2): the replacement newly confers a privileged key on tenant-scope holders
          const newlyPrivileged = newlyPrivilegedOf(role, replacementKeys);
          if (
            gate &&
            !options.skipApproval &&
            newlyPrivileged.length > 0 &&
            assignments.some((a) => a.row.scopeType === "tenant")
          ) {
            const screened = await gate.screen({
              tx,
              actor,
              privilegedKeys: newlyPrivileged,
              reason: input.reason,
              operation: reassignOperation(roleId, input.replacementRoleId),
            });
            if (screened.mode === "pending")
              return { [PENDING_APPROVAL]: toPendingApprovalDto(screened.request) };
          }
          const now = clock();
          const counts = { moved: 0, merged: 0 };
          for (const a of assignments) {
            const outcome = await repository.moveAssignment(
              {
                tenantId: actor.tenantId,
                kind: a.kind,
                assignment: a.row,
                replacementRoleId: replacement.id,
                now,
              },
              tx,
            );
            counts[outcome] += 1;
            await audit.tenant.record(
              {
                tenantId: actor.tenantId,
                actorUserId: actor.userId,
                action: AUDIT_ACTIONS.ROLE_ASSIGNMENT_UPDATED,
                targetType: "role_assignment",
                targetId: a.row.id,
                workspaceId: a.row.workspaceId ?? undefined,
                correlationId: actor.requestId,
                ipAddress: actor.ip,
                changes: {
                  before: { roleId },
                  after: { roleId: replacement.id },
                },
                metadata: {
                  via: "role_reassign_delete",
                  outcome,
                  subjectType: a.kind,
                  subjectId: a.subjectId,
                  scopeType: a.row.scopeType,
                },
              },
              { tx },
            );
            await events.emit(tx, actor, {
              type: IDENTITY_EVENT_TYPES.ROLE_ASSIGNMENT_UPDATED,
              subject: { type: "role_assignment", id: a.row.id },
              workspaceId: a.row.workspaceId ?? undefined,
              payload: {
                assignmentId: a.row.id,
                subjectType: a.kind,
                subjectId: a.subjectId,
                roleId: replacement.id,
                scopeType: a.row.scopeType,
                workspaceId: a.row.workspaceId ?? null,
              },
            });
          }
          for (const { a, exempted } of exemptions)
            await recordGrantExemption({
              audit,
              tx,
              actor,
              exempted,
              via: "role_reassign",
              subject: { type: a.kind, id: a.subjectId },
              workspaceId: a.row.workspaceId ?? undefined,
            });
          await ensureBaseline(tx, role);
          await repository.insertRevision(
            {
              tenantId: actor.tenantId,
              roleId,
              version: role.version + 1,
              name: role.name,
              description: role.description,
              permissionKeys: keysOf(role),
              changeKind: "deleted",
              userId: actor.userId,
            },
            tx,
          );
          await repository.delete({ tenantId: actor.tenantId, id: roleId }, tx);
          await audit.tenant.record(
            entry(actor, AUDIT_ACTIONS.ROLE_REASSIGNED_DELETED, roleId, {
              changes: { before: { name: role.name, permissions: keysOf(role) } },
              metadata: {
                versionBefore: role.version,
                replacementRoleId: replacement.id,
                replacementName: replacement.name,
                moved: counts.moved,
                merged: counts.merged,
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
          await emit(tx, actor, IDENTITY_EVENT_TYPES.ROLE_DELETED, roleId);
          return { deleted: true, replacementRoleId: replacement.id, ...counts };
        }),
      );
      return result;
    },

    /**
     * Reassign-and-delete PREVIEW (read-only: nothing is written, nothing is audited, no lock is taken; a read like `impact`). It runs the
     * very preconditions, cap and grant rule of the action (`loadReassignContext`, `assertReassignCap`, `assertReassignGrantable`, the gate's
     * `decide`) and reports the FIRST refusal the action would answer with (`refusal`: HTTP status and stable code; the grant-rule refusal also
     * names the keys the caller cannot grant, which only a `role.manage` holder can reach), or `needs_approval` (the action would answer
     * 202) or `ready`. Preconditions that are request errors (unknown or built-in role, same role, unknown replacement) throw the action's
     * own 404 / 400. The people are NAMED (capped at 200, `total` and `truncated`); the last-administrator floor is predicted from the
     * administrators who would remain once this role's assignments (and the role) are gone.
     * @param {any} actor @param {string} roleId @param {{ replacementRoleId: string }} input
     */
    async reassignPreview(actor, roleId, input) {
      const tenantId = actor.tenantId;
      const { role, replacement, assignments } = await loadReassignContext(
        actor,
        roleId,
        input,
        undefined,
        { checkVersion: false },
      );
      let refusal = null;
      let outcome = "ready";
      let waiver = false;
      let replacementKeys = keysOf(replacement);
      try {
        assertReassignCap(assignments);
        ({ replacementKeys } = await assertReassignGrantable({
          actor,
          replacement,
          assignments,
          grant: namingGrant,
        }));
        const newlyPrivileged = newlyPrivilegedOf(role, replacementKeys);
        let pending = false;
        if (
          gate &&
          newlyPrivileged.length > 0 &&
          assignments.some((a) => a.row.scopeType === "tenant")
        ) {
          const { mode } = await gate.decide({
            actor,
            privilegedKeys: newlyPrivileged,
            operation: reassignOperation(roleId, input.replacementRoleId),
          });
          if (mode === "self_refused")
            throw new ForbiddenError(
              "A privileged grant to yourself needs another administrator.",
              { details: { reason: ADMIN_CHANGE_REASONS.SELF_GRANT_NEEDS_APPROVER } },
            );
          pending = mode === "pending";
          waiver = mode === "waiver";
        }
        if (pending) outcome = "needs_approval";
        else if (await leavesNoAdministrator(tenantId, roleId, replacementKeys))
          throw new AppError(
            ERROR_CODES.LAST_TENANT_ADMIN,
            "The tenant must keep at least one administrator.",
          );
      } catch (error) {
        if (!(error instanceof AppError)) throw error;
        outcome = "refused";
        refusal = {
          status: error.statusCode,
          code: error.code,
          reason: error.details?.reason ?? null,
          message: error.message,
          ...(error.details?.missingKeys
            ? {
                missingKeys: error.details.missingKeys,
                missingCount: error.details.missingKeys.length,
              }
            : {}),
          ...(error.details?.assignmentCount !== undefined
            ? { assignmentCount: error.details.assignmentCount }
            : {}),
        };
      }
      const overCap = assignments.length > MAX_REASSIGN_ASSIGNMENTS;
      const newlyPrivileged = newlyPrivilegedOf(role, replacementKeys);
      const gaining = overCap
        ? new Set()
        : await usersGaining({ tenantId, roleId, keys: newlyPrivileged });
      const members = overCap
        ? { total: 0, entries: [] }
        : await repository.describeAffected({
            tenantId,
            assignments,
            limit: MAX_PREVIEW_MEMBERS,
          });
      return toReassignPreviewDto({
        role,
        replacement,
        assignments,
        members: {
          total: members.total,
          entries: members.entries.map((e) => ({
            ...e,
            gainsPrivileged: e.scope === "tenant" && gaining.has(e.userId),
          })),
        },
        gainingKeys: newlyPrivileged,
        gainingUsers: gaining.size,
        outcome,
        refusal,
        singleAdministratorWaiver: waiver,
      });
    },
  });

  return service;
}

const zeroUsage = {
  assignmentCount: 0,
  userAssignmentCount: 0,
  groupCount: 0,
  workspaceAssignmentCount: 0,
  memberCount: 0,
};
