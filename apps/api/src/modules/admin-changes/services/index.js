import { ERROR_CODES } from "@qmentisai/contracts";
import {
  ADMIN_CHANGE_AVAILABLE_KINDS,
  ADMIN_CHANGE_REASONS,
  PRIVILEGED_PERMISSION_KEYS,
  accessLimitsOf,
  can,
  policyRelaxationOperationSchema,
  privilegedGrantOperationSchema,
  privilegedKeysIn,
} from "@qmentisai/shared";
import { AUDIT_ACTIONS } from "../../../audit/actions.js";
import {
  AppError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from "../../../errors/app-error.js";
import { toPage } from "../../../lib/http.js";
import { EVENT_TYPES } from "../constants/index.js";
import { toAdminChangeDto, toOperationSummary } from "../mappers/index.js";
import { hashOperation } from "./gate.js";

/** The key that lets a person make each kind of change through its own endpoint (re-checked for the requester at approval). */
const REQUIRED_KEY = Object.freeze({
  assign_role: "role_assignment.manage_tenant",
  group_member_add: "group.manage",
  role_keys_add: "role.manage",
  role_reassign_delete: "role.manage",
  policy_relaxation: "approval_policy.manage",
});

/** The key the REQUESTER must still hold to execute an operation: a policy relaxation is made with the key of its domain. @param {{ type: string, domain?: string }} operation */
const requiredKeyOf = (operation) =>
  operation.type === "policy_relaxation" && operation.domain === "access"
    ? "access_policy.manage"
    : REQUIRED_KEY[operation.type];

/** Thrown inside a probe so the savepoint is rolled back and nothing persists. */
class ProbeDone extends Error {}

/** The failure code a re-validation error maps to (a stable, safe code; never the message of the refusal). @param {unknown} error */
export function failureCodeOf(error) {
  if (!(error instanceof AppError)) return null;
  switch (error.code) {
    case ERROR_CODES.ROLE_ESCALATION:
      return "requester_lacks_permission";
    case ERROR_CODES.RESOURCE_NOT_FOUND:
      return "target_not_found";
    case ERROR_CODES.VALIDATION_FAILED:
      return "invalid_operation";
    case ERROR_CODES.FORBIDDEN:
    case ERROR_CODES.LAST_TENANT_ADMIN:
      return "guard_refused";
    case ERROR_CODES.CONFLICT:
      return "conflict";
    case ERROR_CODES.POLICY_VERSION_CHANGED:
      return "policy_version_changed";
    case ERROR_CODES.POLICY_BELOW_FLOOR:
    case ERROR_CODES.POLICY_VALUE_NOT_SUPPORTED:
    case ERROR_CODES.WORKSPACE_WEAKER_THAN_TENANT:
    case ERROR_CODES.POLICY_UNSATISFIABLE:
      return "policy_invalid";
    case ERROR_CODES.POLICY_VIOLATION:
      // an approved privileged grant whose expiry no longer satisfies the Access policy (the only POLICY_VIOLATION an executor can raise)
      return "policy_privileged_expiry";
    default:
      return null;
  }
}

/**
 * Admin change requests (SPEC 7.2): list, read, file, approve, reject, withdraw, and the access summary. Approval re-validates the whole
 * operation at execution time and runs the grant in the SAME transaction as the status change (a refused re-validation marks the
 * request `failed` in that transaction and executes nothing). The tenant and the user come from the session only.
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createAdminChangeRepository>, gate: ReturnType<typeof import("./gate.js").createAdminChangeGate>,
 *   authz: any, audit: any,
 *   executors: Record<string, (actor: any, operation: any, tx: any, context: { requestId: string, approvedByUserId: string, reason?: string }) => Promise<unknown>>,
 *   policies?: { describeRelaxation: (tenantId: string, operation: any, client?: any) => Promise<any>, getEffectiveAccessPolicy?: (input: { tenantId: string, client?: any }) => Promise<{ values: Record<string, any> }> },
 *   clock?: () => Date }} deps
 */
export function createAdminChangeService({
  repository,
  gate,
  authz,
  audit,
  executors,
  policies,
  clock = () => new Date(),
}) {
  const target = (id) => ({ targetType: "admin_change_request", targetId: id });
  const entry = (actor, action, id, metadata) => ({
    tenantId: actor.tenantId,
    actorUserId: actor.userId,
    action,
    ...target(id),
    correlationId: actor.requestId,
    ipAddress: actor.ip,
    metadata,
  });
  const holds = (actor, key) => can(actor.permissions, key);

  /** The keys an operation would confer, resolved from the CURRENT state of the objects it names (null when an object is gone). */
  async function conferredKeys(operation, tenantId, client) {
    switch (operation.type) {
      case "assign_role": {
        const role = await repository.findRole({ tenantId, id: operation.roleId }, client);
        return role ? privilegedKeysIn(role.permissions.map((p) => p.permissionKey)) : null;
      }
      case "group_member_add": {
        const keys = await repository.liveGroupAssignmentKeys(
          { tenantId, groupId: operation.groupId, now: clock() },
          client,
        );
        return privilegedKeysIn(keys);
      }
      case "role_keys_add": {
        const role = await repository.findRole({ tenantId, id: operation.roleId }, client);
        if (!role) return null;
        const inUse =
          (await repository.countAssignments({ tenantId, roleId: role.id }, client)) > 0;
        return inUse ? privilegedKeysIn(operation.addedKeys) : [];
      }
      case "role_reassign_delete": {
        const [role, replacement] = await Promise.all([
          repository.findRole({ tenantId, id: operation.roleId }, client),
          repository.findRole({ tenantId, id: operation.replacementRoleId }, client),
        ]);
        if (!role || !replacement) return null;
        const had = new Set(role.permissions.map((p) => p.permissionKey));
        return privilegedKeysIn(
          replacement.permissions.map((p) => p.permissionKey).filter((k) => !had.has(k)),
        );
      }
      default:
        return null;
    }
  }

  async function operationNames(tenantId, operation, client) {
    const names = {};
    if (operation.type === "assign_role") {
      const role = await repository.findRole({ tenantId, id: operation.roleId }, client);
      names.roleName = role?.name;
      names.privilegedKeys = role
        ? privilegedKeysIn(role.permissions.map((p) => p.permissionKey))
        : [];
      if (operation.subjectType === "user")
        names.subjectName = (
          await repository.findMember({ tenantId, userId: operation.subjectId }, client)
        )?.user.name;
      else
        names.subjectName = (
          await repository.findGroup({ tenantId, id: operation.subjectId }, client)
        )?.name;
    } else if (operation.type === "group_member_add") {
      names.groupName = (
        await repository.findGroup({ tenantId, id: operation.groupId }, client)
      )?.name;
      names.userName = (
        await repository.findMember({ tenantId, userId: operation.userId }, client)
      )?.user.name;
      names.privilegedKeys = await conferredKeys(operation, tenantId, client);
    } else if (operation.type === "role_keys_add") {
      names.roleName = (
        await repository.findRole({ tenantId, id: operation.roleId }, client)
      )?.name;
    } else if (operation.type === "policy_relaxation" && policies) {
      names.policyChange = await policies.describeRelaxation(tenantId, operation, client);
    } else if (operation.type === "role_reassign_delete") {
      names.roleName = (
        await repository.findRole({ tenantId, id: operation.roleId }, client)
      )?.name;
      names.replacementRoleName = (
        await repository.findRole({ tenantId, id: operation.replacementRoleId }, client)
      )?.name;
      names.privilegedKeys = await conferredKeys(operation, tenantId, client);
    }
    return names;
  }

  /** `canDecide` and the machine reason why not, for the CALLER (the client shows them; it never decides). */
  async function decisionFor(actor, row, client) {
    const no = (cannotDecideReason) => ({ canDecide: false, cannotDecideReason });
    if (row.status !== "pending") return no("not_pending");
    if (row.expiresAt <= clock()) return no("expired");
    if (!holds(actor, "admin_change.approve")) return no("no_permission");
    if (row.requestedByUserId === actor.userId) return no("requester");
    const operation = row.operation;
    const affected = await gate.affectedUserIds(operation, actor.tenantId, client);
    if (row.subjectUserId === actor.userId || affected.has(actor.userId)) return no("grantee");
    return { canDecide: true, cannotDecideReason: null };
  }

  async function toDto(actor, row, client) {
    const operation = toOperationSummary(
      row.operation,
      await operationNames(actor.tenantId, row.operation, client),
    );
    return toAdminChangeDto(row, {
      operation,
      decision: await decisionFor(actor, row, client),
      isRequester: row.requestedByUserId === actor.userId,
    });
  }

  /** Marks one due request expired (audit and event in the same transaction); returns whether this call did it. */
  async function expireOne(actorLike, row, tx) {
    const now = clock();
    const changed = await repository.transition(
      { tenantId: actorLike.tenantId, id: row.id, data: { status: "expired", decidedAt: now } },
      tx,
    );
    if (changed === 0) return false;
    await audit.tenant.record(
      {
        tenantId: actorLike.tenantId,
        action: AUDIT_ACTIONS.ADMIN_CHANGE_EXPIRED,
        ...target(row.id),
        metadata: { kind: row.kind },
      },
      { tx },
    );
    await gate.publish(tx, {
      tenantId: actorLike.tenantId,
      type: EVENT_TYPES.DECIDED,
      id: row.id,
      initiator: { type: "system", id: "admin-change-expiry" },
      payload: { requestId: row.id, kind: row.kind, status: "expired", decidedByUserId: null },
    });
    return true;
  }

  /** Lazy expiry (no scheduler job in this release): every read of the module first moves the tenant's due requests to `expired`. */
  async function expireDue(tenantId) {
    const due = await repository.findDue({ tenantId, now: clock() });
    if (due.length === 0) return;
    await authz.transaction(async (tx) => {
      for (const row of due) await expireOne({ tenantId }, row, tx);
    });
  }

  /** Runs `fn` against a savepoint that is always rolled back: the same checks as the real execution, no effect. */
  async function probe(tx, fn) {
    await tx.$executeRawUnsafe("SAVEPOINT admin_change_probe");
    try {
      await fn();
      throw new ProbeDone();
    } catch (error) {
      await tx.$executeRawUnsafe("ROLLBACK TO SAVEPOINT admin_change_probe");
      if (!(error instanceof ProbeDone)) throw error;
    }
  }

  const requireRow = async (tenantId, id, client) => {
    const row = await repository.findById({ tenantId, id }, client);
    if (!row) throw new NotFoundError();
    return row;
  };
  /** A request is visible to approvers and to its own requester; anyone else sees a 404. */
  const assertVisible = (actor, row) => {
    if (!holds(actor, "admin_change.approve") && row.requestedByUserId !== actor.userId)
      throw new NotFoundError();
  };

  return Object.freeze({
    /** @param {any} actor @param {{ status?: string, sort: any, page: number, pageSize: number }} query */
    async list(actor, query) {
      await expireDue(actor.tenantId);
      const approver = holds(actor, "admin_change.approve");
      const page = await repository.list({
        tenantId: actor.tenantId,
        status: query.status,
        requestedByUserId: approver ? undefined : actor.userId,
        sort: query.sort,
        page: query.page,
        pageSize: query.pageSize,
      });
      const items = await Promise.all(page.items.map((row) => toDto(actor, row)));
      return toPage({ items, totalItems: page.totalItems }, query);
    },

    async get(actor, id) {
      await expireDue(actor.tenantId);
      const row = await requireRow(actor.tenantId, id);
      assertVisible(actor, row);
      return toDto(actor, row);
    },

    /**
     * Files a `privileged_grant` explicitly (`POST /admin-change-requests`). The operation is validated, then checked exactly as the
     * approval will check it (a probe that rolls back), and must really be privileged; with no eligible approver the request is refused
     * (the direct endpoint of the grant applies the one-administrator waiver, never this route).
     * @param {any} actor @param {{ kind: string, operation: any, reason: string }} body
     */
    async create(actor, { kind, operation: rawOperation, reason }) {
      if (!ADMIN_CHANGE_AVAILABLE_KINDS.includes(kind))
        throw new ValidationError(
          [
            {
              path: "kind",
              code: "not_available",
              message: "This kind of request is not available yet.",
              reason: ADMIN_CHANGE_REASONS.KIND_NOT_AVAILABLE,
            },
          ],
          { source: "body" },
        );
      const parsed = privilegedGrantOperationSchema.safeParse(rawOperation);
      if (!parsed.success)
        throw new ValidationError(
          parsed.error.issues.map((i) => ({
            path: ["operation", ...i.path].join("."),
            code: i.code,
            message: i.message,
          })),
          { source: "body" },
        );
      const operation = parsed.data;
      return authz.grantTransaction(actor, async (tx, fresh) => {
        // a person files only a change they could make themselves through its own endpoint
        if (!can(fresh.permissions, REQUIRED_KEY[operation.type])) throw new ForbiddenError();
        const keys = await conferredKeys(operation, fresh.tenantId, tx);
        if (keys === null) throw new NotFoundError();
        if (keys.length === 0)
          throw new ValidationError(
            [
              {
                path: "operation",
                code: "not_privileged",
                message: "This change does not need a second administrator; make it directly.",
                reason: ADMIN_CHANGE_REASONS.NOT_PRIVILEGED,
              },
            ],
            { source: "body" },
          );
        await probe(tx, () =>
          executors[operation.type](fresh, operation, tx, {
            requestId: null,
            approvedByUserId: null,
          }),
        );
        const affected = await gate.affectedUserIds(operation, fresh.tenantId, tx);
        const approvers = await authz.findApproverIds(fresh.tenantId, tx);
        const eligible = [...approvers].filter((id) => id !== fresh.userId && !affected.has(id));
        if (eligible.length === 0)
          throw new ConflictError("No other administrator can approve this change.", {
            details: { reason: ADMIN_CHANGE_REASONS.NO_ELIGIBLE_APPROVER },
          });
        const existing = await repository.findPendingByHash(
          {
            tenantId: fresh.tenantId,
            requestedByUserId: fresh.userId,
            operationHash: hashOperation(operation),
          },
          tx,
        );
        const row =
          existing ?? (await gate.createRequest({ tx, actor: fresh, kind, operation, reason }));
        return toDto(fresh, row, tx);
      });
    },

    /**
     * Approve (`decision: "approve"`) or reject. Idempotent for the same decider. SOD: the decider is neither the requester nor the
     * grantee nor anyone who would receive the privilege (a refusal is `403 separation_of_duties`, audited). Approval is bound to
     * `operationHash`, re-validates everything and executes in this transaction.
     * @param {any} actor @param {string} id @param {{ decision: "approve" | "reject", operationHash?: string, note?: string }} input
     */
    async decide(actor, id, { decision, operationHash, note }) {
      /** Marks the request failed (committed with this transaction) and reports the code after the commit. */
      const markFailed = async (fresh, row, tx, failureCode) => {
        await repository.transition(
          {
            tenantId: fresh.tenantId,
            id,
            data: {
              status: "failed",
              decidedByUserId: fresh.userId,
              decidedAt: clock(),
              failureCode,
            },
          },
          tx,
        );
        await audit.tenant.record(
          entry(fresh, AUDIT_ACTIONS.ADMIN_CHANGE_FAILED, id, { kind: row.kind, failureCode }),
          { tx },
        );
        await gate.publish(tx, {
          tenantId: fresh.tenantId,
          type: EVENT_TYPES.DECIDED,
          id,
          initiator: { type: "user", id: fresh.userId },
          correlationId: fresh.requestId,
          payload: {
            requestId: id,
            kind: row.kind,
            status: "failed",
            decidedByUserId: fresh.userId,
          },
        });
        return { failed: failureCode };
      };
      const outcome = await (async () => {
        try {
          return await authz.grantTransaction(actor, async (tx, fresh) => {
            await repository.lockById({ tenantId: fresh.tenantId, id }, tx);
            const row = await repository.findById({ tenantId: fresh.tenantId, id }, tx);
            if (!row) throw new NotFoundError();
            const wanted = decision === "approve" ? "approved" : "rejected";
            if (row.status === wanted && row.decidedByUserId === fresh.userId)
              return { dto: await toDto(fresh, row, tx) }; // idempotent repeat
            if (row.status === "pending" && row.expiresAt <= clock()) {
              await expireOne(fresh, row, tx);
              return { expired: true };
            }
            if (row.status !== "pending")
              throw new AppError(
                ERROR_CODES.ADMIN_CHANGE_NOT_PENDING,
                "This request is no longer pending.",
                {
                  details: { status: row.status },
                },
              );
            // separation of duties, by user id (never by role): the second layer above the database trigger
            const affected = await gate.affectedUserIds(row.operation, fresh.tenantId, tx);
            if (
              fresh.userId === row.requestedByUserId ||
              fresh.userId === row.subjectUserId ||
              affected.has(fresh.userId)
            )
              throw new ForbiddenError(
                "You cannot decide a change that you requested or that grants you access.",
                {
                  details: { reason: ADMIN_CHANGE_REASONS.SEPARATION_OF_DUTIES },
                },
              );
            const now = clock();
            if (decision === "reject") {
              await repository.transition(
                {
                  tenantId: fresh.tenantId,
                  id,
                  data: {
                    status: "rejected",
                    decidedByUserId: fresh.userId,
                    decidedAt: now,
                    decisionNote: note,
                  },
                },
                tx,
              );
              await audit.tenant.record(
                entry(fresh, AUDIT_ACTIONS.ADMIN_CHANGE_REJECTED, id, {
                  kind: row.kind,
                  operationType: row.operation.type,
                }),
                { tx },
              );
              await gate.publish(tx, {
                tenantId: fresh.tenantId,
                type: EVENT_TYPES.DECIDED,
                id,
                initiator: { type: "user", id: fresh.userId },
                correlationId: fresh.requestId,
                payload: {
                  requestId: id,
                  kind: row.kind,
                  status: "rejected",
                  decidedByUserId: fresh.userId,
                },
              });
              return { dto: await toDto(fresh, await requireRow(fresh.tenantId, id, tx), tx) };
            }
            // ---- approve: bound to the operation, re-validated, executed here ----
            const stored = row.operation;
            if (hashOperation(stored) !== row.operationHash)
              return markFailed(fresh, row, tx, "operation_tampered");
            if (operationHash !== row.operationHash)
              throw new ConflictError("The request changed since you reviewed it.", {
                details: { reason: ADMIN_CHANGE_REASONS.OPERATION_HASH_MISMATCH },
              });
            const parsed = (
              row.kind === "policy_relaxation"
                ? policyRelaxationOperationSchema
                : privilegedGrantOperationSchema
            ).safeParse(stored);
            if (!parsed.success) return markFailed(fresh, row, tx, "invalid_operation");
            const principal = await repository.loadPrincipal(
              { tenantId: fresh.tenantId, userId: row.requestedByUserId },
              tx,
            );
            if (
              !principal ||
              principal.membership.status !== "active" ||
              principal.user.status !== "active"
            )
              return markFailed(fresh, row, tx, "requester_inactive");
            const requester = {
              tenantId: fresh.tenantId,
              userId: row.requestedByUserId,
              requestId: fresh.requestId,
              ip: fresh.ip,
              permissions: await authz.resolveFor(principal, undefined, tx),
            };
            // the requester must STILL hold the key that lets a person make this change at all (demoted since they asked: failed)
            if (!can(requester.permissions, requiredKeyOf(parsed.data)))
              return markFailed(fresh, row, tx, "requester_lacks_permission");
            await tx.$executeRawUnsafe("SAVEPOINT admin_change_apply");
            try {
              await executors[parsed.data.type](requester, parsed.data, tx, {
                requestId: id,
                approvedByUserId: fresh.userId,
                reason: row.reason,
              });
            } catch (error) {
              await tx.$executeRawUnsafe("ROLLBACK TO SAVEPOINT admin_change_apply");
              const code = failureCodeOf(error);
              if (!code) throw error;
              return markFailed(fresh, row, tx, code);
            }
            await repository.transition(
              {
                tenantId: fresh.tenantId,
                id,
                data: {
                  status: "approved",
                  decidedByUserId: fresh.userId,
                  decidedAt: now,
                  executedAt: now,
                },
              },
              tx,
            );
            await audit.tenant.record(
              entry(fresh, AUDIT_ACTIONS.ADMIN_CHANGE_APPROVED, id, {
                kind: row.kind,
                operationType: stored.type,
                operationHash: row.operationHash,
                requestedByUserId: row.requestedByUserId,
              }),
              { tx },
            );
            await gate.publish(tx, {
              tenantId: fresh.tenantId,
              type: EVENT_TYPES.DECIDED,
              id,
              initiator: { type: "user", id: fresh.userId },
              correlationId: fresh.requestId,
              payload: {
                requestId: id,
                kind: row.kind,
                status: "approved",
                decidedByUserId: fresh.userId,
              },
            });
            return { dto: await toDto(fresh, await requireRow(fresh.tenantId, id, tx), tx) };
          });
        } catch (error) {
          if (
            error instanceof ForbiddenError &&
            error.details?.reason === ADMIN_CHANGE_REASONS.SEPARATION_OF_DUTIES
          )
            await audit.tenant.recordSafe(
              entry(actor, AUDIT_ACTIONS.ADMIN_CHANGE_APPROVAL_DENIED, id, {
                reason: ADMIN_CHANGE_REASONS.SEPARATION_OF_DUTIES,
                decision,
              }),
            );
          throw error;
        }
      })();
      if (outcome.expired)
        throw new AppError(ERROR_CODES.ADMIN_CHANGE_EXPIRED, "This request has expired.");
      if (outcome.failed === "policy_version_changed")
        throw new AppError(
          ERROR_CODES.POLICY_VERSION_CHANGED,
          "The policy changed since this relaxation was requested: review it again.",
          {
            details: {
              reason: ADMIN_CHANGE_REASONS.REVALIDATION_FAILED,
              failureCode: outcome.failed,
            },
          },
        );
      if (outcome.failed)
        throw new ConflictError(
          "The change could not be applied: the situation changed since it was requested.",
          {
            details: {
              reason: ADMIN_CHANGE_REASONS.REVALIDATION_FAILED,
              failureCode: outcome.failed,
            },
          },
        );
      return outcome.dto;
    },

    /** The requester withdraws their own pending request (idempotent). @param {any} actor @param {string} id */
    async withdraw(actor, id) {
      const outcome = await authz.transaction(async (tx) => {
        await repository.lockById({ tenantId: actor.tenantId, id }, tx);
        const row = await repository.findById({ tenantId: actor.tenantId, id }, tx);
        if (!row) throw new NotFoundError();
        assertVisible(actor, row);
        if (row.requestedByUserId !== actor.userId)
          throw new ForbiddenError("Only the requester can withdraw a request.", {
            details: { reason: ADMIN_CHANGE_REASONS.NOT_REQUESTER },
          });
        if (row.status === "withdrawn") return { dto: await toDto(actor, row, tx) };
        if (row.status === "pending" && row.expiresAt <= clock()) {
          await expireOne(actor, row, tx);
          return { expired: true };
        }
        if (row.status !== "pending")
          throw new AppError(
            ERROR_CODES.ADMIN_CHANGE_NOT_PENDING,
            "This request is no longer pending.",
            {
              details: { status: row.status },
            },
          );
        await repository.transition(
          { tenantId: actor.tenantId, id, data: { status: "withdrawn", decidedAt: clock() } },
          tx,
        );
        await audit.tenant.record(
          entry(actor, AUDIT_ACTIONS.ADMIN_CHANGE_WITHDRAWN, id, {
            kind: row.kind,
            operationType: row.operation.type,
          }),
          { tx },
        );
        await gate.publish(tx, {
          tenantId: actor.tenantId,
          type: EVENT_TYPES.DECIDED,
          id,
          initiator: { type: "user", id: actor.userId },
          correlationId: actor.requestId,
          payload: { requestId: id, kind: row.kind, status: "withdrawn", decidedByUserId: null },
        });
        return { dto: await toDto(actor, await requireRow(actor.tenantId, id, tx), tx) };
      });
      if (outcome.expired)
        throw new AppError(ERROR_CODES.ADMIN_CHANGE_EXPIRED, "This request has expired.");
      return outcome.dto;
    },

    /**
     * The read-only access summary (SPEC 11, T-09): who holds the privileged keys (directly, through a role or through a group), who
     * holds an approval decision key, how many administrators and approvers exist (the last-administrator count), and whether the
     * tenant is in the one-administrator situation.
     * @param {any} actor
     */
    async accessSummary(actor) {
      const now = clock();
      const tenantId = actor.tenantId;
      const [admins, approvers, counts, pendingRequests, privilegedRows, approvalRows] =
        await Promise.all([
          authz.findAdministratorIds(tenantId),
          authz.findApproverIds(tenantId),
          repository.activeMemberCounts({ tenantId }),
          repository.countPending({ tenantId }),
          repository.holdersOfKeys({ tenantId, keys: PRIVILEGED_PERMISSION_KEYS, now }),
          repository.holdersOfKeys({
            tenantId,
            keys: ["approval.approve", "approval.reject"],
            now,
          }),
        ]);
      const everyone = [...new Set([...privilegedRows, ...approvalRows].map((r) => r.userId))];
      const members = new Map(
        (await repository.activeMembers({ tenantId, userIds: everyone })).map((m) => [m.userId, m]),
      );
      const fold = (rows, shape) => {
        const byUser = new Map();
        for (const row of rows) {
          const member = members.get(row.userId);
          if (!member) continue; // not an active member: holds nothing in practice
          if (!byUser.has(row.userId))
            byUser.set(row.userId, {
              userId: row.userId,
              name: member.name,
              email: member.email,
              grants: [],
            });
          byUser.get(row.userId).grants.push(shape(row));
        }
        return [...byUser.values()].sort((a, b) => a.name.localeCompare(b.name));
      };
      // the EFFECTIVE Access limits, so the invite and assign-role dialogs show them (one reader call per request)
      const accessPolicy = policies?.getEffectiveAccessPolicy
        ? accessLimitsOf((await policies.getEffectiveAccessPolicy({ tenantId })).values)
        : accessLimitsOf({});
      return {
        approvalEnabled: gate.enabled(),
        administratorCount: admins.size,
        approverCount: approvers.size,
        otherApproverCount: [...approvers].filter((id) => id !== actor.userId).length,
        singleAdministrator: admins.size <= 1,
        activeMembers: counts.active,
        pendingInvitations: counts.invited,
        pendingAdminChanges: pendingRequests,
        privilegedKeys: [...PRIVILEGED_PERMISSION_KEYS],
        accessPolicy,
        privilegedHolders: fold(
          privilegedRows.filter((r) => r.scopeType === "tenant"),
          (r) => ({
            key: r.key,
            via: r.via,
          }),
        ),
        approvalKeyHolders: fold(approvalRows, (r) => ({
          key: r.key,
          scopeType: r.scopeType,
          workspaceId: r.workspaceId,
          via: r.via,
        })),
      };
    },
  });
}
