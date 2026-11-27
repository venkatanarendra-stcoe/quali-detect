import { createHash } from "node:crypto";
import { QUEUE_NAMES, createEventEnvelope } from "@qmentisai/contracts";
import {
  ADMIN_CHANGE_DEFAULT_TTL_HOURS,
  ADMIN_CHANGE_REASONS,
  canonicalOperationJson,
  privilegedKeysIn,
} from "@qmentisai/shared";
import { AUDIT_ACTIONS } from "../../../audit/actions.js";
import { ForbiddenError } from "../../../errors/app-error.js";
import { EVENT_TYPES } from "../constants/index.js";
import { createPolicyRepository } from "../../policies/repositories/index.js";
import { createPolicyReader } from "../../policies/services/reader.js";
import { createAdminChangeRepository } from "../repositories/index.js";

/**
 * Marker key of a grant endpoint's result: the grant was NOT executed, an admin change request was filed instead and the endpoint
 * answers `202` with `result[PENDING_APPROVAL]` (the request summary).
 */
export const PENDING_APPROVAL = Symbol.for("qmentisai.pendingApproval");

/** SHA-256 hex of the canonical JSON of an operation: the approval is bound to exactly this operation. @param {unknown} operation */
export const hashOperation = (operation) =>
  createHash("sha256").update(canonicalOperationJson(operation)).digest("hex");

/**
 * The gate every privileged-grant path calls (second-administrator approval, SPEC 7.2) and the writer of a request row. Shared by the
 * role-assignment, group and role services (each builds its own gate over the same repository functions) and by the admin-change
 * service. It never executes a grant: it decides `direct` (not privileged, or the approval flag is off), `waiver` (privileged but the
 * tenant has no other eligible approver: recorded, then the caller proceeds) or `pending` (a request was filed in the caller's
 * transaction: the caller must return `{ [PENDING_APPROVAL]: request }` and commit).
 * `ttlHours(tenantId, tx)` (optional) is the lifetime of a new request in hours: the effective `adminChangeTtlHours` (A7) of the Approval policy;
 * absent, the platform default of 72 applies.
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createAdminChangeRepository>, authz: any, audit: any, outbox: any, config: any, clock?: () => Date,
 *   ttlHours?: (tenantId: string, tx?: any) => Promise<number> }} deps
 */
export function createAdminChangeGate({
  repository,
  authz,
  audit,
  outbox,
  config,
  clock = () => new Date(),
  ttlHours,
}) {
  const enabled = () => config?.iaa?.adminChangeApprovalEnabled === true;

  /** Everyone who would receive a privilege through `operation` (re-read at every use: groups and role holders change). */
  async function affectedUserIds(operation, tenantId, tx) {
    switch (operation.type) {
      case "assign_role":
        return new Set(
          operation.subjectType === "user"
            ? [operation.subjectId]
            : await repository.groupMemberIds({ tenantId, groupId: operation.subjectId }, tx),
        );
      case "group_member_add":
        return new Set([operation.userId]);
      case "role_keys_add":
      case "role_reassign_delete":
        return repository.roleHolderIds({ tenantId, roleId: operation.roleId, now: clock() }, tx);
      default:
        return new Set();
    }
  }

  /** The single person who receives the privilege, for the `subject_user_id` column (null for groups and roles). */
  const subjectUserOf = (operation) =>
    operation.type === "assign_role" && operation.subjectType === "user"
      ? operation.subjectId
      : operation.type === "group_member_add"
        ? operation.userId
        : null;

  async function publish(tx, { tenantId, type, id, suffix, initiator, payload, correlationId }) {
    await outbox.enqueue(tx, {
      queue: QUEUE_NAMES.NOTIFICATION,
      message: createEventEnvelope({
        messageId: `${type.replaceAll(".", "-")}-${id}${suffix ? `-${suffix}` : ""}`,
        type,
        schemaVersion: 1,
        tenantId,
        correlationId:
          correlationId && /^[A-Za-z0-9._-]{1,128}$/.test(correlationId)
            ? correlationId
            : undefined,
        initiator,
        subject: { type: "admin_change_request", id },
        payload,
      }),
    });
  }

  /**
   * Files a request in `tx`: the row, its audit entry and its outbox event commit together.
   * @param {{ tx: any, actor: { tenantId: string, userId: string, requestId?: string, ip?: string }, kind: string, operation: any, reason: string }} input
   */
  async function createRequest({ tx, actor, kind, operation, reason }) {
    const now = clock();
    const operationHash = hashOperation(operation);
    const ttl = (await ttlHours?.(actor.tenantId, tx)) ?? ADMIN_CHANGE_DEFAULT_TTL_HOURS;
    const row = await repository.create(
      {
        tenantId: actor.tenantId,
        data: {
          kind,
          requestedByUserId: actor.userId,
          subjectUserId: subjectUserOf(operation),
          operation,
          operationHash,
          reason,
          createdAt: now,
          expiresAt: new Date(now.getTime() + ttl * 3600 * 1000),
        },
      },
      tx,
    );
    await audit.tenant.record(
      {
        tenantId: actor.tenantId,
        actorUserId: actor.userId,
        action: AUDIT_ACTIONS.ADMIN_CHANGE_REQUESTED,
        targetType: "admin_change_request",
        targetId: row.id,
        correlationId: actor.requestId,
        ipAddress: actor.ip,
        metadata: {
          kind,
          operationType: operation.type,
          operationHash,
          subjectUserId: row.subjectUserId,
          privilegedKeys:
            operation.type === "role_keys_add" ? privilegedKeysIn(operation.addedKeys) : undefined,
          ...(operation.type === "policy_relaxation"
            ? {
                policyDomain: operation.domain,
                scopeType: operation.scopeType,
                workspaceId: operation.workspaceId,
                baseVersion: operation.baseVersion,
              }
            : {}),
        },
      },
      { tx },
    );
    await publish(tx, {
      tenantId: actor.tenantId,
      type: EVENT_TYPES.REQUESTED,
      id: row.id,
      initiator: { type: "user", id: actor.userId },
      correlationId: actor.requestId,
      payload: {
        requestId: row.id,
        kind,
        requestedByUserId: actor.userId,
        subjectUserId: row.subjectUserId,
      },
    });
    return row;
  }

  /**
   * READ-ONLY decision (writes nothing): what `screen` would do for a grant that confers `privilegedKeys`. `direct` (not privileged or the
   * flag is off), `self_refused` (privileged, no eligible approver and the actor is among those who would receive it), `waiver`
   * (privileged, no eligible approver, the actor not affected) or `pending` (an eligible approver exists: a request would be filed).
   * `screen` calls it, so the preview of a grant and the grant itself cannot disagree.
   * @param {{ tx?: any, actor: { tenantId: string, userId: string }, privilegedKeys: readonly string[], operation: any }} input
   * @returns {Promise<{ mode: "direct" | "self_refused" | "waiver" | "pending" }>}
   */
  async function decide({ tx, actor, privilegedKeys, operation }) {
    if (!enabled() || privilegedKeys.length === 0) return { mode: "direct" };
    const affected = await affectedUserIds(operation, actor.tenantId, tx);
    const approvers = await authz.findApproverIds(actor.tenantId, tx);
    const eligible = [...approvers].filter((id) => id !== actor.userId && !affected.has(id));
    if (eligible.length > 0) return { mode: "pending" };
    return { mode: affected.has(actor.userId) ? "self_refused" : "waiver" };
  }

  /**
   * The gate of a policy RELAXATION (SPEC 6.4 point 4 and 5, 7.2): the one-administrator tenant (no approver other than the requester) applies
   * the change at once and records `admin_change.single_admin_waiver`; otherwise a `policy_relaxation` request is filed (an identical open
   * one of the same requester is returned instead of a duplicate). Call it inside the policy write's transaction, after validation.
   * @param {{ tx: any, actor: { tenantId: string, userId: string, requestId?: string, ip?: string }, operation: any, reason: string }} input
   * @returns {Promise<{ mode: "waiver" } | { mode: "pending", request: any }>}
   */
  async function screenPolicyRelaxation({ tx, actor, operation, reason }) {
    const approvers = await authz.findApproverIds(actor.tenantId, tx);
    const eligible = [...approvers].filter((id) => id !== actor.userId);
    if (eligible.length === 0) {
      await audit.tenant.record(
        {
          tenantId: actor.tenantId,
          actorUserId: actor.userId,
          action: AUDIT_ACTIONS.ADMIN_CHANGE_SINGLE_ADMIN_WAIVER,
          targetType: "admin_change_request",
          correlationId: actor.requestId,
          ipAddress: actor.ip,
          metadata: {
            reason: ADMIN_CHANGE_REASONS.NO_ELIGIBLE_APPROVER,
            operationType: operation.type,
            operationHash: hashOperation(operation),
            privilegedKeys: [],
            policyDomain: operation.domain,
            scopeType: operation.scopeType,
          },
        },
        { tx },
      );
      return { mode: "waiver" };
    }
    const existing = await repository.findPendingByHash(
      {
        tenantId: actor.tenantId,
        requestedByUserId: actor.userId,
        operationHash: hashOperation(operation),
      },
      tx,
    );
    const request =
      existing ??
      (await createRequest({ tx, actor, kind: "policy_relaxation", operation, reason }));
    return { mode: "pending", request };
  }

  return Object.freeze({
    enabled,
    screenPolicyRelaxation,
    decide,
    affectedUserIds,
    subjectUserOf,
    createRequest,
    publish,

    /**
     * Decides what happens to a grant that confers `privilegedKeys` (call it inside the grant's transaction, after the escalation
     * guard passed and before anything is written). `reason` is the requester's text (a default is used when the caller gave none).
     * @param {{ tx: any, actor: { tenantId: string, userId: string, requestId?: string, ip?: string }, privilegedKeys: readonly string[], operation: any, reason?: string }} input
     * @returns {Promise<{ mode: "direct" | "waiver" } | { mode: "pending", request: any }>}
     */
    async screen({ tx, actor, privilegedKeys, operation, reason }) {
      const { mode } = await decide({ tx, actor, privilegedKeys, operation });
      if (mode === "direct") return { mode };
      if (mode === "self_refused")
        throw new ForbiddenError("A privileged grant to yourself needs another administrator.", {
          details: { reason: ADMIN_CHANGE_REASONS.SELF_GRANT_NEEDS_APPROVER },
        });
      if (mode === "waiver") {
        // One-administrator tenant (SPEC 7.2 point 5): the change executes, recorded.
        await audit.tenant.record(
          {
            tenantId: actor.tenantId,
            actorUserId: actor.userId,
            action: AUDIT_ACTIONS.ADMIN_CHANGE_SINGLE_ADMIN_WAIVER,
            targetType: "admin_change_request",
            correlationId: actor.requestId,
            ipAddress: actor.ip,
            metadata: {
              reason: ADMIN_CHANGE_REASONS.NO_ELIGIBLE_APPROVER,
              operationType: operation.type,
              operationHash: hashOperation(operation),
              privilegedKeys: [...privilegedKeys],
            },
          },
          { tx },
        );
        return { mode: "waiver" };
      }
      const existing = await repository.findPendingByHash(
        {
          tenantId: actor.tenantId,
          requestedByUserId: actor.userId,
          operationHash: hashOperation(operation),
        },
        tx,
      );
      const request =
        existing ??
        (await createRequest({
          tx,
          actor,
          kind: "privileged_grant",
          operation,
          reason: reason ?? "Privileged grant requested through the administration screens.",
        }));
      return { mode: "pending", request };
    },
  });
}

/**
 * The gate a module plugin builds from the application context (`app`): the admin-change repository over the shared database client, the
 * authorization service, the audit writer, the outbox and the configuration. With the approval flag off the gate always answers `direct`.
 * @param {{ infra: { db: any }, authz: { service: any }, audit: any, outbox: any, config: any }} app
 */
export const createGateFromApp = (app) => {
  const reader = createPolicyReader({
    repository: createPolicyRepository({ db: app.infra.db }),
    audit: app.audit,
    config: app.config,
    logger: app.log,
  });
  return createAdminChangeGate({
    repository: createAdminChangeRepository({ db: app.infra.db }),
    authz: app.authz.service,
    audit: app.audit,
    outbox: app.outbox,
    config: app.config,
    ttlHours: async (tenantId, tx) =>
      (await reader.getEffectiveApprovalPolicy({ tenantId, client: tx })).values
        .adminChangeTtlHours,
  });
};
