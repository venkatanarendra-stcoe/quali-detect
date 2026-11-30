import { ERROR_CODES, QUEUE_NAMES, createEventEnvelope } from "@qmentisai/contracts";
import {
  ACCESS_POLICY_SCHEMA_VERSION,
  can,
  canonicalOperationJson,
  canonicalizeAccessValues,
  compareEffectivePolicies,
  computeEffectivePolicy,
  hasSecretShape,
  parseAccessValues,
} from "@qmentisai/shared";
import { AUDIT_ACTIONS } from "../../../audit/actions.js";
import { PASSWORD_POLICY } from "../../../auth/password.js";
import {
  AppError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from "../../../errors/app-error.js";
import { toPage } from "../../../lib/http.js";
import { PENDING_APPROVAL } from "../../admin-changes/services/gate.js";
import { ACCESS_DOMAIN, EVENT_TYPES, TENANT_SCOPE_KEY } from "../constants/index.js";
import { toExplainerDto, toPolicyDto, toVersionDto, toWriteResultDto } from "../mappers/index.js";

const domain = ACCESS_DOMAIN;
const scope = Object.freeze({
  type: /** @type {const} */ ("tenant"),
  workspaceId: null,
  key: TENANT_SCOPE_KEY,
});

/** Codes of a refused WRITE that are audited as `policy.floor_violation_denied` (after the refused transaction rolled back). */
const AUDITED_REFUSALS = new Set([
  ERROR_CODES.POLICY_BELOW_FLOOR,
  ERROR_CODES.POLICY_VALUE_NOT_SUPPORTED,
]);

/** @param {unknown} a @param {unknown} b */
const sameJson = (a, b) => canonicalOperationJson(a ?? {}) === canonicalOperationJson(b ?? {});

const refusalError = (code, message, details) => new AppError(code, message, { details });

/**
 * The read-only platform settings listed beside the Access fields: they are NOT policy fields and cannot be written (the reason says why).
 * The values come from the real constants and configuration (never a secret).
 * @param {any} config
 * @returns {Array<{ id: string, label: string, value: string, reason: string }>}
 */
export function platformSettingsOf(config) {
  const login = config?.auth?.throttle?.login;
  const settings = [
    {
      id: "passwordLength",
      label: "Password length",
      value: `${PASSWORD_POLICY.minLength} to ${PASSWORD_POLICY.maxLength} characters, no composition rules`,
      reason:
        "A person has one password for every organization they belong to, so one organization cannot set a weaker or a stronger rule for a credential it does not own.",
    },
    {
      id: "passwordChecks",
      label: "Password checks",
      value: "Rejected when it contains the email name or is on the common-password list",
      reason: "Part of the platform's sign-in provider; the same for every organization.",
    },
  ];
  if (login)
    settings.push({
      id: "signInThrottle",
      label: "Sign-in throttling",
      value: `${login.freeAttempts} free attempts, then a growing delay from ${login.baseDelaySeconds} seconds up to ${login.capSeconds} seconds; no hard lock`,
      reason:
        "Sign-in happens before any organization is known, so a per-organization rule could lock a person out of another organization.",
    });
  if (config?.auth?.sessionTtlSeconds)
    settings.push({
      id: "sessionLifetime",
      label: "Session limits (platform)",
      value: `${Math.round(config.auth.sessionTtlSeconds / 3600)} hours in total, ${Math.round((config.auth.idleTimeoutSeconds ?? 0) / 60)} minutes idle`,
      reason:
        "The limits every session follows today. The two session fields above are saved but nothing applies them yet.",
    });
  return settings;
}

/**
 * Access policy use cases (Phase 4, AS_BUILT_P4A.md): read, explain, validate (dry run), write (a tightening at once, a relaxation as a
 * second-administrator request), reset and the execution of an approved relaxation. It mirrors the Approval service for ONE scope: the
 * tenant (the domain has no workspace override). The tenant and the user come from the session only.
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createPolicyRepository>, reader: ReturnType<typeof import("./reader.js").createPolicyReader>,
 *   audit: any, authz: any, outbox: any, gate: ReturnType<typeof import("../../admin-changes/services/gate.js").createAdminChangeGate>, config: any, clock?: () => Date }} deps
 */
export function createAccessPolicyService({
  repository,
  reader,
  audit,
  authz,
  outbox,
  gate,
  config,
  clock = () => new Date(),
}) {
  /** Structure, then reserved values, then the floors: the typed refusal of a body's `values` (nothing is read or written yet). */
  function parseValues(rawValues) {
    const parsed = parseAccessValues(rawValues);
    if (parsed.ok) return canonicalizeAccessValues(parsed.values);
    if (parsed.kind === "invalid")
      throw new ValidationError(
        parsed.issues.map((i) => ({
          path: `values${i.path ? `.${i.path}` : ""}`,
          code: i.code,
          message: i.message,
        })),
        { source: "body" },
      );
    if (parsed.kind === "unsupported")
      throw refusalError(
        ERROR_CODES.POLICY_VALUE_NOT_SUPPORTED,
        "A value in this policy is not available yet.",
        { reason: "not_supported_yet", ...parsed.issues[0], issues: parsed.issues },
      );
    throw refusalError(
      ERROR_CODES.POLICY_BELOW_FLOOR,
      "A value in this policy is weaker than the platform floor.",
      { reason: "below_floor", ...parsed.issues[0], issues: parsed.issues },
    );
  }

  function assertNote(note) {
    if (typeof note === "string" && hasSecretShape(note))
      throw new ValidationError(
        [
          {
            path: "changeNote",
            code: "invalid",
            message: "The note must not contain a credential.",
            reason: "credential_shape",
          },
        ],
        { source: "body" },
      );
  }

  /** The canonical next values, the effective policies before and after, the classification and whether anything changes. */
  async function evaluate({ tenantId, canonical, client }) {
    const currentRow = await repository.findTenantRow({ tenantId, domain }, client);
    const before = computeEffectivePolicy({ domain, tenantValues: currentRow?.values });
    const after = computeEffectivePolicy({ domain, tenantValues: canonical });
    return {
      currentRow,
      currentVersion: currentRow?.version ?? 0,
      next: canonical,
      before,
      after,
      classification: compareEffectivePolicies(before, after),
      noop: sameJson(currentRow?.values, canonical),
    };
  }

  async function auditRefusal(actor, error) {
    if (error instanceof AppError && AUDITED_REFUSALS.has(error.code))
      await audit.tenant.recordSafe({
        tenantId: actor.tenantId,
        actorUserId: actor.userId,
        action: AUDIT_ACTIONS.POLICY_FLOOR_VIOLATION_DENIED,
        targetType: "tenant_policy",
        targetId: actor.tenantId,
        correlationId: actor.requestId,
        ipAddress: actor.ip,
        metadata: {
          domain,
          scopeKey: scope.key,
          code: error.code,
          fields: (error.details?.issues ?? []).map((i) => i.field),
        },
      });
    throw error;
  }

  /** The persisted part of a write: row, version, audit, event. Runs inside the caller's transaction. */
  async function persist({
    tx,
    actor,
    evaluation,
    note,
    expectedVersion,
    adminChangeRequestId,
    approvedByUserId,
    waiver,
    conflictCode,
    reset = false,
    viaFlagOff = false,
  }) {
    const tenantId = actor.tenantId;
    const now = clock();
    const { currentRow, next, classification } = evaluation;
    const version = (currentRow?.version ?? 0) + 1;
    const conflict = () =>
      refusalError(
        conflictCode,
        conflictCode === ERROR_CODES.POLICY_VERSION_CHANGED
          ? "The policy changed since this relaxation was requested."
          : "The policy was changed by someone else: reload it and try again.",
        { currentVersion: currentRow?.version ?? 0, expectedVersion },
      );
    const base = {
      tenantId,
      domain,
      values: next,
      schemaVersion: ACCESS_POLICY_SCHEMA_VERSION,
      userId: actor.userId,
      now,
    };
    try {
      if (!currentRow) await repository.createTenantRow(base, tx);
      else if ((await repository.updateTenantRow({ ...base, expectedVersion }, tx)) === 0)
        throw conflict();
    } catch (error) {
      if (error?.code === "P2002") throw conflict(); // two first writes: the primary key picked one
      throw error;
    }
    await repository.insertVersion(
      {
        tenantId,
        scopeKey: scope.key,
        domain,
        version,
        schemaVersion: ACCESS_POLICY_SCHEMA_VERSION,
        values: next,
        userId: actor.userId,
        note,
        adminChangeRequestId,
        now,
      },
      tx,
    );
    await audit.tenant.record(
      {
        tenantId,
        actorUserId: actor.userId,
        action: reset ? AUDIT_ACTIONS.POLICY_ACCESS_RESET : AUDIT_ACTIONS.POLICY_ACCESS_UPDATED,
        targetType: "tenant_policy",
        targetId: tenantId,
        correlationId: actor.requestId,
        ipAddress: actor.ip,
        changes: { before: currentRow?.values ?? {}, after: next },
        metadata: {
          domain,
          scopeKey: scope.key,
          version,
          previousVersion: currentRow?.version ?? 0,
          changeNote: note,
          tightened: classification.tightened,
          relaxed: classification.relaxed,
          ...(adminChangeRequestId ? { adminChangeRequestId, approvedByUserId } : {}),
          ...(waiver ? { singleAdminWaiver: true } : {}),
          ...(reset ? { reset: true } : {}),
          ...(viaFlagOff ? { viaFlagOff: true } : {}),
        },
      },
      { tx },
    );
    await outbox.enqueue(tx, {
      queue: QUEUE_NAMES.NOTIFICATION,
      message: createEventEnvelope({
        messageId: `policy-updated-${tenantId}-${scope.key}-${domain}-${version}`,
        type: EVENT_TYPES.UPDATED,
        schemaVersion: 1,
        tenantId,
        ...(actor.requestId && /^[A-Za-z0-9._-]{1,128}$/.test(actor.requestId)
          ? { correlationId: actor.requestId }
          : {}),
        initiator: { type: "user", id: actor.userId },
        subject: { type: "policy", id: tenantId },
        payload: { domain, scopeKey: scope.key, version },
      }),
    });
    return version;
  }

  const lock = (tx, tenantId) => repository.lockTenantRow({ tenantId, domain }, tx);
  const requireManage = (fresh) => {
    if (!can(fresh.permissions, "access_policy.manage")) throw new ForbiddenError();
  };
  const result = (evaluation, { changed, version }) =>
    toWriteResultDto({
      changed,
      version,
      policy: evaluation.after,
      classification: evaluation.classification,
      scope,
      values: evaluation.next,
    });
  const staleConflict = (evaluation, expectedVersion) =>
    refusalError(
      ERROR_CODES.POLICY_VERSION_CONFLICT,
      "The policy was changed by someone else: reload it and try again.",
      { currentVersion: evaluation.currentVersion, expectedVersion },
    );

  /** Files the relaxation request (or applies it under the single-administrator waiver). */
  async function screenRelaxation({ tx, fresh, evaluation, note, reset }) {
    const screened = await gate.screenPolicyRelaxation({
      tx,
      actor: fresh,
      reason: note,
      operation: {
        type: "policy_relaxation",
        domain,
        scopeType: "tenant",
        workspaceId: null,
        baseVersion: evaluation.currentVersion,
        nextValues: evaluation.next,
        ...(reset ? { reset: true } : {}),
      },
    });
    return screened;
  }

  return Object.freeze({
    /** The internal reader (the surface the enforcement points call). */
    getEffectiveAccessPolicy: reader.getEffectiveAccessPolicy,

    /** The tenant Access policy with its effective policy and version summary (`tenant_policy.view`). @param {any} actor */
    async get(actor) {
      const tenantId = actor.tenantId;
      const view = await reader.getEffectiveAccessPolicy({ tenantId });
      const row = view.rows.tenant;
      const [count, latest] = await Promise.all([
        repository.countVersions({ tenantId, scopeKey: scope.key, domain }),
        repository.latestVersion({ tenantId, scopeKey: scope.key, domain }),
      ]);
      const names = await repository.memberNames({
        tenantId,
        userIds: [row?.updatedByUserId, latest?.createdByUserId].filter(Boolean),
      });
      return toPolicyDto({
        row,
        scope,
        policy: view,
        versions: view.versions,
        summary: { count, latest },
        names,
        platformSettings: platformSettingsOf(config),
      });
    },

    /** The version history, newest first. @param {any} actor @param {{ page: number, pageSize: number }} query */
    async listVersions(actor, query) {
      const page = await repository.listVersions({
        tenantId: actor.tenantId,
        scopeKey: scope.key,
        domain,
        page: query.page,
        pageSize: query.pageSize,
      });
      const names = await repository.memberNames({
        tenantId: actor.tenantId,
        userIds: [...new Set(page.items.map((r) => r.createdByUserId))],
      });
      return toPage(
        { items: page.items.map((row) => toVersionDto(row, names)), totalItems: page.totalItems },
        query,
      );
    },

    /** The explainer: per field the effective value and why, plus the read-only platform settings. @param {any} actor */
    async explain(actor) {
      const view = await reader.getEffectiveAccessPolicy({ tenantId: actor.tenantId });
      return toExplainerDto({
        policy: view,
        workspaceId: null,
        versions: view.versions,
        platformSettings: platformSettingsOf(config),
      });
    },

    /**
     * RESETS the stored values to the floor defaults (an empty values object, a new version row), the way back from a policy. Does NOT depend
     * on `IAA_POLICY_ACCESS_ENABLED`. Undoing anything tightened is a relaxation: a second administrator's approval (202), the single-administrator
     * waiver, a no-op `200 { changed: false }` when already at the defaults, and, with `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` OFF, applied directly by
     * the `access_policy.manage` holder and audited with `viaFlagOff: true`.
     * @param {any} actor @param {{ body: { expectedVersion: number, changeNote: string } }} input
     */
    async reset(actor, { body }) {
      const tenantId = actor.tenantId;
      try {
        assertNote(body.changeNote);
        return await authz.grantTransaction(actor, async (tx, fresh) => {
          requireManage(fresh);
          await lock(tx, tenantId);
          const evaluation = await evaluate({ tenantId, canonical: {}, client: tx });
          if (evaluation.currentVersion !== body.expectedVersion)
            throw staleConflict(evaluation, body.expectedVersion);
          if (evaluation.noop)
            return result(evaluation, { changed: false, version: evaluation.currentVersion });
          let waiver = false;
          let viaFlagOff = false;
          if (evaluation.classification.relaxation) {
            if (config?.iaa?.adminChangeApprovalEnabled !== true) viaFlagOff = true;
            else {
              const screened = await screenRelaxation({
                tx,
                fresh,
                evaluation,
                note: body.changeNote,
                reset: true,
              });
              if (screened.mode === "pending") return { [PENDING_APPROVAL]: screened.request };
              waiver = true;
            }
          }
          const version = await persist({
            tx,
            actor: fresh,
            evaluation,
            note: body.changeNote,
            expectedVersion: body.expectedVersion,
            waiver,
            reset: true,
            viaFlagOff,
            conflictCode: ERROR_CODES.POLICY_VERSION_CONFLICT,
          });
          return result(evaluation, { changed: true, version });
        });
      } catch (error) {
        return auditRefusal(actor, error);
      }
    },

    /**
     * Dry run of a write: the same validation and classification as the write, nothing locked, written or audited. A refusal is reported as
     * `valid: false` with its stable code, never thrown.
     * @param {any} actor @param {{ values: object, expectedVersion?: number, changeNote?: string }} body
     */
    async validate(actor, body) {
      const refused = (error) => {
        if (error instanceof AppError)
          return {
            valid: false,
            errors: [{ code: error.code, message: error.message, details: error.details ?? null }],
          };
        throw error;
      };
      try {
        assertNote(body.changeNote);
        const canonical = parseValues(body.values);
        const evaluation = await evaluate({ tenantId: actor.tenantId, canonical });
        const relaxation = evaluation.classification.relaxation && !evaluation.noop;
        return {
          valid: true,
          errors: [],
          scope: "tenant",
          workspaceId: null,
          currentVersion: evaluation.currentVersion,
          versionMatches:
            body.expectedVersion === undefined
              ? null
              : body.expectedVersion === evaluation.currentVersion,
          changed: !evaluation.noop,
          relaxation,
          requiresSecondAdministrator: relaxation,
          wouldRespond: relaxation ? 202 : 200,
          satisfiable: true,
          tightened: evaluation.classification.tightened,
          relaxed: evaluation.classification.relaxed,
          values: evaluation.next,
          effective: { values: evaluation.after.values, clamped: evaluation.after.clamped },
        };
      } catch (error) {
        return refused(error);
      }
    },

    /**
     * Writes the policy (`PUT`). `values` replaces the stored values (a field left out returns to its floor default). In ONE transaction under
     * the tenant grant lock and a row lock: a stale `expectedVersion` is `409 POLICY_VERSION_CONFLICT`; a no-op writes nothing; a TIGHTENING
     * commits at once (row, version row, audit, event); a RELAXATION (adding a domain, clearing the list, raising a ceiling, removing a limit, or a
     * mix) files a `policy_relaxation` request (`{ [PENDING_APPROVAL]: request }`, the controller answers 202) unless this is a one-administrator
     * tenant (audited waiver, applied at once). A refusal by a floor or a reserved value is audited after the rollback.
     * @param {any} actor @param {{ body: { values: object, expectedVersion: number, changeNote: string } }} input
     */
    async write(actor, { body }) {
      const tenantId = actor.tenantId;
      try {
        assertNote(body.changeNote);
        const canonical = parseValues(body.values);
        return await authz.grantTransaction(actor, async (tx, fresh) => {
          requireManage(fresh);
          await lock(tx, tenantId);
          const evaluation = await evaluate({ tenantId, canonical, client: tx });
          if (evaluation.currentVersion !== body.expectedVersion)
            throw staleConflict(evaluation, body.expectedVersion);
          if (evaluation.noop)
            return result(evaluation, { changed: false, version: evaluation.currentVersion });
          let waiver = false;
          if (evaluation.classification.relaxation) {
            if (config?.iaa?.adminChangeApprovalEnabled !== true)
              throw new ConflictError(
                "A relaxation needs a second administrator, and the second-administrator approval is not enabled.",
                { details: { reason: "relaxation_requires_admin_change_approval" } },
              );
            const screened = await screenRelaxation({
              tx,
              fresh,
              evaluation,
              note: body.changeNote,
              reset: false,
            });
            if (screened.mode === "pending") return { [PENDING_APPROVAL]: screened.request };
            waiver = true;
          }
          const version = await persist({
            tx,
            actor: fresh,
            evaluation,
            note: body.changeNote,
            expectedVersion: body.expectedVersion,
            waiver,
            conflictCode: ERROR_CODES.POLICY_VERSION_CONFLICT,
          });
          return result(evaluation, { changed: true, version });
        });
      } catch (error) {
        return auditRefusal(actor, error);
      }
    },

    /**
     * Executes an APPROVED `policy_relaxation` of this domain in the approval's transaction (the executor of the admin-change service). `actor` is
     * the REQUESTER with permissions re-resolved now. Re-validated against the then-current row and the floors: a moved version is
     * `POLICY_VERSION_CHANGED` (the request fails, nothing is written); values the floors no longer allow are `policy_invalid`.
     * @param {any} actor @param {any} operation @param {any} tx @param {{ requestId: string, approvedByUserId: string, reason?: string }} context
     */
    async applyApproved(actor, operation, tx, context) {
      const tenantId = actor.tenantId;
      requireManage(actor);
      if (operation.scopeType !== "tenant") throw new NotFoundError();
      const canonical = parseValues(operation.nextValues);
      await lock(tx, tenantId);
      const evaluation = await evaluate({ tenantId, canonical, client: tx });
      if (evaluation.currentVersion !== operation.baseVersion)
        throw refusalError(
          ERROR_CODES.POLICY_VERSION_CHANGED,
          "The policy changed since this relaxation was requested: review it again.",
          { currentVersion: evaluation.currentVersion, baseVersion: operation.baseVersion },
        );
      if (evaluation.noop) return { changed: false };
      const version = await persist({
        tx,
        actor,
        evaluation,
        note: context.reason ?? "Policy relaxation approved by a second administrator.",
        expectedVersion: operation.baseVersion,
        adminChangeRequestId: context.requestId,
        approvedByUserId: context.approvedByUserId,
        conflictCode: ERROR_CODES.POLICY_VERSION_CHANGED,
        reset: operation.reset === true,
      });
      return { changed: true, version };
    },

    /**
     * What an approver sees of a pending relaxation: the fields it relaxes or tightens, effective now versus proposed, and whether the policy
     * moved since the request was filed.
     * @param {string} tenantId @param {any} operation @param {any} [client]
     */
    async describeRelaxation(tenantId, operation, client) {
      const currentRow = await repository.findTenantRow({ tenantId, domain }, client);
      const before = computeEffectivePolicy({ domain, tenantValues: currentRow?.values });
      const after = computeEffectivePolicy({ domain, tenantValues: operation.nextValues });
      const classification = compareEffectivePolicies(before, after);
      return {
        workspaceName: null,
        currentVersion: currentRow?.version ?? 0,
        stale: (currentRow?.version ?? 0) !== operation.baseVersion,
        relaxed: classification.relaxed,
        tightened: classification.tightened,
        changes: [...classification.relaxed, ...classification.tightened].map((field) => ({
          field,
          from: before.provenance[field].effective,
          to: after.provenance[field].effective,
        })),
      };
    },
  });
}
