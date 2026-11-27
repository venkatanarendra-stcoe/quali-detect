import { ERROR_CODES, QUEUE_NAMES, createEventEnvelope } from "@qmentisai/contracts";
import {
  MIN_APPROVALS,
  ROLE_COMBINATION_DECISION_KEYS,
  ROLE_COMBINATION_REVIEW_KEY,
  assertSatisfiable,
  can,
  canonicalOperationJson,
  canonicalizeApprovalValues,
  classifyChange,
  computeEffectivePolicy,
  compareEffectivePolicies,
  hasSecretShape,
  parseApprovalValues,
  requiredApprovalsOf,
  reviewApproveCombination,
  tightenAgainstTenant,
  APPROVAL_POLICY_SCHEMA_VERSION,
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
import { PENDING_APPROVAL } from "../../admin-changes/services/gate.js";
import { APPROVAL_DOMAIN, EVENT_TYPES, TENANT_SCOPE_KEY } from "../constants/index.js";
import { toExplainerDto, toPolicyDto, toVersionDto, toWriteResultDto } from "../mappers/index.js";

/** Codes of a refused WRITE that are audited as `policy.floor_violation_denied` (after the refused transaction rolled back). */
const AUDITED_REFUSALS = new Set([
  ERROR_CODES.POLICY_BELOW_FLOOR,
  ERROR_CODES.POLICY_VALUE_NOT_SUPPORTED,
  ERROR_CODES.WORKSPACE_WEAKER_THAN_TENANT,
  ERROR_CODES.POLICY_UNSATISFIABLE,
]);

/** @param {unknown} a @param {unknown} b */
const sameJson = (a, b) => canonicalOperationJson(a ?? {}) === canonicalOperationJson(b ?? {});

/** The most roles the review-and-approve scan lists (the count is still exact: `total`). */
export const ROLE_SCAN_CAP = 100;
const ROLE_SCAN_KEYS = Object.freeze([
  ROLE_COMBINATION_REVIEW_KEY,
  ...ROLE_COMBINATION_DECISION_KEYS,
]);

const scopeOf = (workspaceId) =>
  workspaceId
    ? { type: /** @type {const} */ ("workspace"), workspaceId, key: workspaceId }
    : { type: /** @type {const} */ ("tenant"), workspaceId: null, key: TENANT_SCOPE_KEY };

/**
 * Policy use cases for the Approval domain: read, explain, validate (dry run), write (tightening at once, relaxation as a second-administrator
 * request) and the execution of an approved relaxation. The tenant and the user come from the session only. See AS_BUILT_P3A.md.
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createPolicyRepository>, reader: ReturnType<typeof import("./reader.js").createPolicyReader>,
 *   audit: any, authz: any, outbox: any, gate: ReturnType<typeof import("../../admin-changes/services/gate.js").createAdminChangeGate>, config: any, clock?: () => Date }} deps
 */
export function createPolicyService({
  repository,
  reader,
  audit,
  authz,
  outbox,
  gate,
  config,
  clock = () => new Date(),
}) {
  const domain = APPROVAL_DOMAIN;
  const rowFor = (tenantId, scope, client) =>
    scope.type === "tenant"
      ? repository.findTenantRow({ tenantId, domain }, client)
      : repository.findWorkspaceRow({ tenantId, workspaceId: scope.workspaceId, domain }, client);

  /** A workspace of the caller's tenant, or the identical 404 (a workspace of another tenant is indistinguishable from a missing one). */
  async function requireWorkspace(tenantId, workspaceId, client) {
    const workspace = await repository.findWorkspace({ tenantId, workspaceId }, client);
    if (!workspace) throw new NotFoundError();
    return workspace;
  }

  const refusalError = (code, message, details) => new AppError(code, message, { details });

  /** Distinct holders of `approval.approve` in the workspaces a policy applies to: needed only once a second approval is supported. */
  const countEligibleApprovers = async () => {
    throw new Error(
      "countEligibleApprovers is not implemented: approvalsRequired is capped at SUPPORTED_MAX_APPROVALS = 1, so no policy needs the count yet.",
    );
  };

  /**
   * Structure, then unsupported values, then the floors: the typed refusal of a body's `values` (nothing is read or written yet).
   * @param {unknown} rawValues @param {{ workspace: boolean }} options
   */
  function parseValues(rawValues, { workspace }) {
    const parsed = parseApprovalValues(rawValues, { workspace });
    if (parsed.ok) return canonicalizeApprovalValues(parsed.values);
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

  /** A change note never carries a credential shape (the database CHECK says so too; this is the typed 400). */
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

  /**
   * Everything a write or a dry run needs, computed against the CURRENT rows read through `client`: the canonical next values, the effective
   * policies before and after, the classification and whether anything changes.
   */
  async function evaluate({ tenantId, scope, canonical, client }) {
    const tenantRow = await repository.findTenantRow({ tenantId, domain }, client);
    const currentRow =
      scope.type === "tenant"
        ? tenantRow
        : await repository.findWorkspaceRow(
            { tenantId, workspaceId: scope.workspaceId, domain },
            client,
          );
    let next = canonical;
    if (scope.type === "workspace") {
      const tenantEffective = computeEffectivePolicy({ domain, tenantValues: tenantRow?.values });
      const tightened = tightenAgainstTenant(canonical, tenantEffective);
      if (tightened.weaker.length > 0)
        throw refusalError(
          ERROR_CODES.WORKSPACE_WEAKER_THAN_TENANT,
          "A workspace policy can only be stricter than the organization's.",
          { reason: "weaker_than_tenant", ...tightened.weaker[0], issues: tightened.weaker },
        );
      next = tightened.values;
    }
    const compose = (values) =>
      scope.type === "tenant"
        ? computeEffectivePolicy({ domain, tenantValues: values })
        : computeEffectivePolicy({
            domain,
            tenantValues: tenantRow?.values,
            workspaceValues: values,
          });
    const before = compose(currentRow?.values);
    const after = compose(next);
    const classification = compareEffectivePolicies(before, after);
    const noop = sameJson(currentRow?.values, next);
    // Satisfiability (SPEC IAA-065): with `approvalsRequired` capped at 1 (SUPPORTED_MAX_APPROVALS) it can never fail today, and the clamp
    // makes the branch below unreachable; it stays so lifting the cap needs the counts and nothing else.
    if (requiredApprovalsOf(after) > MIN_APPROVALS)
      assertSatisfiable(after, { eligibleApprovers: await countEligibleApprovers() });
    return {
      tenantRow,
      currentRow,
      currentVersion: currentRow?.version ?? 0,
      next,
      before,
      after,
      classification,
      noop,
    };
  }

  /** Writes the audit refusal of a refused write (best effort, outside any transaction) and rethrows. */
  async function auditRefusal(actor, scope, error) {
    if (error instanceof AppError && AUDITED_REFUSALS.has(error.code))
      await audit.tenant.recordSafe({
        tenantId: actor.tenantId,
        actorUserId: actor.userId,
        action: AUDIT_ACTIONS.POLICY_FLOOR_VIOLATION_DENIED,
        targetType: scope.type === "tenant" ? "tenant_policy" : "workspace_policy_override",
        targetId: scope.type === "tenant" ? actor.tenantId : scope.workspaceId,
        ...(scope.type === "workspace" ? { workspaceId: scope.workspaceId } : {}),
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
    scope,
    evaluation,
    note,
    expectedVersion,
    adminChangeRequestId,
    approvedByUserId,
    waiver,
    conflictCode,
    reset = false,
    viaFlagOff = false,
    violatingRoleCount,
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
      schemaVersion: APPROVAL_POLICY_SCHEMA_VERSION,
      userId: actor.userId,
      now,
    };
    try {
      if (scope.type === "tenant") {
        if (!currentRow) await repository.createTenantRow(base, tx);
        else if ((await repository.updateTenantRow({ ...base, expectedVersion }, tx)) === 0)
          throw conflict();
      } else if (!currentRow)
        await repository.createWorkspaceRow({ ...base, workspaceId: scope.workspaceId }, tx);
      else if (
        (await repository.updateWorkspaceRow(
          { ...base, workspaceId: scope.workspaceId, expectedVersion },
          tx,
        )) === 0
      )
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
        schemaVersion: APPROVAL_POLICY_SCHEMA_VERSION,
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
        action:
          scope.type === "tenant"
            ? reset
              ? AUDIT_ACTIONS.POLICY_APPROVAL_RESET
              : AUDIT_ACTIONS.POLICY_APPROVAL_UPDATED
            : reset
              ? AUDIT_ACTIONS.POLICY_WORKSPACE_OVERRIDE_RESET
              : AUDIT_ACTIONS.POLICY_WORKSPACE_OVERRIDE_UPDATED,
        targetType: scope.type === "tenant" ? "tenant_policy" : "workspace_policy_override",
        targetId: scope.type === "tenant" ? tenantId : scope.workspaceId,
        ...(scope.type === "workspace" ? { workspaceId: scope.workspaceId } : {}),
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
          ...(violatingRoleCount !== undefined ? { violatingRoleCount } : {}),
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
        ...(scope.type === "workspace" ? { workspaceId: scope.workspaceId } : {}),
        ...(actor.requestId && /^[A-Za-z0-9._-]{1,128}$/.test(actor.requestId)
          ? { correlationId: actor.requestId }
          : {}),
        initiator: { type: "user", id: actor.userId },
        subject: { type: "policy", id: scope.type === "tenant" ? tenantId : scope.workspaceId },
        payload: { domain, scopeKey: scope.key, version },
      }),
    });
    return version;
  }

  /** The row (tenant or override) is locked for the rest of the transaction. */
  const lock = (tx, tenantId, scope) =>
    scope.type === "tenant"
      ? repository.lockTenantRow({ tenantId, domain }, tx)
      : repository.lockWorkspaceRow({ tenantId, workspaceId: scope.workspaceId, domain }, tx);

  /**
   * READ-ONLY scan of the roles that ALREADY combine `finding.review` with `approval.approve` or `approval.reject` (the review-and-approve rule A6):
   * the tenant's custom roles and the global built-in roles (marked), each with its conflicting keys and its number of active, unexpired
   * assignments in this tenant; custom roles first, then by name; at most ROLE_SCAN_CAP listed, `total` exact. It never changes anything.
   * @param {string} tenantId @param {any} [client]
   */
  async function scanReviewApproveRoles(tenantId, client) {
    const found = await repository.listRolesHoldingKeys({ tenantId, keys: ROLE_SCAN_KEYS }, client);
    const hits = found
      .map((role) => ({ ...role, keys: reviewApproveCombination(role.keys) }))
      .filter((role) => role.keys.length > 0)
      .sort(
        (a, b) =>
          (a.kind === "custom" ? 0 : 1) - (b.kind === "custom" ? 0 : 1) ||
          a.name.localeCompare(b.name, "en") ||
          a.roleId.localeCompare(b.roleId),
      );
    const listed = hits.slice(0, ROLE_SCAN_CAP);
    const counts = await repository.countActiveAssignments(
      { tenantId, roleIds: listed.map((r) => r.roleId), now: clock() },
      client,
    );
    return {
      total: hits.length,
      truncated: hits.length > ROLE_SCAN_CAP,
      roles: listed.map((r) => ({
        roleId: r.roleId,
        name: r.name,
        kind: r.kind,
        keys: r.keys,
        assignmentCount: counts.get(r.roleId) ?? 0,
      })),
    };
  }

  /** Whether an evaluated change turns the review-and-approve rule (A6) from off to on at the TENANT scope. */
  const turnsRoleRuleOn = (scope, evaluation) =>
    scope.type === "tenant" &&
    evaluation.before.values.forbidReviewApproveRoleCombination !== true &&
    evaluation.after.values.forbidReviewApproveRoleCombination === true;

  const requireManage = (fresh) => {
    if (!can(fresh.permissions, "approval_policy.manage")) throw new ForbiddenError();
  };

  const result = (evaluation, { changed, version, scope }) =>
    toWriteResultDto({
      changed,
      version,
      policy: evaluation.after,
      classification: evaluation.classification,
      scope,
      values: evaluation.next,
    });

  /** The stored policy of a scope with its effective policy and the version summary. */
  async function readScope(actor, scope) {
    const tenantId = actor.tenantId;
    const workspace =
      scope.type === "workspace" ? await requireWorkspace(tenantId, scope.workspaceId) : null;
    const view = await reader.getEffectiveApprovalPolicy({
      tenantId,
      workspaceId: scope.workspaceId,
    });
    const row = scope.type === "tenant" ? view.rows.tenant : view.rows.workspace;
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
      workspaceName: workspace?.name,
    });
  }

  return Object.freeze({
    /** The internal reader (the surface wave 2 calls). */
    getEffectiveApprovalPolicy: reader.getEffectiveApprovalPolicy,

    /** The tenant policy with its effective policy and version summary (`tenant_policy.view`). @param {any} actor */
    getTenant: (actor) => readScope(actor, scopeOf(null)),

    /** The override of one workspace of the caller's tenant (404 for any other workspace). @param {any} actor @param {string} workspaceId */
    getWorkspace: (actor, workspaceId) => readScope(actor, scopeOf(workspaceId)),

    /**
     * The version history of a scope, newest first.
     * @param {any} actor @param {string | null} workspaceId @param {{ page: number, pageSize: number }} query
     */
    async listVersions(actor, workspaceId, query) {
      const scope = scopeOf(workspaceId);
      if (workspaceId) await requireWorkspace(actor.tenantId, workspaceId);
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

    /**
     * The explainer (SPEC 6.3): per field the effective value and why (floor, tenant, workspace, clamped, enforced, supported).
     * @param {any} actor @param {string | null} workspaceId
     */
    async explain(actor, workspaceId) {
      if (workspaceId) await requireWorkspace(actor.tenantId, workspaceId);
      const view = await reader.getEffectiveApprovalPolicy({
        tenantId: actor.tenantId,
        workspaceId,
      });
      // while the review-and-approve rule is ON the note of its field says how many existing roles already combine the two (read-only scan)
      const violatingRoleCount =
        view.values.forbidReviewApproveRoleCombination === true
          ? (await scanReviewApproveRoles(actor.tenantId)).total
          : undefined;
      return toExplainerDto({
        policy: view,
        workspaceId,
        versions: view.versions,
        violatingRoleCount,
      });
    },

    /**
     * `GET /policies/approval/role-combination-scan`: the roles that CURRENTLY combine `finding.review` with `approval.approve` or
     * `approval.reject` (custom and built-in, built-ins marked), each with its conflicting keys and its active assignments, capped at
     * ROLE_SCAN_CAP. Read-only: nothing is ever stripped or changed by it. `ruleEnabled` says whether the rule is on now.
     * @param {any} actor
     */
    async scanRoleCombination(actor) {
      const view = await reader.getEffectiveApprovalPolicy({ tenantId: actor.tenantId });
      const scan = await scanReviewApproveRoles(actor.tenantId);
      return {
        ruleEnabled: view.values.forbidReviewApproveRoleCombination === true,
        reviewApproveRoles: scan.roles,
        total: scan.total,
        truncated: scan.truncated,
      };
    },

    /**
     * RESETS the stored values of one scope to the floor defaults (an empty values object, a new version row), the way back from a policy
     * (AS_BUILT_P3D.md fix 1). It does NOT depend on `IAA_POLICY_APPROVAL_ENABLED`. Undoing anything that was tightened is a RELAXATION, so it
     * goes through the same machinery as a relaxing `PUT`: a second administrator's approval (202, an admin change request of kind
     * `policy_relaxation` with `nextValues` empty, bound to `baseVersion`; the single-administrator waiver applies). Two differences from the
     * `PUT`: a policy that already equals the defaults answers `200 { changed: false }`, and with `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` OFF (no second
     * administrator exists in this deployment at all) the reset is applied DIRECTLY by the `approval_policy.manage` holder and audited with
     * `viaFlagOff: true`: the way out must never be closed by a missing approval mechanism.
     * @param {any} actor @param {{ workspaceId?: string | null, body: { expectedVersion: number, changeNote: string } }} input
     */
    async reset(actor, { workspaceId = null, body }) {
      const scope = scopeOf(workspaceId);
      const tenantId = actor.tenantId;
      try {
        assertNote(body.changeNote);
        return await authz.grantTransaction(actor, async (tx, fresh) => {
          requireManage(fresh);
          if (scope.type === "workspace") await requireWorkspace(tenantId, scope.workspaceId, tx);
          await lock(tx, tenantId, scope);
          const evaluation = await evaluate({ tenantId, scope, canonical: {}, client: tx });
          if (evaluation.currentVersion !== body.expectedVersion)
            throw refusalError(
              ERROR_CODES.POLICY_VERSION_CONFLICT,
              "The policy was changed by someone else: reload it and try again.",
              { currentVersion: evaluation.currentVersion, expectedVersion: body.expectedVersion },
            );
          if (evaluation.noop)
            return result(evaluation, {
              changed: false,
              version: evaluation.currentVersion,
              scope,
            });
          let waiver = false;
          let viaFlagOff = false;
          if (evaluation.classification.relaxation) {
            if (config?.iaa?.adminChangeApprovalEnabled !== true) viaFlagOff = true;
            else {
              const screened = await gate.screenPolicyRelaxation({
                tx,
                actor: fresh,
                reason: body.changeNote,
                operation: {
                  type: "policy_relaxation",
                  domain,
                  scopeType: scope.type,
                  workspaceId: scope.workspaceId,
                  baseVersion: evaluation.currentVersion,
                  nextValues: evaluation.next,
                  reset: true,
                },
              });
              if (screened.mode === "pending") return { [PENDING_APPROVAL]: screened.request };
              waiver = true;
            }
          }
          const version = await persist({
            tx,
            actor: fresh,
            scope,
            evaluation,
            note: body.changeNote,
            expectedVersion: body.expectedVersion,
            waiver,
            reset: true,
            viaFlagOff,
            conflictCode: ERROR_CODES.POLICY_VERSION_CONFLICT,
          });
          return result(evaluation, { changed: true, version, scope });
        });
      } catch (error) {
        return auditRefusal(actor, scope, error);
      }
    },

    /**
     * Dry run of a write (`POST /policies/approval/validate`): the same validation and classification as the write, nothing locked, nothing
     * written, nothing audited. A refusal is reported as `valid: false` with its stable code, never thrown.
     * @param {any} actor @param {{ values: object, expectedVersion?: number, changeNote?: string, workspaceId?: string }} body
     */
    async validate(actor, body) {
      const scope = scopeOf(body.workspaceId ?? null);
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
        const canonical = parseValues(body.values, { workspace: scope.type === "workspace" });
        if (scope.type === "workspace") await requireWorkspace(actor.tenantId, scope.workspaceId);
        const evaluation = await evaluate({ tenantId: actor.tenantId, scope, canonical });
        const relaxation = evaluation.classification.relaxation && !evaluation.noop;
        return {
          valid: true,
          errors: [],
          scope: scope.type,
          workspaceId: scope.workspaceId,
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
     * Writes the policy of one scope (`PUT`). `values` replaces the stored values (a field left out returns to its floor default). Validates,
     * then in ONE transaction under the tenant grant lock and a row lock: a stale `expectedVersion` is `409 POLICY_VERSION_CONFLICT`; a no-op
     * writes nothing; a TIGHTENING commits at once (row, version row, audit, event); a RELAXATION (or a mix) files a `policy_relaxation`
     * request and returns `{ [PENDING_APPROVAL]: request }` (the controller answers 202), unless this is a one-administrator tenant
     * (audited waiver, applied at once). A refusal by a floor or a limit is audited after the rollback.
     * @param {any} actor @param {{ workspaceId?: string | null, body: { values: object, expectedVersion: number, changeNote: string } }} input
     */
    async write(actor, { workspaceId = null, body }) {
      const scope = scopeOf(workspaceId);
      const tenantId = actor.tenantId;
      try {
        assertNote(body.changeNote);
        const canonical = parseValues(body.values, { workspace: scope.type === "workspace" });
        return await authz.grantTransaction(actor, async (tx, fresh) => {
          requireManage(fresh);
          if (scope.type === "workspace") await requireWorkspace(tenantId, scope.workspaceId, tx);
          await lock(tx, tenantId, scope);
          const evaluation = await evaluate({ tenantId, scope, canonical, client: tx });
          if (evaluation.currentVersion !== body.expectedVersion)
            throw refusalError(
              ERROR_CODES.POLICY_VERSION_CONFLICT,
              "The policy was changed by someone else: reload it and try again.",
              { currentVersion: evaluation.currentVersion, expectedVersion: body.expectedVersion },
            );
          if (evaluation.noop)
            return result(evaluation, {
              changed: false,
              version: evaluation.currentVersion,
              scope,
            });
          let waiver = false;
          if (evaluation.classification.relaxation) {
            if (config?.iaa?.adminChangeApprovalEnabled !== true)
              throw new ConflictError(
                "A relaxation needs a second administrator, and the second-administrator approval is not enabled.",
                { details: { reason: "relaxation_requires_admin_change_approval" } },
              );
            const screened = await gate.screenPolicyRelaxation({
              tx,
              actor: fresh,
              reason: body.changeNote,
              operation: {
                type: "policy_relaxation",
                domain,
                scopeType: scope.type,
                workspaceId: scope.workspaceId,
                baseVersion: evaluation.currentVersion,
                nextValues: evaluation.next,
              },
            });
            if (screened.mode === "pending") return { [PENDING_APPROVAL]: screened.request };
            waiver = true;
          }
          // turning A6 ON is a tightening that commits at once: list the roles that already combine review and approve (nothing is changed)
          const scan = turnsRoleRuleOn(scope, evaluation)
            ? await scanReviewApproveRoles(tenantId, tx)
            : null;
          const version = await persist({
            tx,
            actor: fresh,
            scope,
            evaluation,
            note: body.changeNote,
            expectedVersion: body.expectedVersion,
            waiver,
            conflictCode: ERROR_CODES.POLICY_VERSION_CONFLICT,
            violatingRoleCount: scan?.total,
          });
          return {
            ...result(evaluation, { changed: true, version, scope }),
            ...(scan
              ? { warnings: { reviewApproveRoles: scan.roles, truncated: scan.truncated } }
              : {}),
          };
        });
      } catch (error) {
        return auditRefusal(actor, scope, error);
      }
    },

    /**
     * Executes an APPROVED `policy_relaxation` in the approval's transaction (the executor of the admin-change service). `actor` is the
     * REQUESTER with permissions re-resolved now. Everything is re-validated against the then-current rows and floors: a moved version is
     * `POLICY_VERSION_CHANGED` (the request is marked failed, nothing is written); values the floors or the tenant no longer allow are
     * `policy_invalid`. The version row records the requester as author and links the request.
     * @param {any} actor @param {any} operation @param {any} tx @param {{ requestId: string, approvedByUserId: string, reason?: string }} context
     */
    async applyApproved(actor, operation, tx, context) {
      const scope = scopeOf(operation.workspaceId);
      const tenantId = actor.tenantId;
      requireManage(actor);
      if (scope.type === "workspace") await requireWorkspace(tenantId, scope.workspaceId, tx);
      const canonical = parseValues(operation.nextValues, {
        workspace: scope.type === "workspace",
      });
      await lock(tx, tenantId, scope);
      const evaluation = await evaluate({ tenantId, scope, canonical, client: tx });
      if (evaluation.currentVersion !== operation.baseVersion)
        throw refusalError(
          ERROR_CODES.POLICY_VERSION_CHANGED,
          "The policy changed since this relaxation was requested: review it again.",
          { currentVersion: evaluation.currentVersion, baseVersion: operation.baseVersion },
        );
      if (evaluation.noop) return { changed: false };
      const scan = turnsRoleRuleOn(scope, evaluation)
        ? await scanReviewApproveRoles(tenantId, tx)
        : null;
      const version = await persist({
        tx,
        actor,
        scope,
        violatingRoleCount: scan?.total,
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
     * moved since the request was filed (an approval of a stale request is refused).
     * @param {string} tenantId @param {any} operation @param {any} [client]
     */
    async describeRelaxation(tenantId, operation, client) {
      const scope = scopeOf(operation.workspaceId);
      const workspace =
        scope.type === "workspace"
          ? await repository.findWorkspace({ tenantId, workspaceId: scope.workspaceId }, client)
          : null;
      const tenantRow = await repository.findTenantRow({ tenantId, domain }, client);
      const currentRow = await rowFor(tenantId, scope, client);
      const compose = (values) =>
        scope.type === "tenant"
          ? computeEffectivePolicy({ domain, tenantValues: values })
          : computeEffectivePolicy({
              domain,
              tenantValues: tenantRow?.values,
              workspaceValues: values,
            });
      const before = compose(currentRow?.values);
      const after = compose(operation.nextValues);
      const classification = classifyChange(
        currentRow?.values,
        operation.nextValues,
        scope.type === "tenant" ? {} : { tenantValues: tenantRow?.values },
      );
      return {
        workspaceName: workspace?.name ?? null,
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
