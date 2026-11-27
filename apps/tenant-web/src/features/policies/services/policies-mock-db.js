import {
  APPROVAL_FIELDS,
  APPROVAL_FLOOR_DEFAULT_VALUES,
  APPROVAL_POLICY_SCHEMA_VERSION,
  POLICY_FLOORS,
  canonicalizeApprovalValues,
  compareEffectivePolicies,
  computeEffectivePolicy,
  isFieldSupported,
  parseApprovalValues,
  tightenAgainstTenant,
} from "@qmentisai/shared";
import { ApiError } from "@/lib/api/index.js";

/**
 * In-repo development mock of the policies API (`VITE_IAA_MOCK=true`; never in production). It answers the REAL DTOs (same shapes as
 * `apps/api/src/modules/policies/mappers`) and applies the real rules by calling the pure functions of `@qmentisai/shared`
 * (`computeEffectivePolicy`, `parseApprovalValues`, `tightenAgainstTenant`, `compareEffectivePolicies`), so a walk behaves like the
 * server for validation, relaxation and clamping. Nothing here is a source of truth.
 *
 * Scenario from `?mockiaa=<name>` (default `default`): `default` (no policy stored yet), `tightened` (a tenant policy at version 3 and one
 * workspace override), `clamped` (a stored value weaker than the floor), `unsupported` (a PUT is refused 422 POLICY_VALUE_NOT_SUPPORTED
 * although the form never sends such a value), `forbidden` (every call 403), `error` (every call 500), `off` (every call 404),
 * `relaxation202` (same as default: a loosening always answers 202 with a request id), `versionconflict` (a PUT answers 409 POLICY_VERSION_CONFLICT),
 * `ruleon` (the review-and-approve rule is in effect: the effective table offers the roles that combine them), `workspace-weaker` (a workspace PUT answers 422 WORKSPACE_WEAKER_THAN_TENANT), `slow` (1.5 s latency), `resetdirect` (a reset applies at
 * once, as with a single administrator or the approval flag off: 200 { changed: true } instead of 202), `noroles` (the role scan finds nothing).
 * Reset: `POST .../reset` answers 202 for anything tightened (a second administrator must approve), 200 { changed: false } when already at the defaults.
 * Role scan: three roles that combine review and approve (two custom, one built-in) unless `noroles`.
 */

/** The roles the mock scan finds (the shape of `GET /policies/approval/role-combination-scan`). */
const SCAN_ROLES = [
  {
    roleId: "00000023-0000-4000-8000-000000000000",
    name: "Triage lead",
    kind: "custom",
    keys: ["approval.approve", "finding.review"],
    assignmentCount: 4,
  },
  {
    roleId: "00000024-0000-4000-8000-000000000000",
    name: "Security reviewer",
    kind: "custom",
    keys: ["approval.reject", "finding.review"],
    assignmentCount: 2,
  },
  {
    roleId: "00000001-0000-4000-8000-000000000000",
    name: "Administrator",
    kind: "built_in",
    keys: ["approval.approve", "approval.reject", "finding.review"],
    assignmentCount: 3,
  },
];
const scanRoles = () => (scenario === "noroles" ? [] : SCAN_ROLES);

const DAY = 86_400_000;
const iso = (offsetMs) => new Date(Date.now() + offsetMs).toISOString();
export const MOCK_POLICY_WORKSPACE_ID = "77777777-7777-4777-8777-777777777771";
const WORKSPACES = new Set([MOCK_POLICY_WORKSPACE_ID, "77777777-7777-4777-8777-777777777772"]);
const MIRA = { id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", name: "Mira Keller" };
const JON = { id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", name: "Jon Okafor" };

let scenario = "default";
if (typeof window !== "undefined") {
  const asked = new URLSearchParams(window.location.search).get("mockiaa");
  if (asked) scenario = asked;
}

const FIELD_DEFINITIONS = APPROVAL_FIELDS.map((def) => ({
  id: def.id,
  field: def.field,
  kind: def.kind,
  floorDefault: def.floorDefault,
  strictest: def.strictest,
  workspaceOverride: def.workspaceOverride,
  supported: isFieldSupported(def),
  supportedMax: def.supportedMax,
  enforced: isFieldSupported(def) && def.enforcedAt.length > 0,
  enforcedAt: [...def.enforcedAt],
  note: def.note,
}));

/** @type {{ tenant: any | null, workspaces: Map<string, any>, versions: any[], requests: number }} */
let db;
function reset() {
  db = { tenant: null, workspaces: new Map(), versions: [], requests: 0 };
  const push = (scopeKey, version, values, who, note, ago) =>
    db.versions.push({
      version,
      scope: scopeKey === "tenant" ? "tenant" : "workspace",
      workspaceId: scopeKey === "tenant" ? null : scopeKey,
      domain: "approval",
      schemaVersion: APPROVAL_POLICY_SCHEMA_VERSION,
      values,
      createdAt: iso(-ago * DAY),
      createdBy: who,
      changeNote: note,
      adminChangeRequestId: null,
    });
  if (scenario === "tightened") {
    const v1 = { exceptionMaxDays: { acceptRisk: 120 } };
    const v2 = { exceptionMaxDays: { acceptRisk: 120, suppress: 200 }, minJustificationChars: 40 };
    const v3 = {
      exceptionMaxDays: { acceptRisk: 90, suppress: 200 },
      minJustificationChars: 40,
      minRationaleChars: 60,
      requireApproveComment: true,
    };
    push("tenant", 1, v1, MIRA, "First tightening after the audit.", 40);
    push("tenant", 2, v2, JON, "Suppressions need a real justification.", 21);
    push("tenant", 3, v3, MIRA, "Quarterly review: shorter acceptances, comments on decisions.", 3);
    db.tenant = { values: v3, version: 3, updatedAt: iso(-3 * DAY), updatedBy: MIRA };
    const w1 = { exceptionMaxDays: { acceptRisk: 60 } };
    push(MOCK_POLICY_WORKSPACE_ID, 1, w1, MIRA, "Payments needs shorter acceptances.", 10);
    db.workspaces.set(MOCK_POLICY_WORKSPACE_ID, {
      values: w1,
      version: 1,
      updatedAt: iso(-10 * DAY),
      updatedBy: MIRA,
    });
  } else if (scenario === "ruleon") {
    // the review-and-approve rule (A6) is in effect: the explainer row offers the roles that already combine the two
    const v1 = { forbidReviewApproveRoleCombination: true };
    push("tenant", 1, v1, MIRA, "Nobody reviews and approves their own work.", 6);
    db.tenant = { values: v1, version: 1, updatedAt: iso(-6 * DAY), updatedBy: MIRA };
  } else if (scenario === "clamped") {
    // a hand-edited row: a ceiling above the floor and a minimum below it (both weaker than the platform allows)
    const weak = { exceptionMaxDays: { acceptRisk: 4000 }, minRationaleChars: 3 };
    push("tenant", 1, weak, MIRA, "Imported from a script.", 30);
    db.tenant = { values: weak, version: 1, updatedAt: iso(-30 * DAY), updatedBy: MIRA };
  }
}
reset();

const fail = (status, code, message, details) => {
  throw new ApiError({ status, code, message, details, correlationId: `mock-${status}` });
};
async function gate() {
  await new Promise((resolve) => setTimeout(resolve, scenario === "slow" ? 1500 : 60));
  if (scenario === "forbidden") fail(403, "FORBIDDEN", "You do not have permission to do this.");
  if (scenario === "error") fail(500, "INTERNAL_ERROR", "Something went wrong on our side.");
  if (scenario === "off") fail(404, "RESOURCE_NOT_FOUND", "Not found.");
}
const requireWorkspace = (id) => {
  if (!WORKSPACES.has(id)) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
};
const person = (p) => (p ? { id: p.id, name: p.name } : null);
const compose = (workspaceId) =>
  computeEffectivePolicy({
    domain: "approval",
    tenantValues: db.tenant?.values,
    workspaceValues: workspaceId ? db.workspaces.get(workspaceId)?.values : undefined,
  });
const versionsOf = (workspaceId) => ({
  tenant: db.tenant?.version ?? null,
  workspace: workspaceId ? (db.workspaces.get(workspaceId)?.version ?? null) : null,
});

function explainerOf(policy) {
  return Object.fromEntries(
    FIELD_DEFINITIONS.map((def) => {
      const p = policy.provenance[def.field];
      const src = APPROVAL_FIELDS.find((f) => f.field === def.field);
      return [
        def.field,
        {
          effective: p.effective,
          source: p.source,
          floor: p.floor,
          tenant: p.tenant,
          workspace: p.workspace,
          clamped: p.clamped,
          enforced: p.enforced,
          supported: p.supported,
          ...(def.note ? { note: def.note } : {}),
          ...(src.supportedMax !== null ? { supportedMax: src.supportedMax } : {}),
        },
      ];
    }),
  );
}

function policyDto(workspaceId) {
  const row = workspaceId ? db.workspaces.get(workspaceId) : db.tenant;
  const policy = compose(workspaceId);
  const key = workspaceId ?? "tenant";
  const history = db.versions.filter((v) => (v.workspaceId ?? "tenant") === key);
  const latest = history.at(-1) ?? null;
  return {
    domain: "approval",
    scope: workspaceId ? "workspace" : "tenant",
    workspaceId: workspaceId ?? null,
    ...(workspaceId
      ? {
          workspaceName:
            workspaceId === MOCK_POLICY_WORKSPACE_ID ? "Payments platform" : "Mobile apps",
        }
      : {}),
    exists: Boolean(row),
    version: row?.version ?? 0,
    schemaVersion: APPROVAL_POLICY_SCHEMA_VERSION,
    values: row?.values ?? {},
    effectiveFrom: row?.updatedAt ?? null,
    updatedAt: row?.updatedAt ?? null,
    updatedBy: row ? person(row.updatedBy) : null,
    effective: { values: policy.values, clamped: policy.clamped },
    explainer: explainerOf(policy),
    defaults: APPROVAL_FLOOR_DEFAULT_VALUES,
    fields: FIELD_DEFINITIONS,
    floors: POLICY_FLOORS.map((f) => ({
      id: f.id,
      value: f.value,
      reason: f.reason,
      enforcedAt: [...f.enforcedAt],
    })),
    versionSummary: {
      count: history.length,
      latest: latest
        ? { version: latest.version, createdAt: latest.createdAt, createdBy: latest.createdBy }
        : null,
    },
  };
}

/** The same order of checks as the service: structure (400), unsupported (422), floors (422), then the tenant bound of a workspace. */
function evaluate(rawValues, workspaceId) {
  const parsed = parseApprovalValues(rawValues, { workspace: Boolean(workspaceId) });
  if (!parsed.ok) {
    if (parsed.kind === "invalid")
      fail(400, "VALIDATION_FAILED", "The request is not valid.", { issues: parsed.issues });
    if (parsed.kind === "unsupported")
      fail(422, "POLICY_VALUE_NOT_SUPPORTED", "A value in this policy is not available yet.", {
        reason: "not_supported_yet",
        ...parsed.issues[0],
        issues: parsed.issues,
      });
    fail(422, "POLICY_BELOW_FLOOR", "A value in this policy is weaker than the platform floor.", {
      reason: "below_floor",
      ...parsed.issues[0],
      issues: parsed.issues,
    });
  }
  let next = canonicalizeApprovalValues(parsed.values);
  const current = workspaceId ? db.workspaces.get(workspaceId) : db.tenant;
  if (workspaceId) {
    const tenantEffective = computeEffectivePolicy({
      domain: "approval",
      tenantValues: db.tenant?.values,
    });
    const tightened = tightenAgainstTenant(next, tenantEffective);
    if (scenario === "workspace-weaker" || tightened.weaker.length > 0)
      fail(
        422,
        "WORKSPACE_WEAKER_THAN_TENANT",
        "A workspace policy can only be stricter than the organization's.",
        {
          reason: "weaker_than_tenant",
          ...(tightened.weaker[0] ?? { field: "exceptionMaxDays.acceptRisk" }),
          issues: tightened.weaker,
        },
      );
    next = tightened.values;
  }
  const compute = (values) =>
    workspaceId
      ? computeEffectivePolicy({
          domain: "approval",
          tenantValues: db.tenant?.values,
          workspaceValues: values,
        })
      : computeEffectivePolicy({ domain: "approval", tenantValues: values });
  const before = compute(current?.values);
  const after = compute(next);
  const classification = compareEffectivePolicies(before, after);
  const noop = JSON.stringify(current?.values ?? {}) === JSON.stringify(next);
  return { current, next, after, classification, noop, currentVersion: current?.version ?? 0 };
}

const effectiveBlock = (after) => ({ values: after.values, clamped: after.clamped });

/** The transport of the mock: the same functions as the real one, answering the real DTOs. */
export function createMockPoliciesTransport() {
  const write = async (workspaceId, body) => {
    await gate();
    if (workspaceId) requireWorkspace(workspaceId);
    if (scenario === "unsupported")
      fail(422, "POLICY_VALUE_NOT_SUPPORTED", "A value in this policy is not available yet.", {
        reason: "not_supported_yet",
        field: "approvalsRequired.acceptRisk",
        supportedMax: 1,
      });
    const e = evaluate(body.values, workspaceId);
    if (scenario === "versionconflict" || body.expectedVersion !== e.currentVersion)
      fail(
        409,
        "POLICY_VERSION_CONFLICT",
        "The policy was changed by someone else: reload it and try again.",
        {
          currentVersion: e.currentVersion + (scenario === "versionconflict" ? 1 : 0),
          expectedVersion: body.expectedVersion,
        },
      );
    if (e.noop)
      return {
        domain: "approval",
        scope: workspaceId ? "workspace" : "tenant",
        workspaceId: workspaceId ?? null,
        changed: false,
        version: e.currentVersion,
        values: e.next,
        effective: effectiveBlock(e.after),
        tightened: [],
        relaxed: [],
      };
    if (e.classification.relaxation)
      return {
        requestId: `00000000-0000-4000-8000-${String(++db.requests).padStart(12, "0")}`,
        kind: "policy_relaxation",
        status: "pending",
        expiresAt: iso(3 * DAY),
      };
    const version = e.currentVersion + 1;
    const stamp = iso(0);
    const row = { values: e.next, version, updatedAt: stamp, updatedBy: MIRA };
    if (workspaceId) db.workspaces.set(workspaceId, row);
    else db.tenant = row;
    db.versions.push({
      version,
      scope: workspaceId ? "workspace" : "tenant",
      workspaceId: workspaceId ?? null,
      domain: "approval",
      schemaVersion: APPROVAL_POLICY_SCHEMA_VERSION,
      values: e.next,
      createdAt: stamp,
      createdBy: MIRA,
      changeNote: body.changeNote,
      adminChangeRequestId: null,
    });
    const turnsRuleOn =
      !workspaceId &&
      computeEffectivePolicy({ domain: "approval", tenantValues: e.current?.values }).values
        .forbidReviewApproveRoleCombination !== true &&
      e.after.values.forbidReviewApproveRoleCombination === true;
    return {
      domain: "approval",
      scope: workspaceId ? "workspace" : "tenant",
      workspaceId: workspaceId ?? null,
      changed: true,
      version,
      values: e.next,
      effective: effectiveBlock(e.after),
      tightened: e.classification.tightened,
      relaxed: e.classification.relaxed,
      ...(turnsRuleOn ? { warnings: { reviewApproveRoles: scanRoles(), truncated: false } } : {}),
    };
  };
  /** The reset: the stored values back to the floor defaults (always a relaxation when anything was tightened). */
  const reset = async (workspaceId, body) => {
    await gate();
    if (workspaceId) requireWorkspace(workspaceId);
    const current = workspaceId ? db.workspaces.get(workspaceId) : db.tenant;
    const currentVersion = current?.version ?? 0;
    if (scenario === "versionconflict" || body.expectedVersion !== currentVersion)
      fail(
        409,
        "POLICY_VERSION_CONFLICT",
        "The policy was changed by someone else: reload it and try again.",
        { currentVersion, expectedVersion: body.expectedVersion },
      );
    const base = {
      domain: "approval",
      scope: workspaceId ? "workspace" : "tenant",
      workspaceId: workspaceId ?? null,
    };
    if (JSON.stringify(current?.values ?? {}) === "{}") {
      const after = compose(workspaceId);
      return {
        ...base,
        changed: false,
        version: currentVersion,
        values: {},
        effective: effectiveBlock(after),
        tightened: [],
        relaxed: [],
      };
    }
    if (scenario !== "resetdirect")
      return {
        requestId: `00000000-0000-4000-8000-${String(++db.requests).padStart(12, "0")}`,
        kind: "policy_relaxation",
        status: "pending",
        expiresAt: iso(3 * DAY),
      };
    const version = currentVersion + 1;
    const stamp = iso(0);
    const row = { values: {}, version, updatedAt: stamp, updatedBy: MIRA };
    if (workspaceId) db.workspaces.set(workspaceId, row);
    else db.tenant = row;
    db.versions.push({
      ...base,
      version,
      scope: base.scope,
      domain: "approval",
      schemaVersion: APPROVAL_POLICY_SCHEMA_VERSION,
      values: {},
      createdAt: stamp,
      createdBy: MIRA,
      changeNote: body.changeNote,
      adminChangeRequestId: null,
    });
    return {
      ...base,
      changed: true,
      version,
      values: {},
      effective: effectiveBlock(compose(workspaceId)),
      tightened: [],
      relaxed: [],
    };
  };
  const versionsPage = (workspaceId, { page = 1, pageSize = 25 } = {}) => {
    const key = workspaceId ?? "tenant";
    const all = db.versions
      .filter((v) => (v.workspaceId ?? "tenant") === key)
      .sort((a, b) => b.version - a.version);
    const number = Math.max(1, Number(page) || 1);
    const size = Math.max(1, Number(pageSize) || 25);
    return {
      items: all.slice((number - 1) * size, number * size),
      pagination: {
        page: number,
        pageSize: size,
        totalItems: all.length,
        totalPages: Math.ceil(all.length / size),
      },
    };
  };
  return {
    get: async () => (await gate(), policyDto(null)),
    effective: async ({ workspaceId = null } = {}) => {
      await gate();
      if (workspaceId) requireWorkspace(workspaceId);
      const policy = compose(workspaceId);
      return {
        domain: "approval",
        workspaceId,
        fields: explainerOf(policy),
        clamped: policy.clamped,
        versions: versionsOf(workspaceId),
        ...(policy.values.forbidReviewApproveRoleCombination === true
          ? { violatingRoleCount: scanRoles().length }
          : {}),
      };
    },
    versions: async (params) => (await gate(), versionsPage(null, params)),
    put: (body) => write(null, body),
    reset: (body) => reset(null, body),
    resetWorkspace: (workspaceId, body) => reset(workspaceId, body),
    roleScan: async () => {
      await gate();
      const roles = scanRoles();
      return {
        ruleEnabled: compose(null).values.forbidReviewApproveRoleCombination === true,
        reviewApproveRoles: roles,
        total: roles.length,
        truncated: false,
      };
    },
    validate: async (body) => {
      await gate();
      const workspaceId = body.workspaceId ?? null;
      try {
        if (workspaceId) requireWorkspace(workspaceId);
        const e = evaluate(body.values, workspaceId);
        const relaxation = e.classification.relaxation && !e.noop;
        return {
          valid: true,
          errors: [],
          scope: workspaceId ? "workspace" : "tenant",
          workspaceId,
          currentVersion: e.currentVersion,
          versionMatches:
            body.expectedVersion === undefined ? null : body.expectedVersion === e.currentVersion,
          changed: !e.noop,
          relaxation,
          requiresSecondAdministrator: relaxation,
          wouldRespond: relaxation ? 202 : 200,
          satisfiable: true,
          tightened: e.classification.tightened,
          relaxed: e.classification.relaxed,
          values: e.next,
          effective: effectiveBlock(e.after),
        };
      } catch (error) {
        if (error instanceof ApiError && error.status !== 404)
          return {
            valid: false,
            errors: [{ code: error.code, message: error.message, details: error.details ?? null }],
          };
        throw error;
      }
    },
    getWorkspace: async (workspaceId) => (
      await gate(),
      requireWorkspace(workspaceId),
      policyDto(workspaceId)
    ),
    putWorkspace: (workspaceId, body) => write(workspaceId, body),
    workspaceVersions: async (workspaceId, params) => (
      await gate(),
      requireWorkspace(workspaceId),
      versionsPage(workspaceId, params)
    ),
  };
}

if (typeof window !== "undefined") {
  window.__policiesMock = {
    setScenario: (name) => {
      scenario = name;
      reset();
    },
  };
}
