import {
  APPROVAL_FIELDS,
  APPROVAL_FLOOR_DEFAULT_VALUES,
  APPROVAL_POLICY_SCHEMA_VERSION,
  POLICY_FLOORS,
  isFieldSupported,
} from "@qmentisai/shared";

/** Field metadata the screens render (the client never re-implements the rules). */
export const FIELD_DEFINITIONS = Object.freeze(
  APPROVAL_FIELDS.map((def) =>
    Object.freeze({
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
    }),
  ),
);

/** The hard floors as documentation (never settable: they carry no value a client can send). */
export const FLOOR_DOCUMENTATION = Object.freeze(
  POLICY_FLOORS.map((f) =>
    Object.freeze({ id: f.id, value: f.value, reason: f.reason, enforcedAt: [...f.enforcedAt] }),
  ),
);

const person = (id, names) => (id ? { id, name: names?.get(id) ?? null } : null);

/** One field of the explainer. @param {import("@qmentisai/shared").FieldProvenance} p @param {(typeof FIELD_DEFINITIONS)[number]} def */
const explained = (p, def) => ({
  effective: p.effective,
  source: p.source,
  floor: p.floor,
  tenant: p.tenant,
  workspace: p.workspace,
  clamped: p.clamped,
  enforced: p.enforced,
  supported: p.supported,
  ...(def.note ? { note: def.note } : {}),
  ...(def.supportedMax !== null ? { supportedMax: def.supportedMax } : {}),
});

/**
 * The explainer (SPEC 6.3, design note section 3): per field the effective value and why.
 * @param {{ policy: import("@qmentisai/shared").EffectivePolicy, workspaceId: string | null, versions: { tenant: number | null, workspace: number | null }, violatingRoleCount?: number }} input
 */
export const toExplainerDto = ({ policy, workspaceId, versions, violatingRoleCount }) => {
  const fields = Object.fromEntries(
    FIELD_DEFINITIONS.map((def) => [def.field, explained(policy.provenance[def.field], def)]),
  );
  // the review-and-approve rule (A6) while ON: its note says how many existing roles already combine the two keys
  if (violatingRoleCount !== undefined && fields.forbidReviewApproveRoleCombination)
    fields.forbidReviewApproveRoleCombination.note =
      `${fields.forbidReviewApproveRoleCombination.note ?? ""} ${
        violatingRoleCount === 0
          ? "No existing role combines them."
          : `${violatingRoleCount} existing role${violatingRoleCount === 1 ? "" : "s"} already combine${violatingRoleCount === 1 ? "s" : ""} them; they keep working and nothing was changed automatically.`
      }`.trim();
  return {
    domain: policy.domain,
    workspaceId,
    fields,
    clamped: policy.clamped,
    versions,
    ...(violatingRoleCount !== undefined ? { violatingRoleCount } : {}),
  };
};

/**
 * The stored policy of a scope with its effective policy.
 * @param {{ row: any | null, scope: { type: "tenant" | "workspace", workspaceId: string | null }, policy: import("@qmentisai/shared").EffectivePolicy,
 *   versions: { tenant: number | null, workspace: number | null }, summary: { count: number, latest: any | null }, names: Map<string, string | null>,
 *   workspaceName?: string | null }} input
 */
export const toPolicyDto = ({ row, scope, policy, versions, summary, names, workspaceName }) => ({
  domain: policy.domain,
  scope: scope.type,
  workspaceId: scope.workspaceId,
  ...(scope.type === "workspace" ? { workspaceName: workspaceName ?? null } : {}),
  exists: Boolean(row),
  version: row?.version ?? 0,
  schemaVersion: row?.schemaVersion ?? APPROVAL_POLICY_SCHEMA_VERSION,
  values: row?.values ?? {},
  effectiveFrom: row?.effectiveFrom ?? null,
  updatedAt: row?.updatedAt ?? null,
  updatedBy: row ? person(row.updatedByUserId, names) : null,
  effective: { values: policy.values, clamped: policy.clamped },
  explainer: toExplainerDto({ policy, workspaceId: scope.workspaceId, versions }).fields,
  defaults: APPROVAL_FLOOR_DEFAULT_VALUES,
  fields: FIELD_DEFINITIONS,
  floors: FLOOR_DOCUMENTATION,
  versionSummary: {
    count: summary.count,
    latest: summary.latest
      ? {
          version: summary.latest.version,
          createdAt: summary.latest.createdAt,
          createdBy: person(summary.latest.createdByUserId, names),
        }
      : null,
  },
});

/** One row of the version history. @param {any} row @param {Map<string, string | null>} names */
export const toVersionDto = (row, names) => ({
  version: row.version,
  scope: row.scopeKey === "tenant" ? "tenant" : "workspace",
  workspaceId: row.scopeKey === "tenant" ? null : row.scopeKey,
  domain: row.domain,
  schemaVersion: row.schemaVersion,
  values: row.values,
  createdAt: row.createdAt,
  createdBy: person(row.createdByUserId, names),
  changeNote: row.changeNote,
  adminChangeRequestId: row.adminChangeRequestId,
});

/**
 * The answer of a write or a dry run.
 * @param {{ changed: boolean, version: number, policy: import("@qmentisai/shared").EffectivePolicy, classification: { tightened: string[], relaxed: string[] }, scope: { type: string, workspaceId: string | null }, values: object }} input
 */
export const toWriteResultDto = ({ changed, version, policy, classification, scope, values }) => ({
  domain: policy.domain,
  scope: scope.type,
  workspaceId: scope.workspaceId,
  changed,
  version,
  values,
  effective: { values: policy.values, clamped: policy.clamped },
  tightened: classification.tightened,
  relaxed: classification.relaxed,
});
