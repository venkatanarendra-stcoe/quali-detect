import { FIELD_META, FIELD_ORDER, RESERVED_FIELDS } from "../constants/index.js";

/**
 * Mapper layer between the REAL policy DTOs (apps/api/src/modules/policies/mappers) and what the screens read. The API never sends a
 * label, a unit or a sentence, so those come from `constants`; precedence, support and clamping are the API's and are copied through
 * untouched (the screens never compute which layer wins).
 */

const metaOf = (field) =>
  FIELD_META[field] ?? { label: field, help: "", unit: null, group: "Other" };

/** Flattens `{ a: { b: 1 }, c: 2 }` to `{ "a.b": 1, c: 2 }` for the number and boolean leaves. @param {any} values */
export function flattenValues(values) {
  /** @type {Record<string, number | boolean>} */
  const out = {};
  const walk = (node, prefix) => {
    if (!node || typeof node !== "object" || Array.isArray(node)) return;
    for (const [key, value] of Object.entries(node)) {
      const path = prefix ? `${prefix}.${key}` : key;
      if (typeof value === "number" || typeof value === "boolean") out[path] = value;
      else walk(value, path);
    }
  };
  walk(values, "");
  return out;
}

/** The inverse of `flattenValues` for the dotted field names of the API. @param {Record<string, number | boolean>} flat */
export function nestValues(flat) {
  /** @type {Record<string, any>} */
  const out = {};
  for (const [path, value] of Object.entries(flat)) {
    const keys = path.split(".");
    let cursor = out;
    keys.slice(0, -1).forEach((key) => {
      cursor[key] ??= {};
      cursor = cursor[key];
    });
    cursor[keys.at(-1)] = value;
  }
  return out;
}

/**
 * `GET /policies/effective` as rows in screen order, plus the clamped list and versions.
 * @param {{ domain: string, workspaceId: string | null, fields: Record<string, any>, clamped: string[], versions: { tenant: number | null, workspace: number | null } }} dto
 */
export function toEffectiveView(dto) {
  const known = FIELD_ORDER.filter((field) => dto.fields?.[field]);
  const extra = Object.keys(dto.fields ?? {}).filter((field) => !FIELD_ORDER.includes(field));
  const rows = [...known, ...extra].map((field) => {
    const f = dto.fields[field];
    return {
      field,
      ...metaOf(field),
      effective: f.effective,
      source: f.source,
      floor: f.floor,
      tenant: f.tenant,
      workspace: f.workspace,
      clamped: f.clamped === true,
      enforced: f.enforced !== false,
      supported: f.supported !== false,
      note: f.note ?? null,
      supportedMax: f.supportedMax ?? null,
      isBoolean: typeof f.floor === "boolean",
    };
  });
  const reserved = RESERVED_FIELDS.map((r) => ({
    field: r.field,
    label: r.label,
    help: r.help,
    group: r.group,
    unit: null,
    reserved: true,
    supported: false,
    enforced: false,
    note: r.reason,
    effective: null,
    source: null,
    floor: null,
    tenant: null,
    workspace: null,
    clamped: false,
    isBoolean: true,
  }));
  return {
    domain: dto.domain,
    workspaceId: dto.workspaceId ?? null,
    rows,
    reserved,
    clamped: dto.clamped ?? [],
    versions: dto.versions ?? { tenant: null, workspace: null },
    violatingRoleCount: typeof dto.violatingRoleCount === "number" ? dto.violatingRoleCount : null,
  };
}

/**
 * `GET /policies/approval` or `GET /workspaces/{id}/policies/approval` as an editor model. `baseline` is the EFFECTIVE value of every
 * field in this scope (what the editor starts from and what "tightening" is measured against), taken from the API's `effective.values`.
 * @param {any} dto
 */
export function toPolicyView(dto) {
  const effective = flattenValues(dto.effective?.values);
  const scope = dto.scope;
  const fields = (dto.fields ?? []).map((def) => ({
    ...def,
    ...metaOf(def.field),
    // a supported field a workspace may not override is read only in a workspace
    editable: def.supported === true && (scope === "tenant" || def.workspaceOverride === true),
    lockedReason:
      def.supported !== true
        ? (def.note ?? "Not available yet.")
        : scope === "workspace" && def.workspaceOverride !== true
          ? "Set for the whole organization only."
          : null,
    isBoolean: def.kind === "mustBool",
    baseline: effective[def.field] ?? def.floorDefault,
    explained: dto.explainer?.[def.field] ?? null,
  }));
  fields.sort((a, b) => FIELD_ORDER.indexOf(a.field) - FIELD_ORDER.indexOf(b.field));
  return {
    scope,
    workspaceId: dto.workspaceId ?? null,
    workspaceName: dto.workspaceName ?? null,
    exists: dto.exists === true,
    version: dto.version ?? 0,
    stored: dto.values ?? {},
    updatedAt: dto.updatedAt ?? null,
    updatedBy: dto.updatedBy ?? null,
    clamped: dto.effective?.clamped ?? [],
    fields,
    reserved: RESERVED_FIELDS,
    versionSummary: dto.versionSummary ?? { count: 0, latest: null },
  };
}

/**
 * The values to send for the edited form: every editable field at its edited value (the API stores only what differs from its floor
 * default and a `PUT` REPLACES the stored values). Unsupported fields and `mfaRequired` are never sent.
 * @param {ReturnType<typeof toPolicyView>} view @param {Record<string, number | boolean>} edited
 */
export function toPutValues(view, edited) {
  /** @type {Record<string, number | boolean>} */
  const flat = {};
  for (const def of view.fields)
    if (def.editable) flat[def.field] = edited[def.field] ?? def.baseline;
  return nestValues(flat);
}

/** How an edited value moves from the baseline: "tighter", "looser" or "same" (the kind comes from the API field definition). */
export function directionOf(def, value) {
  const from = def.baseline;
  if (value === from) return "same";
  if (def.kind === "ceiling") return value < from ? "tighter" : "looser";
  if (def.kind === "minimum") return value > from ? "tighter" : "looser";
  return value === true ? "tighter" : "looser";
}

/** The allowed range of a numeric control: the platform floor on the weak side, `strictest` on the strict side. */
export function rangeOf(def) {
  return {
    min: Math.min(def.strictest, def.floorDefault),
    max: Math.max(def.strictest, def.floorDefault),
  };
}

/** The range a control offers: with `allowLoosen` the whole range, otherwise only from the baseline toward the strict end. */
export function limitsOf(def, allowLoosen) {
  const full = rangeOf(def);
  if (allowLoosen) return full;
  return def.kind === "ceiling"
    ? { min: full.min, max: def.baseline }
    : { min: def.baseline, max: full.max };
}

/**
 * The version history rows with the change each version made: a diff against the next older version of the list (the oldest row of a
 * page that is not version 1 has nothing to compare with and is flagged `diffUnknown`). `values` of a version are the sparse stored
 * values; a field absent from a version is at its floor default.
 * @param {any[]} items newest first
 */
export function toVersionRows(items) {
  return items.map((row, index) => {
    const older = items[index + 1];
    const after = flattenValues(row.values);
    const before = older ? flattenValues(older.values) : row.version === 1 ? {} : null;
    const names = [...new Set([...Object.keys(after), ...Object.keys(before ?? {})])];
    const changes =
      before === null
        ? []
        : names
            .filter((field) => after[field] !== before[field])
            .sort((a, b) => FIELD_ORDER.indexOf(a) - FIELD_ORDER.indexOf(b))
            .map((field) => ({
              field,
              label: metaOf(field).label,
              unit: metaOf(field).unit,
              from: before[field] ?? null,
              to: after[field] ?? null,
            }));
    return { ...row, changes, diffUnknown: before === null, flat: after };
  });
}

/** The unit word for a count (`1 day`, `2 days`). @param {string | null | undefined} unit @param {number} count */
export const unitFor = (unit, count) =>
  unit && count === 1 ? unit.replace(/s$/, "") : (unit ?? "");

/** A value as the screens say it: `90 days`, `Required`, `Not required`. @param {{ unit?: string | null } | null} def @param {number | boolean | null | undefined} value */
export function formatValue(def, value) {
  if (value === null || value === undefined) return "Not set";
  if (typeof value === "boolean") return value ? "Required" : "Not required";
  return def?.unit
    ? `${value.toLocaleString()} ${unitFor(def.unit, value)}`
    : value.toLocaleString();
}
