import { ACCESS_RESERVED_FIELDS, FIELD_META, FIELD_ORDER } from "../constants/index.js";

/**
 * Mapper layer between the REAL policy DTOs (apps/api/src/modules/policies/mappers) and what the screens read. The API never sends a
 * label, a unit or a sentence, so those come from `constants`; precedence, support and clamping are the API's and are copied through
 * untouched (the screens never compute which layer wins).
 */

const metaOf = (field) =>
  FIELD_META[field] ?? { label: field, help: "", unit: null, group: "Other" };

/** Whether two policy values are equal (numbers, booleans, null and string lists compare by content). */
export const sameValue = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/**
 * Flattens `{ a: { b: 1 }, c: 2 }` to `{ "a.b": 1, c: 2 }` for the number, boolean, null and string-list leaves (the Access policy has
 * lists and nulls).
 * @param {any} values
 */
export function flattenValues(values) {
  /** @type {Record<string, number | boolean | null | string[]>} */
  const out = {};
  const walk = (node, prefix) => {
    if (!node || typeof node !== "object" || Array.isArray(node)) return;
    for (const [key, value] of Object.entries(node)) {
      const path = prefix ? `${prefix}.${key}` : key;
      if (
        typeof value === "number" ||
        typeof value === "boolean" ||
        value === null ||
        Array.isArray(value)
      )
        out[path] = value;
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

/** The read-only platform values of the explainer (`platformSettings`): shown, never editable. Unknown shapes are dropped. @param {any} list */
export function toPlatformSettings(list) {
  return (Array.isArray(list) ? list : [])
    .filter((x) => x && typeof x === "object" && typeof x.label === "string")
    .map((x, i) => ({
      id: String(x.id ?? i),
      label: x.label,
      value: x.value === null || x.value === undefined ? "" : String(x.value),
      reason: typeof x.reason === "string" ? x.reason : "",
    }));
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
  const domain = dto.domain ?? "approval";
  const listed = new Set(rows.map((r) => r.field));
  const reserved = (domain === "access" ? ACCESS_RESERVED_FIELDS : [])
    .filter((r) => !listed.has(r.field))
    .map((r) => ({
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
    domain,
    platformSettings: toPlatformSettings(dto.platformSettings),
    workspaceId: dto.workspaceId ?? null,
    rows,
    reserved,
    clamped: dto.clamped ?? [],
    versions: dto.versions ?? { tenant: null, workspace: null },
    violatingRoleCount: typeof dto.violatingRoleCount === "number" ? dto.violatingRoleCount : null,
  };
}

/** The value a field has in effect: `effective.values`, else the explainer, else the platform default (a copy, never shared). */
function baselineOf(def, effective, explainer) {
  const fromExplainer = explainer?.[def.field];
  const pick = Object.hasOwn(effective, def.field)
    ? effective[def.field]
    : fromExplainer && Object.hasOwn(fromExplainer, "effective")
      ? fromExplainer.effective
      : def.floorDefault;
  return Array.isArray(pick) ? [...pick] : (pick ?? null);
}

/**
 * `GET /policies/{domain}` or `GET /workspaces/{id}/policies/approval` as an editor model. `baseline` is the EFFECTIVE value of every
 * field in this scope (what the editor starts from and what "tightening" is measured against), taken from the API's `effective.values`.
 * @param {any} dto
 */
export function toPolicyView(dto) {
  const effective = flattenValues(dto.effective?.values);
  const scope = dto.scope;
  const domain = dto.domain ?? "approval";
  const fields = (dto.fields ?? []).map((def) => ({
    ...def,
    ...metaOf(def.field),
    // the range the API declares wins over the fallback of the constants
    min: def.min ?? def.declaredMin ?? metaOf(def.field).min,
    max: def.max ?? def.declaredMax ?? metaOf(def.field).max,
    note: def.note ?? null,
    notEnforced: def.supported === true && def.enforced === false,
    isList: def.kind === "allowList",
    isNullable: def.kind === "nullableCeiling",
    // a supported field a workspace may not override is read only in a workspace
    editable: def.supported === true && (scope === "tenant" || def.workspaceOverride === true),
    lockedReason:
      def.supported !== true
        ? (def.note ?? "Not available yet.")
        : scope === "workspace" && def.workspaceOverride !== true
          ? "Set for the whole organization only."
          : null,
    isBoolean: def.kind === "mustBool",
    baseline: baselineOf(def, effective, dto.explainer),
    explained: dto.explainer?.[def.field] ?? null,
  }));
  fields.sort((a, b) => FIELD_ORDER.indexOf(a.field) - FIELD_ORDER.indexOf(b.field));
  const listed = new Set(fields.map((f) => f.field));
  return {
    domain,
    platformSettings: toPlatformSettings(dto.platformSettings),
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
    reserved: domain === "access" ? ACCESS_RESERVED_FIELDS.filter((r) => !listed.has(r.field)) : [],
    versionSummary: dto.versionSummary ?? { count: 0, latest: null },
  };
}

/**
 * The values to send for the edited form: every editable field at its edited value (the API stores only what differs from its floor
 * default and a `PUT` REPLACES the stored values). Unsupported fields and `mfaRequired` are never sent. Values may be numbers, booleans,
 * `null` (no limit) or a list of domains.
 * @param {ReturnType<typeof toPolicyView>} view @param {Record<string, any>} edited
 */
export function toPutValues(view, edited) {
  /** @type {Record<string, any>} */
  const flat = {};
  for (const def of view.fields)
    if (def.editable)
      flat[def.field] = edited[def.field] === undefined ? def.baseline : edited[def.field];
  return nestValues(flat);
}

/** The strictness of a number where `null` means "no limit" (the weakest). */
const asLimit = (v) => (v === null || v === undefined ? Number.POSITIVE_INFINITY : v);

/**
 * How an edited value moves from the baseline: "tighter", "looser" or "same" (the kind comes from the API field definition).
 * A domain list: empty means any domain (the weakest); a non-empty subset is tighter; anything adding a domain is looser.
 */
export function directionOf(def, value) {
  const from = def.baseline;
  if (sameValue(value, from)) return "same";
  if (def.kind === "allowList") {
    const next = Array.isArray(value) ? value : [];
    const prev = Array.isArray(from) ? from : [];
    if (next.length === 0 && prev.length === 0) return "same";
    if (next.length === 0) return "looser";
    if (prev.length === 0) return "tighter";
    return next.every((d) => prev.includes(d)) ? "tighter" : "looser";
  }
  if (def.kind === "nullableCeiling") return asLimit(value) < asLimit(from) ? "tighter" : "looser";
  if (def.kind === "ceiling") return value < from ? "tighter" : "looser";
  if (def.kind === "minimum") return value > from ? "tighter" : "looser";
  return value === true ? "tighter" : "looser";
}

const numbers = (...list) => list.filter((n) => typeof n === "number" && Number.isFinite(n));

/** The allowed range of a numeric control: the platform default and the strictest value, widened by the range the API declares. */
export function rangeOf(def) {
  const all = numbers(def.strictest, def.floorDefault, def.min, def.max);
  return { min: Math.min(...all), max: Math.max(...all) };
}

/** The range a control offers: with `allowLoosen` the whole range, otherwise only from the baseline toward the strict end. */
export function limitsOf(def, allowLoosen) {
  const full = rangeOf(def);
  if (allowLoosen) return full;
  if (def.kind === "ceiling" || def.kind === "nullableCeiling")
    return { min: full.min, max: typeof def.baseline === "number" ? def.baseline : full.max };
  return { min: def.baseline, max: full.max };
}

/** A domain as the server accepts it: trimmed and lower case. @param {string} raw */
export function normalizeDomain(raw) {
  return String(raw ?? "")
    .trim()
    .toLowerCase();
}
export const MAX_DOMAINS = 50;
const DOMAIN_RE = /^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
/**
 * The plain problem with a typed domain (no wildcard, no @, has a dot, no duplicate, at most 50), or `null` when it is fine to add.
 * @param {string} raw @param {string[]} current
 */
export function domainProblem(raw, current) {
  const d = normalizeDomain(raw);
  if (d === "") return "Type a domain such as example.com.";
  if (d.includes("*"))
    return "Wildcards are not allowed. Type the exact domain, such as example.com.";
  if (d.includes("@")) return "Type only the domain, without the @ sign and the name before it.";
  if (!d.includes(".") || !DOMAIN_RE.test(d))
    return "That does not look like a domain, such as example.com.";
  if (current.includes(d)) return "That domain is already in the list.";
  if (current.length >= MAX_DOMAINS) return `At most ${MAX_DOMAINS} domains.`;
  return null;
}

const norm = (v) => (v === undefined || (Array.isArray(v) && v.length === 0) ? null : v);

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
            .filter((field) => !sameValue(norm(after[field]), norm(before[field])))
            .sort((a, b) => FIELD_ORDER.indexOf(a) - FIELD_ORDER.indexOf(b))
            .map((field) => ({
              field,
              label: metaOf(field).label,
              unit: metaOf(field).unit,
              meta: metaOf(field),
              from: norm(before[field]),
              to: norm(after[field]),
            }));
    return { ...row, changes, diffUnknown: before === null, flat: after };
  });
}

/** The unit word for a count (`1 day`, `2 days`). @param {string | null | undefined} unit @param {number} count */
export const unitFor = (unit, count) =>
  unit && count === 1 ? unit.replace(/s$/, "") : (unit ?? "");

/**
 * A value as the screens say it: `90 days`, `Required`, `Not required`, `No limit` (a null ceiling), `Any domain` (an empty list) or the
 * domains. @param {{ unit?: string | null, nullLabel?: string, emptyLabel?: string } | null} def @param {any} value
 */
export function formatValue(def, value) {
  if (Array.isArray(value))
    return value.length === 0 ? (def?.emptyLabel ?? "None") : value.join(", ");
  if (value === null || value === undefined) return def?.nullLabel ?? "Not set";
  if (typeof value === "boolean") return value ? "Required" : "Not required";
  return def?.unit
    ? `${value.toLocaleString()} ${unitFor(def.unit, value)}`
    : value.toLocaleString();
}
