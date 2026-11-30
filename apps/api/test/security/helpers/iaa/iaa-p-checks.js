import { randomUUID } from "node:crypto";
import {
  ACCEPT_RISK_MAX_DAYS_FLOOR,
  ADMIN_CHANGE_TTL_MAX_HOURS,
  APPROVAL_FIELDS,
  BUILT_IN_ROLES,
  FINDINGS_LIMITS,
  MFA_AVAILABLE,
  MIN_APPROVALS,
  MIN_JUSTIFICATION_CHARS_FLOOR,
  MIN_RATIONALE_CHARS_FLOOR,
  PERMISSION_CATALOG,
  POLICY_FLOORS,
  PRIVILEGED_PERMISSION_KEYS,
  PolicyUnsatisfiableError,
  SUPPORTED_MAX_APPROVALS,
  SUPPRESS_MAX_DAYS_FLOOR,
  UNGROUPED_PERMISSION_KEYS,
  assertSatisfiable,
  clampedFieldsOfLayer,
  computeEffectivePolicy,
  findFloorViolations,
  findReservedAccessValues,
  findUnsupportedValues,
  floorDefaultPolicy,
  isRelaxation,
  isStricter,
  normalizeLayerValue,
  parseApprovalValues,
  readValue,
  tightenAgainstTenant,
} from "@qmentisai/shared";
import { policyReasonOf, toPolicyViolation } from "../../../../src/modules/policies/index.js";
import { IAAP_API_CHECKS } from "./iaa-p-api-checks.js";
import { j, ok, same } from "./iaa-p-world.js";

/**
 * Identity and Access Administration part P checks (ADR-008 area 21, IAA-S08 and IAA-S09; docs/modules/identity-access-admin/AS_BUILT_P3A.md),
 * ids `IAAP-01..`: the Approval policy of Phase 3 wave 1.
 *  - IAAP-01..03: keys, bundles (the owner change: Manager keeps policy.view and tenant_policy.view and loses policy.manage), the shared module
 *    and the pure function's properties (strictest of three for every field kind, never weaker than the floor, tighten-only, clamping,
 *    idempotence, absent rows);
 *  - IAAP-04..05: THE EQUIVALENCE CHECK: the SQL function `qm_effective_approval_limits` and the JS `computeEffectivePolicy` agree on seeded
 *    random combinations (400 through real rows, and a boundary matrix through the SQL helpers). A failure prints the seed;
 *  - IAAP-06: unsupported and reserved values, the typed refusals, satisfiability (unit-style);
 *  - IAAP-07..08: the database layer: the triggers on finding_exceptions, finding_reviews and finding_approvals, the floor CHECKs that stay,
 *    the policy-less tenant, the stamped `policy_version`, the guards of the policy tables;
 *  - IAAP-09..: the API (iaa-p-api-checks.js).
 * Tenants: the Findings-world tenants A (never has a policy row) and B (policy rows only inside rolled-back transactions), the shared and B
 * tenants of the IAA scenarios and ONE fresh tenant (the single-administrator waiver).
 * NOT proved here: the real second API process with sessions, a broker relay, the screens.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

// ---------------------------------------------------------------------------------------------------------------------------------
// seeded randomness: a failure prints the seed (reproduce with IAAP_SEED=<seed>)
// ---------------------------------------------------------------------------------------------------------------------------------
const SEED = Number(process.env.IAAP_SEED) || Date.now() & 0x7fffffff;
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const pick = (r, list) => list[Math.floor(r() * list.length)];

/** The boundary pool of one field: absent, JSON null, zero, one, the floor and its neighbours, the strictest and its neighbours, huge, wrong types. */
function poolOf(def) {
  const MISSING = Symbol.for("missing");
  if (def.kind === "mustBool") return [MISSING, null, true, false, 0, 1, "true", {}, []];
  const floor = def.floorDefault;
  const hi = def.strictest;
  return [
    MISSING,
    null,
    0,
    1,
    2,
    -1,
    floor - 1,
    floor,
    floor + 1,
    hi - 1,
    hi,
    hi + 1,
    1_000_000,
    1e15,
    1e300,
    1.5,
    "7",
    true,
    {},
    [],
  ];
}
const isMissing = (v) => v === Symbol.for("missing");

/** Builds the stored object of one layer from a per-field choice (a field set to MISSING is left out). */
function layerOf(choice) {
  const out = {};
  for (const def of APPROVAL_FIELDS) {
    const v = choice[def.field];
    if (v === undefined || isMissing(v)) continue;
    let cursor = out;
    def.path.slice(0, -1).forEach((key) => {
      cursor[key] ??= {};
      cursor = cursor[key];
    });
    cursor[def.path.at(-1)] = v;
  }
  return out;
}

function randomLayer(r) {
  const choice = {};
  for (const def of APPROVAL_FIELDS) if (r() < 0.55) choice[def.field] = pick(r, poolOf(def));
  return layerOf(choice);
}

const SQL_COLUMNS = Object.freeze({
  "exceptionMaxDays.acceptRisk": "accept_risk_max_days",
  "exceptionMaxDays.suppress": "suppress_max_days",
  minRationaleChars: "min_rationale_chars",
  minJustificationChars: "min_justification_chars",
  requireApproveComment: "require_approve_comment",
  forbidReviewApproveRoleCombination: "forbid_review_approve_role_combination",
  adminChangeTtlHours: "admin_change_ttl_hours",
  "approvalsRequired.tpDecision": "tp_approvals_required",
  "approvalsRequired.fpDecision": "fp_approvals_required",
  "approvalsRequired.acceptRisk": "accept_risk_approvals_required",
  "approvalsRequired.suppress": "suppress_approvals_required",
});

// ---------------------------------------------------------------------------------------------------------------------------------
// IAAP-01 keys and bundles
// ---------------------------------------------------------------------------------------------------------------------------------

const IAAP_01 = {
  id: "IAAP-01",
  name: "Keys and bundles (owner change of Phase 3 wave 1): the catalogue is 89 keys (20 tenant, 40 workspace, 29 platform; access_policy.manage joined in Phase 4) with the new tenant keys tenant_policy.view (Admin and Manager) and approval_policy.manage (Admin only, privileged); the workspace key policy.manage is held by Admin ONLY (removed from Manager); Manager keeps policy.view; bundle sizes are admin 58, manager 33, lead 25, security_analyst 14, dev_lead 21, developer 11, viewer 7; Admin is every key but the two approval decisions; no key is ungrouped in the role picker",
  async run() {
    const p = [];
    same(p, "catalogue size", PERMISSION_CATALOG.length, 89);
    const count = (scope) => PERMISSION_CATALOG.filter((k) => k.scope === scope).length;
    same(p, "scopes", [count("tenant"), count("workspace"), count("platform")], [20, 40, 29]);
    const scopeOf = (key) => PERMISSION_CATALOG.find((k) => k.key === key)?.scope;
    same(p, "tenant_policy.view scope", scopeOf("tenant_policy.view"), "tenant");
    same(p, "approval_policy.manage scope", scopeOf("approval_policy.manage"), "tenant");
    same(p, "policy.manage scope", scopeOf("policy.manage"), "workspace");
    same(
      p,
      "bundle sizes",
      Object.fromEntries(BUILT_IN_ROLES.map((r) => [r.key, r.permissions.length])),
      {
        admin: 58,
        manager: 33,
        lead: 25,
        security_analyst: 14,
        dev_lead: 21,
        developer: 11,
        viewer: 7,
      },
    );
    const holders = (key) =>
      BUILT_IN_ROLES.filter((r) => r.permissions.includes(key)).map((r) => r.key);
    same(p, "tenant_policy.view holders", holders("tenant_policy.view"), ["admin", "manager"]);
    same(p, "approval_policy.manage holders", holders("approval_policy.manage"), ["admin"]);
    same(p, "policy.manage holders (Manager lost it)", holders("policy.manage"), ["admin"]);
    ok(p, holders("policy.view").length === 7, "every built-in role keeps policy.view");
    const manager = BUILT_IN_ROLES.find((r) => r.key === "manager").permissions;
    ok(
      p,
      manager.includes("tenant_policy.view") &&
        manager.includes("policy.view") &&
        !manager.includes("policy.manage") &&
        !manager.includes("approval_policy.manage"),
      "Manager must hold tenant_policy.view and policy.view and nothing else of the policy keys",
    );
    const admin = BUILT_IN_ROLES.find((r) => r.key === "admin").permissions;
    same(
      p,
      "Admin is every tenant and workspace key but the two approval decisions",
      [...admin].sort(),
      PERMISSION_CATALOG.filter(
        (k) => k.scope !== "platform" && !["approval.approve", "approval.reject"].includes(k.key),
      )
        .map((k) => k.key)
        .sort(),
    );
    ok(
      p,
      PRIVILEGED_PERMISSION_KEYS.includes("approval_policy.manage"),
      "approval_policy.manage is not privileged",
    );
    ok(
      p,
      !PRIVILEGED_PERMISSION_KEYS.includes("policy.manage"),
      "policy.manage must stay unprivileged",
    );
    ok(p, Object.isFrozen(PRIVILEGED_PERMISSION_KEYS), "the privileged list is not frozen");
    same(p, "ungrouped keys", [...UNGROUPED_PERMISSION_KEYS], []);
    return p;
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// IAAP-02 the shared module: floors and field definitions
// ---------------------------------------------------------------------------------------------------------------------------------

const IAAP_02 = {
  id: "IAAP-02",
  name: "Floors and field definitions (shared module): the numeric floors are FINDINGS_LIMITS (180, 365, 10, 20), MIN_APPROVALS 1, the admin-change ceiling 168, SUPPORTED_MAX_APPROVALS 1 and MFA_AVAILABLE false; every floor carries a reason and its enforcement points; the registry and the field table are frozen; the eleven adjustable fields have the kinds, defaults and workspace flags of the design note (only A6 and A7 refuse a workspace override); the SQL function and the code agree on the floors by construction (IAAP-04)",
  async run() {
    const p = [];
    same(
      p,
      "ACCEPT_RISK_MAX_DAYS_FLOOR",
      ACCEPT_RISK_MAX_DAYS_FLOOR,
      FINDINGS_LIMITS.acceptRiskMaxDays,
    );
    same(p, "SUPPRESS_MAX_DAYS_FLOOR", SUPPRESS_MAX_DAYS_FLOOR, FINDINGS_LIMITS.suppressMaxDays);
    same(p, "MIN_RATIONALE_CHARS_FLOOR", MIN_RATIONALE_CHARS_FLOOR, FINDINGS_LIMITS.rationaleMin);
    same(
      p,
      "MIN_JUSTIFICATION_CHARS_FLOOR",
      MIN_JUSTIFICATION_CHARS_FLOOR,
      FINDINGS_LIMITS.justificationMin,
    );
    same(
      p,
      "numbers",
      [180, 365, 10, 20, 1, 168, 1, false],
      [
        ACCEPT_RISK_MAX_DAYS_FLOOR,
        SUPPRESS_MAX_DAYS_FLOOR,
        MIN_RATIONALE_CHARS_FLOOR,
        MIN_JUSTIFICATION_CHARS_FLOOR,
        MIN_APPROVALS,
        ADMIN_CHANGE_TTL_MAX_HOURS,
        SUPPORTED_MAX_APPROVALS,
        MFA_AVAILABLE,
      ],
    );
    ok(p, Object.isFrozen(POLICY_FLOORS), "the floor registry is not frozen");
    for (const floor of POLICY_FLOORS) {
      ok(p, Object.isFrozen(floor), `${floor.id} is not frozen`);
      ok(p, typeof floor.reason === "string" && floor.reason.length > 20, `${floor.id}: no reason`);
      ok(
        p,
        Array.isArray(floor.enforcedAt) && floor.enforcedAt.length > 0,
        `${floor.id}: no enforcement point`,
      );
    }
    ok(p, Object.isFrozen(APPROVAL_FIELDS), "the field table is not frozen");
    same(p, "field count", APPROVAL_FIELDS.length, 11);
    same(
      p,
      "kinds and defaults",
      APPROVAL_FIELDS.map((d) => [d.field, d.kind, d.floorDefault, d.workspaceOverride]),
      [
        ["exceptionMaxDays.acceptRisk", "ceiling", 180, true],
        ["exceptionMaxDays.suppress", "ceiling", 365, true],
        ["minRationaleChars", "minimum", 10, true],
        ["minJustificationChars", "minimum", 20, true],
        ["requireApproveComment", "mustBool", false, true],
        ["forbidReviewApproveRoleCombination", "mustBool", false, false],
        ["adminChangeTtlHours", "ceiling", 72, false],
        ["approvalsRequired.tpDecision", "minimum", 1, true],
        ["approvalsRequired.fpDecision", "minimum", 1, true],
        ["approvalsRequired.acceptRisk", "minimum", 1, true],
        ["approvalsRequired.suppress", "minimum", 1, true],
      ],
    );
    const floorPolicy = floorDefaultPolicy();
    same(p, "no clamp on the floor defaults", floorPolicy.clamped, []);
    ok(
      p,
      Object.values(floorPolicy.provenance).every(
        (f) => f.source === "floor" && f.effective === f.floor,
      ),
      "the floor-default policy is not the floor",
    );
    return p;
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// IAAP-03 pure function properties
// ---------------------------------------------------------------------------------------------------------------------------------

/** Whether `a` is at least as strict as `b` for the field. */
const atLeastAsStrict = (def, a, b) => a === b || isStricter(def, a, b);

const IAAP_03 = {
  id: "IAAP-03",
  name: "computeEffectivePolicy properties on 3000 seeded random inputs (boundary values, wrong types, absent rows): the result is the STRICTEST of floor, tenant and workspace for every field kind (ceilings minimum, minimums maximum, flags or), never weaker than the floor, a workspace layer can only tighten (adding one never loosens), a stored value beyond the honourable range is clamped and reported (a value inside is not), the effective values fed back as a tenant row give the same policy (idempotence), absent rows give the floor defaults, and isRelaxation agrees with the field-by-field order",
  async run() {
    const p = [];
    const r = rng(SEED);
    let bad = 0;
    const note = (m) => {
      if (bad++ < 12) p.push(`${m} (seed ${SEED})`);
    };
    for (let i = 0; i < 3000; i += 1) {
      const tenant = r() < 0.15 ? undefined : randomLayer(r);
      const workspace = r() < 0.3 ? undefined : randomLayer(r);
      const withWs = computeEffectivePolicy({
        domain: "approval",
        tenantValues: tenant,
        workspaceValues: workspace,
      });
      const tenantOnly = computeEffectivePolicy({ domain: "approval", tenantValues: tenant });
      for (const def of APPROVAL_FIELDS) {
        const t = normalizeLayerValue(def, readValue(tenant, def.path));
        const w = normalizeLayerValue(def, readValue(workspace, def.path));
        const got = withWs.provenance[def.field].effective;
        const layers = [def.floorDefault, t.value, w.value].filter((v) => v !== null);
        const expected =
          def.kind === "ceiling"
            ? Math.min(...layers)
            : def.kind === "minimum"
              ? Math.max(...layers)
              : layers.some((v) => v === true);
        if (got !== expected)
          note(`${def.field}: effective ${got}, strictest of three is ${expected}`);
        if (!atLeastAsStrict(def, got, def.floorDefault))
          note(`${def.field}: weaker than the floor`);
        if (!atLeastAsStrict(def, got, tenantOnly.provenance[def.field].effective))
          note(`${def.field}: a workspace layer loosened the tenant's value`);
        // honourable range
        if (def.kind !== "mustBool") {
          const lo = Math.min(def.floorDefault, def.strictest);
          const hi = Math.max(def.floorDefault, def.strictest);
          if (got < lo || got > hi || !Number.isInteger(got))
            note(`${def.field}: ${got} outside [${lo}, ${hi}]`);
        }
        // clamping is reported exactly when the stored value was not honourable as it stands
        const raw = readValue(tenant, def.path);
        const wasPresent = raw !== undefined && raw !== null;
        const honourable =
          def.kind === "mustBool"
            ? typeof raw === "boolean"
            : Number.isInteger(raw) &&
              raw >= Math.min(def.floorDefault, def.strictest) &&
              raw <= Math.max(def.floorDefault, def.strictest);
        if (wasPresent && tenantOnly.provenance[def.field].clamped !== !honourable)
          note(
            `${def.field}: clamped flag ${tenantOnly.provenance[def.field].clamped} for stored ${j(raw)}`,
          );
        if (!wasPresent && tenantOnly.provenance[def.field].clamped)
          note(`${def.field}: an absent value was reported as clamped`);
      }
      // idempotence: the effective values as a tenant row are a fixed point
      const again = computeEffectivePolicy({ domain: "approval", tenantValues: withWs.values });
      if (j(again.values) !== j(withWs.values)) note("not idempotent");
      if (again.clamped.length !== 0) note("an effective policy reports a clamp");
      // the layer reporter agrees with the field flags
      const layerClamped = new Set([
        ...clampedFieldsOfLayer("approval", tenant),
        ...clampedFieldsOfLayer("approval", workspace),
      ]);
      if (j([...layerClamped].sort()) !== j([...withWs.clamped].sort()))
        note("clampedFieldsOfLayer disagrees");
      // relaxation
      const other = computeEffectivePolicy({ domain: "approval", tenantValues: randomLayer(r) });
      const weaker = APPROVAL_FIELDS.some((def) =>
        isStricter(
          def,
          tenantOnly.provenance[def.field].effective,
          other.provenance[def.field].effective,
        ),
      );
      if (isRelaxation(tenant, other.values) !== weaker)
        note("isRelaxation disagrees with the field order");
      if (isRelaxation(tenant, tenant)) note("a value is a relaxation of itself");
    }
    // absent rows: the floor defaults, whatever the arguments look like
    for (const absent of [undefined, null, {}, [], "x", 5]) {
      const policy = computeEffectivePolicy({
        domain: "approval",
        tenantValues: absent,
        workspaceValues: absent,
      });
      same(p, `absent row ${j(absent)}`, policy.values, floorDefaultPolicy().values);
    }
    // a workspace override can only tighten: tightenAgainstTenant keeps the stricter, drops the equal, reports the weaker
    const tenantEffective = computeEffectivePolicy({
      domain: "approval",
      tenantValues: { exceptionMaxDays: { acceptRisk: 60 }, minRationaleChars: 50 },
    });
    const bound = tightenAgainstTenant(
      {
        exceptionMaxDays: { acceptRisk: 30, suppress: 100 },
        minRationaleChars: 50,
        minJustificationChars: 25,
        requireApproveComment: true,
      },
      tenantEffective,
    );
    same(p, "tightenAgainstTenant keeps", bound.values, {
      exceptionMaxDays: { acceptRisk: 30, suppress: 100 },
      minJustificationChars: 25,
      requireApproveComment: true,
    });
    const loose = tightenAgainstTenant(
      { exceptionMaxDays: { acceptRisk: 90 }, minRationaleChars: 20 },
      tenantEffective,
    );
    same(p, "tightenAgainstTenant reports", loose.weaker.map((w) => w.field).sort(), [
      "exceptionMaxDays.acceptRisk",
      "minRationaleChars",
    ]);
    // a tightening is not a relaxation, a loosening is, a mix is
    ok(
      p,
      !isRelaxation({}, { exceptionMaxDays: { acceptRisk: 90 } }),
      "tightening from nothing flagged as relaxation",
    );
    ok(
      p,
      isRelaxation({ exceptionMaxDays: { acceptRisk: 90 } }, {}),
      "dropping a tightened field is a relaxation",
    );
    ok(
      p,
      isRelaxation(
        { exceptionMaxDays: { acceptRisk: 90 } },
        { exceptionMaxDays: { acceptRisk: 120 } },
      ),
      "raising a ceiling is a relaxation",
    );
    ok(
      p,
      isRelaxation(
        { exceptionMaxDays: { acceptRisk: 90 } },
        { exceptionMaxDays: { acceptRisk: 120 }, requireApproveComment: true },
      ),
      "a mix of tightening and relaxing is a relaxation",
    );
    ok(
      p,
      !isRelaxation(
        { minRationaleChars: 30 },
        { minRationaleChars: 40, exceptionMaxDays: { suppress: 10 } },
      ),
      "two tightenings flagged as relaxation",
    );
    ok(
      p,
      !isRelaxation({}, { exceptionMaxDays: { acceptRisk: 180 } }),
      "setting a field to its floor default is not a change",
    );
    return p;
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// IAAP-04 / IAAP-05 the equivalence check
// ---------------------------------------------------------------------------------------------------------------------------------

/** Aborts (rolls back) an interactive transaction. */
class Rollback extends Error {}

/** Runs `fn(tx)` in a transaction that is ALWAYS rolled back; returns what `fn` returned. */
async function inRolledBackTransaction(db, fn) {
  let result;
  try {
    await db.$transaction(
      async (tx) => {
        result = await fn(tx);
        throw new Rollback();
      },
      { timeout: 600_000, maxWait: 60_000 },
    );
  } catch (error) {
    if (!(error instanceof Rollback)) throw error;
  }
  return result;
}

/** A trial: SAVEPOINT, run, report, ROLLBACK TO SAVEPOINT (a refused statement leaves the transaction usable). */
async function trial(tx, fn) {
  await tx.$executeRawUnsafe("SAVEPOINT iaap_trial");
  let outcome;
  try {
    outcome = { ok: true, value: await fn() };
  } catch (error) {
    outcome = {
      ok: false,
      message: String(error?.meta?.message ?? error?.message ?? error),
      reason: policyReasonOf(error),
      error,
    };
  }
  await tx.$executeRawUnsafe("ROLLBACK TO SAVEPOINT iaap_trial");
  return outcome;
}

/** A tenant membership for the person who writes policy rows inside a rolled-back transaction (the composite foreign key needs it). */
async function ensureMembership(tx, tenantId, userId) {
  await tx.tenantMembership.upsert({
    where: { tenantId_userId: { tenantId, userId } },
    create: { tenantId, userId, status: "active", joinedAt: new Date() },
    update: {},
  });
}

const IAAP_04 = {
  id: "IAAP-04",
  name: "THE EQUIVALENCE CHECK (owner requirement): for 400 seeded random combinations of tenant values, workspace values, sub-floor values, above-supported values, wrong types, null and missing fields (boundaries 0, 1, floor, floor plus and minus one, the strictest, huge), written as REAL rows, the SQL function qm_effective_approval_limits and the JS computeEffectivePolicy return IDENTICAL effective values for every one of the eleven fields (and the row versions the triggers stamp); the same holds with no row, only a tenant row and a tenant row plus an override; the seed is printed on a failure",
  async run(c) {
    const p = [];
    const r = rng(SEED);
    const tenantId = c.B.tenant.id;
    const workspaceId = c.B.ws[0].id;
    const userId = c.B.user.id;
    let mismatches = 0;
    let compared = 0;
    await inRolledBackTransaction(c.db, async (tx) => {
      await ensureMembership(tx, tenantId, userId);
      const read = async (ws) => {
        const rows =
          await tx.$queryRaw`SELECT * FROM qm_effective_approval_limits(${tenantId}::uuid, ${ws}::uuid)`;
        return rows[0];
      };
      const compare = (label, row, policy, versions) => {
        compared += 1;
        for (const def of APPROVAL_FIELDS) {
          const want = policy.provenance[def.field].effective;
          const got = row[SQL_COLUMNS[def.field]];
          if (got !== want && mismatches++ < 12)
            p.push(`${label} ${def.field}: SQL ${j(got)} JS ${j(want)} (seed ${SEED})`);
        }
        if (
          (row.tenant_policy_version ?? null) !== versions.tenant ||
          (row.workspace_policy_version ?? null) !== versions.workspace
        )
          if (mismatches++ < 12)
            p.push(
              `${label}: stamped versions ${row.tenant_policy_version}/${row.workspace_policy_version}, want ${versions.tenant}/${versions.workspace} (seed ${SEED})`,
            );
      };
      // no rows at all
      compare("no rows", await read(workspaceId), computeEffectivePolicy({ domain: "approval" }), {
        tenant: null,
        workspace: null,
      });
      // the rows exist from the first round; their values change every round (the version moves up by one, as the guard demands)
      let tenantVersion = 0;
      let workspaceVersion = 0;
      const put = async (table, values) => {
        const json = JSON.stringify(values);
        if (table === "tenant") {
          if (tenantVersion === 0) {
            await tx.$executeRaw`INSERT INTO tenant_policies (tenant_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, 'approval', ${json}::jsonb, ${userId}::uuid)`;
            tenantVersion = 1;
          } else {
            await tx.$executeRaw`UPDATE tenant_policies SET "values" = ${json}::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid AND domain = 'approval'`;
            tenantVersion += 1;
          }
        } else if (workspaceVersion === 0) {
          await tx.$executeRaw`INSERT INTO workspace_policy_overrides (tenant_id, workspace_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, ${workspaceId}::uuid, 'approval', ${json}::jsonb, ${userId}::uuid)`;
          workspaceVersion = 1;
        } else {
          await tx.$executeRaw`UPDATE workspace_policy_overrides SET "values" = ${json}::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid AND workspace_id = ${workspaceId}::uuid AND domain = 'approval'`;
          workspaceVersion += 1;
        }
      };
      for (let round = 0; round < 400; round += 1) {
        const tenant = randomLayer(r);
        const workspace = randomLayer(r);
        await put("tenant", tenant);
        const versions = { tenant: tenantVersion, workspace: null };
        // tenant row only (no workspace asked for)
        compare(
          `round ${round} tenant only`,
          await read(null),
          computeEffectivePolicy({ domain: "approval", tenantValues: tenant }),
          versions,
        );
        // tenant row plus the override
        await put("workspace", workspace);
        compare(
          `round ${round} with override`,
          await read(workspaceId),
          computeEffectivePolicy({
            domain: "approval",
            tenantValues: tenant,
            workspaceValues: workspace,
          }),
          { tenant: tenantVersion, workspace: workspaceVersion },
        );
        // another workspace of the tenant has no override: only the tenant row counts
        const other = c.B.ws[1].id;
        const otherRow = (
          await tx.$queryRaw`SELECT * FROM qm_effective_approval_limits(${tenantId}::uuid, ${other}::uuid)`
        )[0];
        compare(
          `round ${round} other workspace`,
          otherRow,
          computeEffectivePolicy({ domain: "approval", tenantValues: tenant }),
          { tenant: tenantVersion, workspace: null },
        );
      }
      // another tenant's rows never leak in: tenant A has none, so its answer is the floor defaults whatever B holds
      const aRow = (
        await tx.$queryRaw`SELECT * FROM qm_effective_approval_limits(${c.A.tenant.id}::uuid, ${workspaceId}::uuid)`
      )[0];
      compare("foreign tenant", aRow, computeEffectivePolicy({ domain: "approval" }), {
        tenant: null,
        workspace: null,
      });
      // nothing is left behind: the rows the check wrote live only in this transaction
    });
    ok(p, compared >= 1200, `only ${compared} comparisons ran`);
    const left = await c.db.tenantPolicy.count({ where: { tenantId: c.B.tenant.id } });
    same(p, "rows left behind by the check", left, 0);
    return p;
  },
};

/** One JSON text per pool value for the SQL helpers (null for a missing value). */
const jsonOf = (v) => (isMissing(v) ? null : JSON.stringify(v));

const IAAP_05 = {
  id: "IAAP-05",
  name: "Equivalence, boundary matrix: for every adjustable field the SQL helpers (ceiling, minimum, flag) and the JS normalisation compose to the same effective value for EVERY pair of values of a boundary pool (missing, null, 0, 1, floor and neighbours, strictest and neighbours, 1e6, 1e15, 1e300, 1.5, a string, a boolean, an object, an array) as tenant and workspace value (400 pairs per numeric field, 81 per flag)",
  async run(c) {
    const p = [];
    let compared = 0;
    for (const def of APPROVAL_FIELDS) {
      const pool = poolOf(def);
      const pairs = pool.flatMap((t) => pool.map((w) => [t, w]));
      // each side is wrapped in an object so the helpers' `#>` path read is exercised; a missing value is an empty object
      const wrap = (v) => (isMissing(v) ? "{}" : JSON.stringify({ x: v }));
      const tenants = pairs.map(([t]) => wrap(t));
      const workspaces = pairs.map(([, w]) => wrap(w));
      let rows;
      if (def.kind === "mustBool")
        rows = await c.db.$queryRawUnsafe(
          `SELECT qm_policy_flag(t::jsonb, w::jsonb, '{x}') AS v FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS u(t, w, n) ORDER BY n`,
          tenants,
          workspaces,
        );
      else
        rows = await c.db.$queryRawUnsafe(
          `SELECT ${def.kind === "ceiling" ? "qm_policy_ceiling" : "qm_policy_minimum"}($3::int, $4::int, t::jsonb, w::jsonb, '{x}') AS v FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS u(t, w, n) ORDER BY n`,
          tenants,
          workspaces,
          def.floorDefault,
          def.strictest,
        );
      pairs.forEach(([t, w], i) => {
        const layer = (v) => (isMissing(v) ? {} : { [def.path.at(-1)]: v });
        const nest = (v) =>
          def.path.slice(0, -1).reduceRight((inner, key) => ({ [key]: inner }), layer(v));
        const policy = computeEffectivePolicy({
          domain: "approval",
          tenantValues: nest(t),
          workspaceValues: nest(w),
        });
        const want = policy.provenance[def.field].effective;
        compared += 1;
        if (rows[i].v !== want)
          p.push(
            `${def.field} tenant ${jsonOf(t)} workspace ${jsonOf(w)}: SQL ${j(rows[i].v)} JS ${j(want)}`,
          );
      });
    }
    const expected = APPROVAL_FIELDS.reduce((n, def) => n + poolOf(def).length ** 2, 0);
    ok(
      p,
      compared === expected && compared >= 3500,
      `compared ${compared} pairs, expected ${expected}`,
    );
    return p;
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// IAAP-06 unsupported values, reserved fields, typed refusals, satisfiability
// ---------------------------------------------------------------------------------------------------------------------------------

const IAAP_06 = {
  id: "IAAP-06",
  name: "Unsupported and reserved values, typed refusals and satisfiability (unit-style): approvalsRequired above 1 is `unsupported` (not a 400), mfaRequired in any body is `unsupported` through the reusable Access validator, a ceiling above its floor or a minimum below it is `below_floor`, an unknown field or a wrong type is `invalid`, the workspace body refuses A6 and A7, a stored unsupported value is clamped to 1 on read and reported, and assertSatisfiable is a documented no-op today (never throws for a supported policy) that still has its 409 shape with counts when a requirement above one is forced",
  async run() {
    const p = [];
    const kind = (v, o) => parseApprovalValues(v, o).kind ?? "ok";
    same(p, "A8 above 1", kind({ approvalsRequired: { tpDecision: 2 } }), "unsupported");
    same(p, "A8 at 1", kind({ approvalsRequired: { tpDecision: 1 } }), "ok");
    same(
      p,
      "A8 above the declared range",
      kind({ approvalsRequired: { tpDecision: 9 } }),
      "invalid",
    );
    same(p, "mfaRequired true", kind({ mfaRequired: true }), "unsupported");
    same(p, "mfaRequired false (any presence)", kind({ mfaRequired: false }), "unsupported");
    same(
      p,
      "acceptRisk above the floor",
      kind({ exceptionMaxDays: { acceptRisk: 181 } }),
      "below_floor",
    );
    same(
      p,
      "suppress above the floor",
      kind({ exceptionMaxDays: { suppress: 366 } }),
      "below_floor",
    );
    same(p, "rationale below the floor", kind({ minRationaleChars: 9 }), "below_floor");
    same(p, "justification below the floor", kind({ minJustificationChars: 19 }), "below_floor");
    same(p, "TTL above its default", kind({ adminChangeTtlHours: 73 }), "below_floor");
    same(p, "TTL 24", kind({ adminChangeTtlHours: 24 }), "ok");
    same(p, "unknown field", kind({ nonsense: 1 }), "invalid");
    same(p, "tenantId in values", kind({ tenantId: randomUUID() }), "invalid");
    same(p, "wrong type", kind({ minRationaleChars: "20" }), "invalid");
    same(p, "float", kind({ minRationaleChars: 20.5 }), "invalid");
    same(p, "zero days", kind({ exceptionMaxDays: { acceptRisk: 0 } }), "invalid");
    same(p, "rationale above the stored maximum", kind({ minRationaleChars: 2001 }), "invalid");
    same(p, "unknown nested field", kind({ exceptionMaxDays: { other: 1 } }), "invalid");
    same(
      p,
      "workspace body refuses A6",
      kind({ forbidReviewApproveRoleCombination: true }, { workspace: true }),
      "invalid",
    );
    same(
      p,
      "workspace body refuses A7",
      kind({ adminChangeTtlHours: 24 }, { workspace: true }),
      "invalid",
    );
    same(
      p,
      "workspace body accepts A1",
      kind({ exceptionMaxDays: { acceptRisk: 30 } }, { workspace: true }),
      "ok",
    );
    same(
      p,
      "floors in a stored-values view",
      findFloorViolations({ minRationaleChars: 5 }).map((f) => f.field),
      ["minRationaleChars"],
    );
    same(
      p,
      "unsupported scan",
      findUnsupportedValues({ approvalsRequired: { suppress: 3 } }).map((i) => i.field),
      ["approvalsRequired.suppress"],
    );
    // the reusable Access validator (Phase 4 will call it for its own body)
    same(p, "reserved access value", findReservedAccessValues({ mfaRequired: true }), [
      { field: "mfaRequired", reason: "not_supported_yet", supported: false },
    ]);
    same(p, "no reserved value", findReservedAccessValues({ other: 1 }), []);
    same(p, "non-object body", findReservedAccessValues(null), []);
    // a stored unsupported value is clamped to 1 and reported; a stored sub-floor value is clamped to the floor and reported
    const stored = computeEffectivePolicy({
      domain: "approval",
      tenantValues: {
        approvalsRequired: { tpDecision: 2 },
        exceptionMaxDays: { acceptRisk: 500 },
        minRationaleChars: 3,
      },
    });
    same(p, "clamped list", [...stored.clamped].sort(), [
      "approvalsRequired.tpDecision",
      "exceptionMaxDays.acceptRisk",
      "minRationaleChars",
    ]);
    same(
      p,
      "clamped effective",
      [
        stored.values.approvalsRequired.tpDecision,
        stored.values.exceptionMaxDays.acceptRisk,
        stored.values.minRationaleChars,
      ],
      [1, 180, 10],
    );
    ok(
      p,
      stored.provenance["approvalsRequired.tpDecision"].supported === false &&
        stored.provenance["approvalsRequired.tpDecision"].enforced === false,
      "A8 must report supported:false and enforced:false",
    );
    ok(
      p,
      stored.provenance.minRationaleChars.supported && stored.provenance.minRationaleChars.enforced,
      "A3 is supported and enforced",
    );
    // satisfiability: a no-op today, with its error shape
    const supported = floorDefaultPolicy();
    same(
      p,
      "supported policy is satisfiable even with no approver",
      assertSatisfiable(supported, { eligibleApprovers: 0 }).satisfiable,
      true,
    );
    const forced = floorDefaultPolicy();
    forced.provenance["approvalsRequired.tpDecision"] = {
      ...forced.provenance["approvalsRequired.tpDecision"],
      effective: 3,
    };
    let thrown = null;
    try {
      assertSatisfiable(forced, { eligibleApprovers: 3 });
    } catch (error) {
      thrown = error;
    }
    ok(
      p,
      thrown instanceof PolicyUnsatisfiableError && thrown.code === "POLICY_UNSATISFIABLE",
      "a requirement of 3 with 3 approvers (one reviewer excluded) must be unsatisfiable",
    );
    same(p, "unsatisfiable counts", thrown?.details, { required: 3, available: 3 });
    same(
      p,
      "satisfiable with enough people",
      assertSatisfiable(forced, { eligibleApprovers: 4 }).satisfiable,
      true,
    );
    return p;
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// IAAP-07 / IAAP-08 the database layer
// ---------------------------------------------------------------------------------------------------------------------------------

const DAY = 86_400_000;

function exceptionRow(f, o = {}) {
  return {
    tenantId: f.tenantId,
    workspaceId: f.workspaceId,
    repositoryId: f.repositoryId,
    pipelineId: f.pipelineId,
    findingId: f.id,
    kind: "accept_risk",
    requestedByUserId: randomUUID(),
    justification: "x".repeat(60),
    expiresAt: new Date(Date.now() + 10 * DAY),
    acceptedSeverity: "high",
    ...o,
  };
}
function reviewRow(f, o = {}) {
  return {
    tenantId: f.tenantId,
    workspaceId: f.workspaceId,
    repositoryId: f.repositoryId,
    pipelineId: f.pipelineId,
    findingId: f.id,
    reviewerUserId: randomUUID(),
    decision: "true_positive",
    rationale: "r".repeat(60),
    ...o,
  };
}
function approvalRow(f, o = {}) {
  return {
    tenantId: f.tenantId,
    workspaceId: f.workspaceId,
    repositoryId: f.repositoryId,
    pipelineId: f.pipelineId,
    findingId: f.id,
    approverUserId: randomUUID(),
    decision: "approve",
    ...o,
  };
}

const IAAP_07 = {
  id: "IAAP-07",
  name: "Database layer, tightened policy (a path that forgets the service): with a tenant policy (accept risk 30 days, suppression 90, rationale 40, justification 50, comment required) and a workspace override (accept risk 14), a DIRECT insert into finding_exceptions with a too-long expiry (also a suppression with no expiry), a too-short justification, into finding_reviews with a too-short rationale and into finding_approvals without a comment is refused with the stable prefixes policy_expiry_too_long, policy_text_too_short and policy_comment_required; the workspace override binds only its workspace; the boundary values are accepted; the floors stay (an expiry of 400 days is refused whatever the policy, a rejection needs a comment); policy_version and workspace_policy_version are stamped at insert (a supplied value is replaced) and immutable afterwards; the prefixes map to 409 POLICY_VIOLATION",
  async run(c) {
    const p = [];
    const pipelineA = await c.pipeline(c.B, 0);
    const pipelineB = await c.pipeline(c.B, 1);
    const fresh = async (pipeline, n) =>
      Promise.all(Array.from({ length: n }, () => c.finding(pipeline)));
    const [w0a, w0b, w0c, w0d] = await fresh(pipelineA, 4);
    const [w1a, w1b] = await fresh(pipelineB, 2);
    await inRolledBackTransaction(c.db, async (tx) => {
      const tenantId = c.B.tenant.id;
      const userId = c.B.user.id;
      await ensureMembership(tx, tenantId, userId);
      const tenantValues = JSON.stringify({
        exceptionMaxDays: { acceptRisk: 30, suppress: 90 },
        minRationaleChars: 40,
        minJustificationChars: 50,
        requireApproveComment: true,
      });
      await tx.$executeRaw`INSERT INTO tenant_policies (tenant_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, 'approval', ${tenantValues}::jsonb, ${userId}::uuid)`;
      await tx.$executeRaw`UPDATE tenant_policies SET version = 2 WHERE tenant_id = ${tenantId}::uuid`;
      const ws0 = JSON.stringify({ exceptionMaxDays: { acceptRisk: 14 } });
      await tx.$executeRaw`INSERT INTO workspace_policy_overrides (tenant_id, workspace_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, ${c.B.ws[0].id}::uuid, 'approval', ${ws0}::jsonb, ${userId}::uuid)`;
      const expectReason = async (label, reason, fn) => {
        const t = await trial(tx, fn);
        ok(
          p,
          !t.ok && t.reason === reason,
          `${label}: want ${reason}, got ${t.ok ? "accepted" : `${t.reason} (${t.message.slice(0, 120)})`}`,
        );
        return t;
      };
      const expectOk = async (label, fn) => {
        const t = await trial(tx, fn);
        ok(p, t.ok, `${label}: refused (${t.ok ? "" : t.message.slice(0, 900)})`);
        return t;
      };
      // ---- exceptions
      await expectReason(
        "accept risk 15 days in the overriding workspace",
        "policy_expiry_too_long",
        () =>
          tx.findingException.create({
            data: exceptionRow(w0a, { expiresAt: new Date(Date.now() + 15 * DAY) }),
          }),
      );
      await expectOk("accept risk 13 days in the overriding workspace", () =>
        tx.findingException.create({
          data: exceptionRow(w0a, { expiresAt: new Date(Date.now() + 13 * DAY) }),
        }),
      );
      await expectReason(
        "accept risk 31 days in the other workspace",
        "policy_expiry_too_long",
        () =>
          tx.findingException.create({
            data: exceptionRow(w1a, { expiresAt: new Date(Date.now() + 31 * DAY) }),
          }),
      );
      await expectOk(
        "accept risk 29 days in the other workspace (the override binds only its workspace)",
        () =>
          tx.findingException.create({
            data: exceptionRow(w1a, { expiresAt: new Date(Date.now() + 29 * DAY) }),
          }),
      );
      await expectReason("suppression 91 days", "policy_expiry_too_long", () =>
        tx.findingException.create({
          data: exceptionRow(w1b, { kind: "suppress", expiresAt: new Date(Date.now() + 91 * DAY) }),
        }),
      );
      await expectReason(
        "suppression with no expiry (the ceiling is below the 365-day floor)",
        "policy_expiry_too_long",
        () =>
          tx.findingException.create({
            data: exceptionRow(w1b, { kind: "suppress", expiresAt: null }),
          }),
      );
      await expectOk("suppression 89 days", () =>
        tx.findingException.create({
          data: exceptionRow(w1b, { kind: "suppress", expiresAt: new Date(Date.now() + 89 * DAY) }),
        }),
      );
      await expectReason("justification 49 characters", "policy_text_too_short", () =>
        tx.findingException.create({ data: exceptionRow(w0b, { justification: "j".repeat(49) }) }),
      );
      await expectOk("justification 50 characters", () =>
        tx.findingException.create({ data: exceptionRow(w0b, { justification: "j".repeat(50) }) }),
      );
      // ---- reviews
      await expectReason("rationale 39 characters", "policy_text_too_short", () =>
        tx.findingReview.create({ data: reviewRow(w0c, { rationale: "r".repeat(39) }) }),
      );
      await expectOk("rationale 40 characters", () =>
        tx.findingReview.create({ data: reviewRow(w0c, { rationale: "r".repeat(40) }) }),
      );
      // ---- approvals (an exception to decide)
      const exception = await tx.findingException.create({
        data: exceptionRow(w0d, { expiresAt: new Date(Date.now() + 5 * DAY) }),
      });
      await expectReason("approve without a comment", "policy_comment_required", () =>
        tx.findingApproval.create({ data: approvalRow(w0d, { exceptionId: exception.id }) }),
      );
      await expectReason("approve with a blank comment", "policy_comment_required", () =>
        tx.findingApproval.create({
          data: approvalRow(w0d, { exceptionId: exception.id, comment: "   " }),
        }),
      );
      const withComment = await expectOk("approve with a comment", async () => {
        const row = await tx.findingApproval.create({
          data: approvalRow(w0d, { exceptionId: exception.id, comment: "Reviewed the controls." }),
        });
        return row;
      });
      // ---- a rejection needs a comment by the floor; with the policy on, the policy refuses it first (still refused, never accepted)
      await expectReason("a rejection without a comment", "policy_comment_required", () =>
        tx.findingApproval.create({
          data: approvalRow(w0d, { exceptionId: exception.id, decision: "reject" }),
        }),
      );
      await expectOk("a rejection with a comment", () =>
        tx.findingApproval.create({
          data: approvalRow(w0d, {
            exceptionId: exception.id,
            decision: "reject",
            comment: "Not convincing.",
          }),
        }),
      );
      // ---- the floors themselves stay with the CHECKs: a tightened policy never relaxes them (an expiry beyond the floor is still refused)
      const beyond = await trial(tx, () =>
        tx.findingException.create({
          data: exceptionRow(w1a, { expiresAt: new Date(Date.now() + 400 * DAY) }),
        }),
      );
      ok(p, !beyond.ok, "an expiry of 400 days must be refused whatever the policy says");
      // ---- stamps: the versions in force, a supplied value is replaced, immutable afterwards
      const stamped = await expectOk("stamp", async () => {
        const e0 = await tx.findingException.create({
          data: exceptionRow(w0a, { policyVersion: 99, workspacePolicyVersion: 98 }),
        });
        const e1 = await tx.findingException.create({
          data: exceptionRow(w1a, { policyVersion: 99, workspacePolicyVersion: 98 }),
        });
        return { e0, e1 };
      });
      if (stamped.ok) {
        same(
          p,
          "stamps in the overriding workspace",
          [stamped.value.e0.policyVersion, stamped.value.e0.workspacePolicyVersion],
          [2, 1],
        );
        same(
          p,
          "stamps in the other workspace",
          [stamped.value.e1.policyVersion, stamped.value.e1.workspacePolicyVersion],
          [2, null],
        );
      }
      if (withComment.ok)
        same(
          p,
          "approval stamps",
          [withComment.value.policyVersion, withComment.value.workspacePolicyVersion],
          [2, 1],
        );
      const immutableExc = await trial(tx, async () => {
        await tx.findingException.update({
          where: { tenantId_id: { tenantId, id: exception.id } },
          data: { policyVersion: 7 },
        });
      });
      ok(
        p,
        !immutableExc.ok && /state columns/.test(immutableExc.message),
        `policy_version of an exception is mutable (${immutableExc.ok ? "updated" : immutableExc.message.slice(0, 120)})`,
      );
      // a real (not trial) decision, then an attempt to rewrite its stamp
      const decided = await tx.findingApproval.create({
        data: approvalRow(w0d, { exceptionId: exception.id, comment: "Reviewed the controls." }),
      });
      same(
        p,
        "stamp of a real approval",
        [decided.policyVersion, decided.workspacePolicyVersion],
        [2, 1],
      );
      const immutableApproval = await trial(tx, () =>
        tx.findingApproval.update({
          where: { tenantId_id: { tenantId, id: decided.id } },
          data: { policyVersion: 7 },
        }),
      );
      ok(
        p,
        !immutableApproval.ok && /insert-only/.test(immutableApproval.message),
        `policy_version of an approval is mutable (${immutableApproval.ok ? "updated" : immutableApproval.message.slice(0, 900)})`,
      );
    });
    // the mapper the service layer (wave 2) uses
    const fake = {
      meta: { message: "ERROR: policy_expiry_too_long: the expiry may be at most 14 days away" },
    };
    same(p, "policyReasonOf", policyReasonOf(fake), "policy_expiry_too_long");
    same(p, "policyReasonOf(other)", policyReasonOf(new Error("boom")), null);
    const mapped = toPolicyViolation(fake);
    same(
      p,
      "toPolicyViolation",
      [mapped?.statusCode, mapped?.code, mapped?.details],
      [
        409,
        "POLICY_VIOLATION",
        { reason: "policy_expiry_too_long", limit: 14, field: "expiresAt" },
      ],
    );
    same(p, "toPolicyViolation(other)", toPolicyViolation(new Error("boom")), null);
    return p;
  },
};

const IAAP_08 = {
  id: "IAAP-08",
  name: "Database layer, no policy and guards: a tenant with NO policy row behaves exactly as before (the floor CHECKs refuse an expiry of 181 days, a justification of 19 characters and a rationale of 9, the boundary values are accepted, an approve needs no comment, the stamps are null, no `policy_*` message appears); the policy tables refuse a version that does not move up by one, a changed identity, a delete and a truncate, a bad domain, a non-object or oversized value, an override for domain access, a policy_versions row that is updated, deleted or truncated, a malformed scope key, a short note or one with a credential shape, a writer who is not a member of the tenant and an override for another tenant's workspace",
  async run(c) {
    const p = [];
    const pipelineA = await c.pipeline(c.A, 0);
    const [f1, f2, f3] = await Promise.all([
      c.finding(pipelineA),
      c.finding(pipelineA),
      c.finding(pipelineA),
    ]);
    const policyRowsA = await c.db.tenantPolicy.count({ where: { tenantId: c.A.tenant.id } });
    same(p, "tenant A has no policy row", policyRowsA, 0);
    await inRolledBackTransaction(c.db, async (tx) => {
      const check = async (label, fn, want) => {
        const t = await trial(tx, fn);
        if (want === "ok")
          ok(p, t.ok, `${label}: refused (${t.ok ? "" : t.message.slice(0, 900)})`);
        else
          ok(
            p,
            !t.ok && want.test(t.message),
            `${label}: want ${want}, got ${t.ok ? "accepted" : t.message.slice(0, 900)}`,
          );
        ok(p, t.ok || t.reason === null, `${label}: a policy prefix appeared without a policy`);
        return t;
      };
      await check(
        "181 days",
        () =>
          tx.findingException.create({
            data: exceptionRow(f1, { expiresAt: new Date(Date.now() + 181 * DAY) }),
          }),
        /finding_exceptions_values_check/,
      );
      await check(
        "justification 19",
        () =>
          tx.findingException.create({ data: exceptionRow(f1, { justification: "j".repeat(19) }) }),
        /finding_exceptions_values_check/,
      );
      await check(
        "rationale 9",
        () => tx.findingReview.create({ data: reviewRow(f2, { rationale: "r".repeat(9) }) }),
        /finding_reviews_values_check/,
      );
      const e = await check(
        "179 days, justification 20",
        () =>
          tx.findingException.create({
            data: exceptionRow(f1, {
              expiresAt: new Date(Date.now() + 179 * DAY),
              justification: "j".repeat(20),
            }),
          }),
        "ok",
      );
      await check(
        "suppression with no expiry (floor)",
        () =>
          tx.findingException.create({
            data: exceptionRow(f1, { kind: "suppress", expiresAt: null }),
          }),
        "ok",
      );
      await check(
        "rationale 10",
        () => tx.findingReview.create({ data: reviewRow(f2, { rationale: "r".repeat(10) }) }),
        "ok",
      );
      const exception = await tx.findingException.create({ data: exceptionRow(f3) });
      same(
        p,
        "no policy: stamps are null",
        [exception.policyVersion, exception.workspacePolicyVersion],
        [null, null],
      );
      const approval = await check(
        "approve without a comment",
        () => tx.findingApproval.create({ data: approvalRow(f3, { exceptionId: exception.id }) }),
        "ok",
      );
      ok(p, e.ok, "control insert failed");
      if (approval.ok)
        same(
          p,
          "approval stamps are null",
          [approval.value.policyVersion, approval.value.workspacePolicyVersion],
          [null, null],
        );
      const reject = await trial(tx, () =>
        tx.findingApproval.create({
          data: approvalRow(f3, { exceptionId: exception.id, decision: "reject" }),
        }),
      );
      ok(
        p,
        !reject.ok && /finding_approvals_values_check/.test(reject.message),
        "a rejection without a comment must be refused by the CHECK",
      );

      // ---- the policy tables
      const tenantId = c.B.tenant.id;
      const userId = c.B.user.id;
      await ensureMembership(tx, tenantId, userId);
      const stranger = randomUUID();
      const sql = (text, ...args) => tx.$executeRawUnsafe(text, ...args);
      const insertTenant = (values = "{}", domain = "approval", by = userId) =>
        sql(
          `INSERT INTO tenant_policies (tenant_id, domain, "values", updated_by_user_id) VALUES ('${tenantId}', '${domain}', '${values}'::jsonb, '${by}')`,
        );
      const expectRefused = async (label, fn, pattern) => {
        const t = await trial(tx, fn);
        ok(
          p,
          !t.ok && pattern.test(t.message),
          `${label}: want ${pattern}, got ${t.ok ? "accepted" : t.message.slice(0, 180)}`,
        );
      };
      await expectRefused(
        "bad domain",
        () => insertTenant("{}", "bogus"),
        /tenant_policies_values_check/,
      );
      await expectRefused("array value", () => insertTenant("[]"), /tenant_policies_values_check/);
      await expectRefused(
        "oversized value",
        () => insertTenant(JSON.stringify({ pad: "x".repeat(17000) })),
        /tenant_policies_values_check/,
      );
      await expectRefused(
        "writer who is not a member",
        () => insertTenant("{}", "approval", stranger),
        /tenant_policies_updated_by_fkey/,
      );
      await expectRefused(
        "override for domain access",
        () =>
          sql(
            `INSERT INTO workspace_policy_overrides (tenant_id, workspace_id, domain, "values", updated_by_user_id) VALUES ('${tenantId}', '${c.B.ws[0].id}', 'access', '{}'::jsonb, '${userId}')`,
          ),
        /workspace_policy_overrides_values_check/,
      );
      await expectRefused(
        "override for another tenant's workspace",
        () =>
          sql(
            `INSERT INTO workspace_policy_overrides (tenant_id, workspace_id, domain, "values", updated_by_user_id) VALUES ('${tenantId}', '${c.A.ws[0].id}', 'approval', '{}'::jsonb, '${userId}')`,
          ),
        /workspace_policy_overrides_workspace_fkey/,
      );
      await insertTenant('{"minRationaleChars":30}');
      await expectRefused(
        "version jumps by two",
        () => sql(`UPDATE tenant_policies SET version = 3 WHERE tenant_id = '${tenantId}'`),
        /never to 3/,
      );
      await expectRefused(
        "version stays",
        () =>
          sql(`UPDATE tenant_policies SET "values" = '{}'::jsonb WHERE tenant_id = '${tenantId}'`),
        /never to 1/,
      );
      await expectRefused(
        "identity changes",
        () =>
          sql(
            `UPDATE tenant_policies SET domain = 'scan', version = 2 WHERE tenant_id = '${tenantId}'`,
          ),
        /identity of a policy row/,
      );
      await check(
        "version moves up by one",
        () =>
          sql(
            `UPDATE tenant_policies SET version = 2, "values" = '{}'::jsonb WHERE tenant_id = '${tenantId}'`,
          ),
        "ok",
      );
      await expectRefused(
        "delete",
        () => sql(`DELETE FROM tenant_policies WHERE tenant_id = '${tenantId}'`),
        /DELETE on tenant_policies is not allowed/,
      );
      await expectRefused(
        "truncate",
        () => sql("TRUNCATE tenant_policies"),
        /TRUNCATE on tenant_policies is not allowed/,
      );
      const version = (scope = "tenant", note = "a sufficiently long note", v = 1) =>
        sql(
          `INSERT INTO policy_versions (tenant_id, scope_key, domain, version, "values", created_by_user_id, change_note) VALUES ('${tenantId}', '${scope}', 'approval', ${v}, '{}'::jsonb, '${userId}', '${note}')`,
        );
      await check("a version row", () => version(), "ok");
      await version();
      await expectRefused(
        "version row updated",
        () =>
          sql(
            `UPDATE policy_versions SET change_note = 'rewritten history' WHERE tenant_id = '${tenantId}'`,
          ),
        /UPDATE on policy_versions is not allowed/,
      );
      await expectRefused(
        "version row deleted",
        () => sql(`DELETE FROM policy_versions WHERE tenant_id = '${tenantId}'`),
        /DELETE on policy_versions is not allowed/,
      );
      await expectRefused(
        "version rows truncated",
        () => sql("TRUNCATE policy_versions"),
        /TRUNCATE on policy_versions is not allowed/,
      );
      await expectRefused(
        "malformed scope key",
        () => version("not-a-scope", "a sufficiently long note", 2),
        /policy_versions_values_check/,
      );
      await expectRefused(
        "short note",
        () => version("tenant", "four", 2),
        /policy_versions_values_check/,
      );
      await expectRefused(
        "credential-shaped note",
        () => version("tenant", `leaked ghp_${"A".repeat(36)} here`, 2),
        /policy_versions_values_check/,
      );
      await expectRefused(
        "version row for a stranger",
        () =>
          sql(
            `INSERT INTO policy_versions (tenant_id, scope_key, domain, version, "values", created_by_user_id, change_note) VALUES ('${tenantId}', 'tenant', 'approval', 5, '{}'::jsonb, '${stranger}', 'a sufficiently long note')`,
          ),
        /policy_versions_created_by_fkey/,
      );
    });
    same(
      p,
      "tenant A still has no policy row",
      await c.db.tenantPolicy.count({ where: { tenantId: c.A.tenant.id } }),
      0,
    );
    same(
      p,
      "tenant B has no policy row (all writes rolled back)",
      await c.db.tenantPolicy.count({ where: { tenantId: c.B.tenant.id } }),
      0,
    );
    return p;
  },
};

/** Every IAAP check in registration order. */
export const IAAP_CHECKS = [
  IAAP_01,
  IAAP_02,
  IAAP_03,
  IAAP_04,
  IAAP_05,
  IAAP_06,
  IAAP_07,
  IAAP_08,
  ...IAAP_API_CHECKS,
];
