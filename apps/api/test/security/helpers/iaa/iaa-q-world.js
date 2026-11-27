import { createAuditService } from "../../../../src/audit/audit-service.js";
import {
  createPolicyReader,
  createPolicyRepository,
} from "../../../../src/modules/policies/index.js";
import { policyApis, resetPolicies, scenario, silent } from "./iaa-p-world.js";

export { j, ok, same } from "./iaa-p-world.js";
export { fWorld } from "./iaa-f-world.js";
export { policyApis, resetPolicies, scenario, silent };

/**
 * Helpers of the IAAQ checks (Phase 3D: the policy flag as a release gate with the reset, UTF8, absolute-time expiry arithmetic, the review
 * stamp, the review-and-approve scan). They add no world of their own: the API instances, scenarios and Findings world of IAAP and IAAF are
 * reused (the shared and B tenants of the IAA scenarios, the Findings tenants A and B, and ONE fresh tenant in total).
 */

export const NOTE = "Resetting for the security check";
export const TIGHT = "Tightening for the security check";
export const data = (r) => r.json?.data;
/** Object keys sorted at every level: jsonb stores keys by length and then alphabetically, so stored values compare by content. */
export const sorted = (v) =>
  Array.isArray(v)
    ? v.map(sorted)
    : v && typeof v === "object"
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map((k) => [k, sorted(v[k])]),
        )
      : v;
export const codeOf = (r) => [r.status, r.json?.error?.code ?? null];
export const PATH = (ws) => (ws ? `/workspaces/${ws}/policies/approval` : "/policies/approval");
export const RESET_PATH = (ws) => `${PATH(ws)}/reset`;

/** `POST .../reset` as `who`. */
export const reset = (api, who, expectedVersion, ws = null, changeNote = NOTE) =>
  api.call(who, "POST", RESET_PATH(ws), { expectedVersion, changeNote });
/** `PUT` of the stored values as `who`. */
export const put = (api, who, values, expectedVersion, ws = null, changeNote = TIGHT) =>
  api.call(who, "PUT", PATH(ws), { values, expectedVersion, changeNote });
export const getPolicy = async (api, who, ws = null) => data(await api.call(who, "GET", PATH(ws)));
/** Approves a request as `who` (reads the operation hash first, like the screens do). */
export const approve = async (api, who, requestId) => {
  const request = await api.call(who, "GET", `/admin-change-requests/${requestId}`);
  return api.call(who, "POST", `/admin-change-requests/${requestId}/approve`, {
    operationHash: data(request)?.operationHash,
  });
};

/** THE one fresh tenant of this part (one administrator at first): every check that needs a tenant of its own shares it. @param {any} c */
export const freshTenant = (c) => (c.__iaaQFresh ??= scenario(c, { admins: 1, tenant: "fresh" }));

/** A policy reader over the suite's database with the given flags (the way the API builds it). @param {any} db @param {object} iaa */
export const readerOf = (db, iaa) =>
  createPolicyReader({
    repository: createPolicyRepository({ db }),
    audit: createAuditService({ db, logger: silent }),
    config: { iaa },
    logger: silent,
  });

/** The shared tenant's scenario (or the one fresh tenant) and the API instances of IAAP; a shared tenant's policy rows are made neutral. */
export async function setup(c, { admins = 2, tenant = "shared" } = {}) {
  const apis = await policyApis(c);
  const s = tenant === "fresh" ? await freshTenant(c) : await scenario(c, { admins, tenant });
  if (tenant !== "fresh") await resetPolicies(c.db, s.tenantId);
  return { apis, api: apis.on, s, adm1: s.who("adm1"), adm2: s.who("adm2") };
}

export const versionRows = (c, tenantId, scopeKey = "tenant") =>
  c.db.policyVersion.findMany({
    where: { tenantId, scopeKey, domain: "approval" },
    orderBy: { version: "asc" },
  });
export const outboxOf = (c, tenantId, type = "policy.updated") =>
  c.db.outboxMessage.findMany({ where: { tenantId, type }, orderBy: { createdAt: "asc" } });
export const workspaceOf = (c, s, name) =>
  c.db.workspace.create({ data: { tenantId: s.tenantId, name: `${name} ${s.sfx}` } });

/**
 * Runs `fn` inside a transaction that is ALWAYS rolled back and returns what `fn` returned: `{ ok: true, value }`, or `{ ok: false, message }` when
 * `fn` threw (the message of the database error).
 * @param {any} db @param {(tx: any) => Promise<any>} fn
 */
export async function inRolledBack(db, fn) {
  const stop = new Error("rolled-back");
  let value;
  try {
    await db.$transaction(async (tx) => {
      value = await fn(tx);
      throw stop;
    });
  } catch (error) {
    if (error !== stop)
      return { ok: false, message: String(error?.meta?.message ?? error?.message ?? error), value };
  }
  return { ok: true, message: "", value };
}
