import { randomUUID } from "node:crypto";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import {
  createPolicyReader,
  createPolicyRepository,
} from "../../../../src/modules/policies/index.js";
import { PERMS, makeUser, startWriteApi } from "../findings/findings-b-fixtures.js";
import { resetPolicies, silent, writeRawPolicy } from "./iaa-p-world.js";

export { j, ok, same } from "./iaa-p-world.js";
export { PERMS };

export const DAY = 86_400_000;
export const inDays = (n) => new Date(Date.now() + n * DAY).toISOString();
export const codeOf = (r) => [r.status, r.json?.error?.code ?? null];
export const detailsOf = (r) => r.json?.error?.details ?? null;
export const RATIONALE =
  "Reachable from user input; confirmed by reading the handler and the call site.";
export const JUSTIFICATION =
  "The code path is behind an internal-only gateway until the next quarter.";

/** A text of exactly `n` characters (code points), starting and ending with a letter so trimming never changes it. @param {number} n */
export const text = (n) => (n <= 1 ? "z" : `a${"bc ".repeat(n).slice(0, n - 2)}z`);

/** Runs `fn` inside a transaction that is ALWAYS rolled back; resolves `{ ok: true }` or `{ ok: false, message, error }`. */
export async function rolledBack(db, fn) {
  const stop = new Error("rolled-back");
  try {
    await db.$transaction(async (tx) => {
      await fn(tx);
      throw stop;
    });
  } catch (error) {
    if (error === stop) return { ok: true, message: "", error: null };
    return { ok: false, message: String(error?.meta?.message ?? error?.message ?? error), error };
  }
  return { ok: true, message: "", error: null };
}

/**
 * The world of the IAAF checks (Phase 3 wave 2, Findings enforcement): the REAL Findings routes behind the stub authentication chain of
 * `findings-b-fixtures.js` with the effective Approval policy reader wired in, on the tenants A (two workspaces) and B of the Findings world.
 * Three API instances differ only in the policy reader: `api` (policy ON, a counting reader), `apiOff` (the policy flag OFF: the reader answers
 * the floor defaults and never touches the tables) and `apiNone` (no reader at all: the code as it was before the policy existed).
 * Every policy row is written by hand (`writeRawPolicy`) and made neutral again by `resetPolicies`.
 * @param {any} c the Findings world (`db`, `A`, `B`, `finding`, `pipeline`, `step`, `exception`, `approval`)
 */
export function fWorld(c) {
  c.__iaaF ??= (async () => {
    const { db, A, B } = c;
    const mk = (iaa) =>
      createPolicyReader({
        repository: createPolicyRepository({ db }),
        audit: createAuditService({ db, logger: silent }),
        config: { iaa },
        logger: silent,
      });
    const on = mk({ policyApprovalEnabled: true, workspaceOverridesEnabled: true });
    const calls = { n: 0 };
    const counting = {
      getEffectiveApprovalPolicy: (input) => {
        calls.n += 1;
        return on.getEffectiveApprovalPolicy(input);
      },
    };
    const api = await startWriteApi(db, { policies: counting });
    const apiOff = await startWriteApi(db, {
      policies: mk({ policyApprovalEnabled: false, workspaceOverridesEnabled: false }),
    });
    const apiNone = await startWriteApi(db);
    const wsA = A.ws[0].id;
    const wsA2 = A.ws[1].id;
    const wsB = B.ws[0].id;
    const users = {};
    const reg = async (name, perms, tree = A) => {
      const u = await makeUser(db, tree, name);
      users[name] = u.id;
      const workspaces = (tree === A ? [wsA, wsA2] : [wsB]).map((id) => ({
        id,
        permissions: perms,
      }));
      for (const a of [api, apiOff, apiNone])
        a.register(name, { userId: u.id, tenantId: tree.tenant.id, workspaces });
    };
    for (const k of ["analyst", "lead", "hybrid", "admin"]) await reg(k, PERMS[k]);
    await reg("analyst2", PERMS.analyst);
    await reg("lead2", PERMS.lead);
    await reg("approver", ["finding.view", "approval.view", "approval.approve"]);
    await reg("analystB", PERMS.analyst, B);
    await reg("leadB", PERMS.lead, B);
    const writerA = await makeUser(db, A, "policy-writer");
    const writerB = await makeUser(db, B, "policy-writer");
    const pipelineA = await c.pipeline(A, 0);
    const pipelineA2 = await c.pipeline(A, 1);
    const pipelineB = await c.pipeline(B, 0);
    const row = (f) =>
      db.finding.findUnique({ where: { tenantId_id: { tenantId: f.tenantId, id: f.id } } });
    const w = {
      c,
      db,
      A,
      B,
      api,
      apiOff,
      apiNone,
      calls,
      wsA,
      wsA2,
      wsB,
      users,
      pipelineA,
      pipelineA2,
      pipelineB,
      row,
      fnd: (pipe = pipelineA, o = {}) => c.finding(pipe, o),
      /** Writes the tenant policy row by hand (version moves up by one) and returns its version. */
      async tenantPolicy(tree, values) {
        const writer = tree === A ? writerA : writerB;
        await writeRawPolicy(db, { tenantId: tree.tenant.id, userId: writer.id, values });
        return w.tenantVersion(tree);
      },
      async wsPolicy(tree, workspaceId, values) {
        const writer = tree === A ? writerA : writerB;
        await writeRawPolicy(db, {
          tenantId: tree.tenant.id,
          userId: writer.id,
          workspaceId,
          values,
        });
        return w.wsVersion(tree, workspaceId);
      },
      async tenantVersion(tree) {
        const r =
          await db.$queryRaw`SELECT version FROM tenant_policies WHERE tenant_id = ${tree.tenant.id}::uuid AND domain = 'approval'`;
        return r[0]?.version ?? null;
      },
      async wsVersion(tree, workspaceId) {
        const r =
          await db.$queryRaw`SELECT version FROM workspace_policy_overrides WHERE tenant_id = ${tree.tenant.id}::uuid AND workspace_id = ${workspaceId}::uuid AND domain = 'approval'`;
        return r[0]?.version ?? null;
      },
      /** Every stored policy row of A and B neutral again (floor defaults). */
      async neutral() {
        await resetPolicies(db, A.tenant.id);
        await resetPolicies(db, B.tenant.id);
      },
      det: async (name, f, a = api) => {
        const r = await a.get(name, `/findings/${f.id}`);
        if (r.status !== 200) throw new Error(`detail answered ${r.status}`);
        return r.json.data;
      },
      requestException: async (name, f, kind = "accept_risk", extra = {}, a = api) =>
        a.post(name, `/findings/${f.id}/exceptions`, {
          kind,
          justification: JUSTIFICATION,
          ...(kind === "accept_risk" ? { expiresAt: inDays(30) } : {}),
          expectedRev: (await row(f)).rev,
          ...extra,
        }),
      decideException: async (name, f, exceptionId, decision = "approve", extra = {}, a = api) =>
        a.post(name, `/findings/${f.id}/exceptions/${exceptionId}/${decision}`, {
          expectedRev: (await row(f)).rev,
          ...(decision === "reject" ? { comment: "Not within what we accept." } : {}),
          ...extra,
        }),
      record: async (name, f, extra = {}, a = api) =>
        a.post(name, `/findings/${f.id}/reviews`, {
          decision: "true_positive",
          rationale: RATIONALE,
          expectedRev: (await row(f)).rev,
          ...extra,
        }),
      decideReview: async (name, f, reviewId, decision = "approve", extra = {}, a = api) =>
        a.post(name, `/findings/${f.id}/reviews/${reviewId}/${decision}`, {
          expectedRev: (await row(f)).rev,
          ...(decision === "reject" ? { comment: "The rationale needs the call path." } : {}),
          ...extra,
        }),
      /** A finding with a pending exception, requested by `analyst`; returns `{ f, exceptionId }`. */
      pendingException: async (
        kind = "accept_risk",
        extra = {},
        pipe = pipelineA,
        name = "analyst",
      ) => {
        const f = await w.fnd(pipe);
        const r = await w.requestException(name, f, kind, extra);
        if (r.status !== 201)
          throw new Error(`request answered ${r.status} ${JSON.stringify(r.json)}`);
        return { f, exceptionId: r.json.data.exception.id };
      },
      /** A finding with a pending review by `analyst`; returns `{ f, reviewId }`. */
      pendingReview: async (extra = {}, pipe = pipelineA) => {
        const f = await w.fnd(pipe);
        const r = await w.record("analyst", f, extra);
        if (r.status !== 201)
          throw new Error(`record answered ${r.status} ${JSON.stringify(r.json)}`);
        return { f, reviewId: (await row(f)).pendingReviewId };
      },
      /** The data of a direct exception insert (the chain of the finding), `createdAt` fixed so the ceiling is exact. */
      exceptionData: (f, o = {}) => ({
        ...c.chainOf(f),
        kind: "accept_risk",
        requestedByUserId: randomUUID(),
        justification: JUSTIFICATION,
        acceptedSeverity: "high",
        ...o,
      }),
    };
    return w;
  })();
  return c.__iaaF;
}
