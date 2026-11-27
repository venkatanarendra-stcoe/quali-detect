import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { APPROVAL_FIELDS } from "@qmentisai/shared";
import { createExceptionExpiryHandler } from "../../../../../workers/src/findings/expiry.js";
import { toPolicyViolation } from "../../../../src/modules/policies/index.js";
import {
  FLOOR_LIMITS,
  commentMissing,
  exceedsExpiryCeiling,
  limitsOfPolicy,
  tooShort,
} from "../../../../src/modules/findings/policies/limits.js";
import { policyApis, scenario } from "./iaa-p-world.js";
import {
  DAY,
  PERMS,
  RATIONALE,
  codeOf,
  detailsOf,
  fWorld,
  inDays,
  j,
  ok,
  rolledBack,
  same,
  text,
} from "./iaa-f-world.js";

/**
 * The Findings enforcement checks of the Approval and segregation-of-duties policy (part IAAF, Phase 3 wave 2; ADR-008 area 21, IAA-S08 and
 * IAA-S09 completion; docs/modules/identity-access-admin/APPROVAL_SOD_DESIGN.md sections 4 and 6; SPEC 6.2 IAA-085 to IAA-091, IAA-049): the
 * service answers first with a stable code, the database trigger is the backstop and they agree on every boundary; a decision is made under the
 * policy in force at the moment of the decision (POLICY_TIGHTENED), content rules bind at submission, an approved exception is grandfathered;
 * `effectiveLimits` and `cannotDecideReason: policy_tightened` are served per workspace; the stamps; tenant isolation; the role-combination rule
 * A6. The REAL Findings and IAA modules run behind stub authentication chains over the throwaway PostgreSQL (the tenants A and B of the Findings
 * world and the shared and B tenants of the IAA scenarios: NO fresh tenant). NOT proved here: the real API process with sessions, the screens.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

/** Runs a check body with the stored policy rows neutral before and after. */
async function guarded(c, body) {
  const w = fWorld(c);
  const world = await w;
  const p = [];
  await world.neutral();
  try {
    await body(world, p);
  } finally {
    await world.neutral();
  }
  return p;
}

/** The refusal shape every creation and decision violation has: 409 POLICY_VIOLATION with `{ reason, limit, field }`. */
const violation = (p, label, r, reason, limit, field) =>
  same(
    p,
    label,
    [r.status, r.json?.error?.code, detailsOf(r)],
    [409, "POLICY_VIOLATION", { reason, limit, field }],
  );

const exceptionsOf = (w, f) =>
  w.db.findingException.findMany({
    where: { tenantId: f.tenantId, findingId: f.id },
    orderBy: { createdAt: "asc" },
  });
const allowed = (d, action) => d.lifecycle.allowedActions.find((a) => a.action === action);

// ---------------------------------------------------------------------------------------------------------------------------------

const IAAF_01 = {
  id: "IAAF-01",
  name: "Exception expiry ceilings (IAA-085, IAA-086) through the real route with a tightened TENANT policy: accept risk 30 days and suppression 60 days are separate ceilings; a request AT the ceiling is created (201), one day over is refused 409 POLICY_VIOLATION with details { reason policy_expiry_too_long, limit, field expiresAt } and writes nothing (no exception row, the finding revision unchanged); a suppression with NO expiry is refused once its ceiling is below 365 (and allowed with no policy); the static floors still answer first (181 days is the unchanged 400 expiry_out_of_range); the same request is accepted for a tenant with no policy",
  async run(c) {
    return guarded(c, async (w, p) => {
      await w.tenantPolicy(w.A, { exceptionMaxDays: { acceptRisk: 30, suppress: 60 } });
      const attempt = async (kind, days) => {
        const f = await w.fnd();
        const before = (await w.row(f)).rev;
        const r = await w.requestException(
          "analyst",
          f,
          kind,
          days === null ? {} : { expiresAt: inDays(days) },
        );
        return {
          r,
          f,
          untouched: (await w.row(f)).rev === before && (await exceptionsOf(w, f)).length === 0,
        };
      };
      for (const [kind, ceiling] of [
        ["accept_risk", 30],
        ["suppress", 60],
      ]) {
        const at = await attempt(kind, ceiling);
        same(p, `${kind} at the ceiling`, at.r.status, 201);
        const over = await attempt(kind, ceiling + 1);
        violation(p, `${kind} +1 day`, over.r, "policy_expiry_too_long", ceiling, "expiresAt");
        ok(p, over.untouched, `${kind} +1 day wrote something`);
        const well = await attempt(kind, 5);
        same(p, `${kind} well inside`, well.r.status, 201);
      }
      const none = await attempt("suppress", null);
      violation(p, "suppression with no expiry", none.r, "policy_expiry_too_long", 60, "expiresAt");
      ok(p, none.untouched, "suppression with no expiry wrote something");
      const floor = await attempt("accept_risk", 181);
      same(p, "the floor answers first", codeOf(floor.r), [400, "VALIDATION_FAILED"]);
      same(p, "the floor reason is unchanged", detailsOf(floor.r)?.reason, "expiry_out_of_range");
      await w.neutral();
      const free = await attempt("suppress", null);
      same(p, "no policy: a suppression with no expiry", free.r.status, 201);
      const wide = await attempt("accept_risk", 100);
      same(p, "no policy: 100 days", wide.r.status, 201);
    });
  },
};

const IAAF_02 = {
  id: "IAAF-02",
  name: "A tighter WORKSPACE override wins for its workspace only: with the tenant ceiling at 60 days and an override of 14 (accept risk) and 30 (suppression) on workspace 1, 15 days is refused there (limit 14) and allowed in workspace 2 (where only the tenant's 60 applies, 61 is refused with limit 60); a suppression over 30 is refused in workspace 1; the refusal names the ceiling in force for THAT workspace",
  async run(c) {
    return guarded(c, async (w, p) => {
      await w.tenantPolicy(w.A, { exceptionMaxDays: { acceptRisk: 60 } });
      await w.wsPolicy(w.A, w.wsA, { exceptionMaxDays: { acceptRisk: 14, suppress: 30 } });
      const go = async (pipe, kind, days) => {
        const f = await w.fnd(pipe);
        return w.requestException("analyst", f, kind, { expiresAt: inDays(days) });
      };
      same(p, "ws1 at 14", (await go(w.pipelineA, "accept_risk", 14)).status, 201);
      violation(
        p,
        "ws1 15",
        await go(w.pipelineA, "accept_risk", 15),
        "policy_expiry_too_long",
        14,
        "expiresAt",
      );
      same(p, "ws2 at 40", (await go(w.pipelineA2, "accept_risk", 40)).status, 201);
      same(p, "ws2 at 60", (await go(w.pipelineA2, "accept_risk", 60)).status, 201);
      violation(
        p,
        "ws2 61",
        await go(w.pipelineA2, "accept_risk", 61),
        "policy_expiry_too_long",
        60,
        "expiresAt",
      );
      same(p, "ws1 suppress at 30", (await go(w.pipelineA, "suppress", 30)).status, 201);
      violation(
        p,
        "ws1 suppress 31",
        await go(w.pipelineA, "suppress", 31),
        "policy_expiry_too_long",
        30,
        "expiresAt",
      );
      same(
        p,
        "ws2 suppress 300 (no suppression ceiling there)",
        (await go(w.pipelineA2, "suppress", 300)).status,
        201,
      );
    });
  },
};

const IAAF_03 = {
  id: "IAAF-03",
  name: "Minimum text lengths bind at SUBMISSION (IAA-087, IAA-088): with a tenant minimum of 40 characters for a justification and 30 for a review rationale and a workspace-2 override of 50 for the rationale, a justification of 39 is refused 409 POLICY_VIOLATION (policy_text_too_short, limit 40, field justification) and 40 is created, a rationale of 29 is refused (field rationale) and 30 created; the length is counted in code points like the database (39 emoji, 78 UTF-16 units, are refused) and after trimming; the override applies to its workspace only; nothing is written by a refusal",
  async run(c) {
    return guarded(c, async (w, p) => {
      await w.tenantPolicy(w.A, { minJustificationChars: 40, minRationaleChars: 30 });
      await w.wsPolicy(w.A, w.wsA2, { minRationaleChars: 50 });
      const ex = async (justification, pipe = w.pipelineA) => {
        const f = await w.fnd(pipe);
        const r = await w.requestException("analyst", f, "accept_risk", { justification });
        return { r, f };
      };
      violation(
        p,
        "justification 39",
        (await ex(text(39))).r,
        "policy_text_too_short",
        40,
        "justification",
      );
      same(p, "justification 40", (await ex(text(40))).r.status, 201);
      violation(
        p,
        "39 emoji",
        (await ex("😀".repeat(39))).r,
        "policy_text_too_short",
        40,
        "justification",
      );
      same(p, "40 emoji", (await ex("😀".repeat(40))).r.status, 201);
      violation(
        p,
        "trailing blanks are trimmed",
        (await ex(`${text(39)}      `)).r,
        "policy_text_too_short",
        40,
        "justification",
      );
      const refused = await ex(text(10));
      same(p, "a refusal writes no exception", (await exceptionsOf(w, refused.f)).length, 0);
      const rv = async (rationale, pipe = w.pipelineA) => {
        const f = await w.fnd(pipe);
        const r = await w.record("analyst", f, { rationale });
        return { r, f };
      };
      violation(
        p,
        "rationale 29",
        (await rv(text(29))).r,
        "policy_text_too_short",
        30,
        "rationale",
      );
      same(p, "rationale 30", (await rv(text(30))).r.status, 201);
      violation(
        p,
        "ws2 rationale 49",
        (await rv(text(49), w.pipelineA2)).r,
        "policy_text_too_short",
        50,
        "rationale",
      );
      same(p, "ws2 rationale 50", (await rv(text(50), w.pipelineA2)).r.status, 201);
      const bad = await rv(text(5));
      same(
        p,
        "a refused review leaves the finding new and writes no review",
        [
          (await w.row(bad.f)).status,
          await w.db.findingReview.count({
            where: { tenantId: bad.f.tenantId, findingId: bad.f.id },
          }),
        ],
        ["new", 0],
      );
    });
  },
};

const IAAF_04 = {
  id: "IAAF-04",
  name: "A comment on every approval (IAA-089) when the policy requires one: approving a review or an exception WITHOUT a comment is refused 409 POLICY_VIOLATION (policy_comment_required, limit true, field comment) and changes nothing (the review and the exception stay pending, the revision is unchanged); with a comment it works; a rejection (which always needs a comment) is unaffected; with no policy an approval needs no comment",
  async run(c) {
    return guarded(c, async (w, p) => {
      await w.tenantPolicy(w.A, { requireApproveComment: true });
      const rev = await w.pendingReview();
      const before = (await w.row(rev.f)).rev;
      violation(
        p,
        "review approve no comment",
        await w.decideReview("lead", rev.f, rev.reviewId),
        "policy_comment_required",
        true,
        "comment",
      );
      same(
        p,
        "review untouched",
        [(await w.row(rev.f)).rev, (await w.row(rev.f)).status],
        [before, "awaiting_approval"],
      );
      same(
        p,
        "review approve with a comment",
        (
          await w.decideReview("lead", rev.f, rev.reviewId, "approve", {
            comment: "Confirmed against the call path.",
          })
        ).status,
        200,
      );
      const rev2 = await w.pendingReview();
      same(
        p,
        "review reject with a comment",
        (await w.decideReview("lead", rev2.f, rev2.reviewId, "reject")).status,
        200,
      );
      const ex = await w.pendingException("accept_risk");
      violation(
        p,
        "exception approve no comment",
        await w.decideException("lead", ex.f, ex.exceptionId),
        "policy_comment_required",
        true,
        "comment",
      );
      same(
        p,
        "exception untouched",
        [(await exceptionsOf(w, ex.f))[0].state, (await w.row(ex.f)).status],
        ["pending", "new"],
      );
      same(
        p,
        "exception approve with a comment",
        (
          await w.decideException("lead", ex.f, ex.exceptionId, "approve", {
            comment: "Accepted until the gateway ships.",
          })
        ).status,
        200,
      );
      const ex2 = await w.pendingException("accept_risk");
      same(
        p,
        "exception reject",
        (await w.decideException("lead", ex2.f, ex2.exceptionId, "reject")).status,
        200,
      );
      await w.neutral();
      const free = await w.pendingException("accept_risk");
      same(
        p,
        "no policy: approve without a comment",
        (await w.decideException("lead", free.f, free.exceptionId)).status,
        200,
      );
      const freeReview = await w.pendingReview();
      same(
        p,
        "no policy: review approve without a comment",
        (await w.decideReview("lead", freeReview.f, freeReview.reviewId)).status,
        200,
      );
    });
  },
};

const IAAF_05 = {
  id: "IAAF-05",
  name: "DECISION-TIME RE-CHECK (design note 6): a pending exception whose expiry now exceeds the tightened ceiling cannot be APPROVED: 409 POLICY_TIGHTENED with details { reason policy_expiry_too_long, limit, requestedDays } (a suppression with no expiry: requestedDays null) and NOTHING changes (the exception is still pending, the finding revision and status unchanged, no approval row); the approver cannot edit it; REJECT and WITHDRAW still work; the requester files a NEW request within the new ceiling and that one is approved; a decision under a tightened ceiling AND a missing comment answers POLICY_TIGHTENED first; an exception inside the ceiling is unaffected",
  async run(c) {
    return guarded(c, async (w, p) => {
      const a = await w.pendingException("accept_risk", { expiresAt: inDays(90) });
      const b = await w.pendingException("suppress", { expiresAt: inDays(200) });
      const n = await w.pendingException("suppress", {});
      const inside = await w.pendingException("accept_risk", { expiresAt: inDays(10) });
      const rej = await w.pendingException("accept_risk", { expiresAt: inDays(90) });
      const wd = await w.pendingException("accept_risk", { expiresAt: inDays(90) });
      await w.tenantPolicy(w.A, {
        exceptionMaxDays: { acceptRisk: 30, suppress: 100 },
        requireApproveComment: true,
      });
      const revA = (await w.row(a.f)).rev;
      const r1 = await w.decideException("lead", a.f, a.exceptionId);
      same(
        p,
        "approve 90 > 30",
        [r1.status, r1.json?.error?.code, detailsOf(r1)],
        [
          409,
          "POLICY_TIGHTENED",
          { reason: "policy_expiry_too_long", limit: 30, requestedDays: 90 },
        ],
      );
      same(
        p,
        "nothing changed",
        [
          (await exceptionsOf(w, a.f))[0].state,
          (await w.row(a.f)).rev,
          (await w.row(a.f)).status,
          await w.db.findingApproval.count({
            where: { tenantId: a.f.tenantId, findingId: a.f.id },
          }),
        ],
        ["pending", revA, "new", 0],
      );
      const r2 = await w.decideException("lead", b.f, b.exceptionId, "approve", {
        comment: "Fine by us.",
      });
      same(
        p,
        "approve a suppression 200 > 100",
        [r2.status, r2.json?.error?.code, detailsOf(r2)],
        [
          409,
          "POLICY_TIGHTENED",
          { reason: "policy_expiry_too_long", limit: 100, requestedDays: 200 },
        ],
      );
      const r3 = await w.decideException("lead", n.f, n.exceptionId, "approve", {
        comment: "Fine by us.",
      });
      same(
        p,
        "approve a suppression with no expiry",
        [r3.status, r3.json?.error?.code, detailsOf(r3)],
        [
          409,
          "POLICY_TIGHTENED",
          { reason: "policy_expiry_too_long", limit: 100, requestedDays: null },
        ],
      );
      same(
        p,
        "inside the ceiling still needs the comment, then works",
        [
          codeOf(await w.decideException("lead", inside.f, inside.exceptionId)),
          (
            await w.decideException("lead", inside.f, inside.exceptionId, "approve", {
              comment: "Fine by us.",
            })
          ).status,
        ],
        [[409, "POLICY_VIOLATION"], 200],
      );
      same(
        p,
        "reject still works",
        (await w.decideException("lead", rej.f, rej.exceptionId, "reject")).status,
        200,
      );
      const wdr = await w.api.post(
        "analyst",
        `/findings/${wd.f.id}/exceptions/${wd.exceptionId}/withdraw`,
        {},
      );
      same(p, "withdraw still works", wdr.status, 200);
      // the requester files a new one within the new ceiling; it is approved
      const fresh = await w.requestException("analyst", wd.f, "accept_risk", {
        expiresAt: inDays(25),
      });
      same(p, "a new request within the new ceiling", fresh.status, 201);
      same(
        p,
        "and it is approved",
        (
          await w.decideException("lead", wd.f, fresh.json.data.exception.id, "approve", {
            comment: "Fine by us.",
          })
        ).status,
        200,
      );
      same(p, "the finding is accepted", (await w.row(wd.f)).status, "accepted_risk");
    });
  },
};

const IAAF_06 = {
  id: "IAAF-06",
  name: "Content rules are NOT re-checked at decision (design note 6): a request submitted under the floor with a 20-character justification and a review submitted with a 10-character rationale stay decidable after the policy raises both minimums to 80, and an accept-risk request filed before an unrelated tightening of the other kind is approved; the approvals are stamped with the policy versions in force at the DECISION",
  async run(c) {
    return guarded(c, async (w, p) => {
      const ex = await w.pendingException("accept_risk", { justification: text(20) });
      const rv = await w.pendingReview({ rationale: text(10) });
      const version = await w.tenantPolicy(w.A, {
        minJustificationChars: 80,
        minRationaleChars: 80,
        exceptionMaxDays: { suppress: 30 },
      });
      same(
        p,
        "approve the old exception",
        (await w.decideException("lead", ex.f, ex.exceptionId)).status,
        200,
      );
      same(
        p,
        "approve the old review",
        (await w.decideReview("lead", rv.f, rv.reviewId)).status,
        200,
      );
      const stamps = await w.db.findingApproval.findMany({
        where: { tenantId: ex.f.tenantId, findingId: { in: [ex.f.id, rv.f.id] } },
      });
      const wsVersion = await w.wsVersion(w.A, w.wsA);
      same(
        p,
        "stamped with the version in force at the decision",
        stamps.map((s) => [s.policyVersion, s.workspacePolicyVersion]),
        [
          [version, wsVersion],
          [version, wsVersion],
        ],
      );
      const fresh = await w.fnd();
      violation(
        p,
        "while a NEW request is held to the new minimum",
        await w.requestException("analyst", fresh, "accept_risk", { justification: text(20) }),
        "policy_text_too_short",
        80,
        "justification",
      );
    });
  },
};

const IAAF_07 = {
  id: "IAAF-07",
  name: "An APPROVED exception is GRANDFATHERED (design note 6): after approval under no policy (90 days), tightening the ceiling to 7 days leaves the exception approved and the finding accepted; the expiry job run before the exception's OWN expiry leaves it alone (and ends it only at its own expiry, so the policy plays no part); a write on the finding and every read (detail, approvals queue, history) leave it approved; an authorised revoke still works; the code paths of the expiry job and of the exception repository never name the policy",
  async run(c) {
    return guarded(c, async (w, p) => {
      const ex = await w.pendingException("accept_risk", { expiresAt: inDays(90) });
      same(
        p,
        "approved under no policy",
        (await w.decideException("lead", ex.f, ex.exceptionId)).status,
        200,
      );
      await w.tenantPolicy(w.A, {
        exceptionMaxDays: { acceptRisk: 7, suppress: 7 },
        requireApproveComment: true,
      });
      const d = await w.det("analyst", ex.f);
      same(
        p,
        "still accepted and approved",
        [d.status, d.exception?.state, d.effectiveLimits.exceptionMaxDays.acceptRisk],
        ["accepted_risk", "approved", 7],
      );
      const log = { info() {}, error() {}, warn() {} };
      const message = { type: "findings.exception.expire", payload: { bucket: 1 } };
      await createExceptionExpiryHandler({
        db: w.db,
        clock: () => new Date(Date.now() + 30 * DAY),
      })(message, { log });
      same(
        p,
        "the job leaves it alone before its own expiry",
        [(await w.row(ex.f)).status, (await exceptionsOf(w, ex.f))[0].state],
        ["accepted_risk", "approved"],
      );
      same(
        p,
        "a write on the finding",
        (await w.api.post("analyst", `/findings/${ex.f.id}/comments`, { body: "Still tracked." }))
          .status,
        201,
      );
      await w.det("lead", ex.f);
      await w.api.get("lead", `/approvals?workspaceId=${w.wsA}`);
      await w.api.get("lead", `/findings/${ex.f.id}/history`);
      same(
        p,
        "every read left it approved",
        [(await w.row(ex.f)).status, (await exceptionsOf(w, ex.f))[0].state],
        ["accepted_risk", "approved"],
      );
      await createExceptionExpiryHandler({
        db: w.db,
        clock: () => new Date(Date.now() + 100 * DAY),
      })(message, { log });
      same(
        p,
        "it ends at its OWN expiry (the control)",
        [(await w.row(ex.f)).status, (await exceptionsOf(w, ex.f))[0].state],
        ["reopened", "expired"],
      );
      // the revoke path of an approved exception under the tightened policy
      const rv = await w.pendingException("accept_risk", { expiresAt: inDays(5) });
      same(
        p,
        "approved inside the ceiling",
        (
          await w.decideException("lead", rv.f, rv.exceptionId, "approve", {
            comment: "Accepted for the week.",
          })
        ).status,
        200,
      );
      const revoked = await w.api.post(
        "analyst",
        `/findings/${rv.f.id}/exceptions/${rv.exceptionId}/revoke`,
        { reason: "The gateway plan changed.", expectedRev: (await w.row(rv.f)).rev },
      );
      same(p, "an authorised revoke still works", revoked.status, 200);
      const files = [
        "../../../../../../packages/db/src/findings/exceptions.js",
        "../../../../../workers/src/findings/expiry.js",
      ];
      for (const rel of files) {
        const source = readFileSync(new URL(rel, import.meta.url), "utf8");
        ok(
          p,
          !/getEffectiveApprovalPolicy|exceedsExpiryCeiling|effectiveLimits|policy_version|policyVersion/.test(
            source,
          ),
          `${rel} names the policy`,
        );
      }
    });
  },
};

const IAAF_08 = {
  id: "IAAF-08",
  name: "Relaxation never revives a refusal: a request refused for a ceiling of 10 days leaves NO row, and after the policy is relaxed the SAME body is a new request (a new exception row stamped with the NEW version); a pending request refused POLICY_TIGHTENED changed nothing, so it is decidable again once the ceiling is relaxed (the decision is made under the policy in force at its moment), while a request that was REJECTED while tight stays rejected (an approval is 409 already_decided)",
  async run(c) {
    return guarded(c, async (w, p) => {
      const tight = await w.tenantPolicy(w.A, { exceptionMaxDays: { acceptRisk: 10 } });
      const f = await w.fnd();
      const body = { expiresAt: inDays(20) };
      violation(
        p,
        "refused while tight",
        await w.requestException("analyst", f, "accept_risk", body),
        "policy_expiry_too_long",
        10,
        "expiresAt",
      );
      same(p, "no row", (await exceptionsOf(w, f)).length, 0);
      const pend = await w.pendingException("accept_risk", { expiresAt: inDays(8) });
      await w.tenantPolicy(w.A, { exceptionMaxDays: { acceptRisk: 5 } });
      same(
        p,
        "refused POLICY_TIGHTENED",
        codeOf(await w.decideException("lead", pend.f, pend.exceptionId)),
        [409, "POLICY_TIGHTENED"],
      );
      const rejected = await w.pendingException("accept_risk", { expiresAt: inDays(4) });
      await w.tenantPolicy(w.A, { exceptionMaxDays: { acceptRisk: 2 } });
      same(
        p,
        "rejected while tight",
        (await w.decideException("lead", rejected.f, rejected.exceptionId, "reject")).status,
        200,
      );
      const relaxed = await w.tenantPolicy(w.A, {});
      ok(p, relaxed > tight, "the version moved up");
      const again = await w.requestException("analyst", f, "accept_risk", body);
      same(p, "the same body after the relaxation", again.status, 201);
      same(
        p,
        "a NEW row stamped with the new version",
        (await exceptionsOf(w, f)).map((e) => e.policyVersion),
        [relaxed],
      );
      same(
        p,
        "the pending one is decidable again",
        (await w.decideException("lead", pend.f, pend.exceptionId)).status,
        200,
      );
      same(
        p,
        "the rejected one stays rejected",
        codeOf(await w.decideException("lead", rejected.f, rejected.exceptionId)),
        [409, "FINDING_STATE_CONFLICT"],
      );
    });
  },
};

const IAAF_09 = {
  id: "IAAF-09",
  name: "Segregation of duties is a FLOOR no policy touches: under a policy that tightens everything and requires comments, a reviewer cannot approve their own review and a requester cannot approve their own exception (403 separation_of_duties, with a compliant comment), a role that holds review AND approve gets no bypass, Admin (who holds no approval key) has none either (403 on the permission), and a DIRECT insert of an approval by the reviewer or the requester is refused by the database trigger even when the policy trigger would pass it",
  async run(c) {
    return guarded(c, async (w, p) => {
      await w.tenantPolicy(w.A, {
        exceptionMaxDays: { acceptRisk: 60, suppress: 60 },
        minRationaleChars: 20,
        minJustificationChars: 30,
        requireApproveComment: true,
      });
      const f = await w.fnd();
      same(p, "hybrid records", (await w.record("hybrid", f)).status, 201);
      const reviewId = (await w.row(f)).pendingReviewId;
      const own = await w.decideReview("hybrid", f, reviewId, "approve", {
        comment: "Looks right to me.",
      });
      same(
        p,
        "own review: F1",
        [own.status, detailsOf(own)?.reason],
        [403, "separation_of_duties"],
      );
      const admin = await w.decideReview("admin", f, reviewId, "approve", {
        comment: "Admin override.",
      });
      same(p, "admin has no approval key", admin.status, 403);
      same(
        p,
        "another lead can",
        (await w.decideReview("lead", f, reviewId, "approve", { comment: "Second pair of eyes." }))
          .status,
        200,
      );
      const ex = await w.fnd();
      const req = await w.requestException("hybrid", ex, "accept_risk", {});
      same(p, "hybrid requests", req.status, 201);
      const exOwn = await w.decideException("hybrid", ex, req.json.data.exception.id, "approve", {
        comment: "I approve my own.",
      });
      same(
        p,
        "own exception: F1",
        [exOwn.status, detailsOf(exOwn)?.reason],
        [403, "separation_of_duties"],
      );
      // service bypass: direct inserts
      const reviewer = (
        await w.db.findingReview.findFirst({ where: { tenantId: f.tenantId, findingId: f.id } })
      ).reviewerUserId;
      const direct = await rolledBack(w.db, (tx) =>
        tx.findingApproval.create({
          data: {
            ...w.c.chainOf(f),
            reviewId,
            approverUserId: reviewer,
            decision: "approve",
            comment: "A compliant comment.",
          },
        }),
      );
      ok(
        p,
        !direct.ok && /separation_of_duties/.test(direct.message),
        `direct approval by the reviewer: ${direct.message.slice(0, 160)}`,
      );
      const exRow = (await exceptionsOf(w, ex))[0];
      const direct2 = await rolledBack(w.db, (tx) =>
        tx.findingApproval.create({
          data: {
            ...w.c.chainOf(ex),
            exceptionId: exRow.id,
            approverUserId: exRow.requestedByUserId,
            decision: "approve",
            comment: "A compliant comment.",
          },
        }),
      );
      ok(
        p,
        !direct2.ok && /separation_of_duties/.test(direct2.message),
        `direct approval by the requester: ${direct2.message.slice(0, 160)}`,
      );
    });
  },
};

const IAAF_10 = {
  id: "IAAF-10",
  name: "Service and database agree (the backstop): with a tightened policy a DIRECT insert (the service bypassed) is refused by the trigger with the stable prefix for an expiry past the ceiling, a justification, a rationale and a missing comment, and `toPolicyViolation` maps EVERY prefix to 409 POLICY_VIOLATION with { reason, limit, field }; the boundary values agree between the service's pure comparison and the trigger (expiry equal to the ceiling allowed, one millisecond more refused, a suppression with no expiry refused; length at the minimum allowed and one less refused, code points counted; a comment null, empty and blank refused and 'x' allowed); the SERVICE answers first (a request over the ceiling on a finding that already has a pending request is POLICY_VIOLATION with the policy on and the repository's exception_pending conflict with the policy off), and with the policy flag OFF but a policy row present the trigger still refuses through the route (409 POLICY_VIOLATION from the backstop)",
  async run(c) {
    return guarded(c, async (w, p) => {
      await w.tenantPolicy(w.A, {
        exceptionMaxDays: { acceptRisk: 30, suppress: 60 },
        minRationaleChars: 30,
        minJustificationChars: 40,
        requireApproveComment: true,
      });
      const limits = limitsOfPolicy({
        values: {
          exceptionMaxDays: { acceptRisk: 30, suppress: 60 },
          minRationaleChars: 30,
          minJustificationChars: 40,
          requireApproveComment: true,
        },
      });
      const f = await w.fnd();
      const T = new Date(Date.now() - 60_000);
      T.setMilliseconds(0);
      // 1. expiry boundaries: the pure comparison against the trigger
      for (const [kind, days] of [
        ["accept_risk", 30],
        ["suppress", 60],
      ])
        for (const delta of [-1000, 0, 1, 1000]) {
          const expiresAt = new Date(T.getTime() + days * DAY + delta);
          const verdict = exceedsExpiryCeiling({ kind, createdAt: T, expiresAt, limits });
          const r = await rolledBack(w.db, (tx) =>
            tx.findingException.create({
              data: w.exceptionData(f, { kind, createdAt: T, expiresAt }),
            }),
          );
          same(
            p,
            `${kind} ${delta}ms: service verdict equals trigger refusal`,
            [verdict, !r.ok],
            [delta > 0, delta > 0],
          );
          if (!r.ok)
            ok(
              p,
              /policy_expiry_too_long/.test(r.message),
              `${kind} ${delta}ms prefix: ${r.message.slice(0, 120)}`,
            );
        }
      const noExpiry = await rolledBack(w.db, (tx) =>
        tx.findingException.create({
          data: w.exceptionData(f, { kind: "suppress", createdAt: T, expiresAt: null }),
        }),
      );
      same(
        p,
        "suppression with no expiry",
        [
          exceedsExpiryCeiling({ kind: "suppress", createdAt: T, expiresAt: null, limits }),
          !noExpiry.ok,
        ],
        [true, true],
      );
      // 2. text lengths: min-1, min, min+1, astral
      // the code-point cases need a UTF8 database (the production encoding); a SQL_ASCII throwaway database counts bytes
      const [{ enc }] = await w.db.$queryRaw`SELECT current_setting('server_encoding') AS enc`;
      const cases = [
        [text(39), 39],
        [text(40), 40],
        [text(41), 41],
        ...(enc === "UTF8"
          ? [
              ["😀".repeat(39), 39],
              ["😀".repeat(40), 40],
            ]
          : []),
      ];
      for (const [value, points] of cases) {
        const verdict = tooShort(value, limits.minJustificationChars, 20);
        const r = await rolledBack(w.db, (tx) =>
          tx.findingException.create({
            data: w.exceptionData(f, {
              createdAt: T,
              expiresAt: new Date(T.getTime() + DAY),
              justification: value,
            }),
          }),
        );
        same(
          p,
          `justification of ${points} code points`,
          [verdict, !r.ok],
          [points < 40, points < 40],
        );
      }
      for (const n of [29, 30, 31]) {
        const verdict = tooShort(text(n), limits.minRationaleChars, 10);
        const r = await rolledBack(w.db, (tx) =>
          tx.findingReview.create({
            data: {
              ...w.c.chainOf(f),
              reviewerUserId: randomUUID(),
              decision: "true_positive",
              rationale: text(n),
            },
          }),
        );
        same(p, `rationale of ${n}`, [verdict, !r.ok], [n < 30, n < 30]);
      }
      // 3. the comment rule
      const inTx = (comment) =>
        rolledBack(w.db, async (tx) => {
          const e = await tx.findingException.create({
            data: w.exceptionData(f, { createdAt: T, expiresAt: new Date(T.getTime() + DAY) }),
          });
          await tx.findingApproval.create({
            data: {
              ...w.c.chainOf(f),
              exceptionId: e.id,
              approverUserId: randomUUID(),
              decision: "approve",
              comment,
            },
          });
        });
      for (const comment of [null, "", "   ", "x"]) {
        const r = await inTx(comment);
        same(
          p,
          `comment ${j(comment)}`,
          [commentMissing(comment, limits), !r.ok],
          [comment === null || comment.trim() === "", comment === null || comment.trim() === ""],
        );
      }
      // 4. toPolicyViolation maps every prefix, with the number and the field of the trigger's own message
      const expiry = await rolledBack(w.db, (tx) =>
        tx.findingException.create({
          data: w.exceptionData(f, { createdAt: T, expiresAt: new Date(T.getTime() + 31 * DAY) }),
        }),
      );
      const justification = await rolledBack(w.db, (tx) =>
        tx.findingException.create({
          data: w.exceptionData(f, {
            createdAt: T,
            expiresAt: new Date(T.getTime() + DAY),
            justification: text(30),
          }),
        }),
      );
      const rationale = await rolledBack(w.db, (tx) =>
        tx.findingReview.create({
          data: {
            ...w.c.chainOf(f),
            reviewerUserId: randomUUID(),
            decision: "true_positive",
            rationale: text(12),
          },
        }),
      );
      const comment = await inTx(null);
      for (const [label, r, want] of [
        ["expiry", expiry, { reason: "policy_expiry_too_long", limit: 30, field: "expiresAt" }],
        [
          "justification",
          justification,
          { reason: "policy_text_too_short", limit: 40, field: "justification" },
        ],
        [
          "rationale",
          rationale,
          { reason: "policy_text_too_short", limit: 30, field: "rationale" },
        ],
        ["comment", comment, { reason: "policy_comment_required", limit: true, field: "comment" }],
      ]) {
        const mapped = toPolicyViolation(r.error);
        same(
          p,
          `toPolicyViolation(${label})`,
          [mapped?.statusCode, mapped?.code, mapped?.details],
          [409, "POLICY_VIOLATION", want],
        );
      }
      same(p, "toPolicyViolation ignores other errors", toPolicyViolation(new Error("boom")), null);
      // 5. the service answers FIRST: a second request over the ceiling on a finding with a pending request
      const pend = await w.pendingException("accept_risk", { expiresAt: inDays(10) });
      const over = { expiresAt: inDays(45) };
      violation(
        p,
        "policy ON: the service refuses first",
        await w.requestException("analyst2", pend.f, "accept_risk", over),
        "policy_expiry_too_long",
        30,
        "expiresAt",
      );
      same(
        p,
        "no reader: the repository's own conflict answers first",
        codeOf(await w.requestException("analyst2", pend.f, "accept_risk", over, w.apiNone)),
        [409, "FINDING_STATE_CONFLICT"],
      );
      // 6. the flag OFF with a row present: the services do not check, the trigger still refuses
      const g = await w.fnd();
      violation(
        p,
        "flag off, row present: the trigger backstop through the route",
        await w.requestException("analyst", g, "accept_risk", over, w.apiOff),
        "policy_expiry_too_long",
        30,
        "expiresAt",
      );
      same(p, "and writes nothing", (await exceptionsOf(w, g)).length, 0);
      same(
        p,
        "a compliant request passes with the flag off",
        (await w.requestException("analyst", g, "accept_risk", { expiresAt: inDays(20) }, w.apiOff))
          .status,
        201,
      );
    });
  },
};

const IAAF_11 = {
  id: "IAAF-11",
  name: "`effectiveLimits` on the finding detail DTO (the pinned contract): the EXACT keys { exceptionMaxDays { acceptRisk, suppress }, minRationaleChars, minJustificationChars, requireApproveComment, policyVersion, workspacePolicyVersion }; the numbers are the effective values of the finding's WORKSPACE (tenant value in workspace 2, the stricter override in workspace 1, the floor where nothing is set) with the versions of the rows in force; with NO reader (the code before the policy existed) they are the floor defaults 180, 365, 10, 20, false, null, null even for a tenant that has rows, and with the policy flag OFF they still show the stored rows (Phase 3D: release gate, not kill-switch); a tenant with no policy gets the floor defaults and null versions; the exception DTO carries policyVersion and workspacePolicyVersion",
  async run(c) {
    return guarded(c, async (w, p) => {
      const vT = await w.tenantPolicy(w.A, {
        exceptionMaxDays: { acceptRisk: 90 },
        minJustificationChars: 30,
        requireApproveComment: true,
      });
      const vW = await w.wsPolicy(w.A, w.wsA, {
        exceptionMaxDays: { acceptRisk: 45, suppress: 200 },
        minRationaleChars: 15,
      });
      const f1 = await w.fnd(w.pipelineA);
      const f2 = await w.fnd(w.pipelineA2);
      const d1 = await w.det("analyst", f1);
      same(p, "workspace 1 (override)", d1.effectiveLimits, {
        exceptionMaxDays: { acceptRisk: 45, suppress: 200 },
        minRationaleChars: 15,
        minJustificationChars: 30,
        requireApproveComment: true,
        policyVersion: vT,
        workspacePolicyVersion: vW,
      });
      same(p, "exact key order and set", Object.keys(d1.effectiveLimits), [
        "exceptionMaxDays",
        "minRationaleChars",
        "minJustificationChars",
        "requireApproveComment",
        "policyVersion",
        "workspacePolicyVersion",
      ]);
      const d2 = await w.det("analyst", f2);
      same(p, "workspace 2 (tenant only)", d2.effectiveLimits, {
        exceptionMaxDays: { acceptRisk: 90, suppress: 365 },
        minRationaleChars: 10,
        minJustificationChars: 30,
        requireApproveComment: true,
        policyVersion: vT,
        workspacePolicyVersion: await w.wsVersion(w.A, w.wsA2),
      });
      const floor = {
        exceptionMaxDays: { acceptRisk: 180, suppress: 365 },
        minRationaleChars: 10,
        minJustificationChars: 20,
        requireApproveComment: false,
        policyVersion: null,
        workspacePolicyVersion: null,
      };
      // Phase 3D: the flags are a release gate, not a kill-switch: a stored row is shown with the flag off (the DTO agrees with the
      // service and the trigger); only the code with no reader at all shows the floor defaults
      same(
        p,
        "flag off: the stored policy is shown (release gate, not kill-switch)",
        (await w.det("analyst", f1, w.apiOff)).effectiveLimits,
        d1.effectiveLimits,
      );
      same(
        p,
        "no reader: floor defaults",
        (await w.det("analyst", f1, w.apiNone)).effectiveLimits,
        floor,
      );
      same(p, "the constant of the code", FLOOR_LIMITS, floor);
      const fB = await w.fnd(w.pipelineB);
      same(p, "tenant B has no policy", (await w.det("analystB", fB)).effectiveLimits, floor);
      const req = await w.requestException("analyst", f2, "accept_risk", { expiresAt: inDays(20) });
      same(
        p,
        "the exception DTO carries the versions",
        [req.json.data.exception.policyVersion, req.json.data.exception.workspacePolicyVersion],
        [vT, await w.wsVersion(w.A, w.wsA2)],
      );
    });
  },
};

const IAAF_12 = {
  id: "IAAF-12",
  name: "`cannotDecideReason: policy_tightened` for the CALLER (queue and detail) without N+1: after a tightening, a pending exception over the ceiling reads `policy_tightened` in GET /approvals for a lead (canDecide true: they can still reject) and for an approve-only caller (canDecide false), and `approve_exception` is disabled with a reason while `reject_exception` stays allowed in the detail; a pending exception inside the ceiling and a review keep reason null; separation of duties and a missing permission keep their own reasons first; the queue page costs ONE reader call and the detail ONE",
  async run(c) {
    return guarded(c, async (w, p) => {
      const pipe = await w.c.pipeline(w.A, 0); // a pipeline of its own: the queue page holds only these rows
      const over = await w.pendingException("accept_risk", { expiresAt: inDays(90) }, pipe);
      const inside = await w.pendingException("accept_risk", { expiresAt: inDays(10) }, pipe);
      const own = await w.pendingException(
        "accept_risk",
        { expiresAt: inDays(90) },
        pipe,
        "hybrid",
      );
      const rv = await w.pendingReview({}, pipe);
      await w.tenantPolicy(w.A, { exceptionMaxDays: { acceptRisk: 30 } });
      const rows = async (name) => {
        w.calls.n = 0;
        const r = await w.api.get(name, `/approvals?workspaceId=${w.wsA}&pipelineId=${pipe.id}`);
        return {
          r,
          calls: w.calls.n,
          by: new Map((r.json?.data ?? []).map((x) => [x.requestId, x])),
        };
      };
      const lead = await rows("lead");
      same(p, "ONE reader call for the whole queue page", lead.calls, 1);
      same(
        p,
        "lead: over the ceiling",
        [
          lead.by.get(over.exceptionId)?.canDecide,
          lead.by.get(over.exceptionId)?.cannotDecideReason,
        ],
        [true, "policy_tightened"],
      );
      same(
        p,
        "lead: inside the ceiling",
        [
          lead.by.get(inside.exceptionId)?.canDecide,
          lead.by.get(inside.exceptionId)?.cannotDecideReason,
        ],
        [true, null],
      );
      same(
        p,
        "lead: a review",
        [lead.by.get(rv.reviewId)?.canDecide, lead.by.get(rv.reviewId)?.cannotDecideReason],
        [true, null],
      );
      const approver = await rows("approver");
      same(
        p,
        "approve-only caller: cannot decide, tightened",
        [
          approver.by.get(over.exceptionId)?.canDecide,
          approver.by.get(over.exceptionId)?.cannotDecideReason,
        ],
        [false, "policy_tightened"],
      );
      const hybrid = await rows("hybrid");
      same(
        p,
        "the requester keeps separation_of_duties first",
        [
          hybrid.by.get(own.exceptionId)?.canDecide,
          hybrid.by.get(own.exceptionId)?.cannotDecideReason,
        ],
        [false, "separation_of_duties"],
      );
      const analyst = await w.api.get("analyst", `/approvals?workspaceId=${w.wsA}`);
      same(p, "a caller with no approval key cannot read the queue (403)", analyst.status, 403);
      w.calls.n = 0;
      const d = await w.det("lead", over.f);
      same(p, "ONE reader call for the detail", w.calls.n, 1);
      same(
        p,
        "approve disabled with words",
        [
          allowed(d, "approve_exception")?.allowed,
          typeof allowed(d, "approve_exception")?.disabledReason,
        ],
        [false, "string"],
      );
      same(p, "reject stays allowed", allowed(d, "reject_exception")?.allowed, true);
      const dIn = await w.det("lead", inside.f);
      same(
        p,
        "inside the ceiling: approve allowed",
        allowed(dIn, "approve_exception")?.allowed,
        true,
      );
      // the queue and the service use ONE comparison: the disabled approve is exactly what the service refuses
      same(
        p,
        "the service refuses what the DTO disables",
        codeOf(await w.decideException("lead", over.f, over.exceptionId)),
        [409, "POLICY_TIGHTENED"],
      );
      await w.neutral();
      const relaxed = await rows("lead");
      same(
        p,
        "after a relaxation the reason is gone",
        relaxed.by.get(over.exceptionId)?.cannotDecideReason,
        null,
      );
    });
  },
};

const IAAF_13 = {
  id: "IAAF-13",
  name: "Policy versions are STAMPED and immutable: a new exception and a new approval carry the tenant and workspace-override versions in force (the database writes them, a value supplied by a direct insert is replaced), the detail DTO and the history entry expose them, a later policy change leaves the old rows with their stamps, the stamps cannot be updated (the exception guard and the insert-only approvals), a tenant with no policy row stamps null (and the history entry omits them), and the Prisma inserts of the service send no stamp of their own",
  async run(c) {
    return guarded(c, async (w, p) => {
      // tenant B has no policy row at this point of the suite (IAAF-14 writes its first): null stamps
      const none = await w.pendingException(
        "accept_risk",
        { expiresAt: inDays(5) },
        w.pipelineB,
        "analystB",
      );
      same(
        p,
        "no policy row: null stamps",
        (await exceptionsOf(w, none.f)).map((e) => [e.policyVersion, e.workspacePolicyVersion]),
        [[null, null]],
      );
      const vT = await w.tenantPolicy(w.A, { exceptionMaxDays: { acceptRisk: 60 } });
      const vW = await w.wsPolicy(w.A, w.wsA, { exceptionMaxDays: { acceptRisk: 40 } });
      const ex = await w.pendingException("accept_risk", { expiresAt: inDays(20) });
      same(
        p,
        "exception row stamps",
        (await exceptionsOf(w, ex.f)).map((e) => [e.policyVersion, e.workspacePolicyVersion]),
        [[vT, vW]],
      );
      same(p, "approve", (await w.decideException("lead", ex.f, ex.exceptionId)).status, 200);
      const approval = await w.db.findingApproval.findFirst({
        where: { tenantId: ex.f.tenantId, findingId: ex.f.id },
      });
      same(
        p,
        "approval row stamps",
        [approval.policyVersion, approval.workspacePolicyVersion],
        [vT, vW],
      );
      const history = await w.api.get("lead", `/findings/${ex.f.id}/history`);
      const entry = (history.json?.data ?? []).find((e) => e.type === "approval");
      same(
        p,
        "history entry of the approval",
        [entry?.detail?.policyVersion, entry?.detail?.workspacePolicyVersion],
        [vT, vW],
      );
      const exEntry = (history.json?.data ?? []).find((e) => e.type === "exception");
      same(
        p,
        "history entry of the exception",
        [exEntry?.detail?.policyVersion, exEntry?.detail?.workspacePolicyVersion],
        [vT, vW],
      );
      const detail = await w.det("lead", ex.f);
      same(
        p,
        "detail exception DTO",
        [detail.exception.policyVersion, detail.exception.workspacePolicyVersion],
        [vT, vW],
      );
      const vT2 = await w.tenantPolicy(w.A, { exceptionMaxDays: { acceptRisk: 30 } });
      ok(p, vT2 > vT, "version moved");
      same(
        p,
        "old rows keep their stamps",
        [
          (await exceptionsOf(w, ex.f))[0].policyVersion,
          (
            await w.db.findingApproval.findFirst({
              where: { tenantId: ex.f.tenantId, findingId: ex.f.id },
            })
          ).policyVersion,
        ],
        [vT, vT],
      );
      const noneHistory = await w.api.get("leadB", `/findings/${none.f.id}/history`);
      same(
        p,
        "a null stamp is omitted from the history detail",
        Object.keys(
          (noneHistory.json?.data ?? []).find((e) => e.type === "exception")?.detail ?? {},
        ).filter((k) => /olicyVersion/.test(k)),
        [],
      );
      // a supplied stamp is replaced; the stamps are immutable
      const f = await w.fnd();
      const T = new Date();
      const supplied = await w.db
        .$transaction(async (tx) => {
          const e = await tx.findingException.create({
            data: w.exceptionData(f, {
              createdAt: T,
              expiresAt: new Date(T.getTime() + DAY),
              policyVersion: 999,
              workspacePolicyVersion: 888,
            }),
          });
          return [e.policyVersion, e.workspacePolicyVersion];
        })
        .catch((error) => String(error?.message ?? error));
      same(p, "a supplied stamp is replaced by the database's truth", supplied, [vT2, vW]);
      const upExc = await rolledBack(
        w.db,
        (tx) =>
          tx.$executeRaw`UPDATE finding_exceptions SET policy_version = 77 WHERE tenant_id = ${ex.f.tenantId}::uuid AND finding_id = ${ex.f.id}::uuid`,
      );
      ok(p, !upExc.ok, "the exception stamp is mutable");
      const upApp = await rolledBack(
        w.db,
        (tx) =>
          tx.$executeRaw`UPDATE finding_approvals SET policy_version = 77 WHERE tenant_id = ${ex.f.tenantId}::uuid AND finding_id = ${ex.f.id}::uuid`,
      );
      ok(p, !upApp.ok, "the approval stamp is mutable");
      const source =
        readFileSync(
          new URL("../../../../../../packages/db/src/findings/exceptions.js", import.meta.url),
          "utf8",
        ) +
        readFileSync(
          new URL("../../../../../../packages/db/src/findings/reviews.js", import.meta.url),
          "utf8",
        );
      ok(
        p,
        !/policyVersion|workspacePolicyVersion/.test(source),
        "a repository insert sends a stamp",
      );
    });
  },
};

const IAAF_14 = {
  id: "IAAF-14",
  name: "Tenant isolation of the policy (ADR-003): a policy of tenant B (ceiling 5 days, 100-character justification, comments required) never affects tenant A: A requests 60 days, files a short justification and approves without a comment, A's `effectiveLimits` are the floor defaults with null versions, a direct insert in A is not refused, and B itself is held to its own policy (the refusals carry B's numbers); a tightening of A never shows in B's limits",
  async run(c) {
    return guarded(c, async (w, p) => {
      await w.tenantPolicy(w.B, {
        exceptionMaxDays: { acceptRisk: 5 },
        minJustificationChars: 100,
        requireApproveComment: true,
      });
      const a = await w.fnd();
      const ra = await w.requestException("analyst", a, "accept_risk", { expiresAt: inDays(60) });
      same(p, "A: 60 days", ra.status, 201);
      same(
        p,
        "A: approve without a comment",
        (await w.decideException("lead", a, ra.json.data.exception.id)).status,
        200,
      );
      const a2 = await w.fnd();
      same(
        p,
        "A: a short justification",
        (await w.requestException("analyst", a2, "accept_risk", { justification: text(20) }))
          .status,
        201,
      );
      same(p, "A: limits", (await w.det("analyst", a)).effectiveLimits.exceptionMaxDays, {
        acceptRisk: 180,
        suppress: 365,
      });
      same(
        p,
        "A: the version is A's own (never B's)",
        [(await w.det("analyst", a)).effectiveLimits.policyVersion],
        [await w.tenantVersion(w.A)],
      );
      const a3 = await w.fnd();
      const direct = await rolledBack(w.db, (tx) =>
        tx.findingException.create({
          data: w.exceptionData(a3, {
            createdAt: new Date(),
            expiresAt: new Date(Date.now() + 100 * DAY),
          }),
        }),
      );
      same(p, "A: a direct insert at 100 days", direct.ok, true);
      const b = await w.fnd(w.pipelineB);
      const rb = await w.api.post("analystB", `/findings/${b.id}/exceptions`, {
        kind: "accept_risk",
        justification: text(60),
        expiresAt: inDays(10),
        expectedRev: (await w.row(b)).rev,
      });
      violation(p, "B: held to its own ceiling", rb, "policy_expiry_too_long", 5, "expiresAt");
      const rb2 = await w.api.post("analystB", `/findings/${b.id}/exceptions`, {
        kind: "accept_risk",
        justification: text(60),
        expiresAt: inDays(3),
        expectedRev: (await w.row(b)).rev,
      });
      violation(p, "B: its own minimum", rb2, "policy_text_too_short", 100, "justification");
      await w.tenantPolicy(w.A, { exceptionMaxDays: { acceptRisk: 7 } });
      same(
        p,
        "B's limits do not show A's tightening",
        (await w.det("analystB", b)).effectiveLimits.exceptionMaxDays,
        { acceptRisk: 5, suppress: 365 },
      );
      const bv = await w.tenantVersion(w.B);
      same(
        p,
        "B's version is B's own",
        (await w.det("analystB", b)).effectiveLimits.policyVersion,
        bv,
      );
    });
  },
};

// ---- A6: the role-combination rule -----------------------------------------------------------------------------------------------

const roleKeys = (db, id) =>
  db.role
    .findUnique({ where: { id }, include: { permissions: true } })
    .then((r) => r?.permissions.map((x) => x.permissionKey).sort() ?? null);

/** A scenario of the shared tenant with the A6 flag on and a helper to create, clone and patch roles through the real API. */
async function a6(c, { tenant = "shared", on = true } = {}) {
  const apis = await policyApis(c);
  const s = await scenario(c, { admins: 2, tenant });
  const w = await fWorld(c);
  const writer = await w.db.user.findFirst({ where: { id: s.id("adm1") } });
  const set = (values) =>
    w.db
      .$executeRaw`UPDATE tenant_policies SET "values" = ${JSON.stringify(values)}::jsonb, version = version + 1 WHERE tenant_id = ${s.tenantId}::uuid AND domain = 'approval'`.then(
      async (n) => {
        if (n === 0)
          await w.db
            .$executeRaw`INSERT INTO tenant_policies (tenant_id, domain, "values", updated_by_user_id) VALUES (${s.tenantId}::uuid, 'approval', ${JSON.stringify(values)}::jsonb, ${writer.id}::uuid)`;
      },
    );
  await set(on ? { forbidReviewApproveRoleCombination: true } : {});
  const nm = (base) => `${base} ${s.sfx}`;
  const adm = s.who("adm1");
  return {
    apis,
    s,
    w,
    set,
    adm,
    nm,
    create: (api, name, permissions) =>
      api.call(adm, "POST", "/roles", { name: nm(name), description: "d", permissions }),
    clone: (api, id, name) => api.call(adm, "POST", `/roles/${id}/clone`, { name: nm(name) }),
    /** PATCH with the stored version of the role (the module requires `expectedVersion`) unless the body names one. */
    patch: async (api, role, body) =>
      api.call(adm, "PATCH", `/roles/${role.id}`, {
        expectedVersion: (await w.db.role.findUnique({ where: { id: role.id } })).version,
        ...body,
      }),
  };
}
const comboRefusal = (r) => [r.status, r.json?.error?.code, detailsOf(r)];

const IAAF_15 = {
  id: "IAAF-15",
  name: "Role-combination rule A6 (IAA-049) on create, clone and PATCH: with `forbidReviewApproveRoleCombination` effective, a CUSTOM role that would hold finding.review together with approval.approve or approval.reject is refused 409 POLICY_VIOLATION (reason role_combination_forbidden, keys = the conflicting key names) on create, on clone (the source's keys) and on a PATCH that adds a key of the combination, and nothing is written (no role, no revision); a non-combining role (approve and reject without review, review without approve) is created, cloned and edited; the check runs inside the grant transaction",
  async run(c) {
    const t = await a6(c);
    const p = [];
    try {
      const api = t.apis.on;
      const keys = (...extra) => [...extra, "finding.view"];
      for (const [label, perms, conflict] of [
        [
          "review + approve",
          keys("finding.review", "approval.approve"),
          ["approval.approve", "finding.review"],
        ],
        [
          "review + reject",
          keys("finding.review", "approval.reject"),
          ["approval.reject", "finding.review"],
        ],
        [
          "review + both",
          keys("finding.review", "approval.approve", "approval.reject"),
          ["approval.approve", "approval.reject", "finding.review"],
        ],
      ]) {
        const r = await t.create(api, `Combo ${label}`, perms);
        same(p, `create ${label}`, comboRefusal(r), [
          409,
          "POLICY_VIOLATION",
          { reason: "role_combination_forbidden", keys: conflict },
        ]);
      }
      same(
        p,
        "nothing was written",
        await t.w.db.role.count({
          where: { tenantId: t.s.tenantId, name: { startsWith: "Combo" } },
        }),
        0,
      );
      same(
        p,
        "approve and reject without review",
        (await t.create(api, "Approvers", ["approval.approve", "approval.reject", "finding.view"]))
          .status,
        201,
      );
      const reviewer = await t.create(api, "Reviewers", keys("finding.review"));
      same(p, "review without approve", reviewer.status, 201);
      // clone: a combining source exists (created while the rule was off), a clone of it is refused
      await t.set({});
      const source = await t.create(
        api,
        "Legacy combo",
        keys("finding.review", "approval.approve"),
      );
      same(p, "the rule off: a combining role is created", source.status, 201);
      await t.set({ forbidReviewApproveRoleCombination: true });
      const clone = await t.clone(api, source.json.data.id, "Clone of combo");
      same(p, "clone of a combining role", comboRefusal(clone), [
        409,
        "POLICY_VIOLATION",
        { reason: "role_combination_forbidden", keys: ["approval.approve", "finding.review"] },
      ]);
      same(
        p,
        "no clone row",
        await t.w.db.role.count({
          where: { tenantId: t.s.tenantId, name: t.nm("Clone of combo") },
        }),
        0,
      );
      const okClone = await t.clone(api, reviewer.json.data.id, "Clone of reviewers");
      same(p, "clone of a non-combining role", okClone.status, 201);
      // PATCH
      const version = reviewer.json.data.version;
      const revisionsBefore = await t.w.db.roleRevision.count({
        where: { tenantId: t.s.tenantId, roleId: reviewer.json.data.id },
      });
      const add = await t.patch(api, reviewer.json.data, {
        permissions: keys("finding.review", "approval.approve"),
        expectedVersion: version,
      });
      same(p, "PATCH adds approve to a reviewer", comboRefusal(add), [
        409,
        "POLICY_VIOLATION",
        { reason: "role_combination_forbidden", keys: ["approval.approve", "finding.review"] },
      ]);
      same(
        p,
        "the role is unchanged",
        await roleKeys(t.w.db, reviewer.json.data.id),
        keys("finding.review").sort(),
      );
      same(
        p,
        "and no revision was written",
        await t.w.db.roleRevision.count({
          where: { tenantId: t.s.tenantId, roleId: reviewer.json.data.id },
        }),
        revisionsBefore,
      );
      same(
        p,
        "PATCH adds an unrelated key",
        (
          await t.patch(api, reviewer.json.data, {
            permissions: keys("finding.review", "finding.comment"),
            expectedVersion: version,
          })
        ).status,
        200,
      );
      const approvers = await t.create(api, "Approvers two", ["approval.approve", "finding.view"]);
      const addReview = await t.patch(api, approvers.json.data, {
        permissions: ["approval.approve", "finding.review", "finding.view"],
        expectedVersion: approvers.json.data.version,
      });
      same(
        p,
        "PATCH adds review to an approver",
        comboRefusal(addReview)[2]?.reason,
        "role_combination_forbidden",
      );
    } finally {
      await t.set({});
    }
    return p;
  },
};

const IAAF_16 = {
  id: "IAAF-16",
  name: "Role-combination rule A6, the edges: an EXISTING role that already combines the keys is not edited by the policy (a rename, a description change and the removal of a key stay allowed; adding a key of the combination is refused), the built-in roles are untouched (their key sets are identical before and after, and an edit of a built-in role is refused by the unchanged immutability rule, not by A6), the policy flag OFF does not switch a stored rule off (the same create is still 409 on an instance with the flag off, Phase 3D), a tenant without the rule (tenant B of the scenarios) creates the combining role, a combining role is accepted again after the rule is switched off, and the explainer reports A6 `enforced: true` while A1 to A5 are enforced at the service, database and DTO layers",
  async run(c) {
    const t = await a6(c);
    const p = [];
    try {
      const api = t.apis.on;
      const builtIns = async () =>
        (
          await t.w.db.role.findMany({
            where: { ownerKey: "built-in" },
            include: { permissions: true },
          })
        )
          .map((r) => [r.key, r.permissions.map((x) => x.permissionKey).sort()])
          .sort();
      const builtBefore = await builtIns();
      // an existing combining role, created directly (the way an older release or the rule being off would)
      const legacy = await t.s.role("legacy-combo", [
        "finding.view",
        "finding.review",
        "approval.approve",
        "finding.comment",
      ]);
      const row = await t.w.db.role.findUnique({ where: { id: legacy.id } });
      same(
        p,
        "rename of an existing combining role",
        (await t.patch(api, row, { name: t.nm("Legacy renamed") })).status,
        200,
      );
      same(
        p,
        "removal of a key from it",
        (
          await t.patch(api, row, {
            permissions: ["finding.view", "finding.review", "approval.approve"],
          })
        ).status,
        200,
      );
      const addReject = await t.patch(api, row, {
        permissions: ["finding.view", "finding.review", "approval.approve", "approval.reject"],
      });
      same(
        p,
        "adding a key of the combination to it",
        comboRefusal(addReject)[2]?.reason,
        "role_combination_forbidden",
      );
      same(
        p,
        "breaking the combination is allowed",
        (await t.patch(api, row, { permissions: ["finding.view", "finding.review"] })).status,
        200,
      );
      // built-in roles
      const adminRole = await t.w.db.role.findFirst({
        where: { ownerKey: "built-in", key: "admin" },
      });
      const builtEdit = await t.patch(api, adminRole, {
        permissions: ["finding.view", "finding.review", "approval.approve"],
      });
      ok(
        p,
        builtEdit.status >= 400 && detailsOf(builtEdit)?.reason !== "role_combination_forbidden",
        `built-in edit: ${j(codeOf(builtEdit))} ${j(detailsOf(builtEdit))}`,
      );
      same(p, "built-in roles untouched", await builtIns(), builtBefore);
      // the flag off, the rule off, another tenant
      same(
        p,
        "policy flag off: a stored rule is still enforced (Phase 3D release gate)",
        (await t.create(t.apis.policyOff, "Flag off combo", ["finding.review", "approval.approve"]))
          .status,
        409,
      );
      const other = await a6(c, { tenant: "B", on: false });
      same(
        p,
        "tenant B: no rule, combining role created",
        (await other.create(other.apis.on, "B combo", ["finding.review", "approval.approve"]))
          .status,
        201,
      );
      const stillOn = await t.create(api, "Still forbidden here", [
        "finding.review",
        "approval.approve",
      ]);
      same(p, "the shared tenant is still refused", stillOn.status, 409);
      await t.set({});
      same(
        p,
        "the rule off again: accepted",
        (await t.create(api, "Allowed again", ["finding.review", "approval.approve"])).status,
        201,
      );
      await t.set({ forbidReviewApproveRoleCombination: true });
      // the explainer
      const ex = await api.call(t.adm, "GET", "/policies/effective?domain=approval");
      const fields = ex.json?.data?.fields ?? {};
      same(
        p,
        "the explainer reports A6 enforced",
        [
          fields.forbidReviewApproveRoleCombination?.enforced,
          fields.forbidReviewApproveRoleCombination?.supported,
        ],
        [true, true],
      );
      same(
        p,
        "A1 to A6 are enforced in the definitions",
        APPROVAL_FIELDS.filter((f) => ["A1", "A2", "A3", "A4", "A5", "A6"].includes(f.id)).map(
          (f) => [f.id, [...f.enforcedAt]],
        ),
        [
          ["A1", ["service", "database", "dto"]],
          ["A2", ["service", "database", "dto"]],
          ["A3", ["service", "database", "dto"]],
          ["A4", ["service", "database", "dto"]],
          ["A5", ["service", "database", "dto"]],
          ["A6", ["service"]],
        ],
      );
    } finally {
      await t.set({});
    }
    return p;
  },
};

export const IAAF_CHECKS = [
  IAAF_01,
  IAAF_02,
  IAAF_03,
  IAAF_04,
  IAAF_05,
  IAAF_06,
  IAAF_07,
  IAAF_08,
  IAAF_09,
  IAAF_10,
  IAAF_11,
  IAAF_12,
  IAAF_13,
  IAAF_14,
  IAAF_15,
  IAAF_16,
];

// kept referenced so a linter sees the shared fixtures' use
void PERMS;
void RATIONALE;
