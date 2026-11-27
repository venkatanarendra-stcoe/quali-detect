# Approval and segregation-of-duties policy: design note for sign-off

Status: **Confirmed by the owner 2026-11-27, as written, with ONE change: `policy.manage` (workspace scope) is Admin only (removed from Manager), Manager may hold the new tenant key `tenant_policy.view` and nothing else of the policy keys, and the tenant administrator writes workspace overrides with `approval_policy.manage` (`docs/AUTHORIZATION.md` decision 39, SPEC O-9 resolved). Phase 3 wave 1 is built: see `AS_BUILT_P3A.md`; where this note says `policy.manage` writes a workspace override, read `approval_policy.manage`.** Originally written 2026-11-27 for Phase 3 of `SPEC.md` section 17 (decisions D2 and D3 are Confirmed; this note applies them to the Approval domain and settles the points the SPEC left open). Where this note and the SPEC differ, the difference is named. Facts about today's code were read from the repository, not taken from the SPEC.

## 0. What exists today (verified in code)

Segregation of duties (SOD) is enforced at **three layers** for the Findings approvals, and this note keeps that shape:

| Layer | Where | What it does |
|---|---|---|
| Service | `apps/api/src/modules/findings/policies/lifecycle.js` (`isSodBlocked`, `decideStateOf`); `services/approval.js` and `services/exceptions.js` call `repository.reviews.sodBlockedIds` | refuses a decision by anyone who reviewed the finding in any round or who requested the exception; compares **user ids, never roles**, so Admin has no bypass |
| Database | migration `20261123100000_findings_core`: trigger `finding_approvals_sod` (BEFORE INSERT, function `guard_finding_approval_insert`), insert-only and no-delete triggers on `finding_approvals`, CHECK constraints (a rejection needs a comment; exception expiry at most 180 days for accepted risk and 365 for suppression; review rationale 10 to 2000 characters; justification 20 to 2000) | the same rule and the limits again, so a service path that forgets cannot write a violating row |
| DTO | `GET /approvals` and the finding DTO carry `canDecide` and `cannotDecideReason` (`separation_of_duties`, `missing_permission`) **computed for the caller**; the UI disables the action | the client never re-derives the rule |

No policy store, `policy_version` column or effective-policy function exists yet. The policy values below are therefore new; the **floors already hold** and need no new code.

SPEC 6.2 says `isSodBlocked` and `decideStateOf` are in `@qmentisai/shared/findings`: they are in the Findings module's `policies/lifecycle.js`. The SPEC line should be corrected when this note is approved.

## 1. Hard floors (code constants, never stored, never settable)

Floors live in a new frozen module `packages/shared/src/policy/floors.js` (SPEC 6.1). A floor is not a field: it cannot appear in a request body, a stored row or a DTO as a value. A floor changes only by a release with an ADR amendment (ADR-017), never by data or by an administrator.

| ID | Floor | Why | Already enforced at |
|---|---|---|---|
| F1 | The approver of a review or exception decision is **never** a reviewer of that finding (any round) and never the requester of the exception. Compared by user id; no role, Admin or API key overrides it | SOD-1 to SOD-5 | service, database trigger, DTO (section 0) |
| F2 | **Minimum approvers per decision = 1 distinct person who is not the author.** A decision can never be zero-approver or auto-approved, and one person cannot supply two approvals | `MIN_APPROVALS = 1`; the decision state machine | service (transition table), database (one `finding_approvals` row moves the state) |
| F3 | Both TP and FP decisions need an approval; a rejection needs a comment | Findings OD-2 | service, database CHECK |
| F4 | Accepted risk expires within **180** days, suppression within **365** | `FINDINGS_LIMITS` | service, database CHECK. A policy may only lower these (ceilings) |
| F5 | Minimum text lengths: review rationale **10**, justification **20** | `FINDINGS_LIMITS` | service, database CHECK. A policy may only raise these |
| F6 | A decision is made by a holder of `approval.approve` or `approval.reject` in the finding's workspace | catalogue | `authorize()` |
| F7 | Nobody grants themselves a key they lack (SOD-3), and the requester of a privileged grant or of a policy relaxation is never its approver; the single-administrator waiver is the one documented exception and is audited | grant rule, admin-change approval | `assertCanGrant`, admin-change service and its database trigger (built, Phase 1) |
| F8 | Decision rows and history are **immutable**: a policy never rewrites a past decision or an approved exception | insert-only triggers | database |
| F9 | A relaxation of any policy value needs a second administrator; a workspace override can only tighten | ADR-017 | policy write path (new) |

Guards that are not floors but protect them: **satisfiability** (a tightening that would leave a workspace unable to decide, for example fewer eligible approvers than the rule needs, is refused `409 POLICY_UNSATISFIABLE` with counts and never names) and **platform ceilings** (`adminChangeTtlHours` at most 168).

Not a floor, on purpose: whether one person may hold both `finding.review` and `approval.approve`. Today that is allowed with a UI warning (AUTHORIZATION Q11); F1 already makes it harmless for the same finding. It is an adjustable setting (A6 below).

## 2. What is adjustable (strengthen only)

Every adjustable value has a **floor-default equal to today's behaviour**, so enabling the module changes nothing until an administrator acts. "Direction" is the only direction a value may move; moving the other way is a relaxation (section 3 of the SPEC, 6.4): it is refused as a direct write and filed as an admin-change request needing a second administrator.

| ID | Setting | Direction (strengthen) | Range | Default | Workspace override |
|---|---|---|---|---|---|
| A1 | `exceptionMaxDays.acceptRisk` | lower | 1 to 180 | 180 | yes |
| A2 | `exceptionMaxDays.suppress` | lower | 1 to 365 | 365 | yes |
| A3 | `minRationaleChars` (review rationale) | higher | 10 to 2000 | 10 | yes |
| A4 | `minJustificationChars` (exception justification) | higher | 20 to 2000 | 20 | yes |
| A5 | `requireApproveComment` | false to true only | boolean | false | yes |
| A6 | `forbidReviewApproveRoleCombination` | false to true only | boolean | false | no (roles are tenant-wide) |
| A7 | `adminChangeTtlHours` | lower | 1 to 168 | 72 | no (the admin-change flow is tenant-wide) |
| A8 | `approvalsRequired.{tpDecision,fpDecision,acceptRisk,suppress}` | higher | **1 only** until the platform supports more (section 5) | 1 | yes, once supported |

A6 is enforced in the role service (SPEC IAA-049), so it also constrains custom roles created in Phase 2. A7 applies to the admin-change requests of Phase 1.

## 3. The effective-policy function

One pure function, no I/O, used by every reader (services, the database function in section 4, the explainer):

```
computeEffectivePolicy({ domain: "approval", tenantValues, workspaceValues? })
  -> { values, provenance, clamped }
```

Composition is **platform floor, then tenant, then workspace**, each step only able to tighten, and the result is the **strictest of all three, never "last writer wins"**:

- numeric ceilings (A1, A2, A7) take the **minimum** of floor-default, tenant and workspace;
- numeric minimums (A3, A4, A8) take the **maximum**;
- booleans that mean "must" (A5, A6) take the **logical or**;
- an absent tenant row means floor-default; an absent workspace row inherits the tenant value; a row stores only the fields it tightens;
- a stored value **weaker than the current floor** (a release raised the floor, or a row was edited by hand) is **clamped to the floor** on read and reported in `clamped`; it is audited once per version as `policy.clamped` (system actor) and the next write must repair it;
- a stored value above what the platform can honour (A8 above 1) is clamped to the supported maximum the same way, so a hand-edited row never becomes behaviour;
- **the domain flag is a release gate, not a kill-switch (owner decision, Phase 3D, `AS_BUILT_P3D.md`, AUTHORIZATION decision 40):** with the flag off the policy routes answer the identical 404 and no NEW policy can be written; a tenant with no stored row gets the floor-default policy; a row that already exists keeps being enforced by the readers, the database triggers and the DTO (the triggers never knew the flag). Turning the flag off does not roll a policy back. The rollback is the **reset** (`POST /policies/approval/reset`, workspace twin): stored values back to empty, a relaxation through the existing second-administrator machinery, `200 { changed: false }` when already at the defaults, available with the flag off, applied directly (audited `viaFlagOff: true`) when the approval mechanism itself is off.

**Explainer** (`GET /policies/effective?domain=approval[&workspaceId=...]`, read key `tenant_policy.view` or the workspace `policy.view`): per field, the effective value and why.

```json
{
  "domain": "approval",
  "workspaceId": "…",
  "fields": {
    "exceptionMaxDays.acceptRisk": {
      "effective": 90, "source": "workspace",
      "floor": 180, "tenant": 120, "workspace": 90,
      "clamped": false, "enforced": true
    },
    "approvalsRequired.tpDecision": {
      "effective": 1, "source": "floor", "floor": 1, "tenant": null, "workspace": null,
      "clamped": false, "enforced": false, "supported": false,
      "note": "Not available yet: the platform cannot require a second approval."
    }
  },
  "versions": { "tenant": 4, "workspace": 2 }
}
```

`source` is the layer whose value won; `enforced` is false only for values the platform cannot yet honour. The screens render this table and never compute precedence themselves.

## 4. Enforcement points: the same three layers, not just the service

The floors already hold at all three layers (section 0). For the **adjustable** values the recommendation is the same three layers; the database layer is the one that needs new design because a CHECK constraint cannot read a policy table.

| Layer | Adjustable-value enforcement |
|---|---|
| **Service (authoritative)** | The Findings request services (create exception, create review) and the decision services call `computeEffectivePolicy` and refuse a violating request or decision with a stable code (`policy_expiry_too_long`, `policy_text_too_short`, `policy_comment_required`). |
| **Database (backstop)** | A SQL function `qm_effective_approval_limits(tenant_id, workspace_id)` (STABLE, read-only on the two policy tables) applies the same min/max/or per field, and **BEFORE INSERT triggers** use it: on `finding_exceptions` (expiry not beyond the effective ceiling, justification not shorter than the effective minimum), on `finding_reviews` (rationale length) and on `finding_approvals` (a comment when `requireApproveComment` is effective). The static CHECKs stay as the floors. |
| **DTO** | The exception and review forms read the **effective limits** from the DTO of the finding (max days, minimum lengths, comment required), and `canDecide` gains the reasons `policy_comment_required` and `policy_tightened`, computed for the caller by the same function. The UI disables and explains; it enforces nothing. |

Why a database function and not "service only": the owner's requirement is that a tightened value cannot be bypassed by a path that forgets the service (a script, a worker, a future module), exactly as the SOD trigger already guarantees for F1. The cost is two primary-key reads per insert and a second implementation of the composition rule. **The drift risk is controlled by a suite check** (`IAA-S08`, area 21): the SQL function and the JS function are compared on randomised inputs (floor, tenant, workspace, clamped rows) and must agree, the same equivalence method used for the Reporting rollups. A1 to A5 get triggers; A6 and A7 have no database form (they govern role editing and admin-change expiry, both already inside services plus the admin-change trigger); A8 is section 5.

## 5. Settings rejected until the platform can honour them

Two values would be **stored but not enforceable**, which is the failure mode this design refuses:

1. **Multi-approval** (`approvalsRequired` above 1, A8): one `finding_approvals` row moves the state today. A second approval needs a Findings amendment (a state or counter and a trigger extension). Constant `SUPPORTED_MAX_APPROVALS = 1` in code.
2. **Required MFA** (`mfaRequired`, Access domain, Phase 4): no MFA exists (`GET /identity-providers` reports `mfa: false`). Constant `MFA_AVAILABLE = false`.

How they are rejected:

- **At write.** The Zod validator of the domain refuses the whole `PUT` with `422 POLICY_VALUE_NOT_SUPPORTED` and `details: { field, reason: "not_supported_yet", supportedMax | supported }`. The write is atomic: nothing is saved, no version is created, no audit row besides the refusal audit. The stored row therefore never contains an unsupported value.
- **At read (defence in depth).** `computeEffectivePolicy` clamps any stored value above the supported maximum and reports it in `clamped` (section 3), so a hand-edited row never becomes behaviour and never looks enforced.
- **In the API contract.** The policy `GET` returns `supported: false` and the supported range for these fields; the explainer shows `enforced: false`.
- **In the UI.** The field is shown **disabled with the plain text "Not available yet"** and the reason, not hidden (the owner's D4 ruling), so nobody believes it is on.
- **Lifting.** Raising `SUPPORTED_MAX_APPROVALS` or flipping `MFA_AVAILABLE` happens only in the release that ships the capability, with its own security-suite checks; until then no administrator action can enable them.

## 6. In-flight approvals when a policy tightens mid-stream

Rule: **a decision is made under the policy in force at the moment of the decision for rules about the decision, and under the policy in force at submission for rules about the content of a request; an approved exception is grandfathered.** Every decision records the `policy_version` it was made under (new nullable column on the insert-only `finding_approvals` and on `finding_exceptions`), so an audit can say which policy governed.

| Setting changes | Pending request | Already approved |
|---|---|---|
| A1, A2 lower the expiry ceiling | Approval is **refused `409 POLICY_TIGHTENED`** when the request's expiry now exceeds the effective ceiling (the approval is the moment the exception takes effect). The approver cannot edit the request; the requester withdraws and files again (the form offers the new maximum). No silent clamping. | **Kept as approved until its own expiry.** The decision was valid when made and is immutable (F8). An administrator can revoke it with the existing revoke action; "apply to existing exceptions" is **not** part of this phase |
| A5 `requireApproveComment` turns on | The next decision must carry a comment (decision rule, checked at the decision) | unaffected |
| A3, A4 raise a minimum text length | A request already submitted keeps the text it was submitted with and stays decidable; the approver sees "submitted under an earlier policy" (content rules bind at submission) | unaffected |
| A6 turns on | no workflow effect; existing roles that already combine review and approve are **not** edited (the role service refuses new combinations). Phase 3D adds the **enablement scan**: the write that turns A6 on answers `warnings { reviewApproveRoles[], truncated }` and `GET /policies/approval/role-combination-scan` lists the roles (custom and built-in, built-ins marked, at most 100) with their active assignment counts; nothing is stripped; the audit carries `violatingRoleCount` | unaffected |
| A7 lowers the admin-change TTL | pending admin-change requests keep the expiry they were created with | unaffected |
| A8 (when supported) rises | a pending decision needing a second approval stays pending until it has it | unaffected |

**Policy-change requests in flight.** A relaxation filed as an admin-change request carries the **base version** of the policy row it relaxes. Approval re-validates against the then-current version and floors (SPEC 6.4); if the version moved in between, the approval is refused `409 POLICY_VERSION_CHANGED` and the approver must re-review, so a stale relaxation can never override a later tightening.
**Relaxations mid-stream** apply to new requests; they never revive a request that was refused for `POLICY_TIGHTENED` (the requester files again). Satisfiability (section 1) is checked before a tightening saves, so a tightening cannot strand pending decisions with no eligible approver.

## 7. Decisions needed from the owner (all answered 2026-11-27: confirmed as recommended, with the Manager change in item 6)

1. **Floor list** (section 1): is F2 (`MIN_APPROVALS = 1`, no zero-approver or self-supplied second approval) the "minimum approver count" you meant, and is anything missing?
2. **Database triggers for A1 to A5** (section 4): approve the SQL function and the three BEFORE INSERT triggers with the equivalence check, or accept service plus DTO only (weaker: a future path that forgets the service could write a violating row). Recommended: approve.
3. **Grandfathering approved exceptions** (section 6): confirm that tightening never shortens an already-approved exception. Recommended: confirm; offering an explicit "apply to existing" admin action can be a later, separate decision.
4. **Decision-time versus submission-time** split of the rules (section 6): confirm.
5. **`policy_version` columns** on `finding_approvals` and `finding_exceptions` (one additive migration, nullable, Findings tables): approve touching those two Findings tables.
6. **Workspace overrides** for A1 to A5 and A8 only (not A6, A7): confirm; and SPEC open point **O-9** (should Manager keep `policy.manage` now that it has effect, though it can only tighten).
7. **Reserved fields** (section 5): confirm the `422 POLICY_VALUE_NOT_SUPPORTED` rejection and the disabled "Not available yet" display for A8 and `mfaRequired`.

Nothing is built until these are answered. On approval, Phase 3 proceeds as in SPEC 17 with: the floors and effective-policy modules in `@qmentisai/shared`, the policy tables and versions migration, the Findings readers, the SQL function and triggers (if approved), the explainer, the policy screens, flag `IAA_POLICY_APPROVAL_ENABLED` (default off) and the security-suite checks `IAA-S08` and `IAA-S09`.
