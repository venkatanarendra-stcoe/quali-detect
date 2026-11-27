# Identity and Access Administration, Phase 3 wave 2a (Findings enforcement and the role-combination rule A6): as built

**Status:** built on branch `worktree-agent-ada28de818d52f354` (2026-11-27), not merged, not pushed. **Scope:** the Findings module now READS the effective Approval policy (`AS_BUILT_P3A.md` section 5, section 10 "what wave 2 must do") and enforces it at the service layer, shows it in the DTOs, with the database triggers of wave 1 as the backstop; the role service enforces A6 (`forbidReviewApproveRoleCombination`, SPEC IAA-049, IAA-090). The tenant screens (T-60 to T-63 and the finding forms) are wave 2b and are not part of this record. Every flag stays OFF by default: with `IAA_POLICY_APPROVAL_ENABLED` off the reader answers the floor-default policy without touching the tables, so the Findings behaviour is the one it was before (the DTO only gains the additive fields below).

## 1. What was built (files)

| Area | File | What |
|---|---|---|
| Limits (one definition) | `apps/api/src/modules/findings/policies/limits.js` (new) | `limitsOfPolicy`, `FLOOR_LIMITS`, `createLimitsSource(reader)` (`forWorkspace({ tenantId, workspaceId, client })`; no reader means the floor defaults), and the pure comparisons the services, the mappers and the queue share: `exceedsExpiryCeiling` (the trigger's rule: only a ceiling stricter than the floor refuses; no expiry on a suppression is refused; equality allowed, one millisecond more refused), `tooShort` (code points, only above the floor), `commentMissing` (absent or blank after trimming), `requestedDaysOf`, `ceilingDaysOf` |
| Errors | `apps/api/src/modules/policies/lib/db-errors.js` | `policyViolation({ reason, limit, field })` and `policyTightened({ limit, requestedDays })` (the ONE constructors) and `toPolicyViolation(error)`, which maps every trigger prefix to `409 POLICY_VIOLATION` with `details: { reason, limit, field }` (the number is parsed from the trigger's own message, `true` for the comment). Exported from the module index. `mapFindingError` (`findings/services/lifecycle-support.js`) calls it, so every Findings write is covered |
| Exceptions | `findings/services/exceptions.js` | `request`: the policy check runs INSIDE the write transaction, read through `tx` (one snapshot): ceiling per kind then minimum justification; `decide`: `decideUnderPolicy` (POLICY_TIGHTENED for an approval whose expiry now exceeds the ceiling, then the comment rule). The static floors answer first, unchanged (`400 expiry_out_of_range`) |
| Reviews | `findings/services/review.js` (`createReview`: minimum rationale), `findings/services/approval.js` (`decideReview`: comment required; `approvals`: one reader call per page, per-row `policyTightened`) |
| DTO | `findings/mappers/index.js` (`toDetailDto`: `effectiveLimits`, `exception.policyVersion`/`workspacePolicyVersion`), `findings/policies/lifecycle.js` (`decideStateOf` gains `policy_tightened`; `approve_exception` is disabled with words), `findings/mappers/lifecycle.js`, `findings/services/read.js` (one reader call per detail), `packages/shared/src/findings/schemas.js` (strict response schemas), `packages/db/src/findings/findings.js` (history entries of approvals and exceptions carry the two versions when set) |
| Wiring | `findings/index.js` builds `createPoliciesFromApp(app).reader` and passes it as `deps.policies` (optional: absent means the floor defaults, which is what the existing test harness gets); the six route files build the limits source |
| A6 | `packages/shared/src/policy/approval.js` (`reviewApproveCombination(keys)`, the A6 definition now `enforcedAt: ["service"]` and A1 to A5 `["service", "database", "dto"]`), `apps/api/src/modules/roles/services/index.js` (`assertCombinationAllowed`, called in `create` (also the clone path) and in `update`, inside the existing grant transaction), `roles/index.js` (passes the reader) |
| Suite | `apps/api/test/security/helpers/iaa/iaa-f-checks.js`, `iaa-f-world.js`, `expected.js`, `index.js` (part `IAAF`: 16 checks), `helpers/findings/findings-b-fixtures.js` (`startWriteApi` accepts an optional `policies` reader; default null = unchanged) |

## 2. Decisions taken (where the design left room)

1. **Service checks live inside the write transaction** and read the policy through the transaction client; the DTO paths use one reader call per request (detail, queue page). The database triggers stay the backstop and the response is the SAME shape, so a path that forgot the service is indistinguishable for the caller.
2. **Floors first.** A request outside the static floors is still the unchanged `400 VALIDATION_FAILED` (`expiry_out_of_range`, the Zod length errors); the policy refusals (409) only exist for values stricter than the floor.
3. **POLICY_TIGHTENED before the comment rule** (an approval that cannot be approved is not asked for a comment). A suppression with no expiry that is pending when its ceiling falls below 365 is refused with `requestedDays: null`.
4. **`cannotDecideReason: policy_tightened` and `canDecide`.** The reason is reported for a caller who is not blocked by permission or separation of duties first; `canDecide` stays true only for a caller who holds `approval.reject` (reject and withdraw remain allowed), false for an approve-only caller. The detail's `approve_exception` action is `allowed: false` with words and `reject_exception` stays allowed. (This is a reading of the pinned contract: the reason says "approve is unavailable", `canDecide` says "something can still be decided".)
5. **Relaxation after a POLICY_TIGHTENED refusal.** The refusal changes nothing, so the request is still pending; the decision is evaluated at the moment of the decision, so once the ceiling is relaxed the same pending request can be approved. A request that was REJECTED or withdrawn while tight stays so; a CREATION refused by the ceiling leaves no row to revive (the same body later is a new row with the new stamp). `IAAF-08` pins this.
6. **A6 on edit.** A refusal needs the resulting key set to combine `finding.review` with `approval.approve` or `approval.reject`. An edit of an EXISTING role that already combines is refused only when it ADDS a key of the combination; renames, description changes, removing keys and adding unrelated keys are allowed (existing roles are not edited by the policy). Built-in roles are immutable by the existing rule and are never edited. The refusal is `409 POLICY_VIOLATION` with `details: { reason: "role_combination_forbidden", keys }` (the conflicting key names). The tenant policy only is read (A6 has no workspace override). With the policy flag off the reader returns the floor defaults and nothing is checked.
7. **`policyFlags: ["review_and_approve"]` on the role DTO was NOT built** (it would change the role DTO of every existing role and its contract for a hint); the explainer reports `enforced: true` for A6. The role list can compute the flag client-side from the keys with the shared `reviewApproveCombination`.
8. **History entries** of an approval and of an exception carry `policyVersion` and `workspacePolicyVersion` in `detail` only when set (absent, not null, so the history of a tenant with no policy is byte-identical to before).
9. **The database triggers do not know the flag.** With the policy flag OFF the services check nothing, but a policy row that exists is still enforced by the trigger (the backstop answers `409 POLICY_VIOLATION`). Wave 1 designed the triggers to be unconditional; rows can only be written while the flag is on, so this only matters when the flag is switched off afterwards. `IAAF-10` records the behaviour. If the owner wants flag off to mean "no enforcement at all", the trigger function would have to be told (a decision for the owner, not taken here).

## 3. Existing checks and behaviour that changed (deliberately)

- `IAAP-07` (the `toPolicyViolation` mapper assertion): `details` is now `{ reason, limit, field }` (it was `{ reason }`); wave 1 documented the mapper as the wave 2 seam.
- The IAAP explainer check in `iaa-p-api-checks.js` ("A6 is not enforced yet (wave 2)") now expects `enforced: true` for A6 (its title renamed). No other existing check changed; every Findings check (`FND-*`, `APR-*`, `EXC-*`, `SOD-*`) is unchanged and green.
- DTO additions only: `effectiveLimits` and the two exception version fields on the detail DTO, `policy_tightened` as a value of `cannotDecideReason`.

## 4. Checks (ADR-008 area 21, IAA-S08 and IAA-S09 completion; part `IAAF`: 16)

| Id | What |
|---|---|
| IAAF-01 | ceilings per kind through the route (at the ceiling 201, +1 day 409 with `{ reason, limit, field }`, nothing written, no-expiry suppression, floors first, no policy) |
| IAAF-02 | a tighter workspace override wins for its workspace only |
| IAAF-03 | minimum justification and rationale (boundaries, code points, trimming, override, nothing written) |
| IAAF-04 | comment required on approving a review and an exception (reject unaffected, nothing changes, no policy) |
| IAAF-05 | the decision-time re-check: POLICY_TIGHTENED, nothing changes, reject, withdraw and a new request work |
| IAAF-06 | content rules are not re-checked at decision; decision stamps |
| IAAF-07 | an approved exception is grandfathered (the expiry job, readers, the source of the expiry paths never name the policy; revoke works) |
| IAAF-08 | relaxation never revives a refusal |
| IAAF-09 | segregation of duties is a floor (F1, no bypass, Admin, direct inserts stopped by the SOD trigger) |
| IAAF-10 | the backstop: direct inserts refused by the triggers, `toPolicyViolation` for every prefix, boundary agreement between the service's comparison and the trigger, the service answers first, the flag-off backstop |
| IAAF-11 | `effectiveLimits` per workspace, flag off, no reader, another tenant, exception DTO versions |
| IAAF-12 | `policy_tightened` in the queue and detail for the caller, one reader call per request |
| IAAF-13 | stamps and their immutability, a supplied stamp replaced, the history detail, no stamp in the repository inserts |
| IAAF-14 | tenant isolation of the policy |
| IAAF-15 | A6 on create, clone and PATCH |
| IAAF-16 | A6 edges: existing roles, built-in roles, flag off, another tenant, the explainer and the `enforcedAt` definitions |

Tenants: the Findings-world tenants A and B and the shared and B tenants of the IAA scenarios; NO fresh tenant. The IAAF part registers after IAAP (it writes policy rows to A and B, which IAAP assumes are untouched; rows are made neutral again after each check, versions only move up).

Mutation tests (the check shown failing, then reverted): the decision-time re-check removed (`IAAF-05`, `IAAF-08`, `IAAF-12` fail); the service ceiling off by one (`IAAF-10` fails); A6 skipped on clone (`IAAF-15` fails).

## 5. Results and what was NOT verified

Results (real runs on this branch, 2026-11-27): `pnpm test:security` **1245 of 1245** (baseline on main 1229 + 16 new); `IAAF` alone 16 of 16; `pnpm lint` 0 errors; `pnpm --filter @qmentisai/api contract:parity` 0 differences (195 operations; no new `parity-accepted.json` entry was needed, the additive DTO fields are in the regenerated `docs/api/*-express.*`).

**Not verified, or not built:** nothing ran against the real dev API or database (the checks run the real modules behind a stub authentication chain over a throwaway PostgreSQL). The throwaway cluster of the suite is `SQL_ASCII`, so the code-point (astral character) agreement between the service and the trigger's `char_length` is NOT proved at the database level (the service counts code points, which is what a UTF8 database counts; the astral rows of `IAAF-10` run only on a UTF8 database and are skipped here). The ceiling arithmetic uses 24-hour days in the service and `make_interval(days => n)` in the trigger: they are equal when the database `TimeZone` is UTC (the throwaway cluster) and may differ by an hour across a daylight-saving change otherwise. The real second API process, a worker consuming events, the screens (wave 2b), `policyFlags` on the role DTO and "submitted under an earlier policy" markers on the approval screens were not touched.
