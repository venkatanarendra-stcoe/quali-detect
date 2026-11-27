# Identity and Access Administration, Phase 3D (five fixes of the Approval and SOD policy phase): as built

**Status:** built in a worktree branch (2026-11-27), not merged, not pushed, flags unchanged and OFF by default. **Scope:** the five owner-confirmed answers to the open decisions of `AS_BUILT_P3.md`. Nothing ran against the real dev API or database.

## 1. What was built

| Fix | What | Where |
|---|---|---|
| 1 Release gate and reset | The policy flags are a release gate, not a kill-switch. Reader reads stored rows with the flag off. New `POST /policies/approval/reset` and `POST /workspaces/{id}/policies/approval/reset` | `policies/services/reader.js`, `services/index.js` (`reset`, `persist` gains `reset`, `viaFlagOff`, `violatingRoleCount`), `routes`, `controllers`, `schemas`; `resetPolicyBodySchema` and `reset` on the relaxation operation in `packages/shared`; audit actions `policy.approval_reset`, `policy.workspace_override_reset`; screens `reset-policy-dialog.jsx` |
| 2 UTF8 | Suite cluster `initdb -E UTF8 --locale=C.UTF-8`; migration guard; API start-up guard | `apps/api/scripts/security-suite.js`; migration `20261203100000_iaa_policy_hardening` (guard first); `apps/api/src/runtime/db-encoding.js`, `server.js`; `docs/technical/DATABASE_DESIGN.md` |
| 3 Expiry arithmetic | n days = n x 24 absolute hours in the trigger (`interval '24 hours'`), the static CHECKs (`'4320 hours'`, `'8760 hours'`, same constraint name, dry check first) and the service (one shared definition `packages/shared/src/findings/expiry.js`, used by `checkExpiry` and `exceedsExpiryCeiling`) | migration, `findings/policies/limits.js`, `findings/services/exceptions.js` |
| 4 Review stamp | `finding_reviews.policy_version`, `workspace_policy_version` stamped by the existing BEFORE INSERT trigger, immutable (the update guard compares every column but state and decided_at); DTO `review.current.policyVersion`, `workspacePolicyVersion`, `approval { policyVersion, workspacePolicyVersion } \| null`; history detail keys only when set | migration, `findings.prisma`, `packages/db/src/findings/findings.js`, mappers, shared schemas, `finding-overview.jsx` |
| 5 A6 scan | `warnings { reviewApproveRoles, truncated }` on the write that turns A6 on, `GET /policies/approval/role-combination-scan`, audit `violatingRoleCount`, explainer note and `violatingRoleCount`; nothing is changed | policies service and repository (`listRolesHoldingKeys`, `countActiveAssignments`), screens `role-combination-panel.jsx`, role editor note |

## 2. Decisions taken

1. **Flag off semantics (the decision asked for).** With `IAA_POLICY_APPROVAL_ENABLED` off: the policy routes answer the identical 404 and no NEW policy can be written; a tenant with NO row gets the floor defaults (unchanged behaviour); a tenant WITH rows has them enforced by the service readers (Findings, A6, the admin-change lifetime), the triggers (unchanged, not flag-aware) and the DTO `effectiveLimits`. The reader therefore reads the rows whatever the flags say, including workspace rows when the override flag is off (the trigger always read them). The `enabled` field of the reader answer still reports the flag. Cost: two primary-key reads per Findings write for every tenant, also with no policy.
2. **Reset with the approval flag off.** `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` off means no second administrator mechanism exists, so a relaxing `PUT` is refused 409 as before; the RESET alone is applied directly by the `approval_policy.manage` holder and always audited `policy.approval_reset` with `viaFlagOff: true`. Justification: a way out that is closed by a missing approval mechanism is no way out, and every other privileged grant is direct in that state too.
3. **Reset needs `IAA_ENABLED` only** (not the policy flag, not the override flag), still behind `approval_policy.manage`. The scan route is flag-gated like the other reads.
4. **The reset is the relaxation machinery, with a marker.** The `policy_relaxation` operation gained the optional `reset: true` (part of the hash) so the executed change is audited as a reset; `nextValues` is empty. A stored row equal to the defaults by value but not empty (for example `acceptRisk: 180`) is cleared at once as a non-relaxation (200 `changed: true`, no request); a row already `{}` or absent answers 200 `changed: false`.
5. **Scan definitions.** `assignmentCount` = active, unexpired user plus group assignments of that role IN THIS TENANT; built-in roles are listed (marked `built_in`, counts tenant-scoped) when they combine (none does today); order custom first, then by name; cap 100 with exact `total` and `truncated`; audit count is the exact total. A write that turns A6 on through an approved mixed request also audits the count (no warning body: the approval has no response to the requester).
6. **Exception stamp label.** The exception's `policyVersion` is stamped when the REQUEST is filed, so the screen now says "Submitted under policy v<n>" for exceptions (it said "Decided under", which was inaccurate). Reviews show both lines when the stamps exist.
7. **Maximum lengths.** The Zod schemas of the API count UTF-16 units for maximums (stricter for astral characters); the database CHECK counts code points. Minimums (the policy fields) count code points on both sides and are proved equal. Not changed.

## 3. Facts about the cluster encoding

- Before: `initdb` ran with `LANG=C`, so the throwaway cluster was **SQL_ASCII**; the emoji rows of `IAAF-10` were skipped. The dev database encoding was NOT queried by this work (no dev database); the migration and the start-up guard now make a non-UTF8 database fail loudly.
- After: `-E UTF8 --locale=C.UTF-8` (the locale exists on this machine). Before any other change the whole existing suite was run on the UTF8 cluster with the old code: **1245 of 1245 passed** (12 min 38 s), so the encoding change alone broke no check and un-skipped the `IAAF-10` emoji rows.

## 4. Existing checks changed (all four because the flag semantics changed, none because of encoding)

| Check | Change |
|---|---|
| `IAAP-17` | the explainer with the override flag off now shows the stored override (30) instead of ignoring it |
| `IAAP-20` | a flag-off reader reads the stored row (enabled false) instead of never touching the tables; the no-row floor default is covered in `IAAQ-05` and `IAAQ-07` |
| `IAAF-11` | flag-off `effectiveLimits` show the stored policy; the code with no reader still shows the floor |
| `IAAF-16` | with the policy flag off a stored A6 rule still refuses a combining create (409, was 201) |

## 5. Checks (part `IAAQ`, 15)

| Id | What |
|---|---|
| IAAQ-01 | reset and scan routes in the table, permission matrix for 7 built-in and custom roles (Manager 403), unknown and foreign workspace identical 404, other tenant untouched, strict body, IAA_ENABLED off 404 |
| IAAQ-02 | reset is a 202 relaxation (empty nextValues, base version, reset true), dedupe, requester 403, second administrator applies in one transaction, version row, audit, one event |
| IAAQ-03 | stale expectedVersion 409, approval after a moved version POLICY_VERSION_CHANGED (request failed), workspace twin |
| IAAQ-04 | already default 200 changed false, nothing written; default-equal stored value cleared at once |
| IAAQ-05 | no-row reader, single-administrator waiver, second administrator, approval flag off direct with `viaFlagOff` |
| IAAQ-06 | workspace override reset |
| IAAQ-07 | flag off: identical 404 on 8 routes, reader reads rows, reset works with the flags off |
| IAAQ-08 | on Findings tenant A: service and trigger refuse, reset, then both accept; pending exception untouched; DTO defaults |
| IAAQ-09 | UTF8 database, migration guard against a scratch SQL_ASCII database, only one migration guarded, start-up guard unit, `server.js` wiring |
| IAAQ-10 | code-point equivalence: 11 character families at min-1, min, min+1 for justification (40) and rationale (30), plus 2000 and 2001 emoji at the CHECK |
| IAAQ-11 | absolute time: catalog says hours; 252 cases (UTC, New York, Auckland x 7 creation instants x 4 ceilings x -1 s, 0, +1 s) |
| IAAQ-12 | review stamps: at submission, replaced when supplied, immutable, DTO, decision stamp after the policy moved, history, old row (triggers off) null and keys absent |
| IAAQ-13 | scan: custom and built-in, counts, nothing mutated, warnings equal the scan, audit count, edit block unchanged, explainer note, matrix, tenant scope |
| IAAQ-14 | cap 100 of 102, exact audit total, empty list, A6 in an override is 400 |
| IAAQ-15 | flag off: service, trigger and DTO agree on a stored policy; no-reader code leaves it to the trigger |

Tenants: the shared and B tenants of the IAA scenarios, the Findings tenants A and B, and **one** fresh tenant (`freshTenant`, shared by `IAAQ-05`, `13`, `14`).

**Mutation tests (each shown failing, then reverted):** reset skipping the relaxation machinery (`IAAQ-02`, `03`, `06`, `07` fail); trigger and CHECK restored to `make_interval(days)` and `'180 days'` (`IAAQ-11` fails, in New York spring-forward the database refuses an expiry the service allows); the scan stripping `finding.review` from the roles it finds (`IAAQ-13`, `14` fail).

## 6. Results

See the final report of the work item for the gate numbers (suite total, lint, build, prettier, frozen install, contract parity). Screens: headless Chrome against the mock (reset dialog and 202 state, workspace reset, A6 panel after enabling and from the explainer row, role editor note, review stamps; light and dark, 1440 and 390 px).

## 7. Not verified

Nothing ran against the real dev API or database. Not exercised: the real second API process and sessions, the screens against the real API (the mock mirrors the DTOs derived from the backend code), the dev database encoding, the migration on an existing database with real exception rows (the dry check is proved only by reading and by the empty throwaway database), a real RabbitMQ relay of `policy.updated` for the reset. Known looseness kept: the trigger's `btrim(comment)` trims spaces only while the service trims all Unicode whitespace (the service answers first).
