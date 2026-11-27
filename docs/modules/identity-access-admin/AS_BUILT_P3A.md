# Identity and Access Administration, Phase 3 wave 1 (policy core): as built

**Status:** built on branch `worktree-agent-afdcfb81d6e771ad0` (2026-11-27), not merged. **Scope:** the Approval and segregation-of-duties policy of `APPROVAL_SOD_DESIGN.md` (**Confirmed 2026-11-27**, with the single owner change below): the floors, the effective-policy and relaxation functions in `@qmentisai/shared`, the policy tables and their version history, the SQL twin of the effective-policy function and the three database triggers, the `policies` API module, the `policy_relaxation` admin-change kind, the two new keys and the suite part `IAAP`. **Wave 2** (the Findings services, the DTO fields, the role-combination rule A6 and the screens T-60 to T-63) builds against the routes and the internal reader documented here. Every flag defaults OFF: with a flag off every new route answers the identical 404, readers get the floor-default policy and nothing is written.

**Owner change to the design (Confirmed 2026-11-27, `docs/AUTHORIZATION.md` decision 39, SPEC O-9 resolved):** the workspace key `policy.manage` is **Admin only** (removed from the Manager bundle; Manager keeps `policy.view`); Manager may hold the new tenant key `tenant_policy.view` and nothing else of the policy keys; the tenant administrator writes workspace overrides with the tenant key `approval_policy.manage`; `policy.manage` stays in the catalogue, required by no route, with a description that says so.

## 1. What was built

| Area | What |
|---|---|
| Keys | `tenant_policy.view` (tenant; Admin and Manager) and `approval_policy.manage` (tenant; Admin only; added to `PRIVILEGED_PERMISSION_KEYS`, so granting it needs a second administrator while the approval flag is on). Catalogue **88** (tenant 19, workspace 40, platform 29), counted by script. Bundles (counted): **Admin 57**, **Manager 33** (+`tenant_policy.view`, −`policy.manage`), Lead 25, Security Analyst 14, Dev Lead 21, Developer 11, Viewer 7. Admin is "every tenant and workspace key but `approval.approve` and `approval.reject`", so both keys entered it automatically. The seed re-syncs the built-in bundles (**not run against any development database by this work**); the policy migration also removes `policy.manage` from the built-in Manager bundle of an already-seeded database (one idempotent `DELETE`, custom roles untouched, the `20261117100000_overview_admin_only` precedent). `policy.view` is now enforced; `policy.manage` is required by no route. The role picker groups both new resources under "Policy" |
| Shared module | `packages/shared/src/policy/`: `floors.js` (frozen constants and the `POLICY_FLOORS` registry, each with `reason` and `enforcedAt`; the numbers import `FINDINGS_LIMITS`), `approval.js` (the eleven fields A1 to A8 with kind, floor default, strictest honourable value, `workspaceOverride`, support; strict Zod structure; `parseApprovalValues`; canonical form), `compute.js` (`computeEffectivePolicy`, `normalizeLayerValue`, `clampedFieldsOfLayer`, `tightenAgainstTenant`), `relaxation.js` (`isRelaxation`, `classifyChange`, `compareEffectivePolicies`, `assertSatisfiable`, `requiredApprovalsOf`), `access-reserved.js` (`findReservedAccessValues`: the reusable validator that refuses `mfaRequired`, for Phase 4), `schemas.js` (request bodies). All exported from the package index. No new dependency |
| Migration | `20261202100000_iaa_policy_approval` (section 3) |
| API | `apps/api/src/modules/policies/` (routes, controller, service, reader, repository, mappers, schemas, `lib/db-errors.js`), registered in `modules/index.js` |
| Admin change | kind `policy_relaxation` is executable (section 5); the explicit `POST /admin-change-requests` still answers `400 kind_not_available` for it (a policy relaxation is filed only by the policy write path); the gate files and screens it (`screenPolicyRelaxation`) and applies the effective A7 lifetime to every new request |
| Events and worker | `policy.updated` v1 (`MESSAGE_TYPES`), the notification worker logs it, the ownership check verifies the policy row (and the workspace of an override) belongs to the message's tenant |
| Errors | `POLICY_BELOW_FLOOR` 422, `POLICY_VALUE_NOT_SUPPORTED` 422, `WORKSPACE_WEAKER_THAN_TENANT` 422, `POLICY_VERSION_CONFLICT` 409, `POLICY_VERSION_CHANGED` 409, `POLICY_UNSATISFIABLE` 409, `POLICY_VIOLATION` 409, `POLICY_TIGHTENED` 409 (the last two are for wave 2) |
| Audit | `policy.approval_updated`, `policy.workspace_override_updated`, `policy.clamped` (system actor), `policy.floor_violation_denied` (refusal); a relaxation request reuses `admin_change.requested` with `policyDomain`, `scopeType`, `workspaceId`, `baseVersion` in its metadata (no `policy.relaxation_requested` action: decided, see 6) |
| Flags | `IAA_POLICY_APPROVAL_ENABLED` and `IAA_WORKSPACE_OVERRIDES_ENABLED` (both default false). `config.iaa.policyApprovalEnabled` = `IAA_ENABLED` and the first; `config.iaa.workspaceOverridesEnabled` = both and the second |
| Tests | ADR-008 area 21, part `IAAP`: 22 checks (section 8); two existing checks changed on purpose (section 7) |

## 2. Routes (tenant audience, `/api/v1`, tenant from the session only)

| Route | Permission | Notes |
|---|---|---|
| `GET /policies/approval` | `tenant_policy.view` | the stored values (`values`, sparse), `version` (0 when no row), `effective` (`values`, `clamped`), `explainer` (per field), `defaults`, `fields` (field definitions: kind, floor default, `workspaceOverride`, `supported`, `enforced`, `note`), `floors` (documentation, never settable), `versionSummary`, `updatedBy` |
| `PUT /policies/approval` | `approval_policy.manage` | body `{ values, expectedVersion, changeNote (5..500) }`, strict (a `tenantId` is a 400); `Idempotency-Key` accepted. `200 { changed, version, values, effective, tightened, relaxed }` or `202 { requestId, kind: "policy_relaxation", status: "pending", expiresAt }` (exactly the shape of the grant 202) |
| `POST /policies/approval/validate` | `approval_policy.manage` | dry run: `200 { valid, errors[], relaxation, requiresSecondAdministrator, wouldRespond (200 or 202), changed, versionMatches, tightened, relaxed, values, effective }`; a refusal is `valid: false` with its stable code; writes nothing, audits nothing |
| `GET /policies/approval/versions` | `tenant_policy.view` | history, newest first (`version`, `values`, `createdBy`, `changeNote`, `adminChangeRequestId`) |
| `GET /policies/effective?domain=approval[&workspaceId=]` | `tenant_policy.view`, or the workspace `policy.view` when `workspaceId` is given | the explainer: per field `effective, source (floor, tenant, workspace), floor, tenant, workspace, clamped, enforced, supported` (+ `note`, `supportedMax`), `clamped[]`, `versions { tenant, workspace }`. Another domain than `approval` is the identical 404; an unknown domain is a 400 |
| `GET /workspaces/{workspaceId}/policies/approval` and `.../versions` | workspace `policy.view` | the override of one workspace of the caller's tenant (another tenant's is the identical 404). Needs the overrides flag |
| `PUT /workspaces/{workspaceId}/policies/approval` | `approval_policy.manage` (tenant key) | same body; only the overridable fields (A6 and A7 are a 400); only stricter than the tenant's effective value (`422 WORKSPACE_WEAKER_THAN_TENANT`); dropping or loosening an override is a relaxation (202). No `DELETE`: `values: {}` is the removal. Needs the overrides flag |

Rate profiles `read` and `write`. Flag off: all eight answer the identical 404 before any permission is looked at (a malformed body is still a 400, because validation precedes authorization in the route kit, as for every other module).

## 3. The migration, the SQL function and the triggers

- Tables (tenant first in every key, composite foreign keys to `tenant_memberships` and `workspaces` (`policy_versions.admin_change_request_id` is a plain uuid with no foreign key, so the guard trigger of `admin_change_requests` still refuses its TRUNCATE itself, as `IAA2-09` proves), structural CHECKs only): `tenant_policies` (PK `(tenant_id, domain)`), `workspace_policy_overrides` (PK `(tenant_id, workspace_id, domain)`, cascade from the workspace), `policy_versions` (PK `(tenant_id, scope_key, domain, version)`, `scope_key` is `tenant` or the workspace id, no foreign key to the workspace so the history outlives it). A policy row moves only from version `n` to `n + 1` and keeps its identity (trigger `guard_policy_row_update`); `tenant_policies` is never deleted or truncated; `policy_versions` is insert-only (UPDATE, DELETE and TRUNCATE refused). A stored value below the floor can be written by hand on purpose: the readers CLAMP it (SPEC 6.4 point 6).
- `finding_approvals` and `finding_exceptions` gain **`policy_version` and `workspace_policy_version`** (nullable, `>= 1`): the tenant row version and the override row version in force at the INSERT. **Decision:** two columns, not one, because the effective policy depends on two rows and one number could not name both (the design note says `policy_version`; the second column is additive). Both are written only by the trigger (a value supplied by the caller is replaced by the database's own truth) and are immutable afterwards: `finding_approvals` is insert-only, and the exceptions guard compares every column but the state columns, so a new column is immutable by construction (checked by `IAAP-07`). `finding_reviews` has no version column (the design note stamps decisions only).
- `qm_effective_approval_limits(p_tenant, p_workspace)`: `STABLE SECURITY DEFINER`, fixed `search_path`, read-only on the two policy tables, returns one row with the eleven effective values and the two versions. The floors are **hard-coded constants in the SQL** (comment: keep equal to `floors.js`); helpers `qm_policy_int`, `qm_policy_bool`, `qm_policy_clamp`, `qm_policy_ceiling`, `qm_policy_minimum`, `qm_policy_flag`. Rules identical to `normalizeLayerValue`: a stored JSON integer is clamped into `[strictest, floor default]` (ceiling) or `[floor default, strictest]` (minimum); `null`, absent, a fraction or a wrong type is ignored; ceilings take the minimum, minimums the maximum, flags the or. `approvalsRequired` is clamped to 1 (`SUPPORTED_MAX_APPROVALS`).
- Triggers (BEFORE INSERT): `finding_exceptions_policy` (expiry not beyond `created_at` plus the effective ceiling of the kind, also a suppression with NO expiry once its ceiling is below 365; justification not shorter than the effective minimum; stamps), `finding_reviews_policy` (rationale), `finding_approvals_policy` (a comment when `requireApproveComment` is effective, for a rejection too; stamps). Messages are `RAISE EXCEPTION ... USING ERRCODE = 'restrict_violation'` with the stable prefixes `policy_expiry_too_long:`, `policy_text_too_short:`, `policy_comment_required:`. **Decision:** a trigger raises ONLY when the effective limit is stricter than the floor, so a tenant with no policy (or one that tightens nothing) gets exactly the errors it always got (the CHECK names) and every existing Findings check stays green; the static CHECKs remain the floors.
- Grants: the house migrations grant nothing to an application role (one database user); the two tables are written by the application user like every other table. The function is callable by that user; no `REVOKE` was added (the triggers run as the inserting user).

## 4. Effective policy, clamping, relaxation (decisions taken where the design left room)

- **Storage:** a row stores only the fields that differ from their floor default (canonical, sparse); a field equal to its floor default means "no opinion". `PUT` **replaces** the stored values, so a field left out returns to its default: that is a relaxation if it was tightened.
- **Validation order:** structure (`400 VALIDATION_FAILED`: unknown field, wrong type, fraction, zero, out of the declared range), then unsupported values (`422 POLICY_VALUE_NOT_SUPPORTED`, details `field`, `reason: not_supported_yet`, `supportedMax` or `supported: false`; `mfaRequired` in any form, `approvalsRequired` above 1), then floors (`422 POLICY_BELOW_FLOOR`, details `field`, `floor`, `value`, `issues[]`). A refused write saves nothing and writes one refusal audit (`policy.floor_violation_denied`: code and field names, never a value).
- **A7:** `adminChangeTtlHours` has floor default 72 and may only be lowered (a value above 72 is below the floor); the platform ceiling 168 bounds the declared range. The gate reads the effective value for every NEW request (`IAAP-21`).
- **Source of a field:** the lowest layer wins a tie, so a value equal to the floor reads `source: floor`.
- **Clamp:** a stored value weaker than the floor, beyond the strictest honourable value (a ceiling of 0, a rationale minimum above the stored maximum, `approvalsRequired` above 1) or of the wrong type is clamped or ignored on read and listed in `clamped`; `policy.clamped` is audited once per `(scope, domain, version)` (an advisory lock and a lookup make it exactly-once across processes); the next write repairs the row and is NOT a relaxation. A clamped field reports `enforced: false` only for A8 (not supported); the others stay enforced.
- **Workspace rule:** a workspace value is compared with the tenant's EFFECTIVE value; stricter is kept, equal is dropped, weaker is `422 WORKSPACE_WEAKER_THAN_TENANT`. The effective policy of a workspace is the strictest of floor, tenant and workspace, so a later tenant tightening beyond the override wins.
- **Relaxation:** a change whose effective result is weaker in any field (a mix included) is filed as an admin-change request of kind `policy_relaxation`; the operation carries `domain`, `scopeType`, `workspaceId`, `baseVersion` (0 when no row existed) and `nextValues` (the canonical values). **Without the second-administrator approval flag a relaxation is refused `409` (`relaxation_requires_admin_change_approval`)**: silently applying it would let one administrator relax freely. A tightening works either way. The single-administrator waiver applies as for grants (audited `admin_change.single_admin_waiver`, `privilegedKeys: []`; the policy audit carries `singleAdminWaiver: true`).
- **Approval** (the existing `decide` transaction): hash binding, separation of duties and the requester's re-resolved permissions work unchanged; the required key of the requester is `approval_policy.manage`; the executor re-validates the values (floors, support, tenant bound) and the **base version** and applies the write in the same transaction as the status change. **Decision on a moved version:** the request is marked **`failed`** with `failure_code = policy_version_changed` (committed, audited `admin_change.failed`, event) and the caller gets `409 POLICY_VERSION_CHANGED`; a stale relaxation can never be approved later and the requester files a new one. Values that the floors or the tenant no longer allow fail as `policy_invalid`; a vanished workspace as `target_not_found`; a requester who lost the key as `requester_lacks_permission`. The version row records the **requester** as author and links the request (`admin_change_request_id`); the audit carries `adminChangeRequestId` and `approvedByUserId`.
- **Satisfiability:** `assertSatisfiable` and the 409 `POLICY_UNSATISFIABLE` shape (`required`, `available`, no names) exist and are unit-checked; with `approvalsRequired` capped at 1 it never fires (a requirement above `MIN_APPROVALS` is the only unsatisfiable case; a tenant with no approver at all is a state this policy did not cause). The counting function is deliberately unimplemented (it throws) because the clamp makes it unreachable until `SUPPORTED_MAX_APPROVALS` is lifted.
- **No cache** in this phase (two primary-key reads per call; SPEC 6.3 allows one later).

## 5. The internal reader (what wave 2 calls)

`apps/api/src/modules/policies/index.js` exports (through the module's service surface, never an HTTP call):

```js
createPoliciesFromApp(app) -> { repository, reader, service }   // build once in a module plugin
reader.getEffectiveApprovalPolicy({ tenantId, workspaceId?, client? })
  -> { domain: "approval", values, provenance, clamped, enabled, versions: { tenant, workspace }, rows: { tenant, workspace } }
```

`values` is nested exactly like the stored shape with every field present (`exceptionMaxDays.{acceptRisk,suppress}`, `minRationaleChars`, `minJustificationChars`, `requireApproveComment`, `forbidReviewApproveRoleCombination`, `adminChangeTtlHours`, `approvalsRequired.*`). It reads the tenant row and, when `workspaceId` is given and `IAA_WORKSPACE_OVERRIDES_ENABLED` is on, the override row, by primary key, through `client` when one is passed (a transaction). **Flag off: it returns the floor-default policy without touching the tables** (`enabled: false`). It audits `policy.clamped` once per version (outside the caller's transaction, never failing the read). Also exported: `createPolicyReader`, `createPolicyService`, `createPolicyRepository`, `policyReasonOf(error)` and `toPolicyViolation(error)` (the database prefixes to `409 POLICY_VIOLATION` with `details.reason`), and from `@qmentisai/shared` the pure functions (`computeEffectivePolicy`, `isRelaxation`, ...).

## 6. Decisions taken (summary) and what was NOT done

1. Two stamp columns instead of one (3). 2. The triggers raise only when stricter than the floor (3). 3. A failed relaxation request is `failed`, not left pending (4). 4. A relaxation with the approval mechanism off is refused (4). 5. A relaxation request reuses `admin_change.requested` (no extra `policy.relaxation_requested` action). 6. `policy.floor_violation_denied` (SPEC 12.4 name) is the refusal audit. 7. Workspace override routes are `/workspaces/{id}/policies/approval` (not `policy-overrides`) and have no `DELETE`. 8. `GET /policies` (all domains) and `PUT /policies/{domain}` are not built: only `approval` exists, under its own path; `access`, `scan` and `data` join with their phases. 9. **A6 (`forbidReviewApproveRoleCombination`) is stored, explained and `enforced: false`:** the role service does not read it yet (wave 2, below). 10. The explicit `POST /admin-change-requests` still refuses `policy_relaxation` (400 `kind_not_available`, `IAA2-17` unchanged).

## 7. Existing checks and behaviour that changed (deliberately)

- `IAA2-01`: the catalogue is 88 (tenant 19, workspace 40, platform 29) and the Admin bundle 57; the other six bundle sizes are unchanged (Manager swapped one key for another).
- `IAA3-12` (reserved policy keys): `policy.view` is now enforced (allowed only inside `modules/policies`), `policy.manage` stays reserved and required by no API source file and its description must say Reserved, Admin role only and `approval_policy.manage`; the check now asserts `policy.manage` is held by Admin ONLY and every built-in role keeps `policy.view`.
- `PRIVILEGED_PERMISSION_KEYS` gained `approval_policy.manage`; `startApi` of `iaa-a2-world.js` takes an optional module list; the admin-change service, gate, executors and mappers gained the `policy_relaxation` branches. No other existing check changed.

## 8. Checks (ADR-008 area 21, IAA-S08 and IAA-S09; part `IAAP`: 22)

| Id | What |
|---|---|
| IAAP-01 | keys, bundle sizes and holders (the owner change), privileged list, role-picker groups |
| IAAP-02 | floors (reuse of `FINDINGS_LIMITS`, frozen, reasons, enforcement points) and the eleven field definitions |
| IAAP-03 | pure function properties on 3000 seeded inputs: strictest of three, never weaker than the floor, tighten-only, clamping, idempotence, absent rows, relaxation, the workspace bound |
| IAAP-04 | **the equivalence check**: 400 seeded random combinations through REAL rows (tenant only, tenant plus override, another workspace, a foreign tenant), 1200+ comparisons of the eleven fields and the stamped versions; the seed is printed on a failure (`IAAP_SEED` reproduces) |
| IAAP-05 | the boundary matrix: every pair of a 20-value pool per field through the SQL helpers against the JS normalisation (3762 pairs) |
| IAAP-06 | unsupported and reserved values, typed refusals, `assertSatisfiable` unit-style |
| IAAP-07 | database triggers with a tightened policy and an override: refusal prefixes, boundaries, floors stay, stamps, immutability, the mapper to `409 POLICY_VIOLATION` |
| IAAP-08 | a tenant with no policy behaves as before; the guards and CHECKs of the policy tables |
| IAAP-09 | route table and the permission matrix (seven built-in roles and six custom roles, nine calls each) |
| IAAP-10 | tenant isolation |
| IAAP-11 | validation (400, 422, nothing saved, refusal audits, the dry run) |
| IAAP-12 | optimistic version and concurrency (including the first write) |
| IAAP-13 | atomic tightening (row, version, audit, event; a failing audit rolls back), no-op, version list |
| IAAP-14 | relaxation requests, separation of duties, approval applies, rejection, approval flag off |
| IAAP-15 | stale base version, a demoted requester, an override whose version moved |
| IAAP-16 | the single-administrator waiver (the one fresh tenant) |
| IAAP-17 | workspace overrides (tighten-only, sources, relaxation of an override, flag) |
| IAAP-18 | clamp, flag, audit once, repair |
| IAAP-19 | the explainer and the DTO shapes, no leak |
| IAAP-20 | flags: identical 404, nothing written, floor-default readers that never touch the tables |
| IAAP-21 | the A7 lifetime and the internal reader |
| IAAP-22 | the `policy.updated` event (strict payload) and the worker's ownership check |

Tenants: the Findings-world tenants A (never gets a policy row) and B (policy rows only inside rolled-back transactions), the shared and B tenants of the IAA scenarios (policy rows reset by direct SQL after each check, the version history is insert-only and keeps its rows) and **one** fresh tenant (the waiver check).

## 9. Results and what was NOT verified

RESULTS_TBD

**Not verified, or not built:** nothing ran against the real dev API or database (the checks run the real modules behind a stub authentication chain over a throwaway PostgreSQL). The real second API process with sessions and `Idempotency-Key`, a RabbitMQ relay and a worker consuming `policy.updated`, the screens T-60 to T-63, the seed against an existing database, the Findings services (wave 2), A6 enforcement, a cache, the Access, Scan and Data domains, `GET /policies` and `PUT /policies/{domain}` for the other domains, and the platform-level read of tenant policies (none, by design) were not touched.

## 10. What wave 2 must do (Findings integration)

Build `createPoliciesFromApp(app)` once in `apps/api/src/modules/findings/index.js` (plugin) and pass `reader.getEffectiveApprovalPolicy` to the services. Each call is `await getEffectiveApprovalPolicy({ tenantId: actor.tenantId, workspaceId: finding.workspaceId, client })`, preferably inside the write's transaction. The database triggers are the backstop; the services answer first with stable codes.

| File | Function | Change |
|---|---|---|
| `apps/api/src/modules/findings/services/exceptions.js` | `checkExpiry` (called by `request`) | use `values.exceptionMaxDays.acceptRisk` and `.suppress` instead of `FINDINGS_LIMITS`; a suppression with no expiry is refused when its effective ceiling is below 365 (the trigger does the same); reason `policy_expiry_too_long` |
| same | `request` (justification) | length against `values.minJustificationChars` (reason `policy_text_too_short`); the Zod schema in `packages/shared/src/findings/schemas.js` keeps the floors |
| same | `decide` (approve) | refuse `409 POLICY_TIGHTENED` when the request's expiry now exceeds `created_at` plus the effective ceiling (design note 6); require a comment when `values.requireApproveComment` (`policy_comment_required`) |
| `apps/api/src/modules/findings/services/review.js` | `createReview` | rationale length against `values.minRationaleChars` (`policy_text_too_short`) |
| `apps/api/src/modules/findings/services/approval.js` | `decideReview` | comment required when `values.requireApproveComment` |
| `apps/api/src/modules/findings/policies/lifecycle.js` and `mappers/lifecycle.js` | `decideStateOf` and the finding mapper | add the `cannotDecideReason` values `policy_comment_required` and `policy_tightened` computed for the caller; add the finding DTO field `effectiveLimits` (`maxDays` per kind, `minRationaleChars`, `minJustificationChars`, `requireApproveComment`) so the forms read the limits; expose the stamped `policyVersion` and `workspacePolicyVersion` of a decision and of an exception |
| the catch around the Findings writes (services or `routes/*.routes.js` error layer) | wrap repository writes | `const violation = toPolicyViolation(error); if (violation) throw violation;` so a trigger refusal is `409 POLICY_VIOLATION` with `details.reason` in `policy_expiry_too_long`, `policy_text_too_short`, `policy_comment_required` |
| `apps/api/src/modules/roles/services/index.js` | create, clone and edit paths | A6: refuse a key set that holds `finding.review` with `approval.approve` or `approval.reject` while `values.forbidReviewApproveRoleCombination` is effective (also flip `enforcedAt` of A6 to include the service: `enforced` is `false` until then); existing roles are flagged, never edited |

Error codes to map: `policy_expiry_too_long`, `policy_text_too_short` and `policy_comment_required` (trigger prefixes and service reasons) to `POLICY_VIOLATION` (409, backstop) or the service's own stable validation reason; `POLICY_TIGHTENED` (409) for the approval-time re-check. DTO fields to add are in the table above; the new tests belong to the ADR-008 area 19 suite plus the `IAAP` part (the Findings SOD checks must re-run).

Also for wave 2 and the screens: the policy DTO's `fields` and `explainer` carry everything T-60 to T-63 render (no client-side precedence); `supported: false` fields are shown disabled with "Not available yet"; a relaxation answer is `202` and the screen must show "waiting for a second administrator" with the request id (the request's `operation.change` lists the relaxed fields with old and new effective values and `stale`).
