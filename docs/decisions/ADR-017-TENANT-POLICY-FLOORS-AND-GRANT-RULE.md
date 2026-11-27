# ADR-017: Tenant policy floors, the grant rule and admin-change approval

- **Status:** **Accepted (2026-11-27, owner ruling D1 to D5 and amendments (a) to (d) of `docs/modules/identity-access-admin/SPEC.md` 16.0).** The ruling date is 2026-11-27 although the session clock of the work item may read 2026-11-26. **Build scope of this ruling: Phase 1 and Phase 2 only (the grant rule, the last-administrator floor, admin-change approval and custom roles); the policy domains (Phases 3 to 6) are decided here but not built yet.**
- **Date:** 2026-11-27
- **Decision owners:** Product owner (decision); Claude Code (proposal)

## Context

The Identity and Access Administration module adds four tenant policy domains (Approval and segregation of duties, Access, Scan, Data and retention) and custom roles on top of guarantees that already live in code: reviewer is never approver (user ids, service, projection and database trigger), the deterministic scan floor, immutable audit, the escalation guard and the last-administrator guard. The risk is that a configurable policy becomes a way to weaken them. Several guarantees are also not yet enforced by any consumer (no policy store exists), and the repository has an administrator exemption to the hold rule (Confirmed decision 5) that is open-ended in code.

## Decision

### A. Floors are code constants

1. **Floors live in `@qmentisai/shared`** (`policy/floors.js`), frozen, one entry per domain with the reason and the enforcement point. A floor is not a field: it cannot appear in a request, a row or a DTO as a settable value.
2. **Stored values are above-floor knobs**: a small versioned JSON per (tenant, domain) and, for Approval and Scan only, per (tenant, workspace, domain), validated with `.strict()` Zod whose numeric bounds are the floor on one side and the platform ceiling on the other. No row means floor and defaults.
3. **Validated on write, clamped and flagged on read.** `computeEffectivePolicy` is one pure function that applies the strictness order per field (minimum, maximum, union, logical or, intersection), clamps any stored value weaker than the current floor (a release may raise a floor) and returns `{ values, provenance, clamped[] }`; a clamp is flagged in the UI, logged once per version and audited. A write below the floor is `422 POLICY_BELOW_FLOOR` and audited.
4. **Defaults equal today's behaviour**: with no row, with every flag off and after saving the defaults, every existing endpoint, worker and screen behaves as before.
5. **Tighten-only chain: platform floor, then tenant, then workspace.** A workspace value is never weaker than the tenant's effective value; a tenant value never below the floor. Workspace overrides exist only for Approval and Scan (identity, sessions and retention are tenant-wide by nature). The existing workspace keys `policy.view` and `policy.manage` are **kept as the workspace-override keys of Phase 3**; they are inert today and their catalogue descriptions are corrected now, with no behaviour change.
6. **Versioned immutable history**: a `tenant_policies` current row and insert-only `policy_versions` rows, an audit entry per change.
7. **Settings that are stored but not enforced yet** (several Approval values, the session settings, invite domains until their small changes land) are marked as such in the documents **and in the UI** with a visible `Not enforced yet` badge and plain copy (owner amendment (c)). Values the platform cannot honour (`approvalsRequired` above 1, `mfaRequired = true`) are **rejected**, not stored.

### B. Floors per domain (summary; full tables in SPEC 6.2)

- **Approval and SOD:** **reviewer is never approver** (the approver of a TP/FP review is never a reviewer of that finding in any round; the approver of an exception is never its requester nor any reviewer); both TP and FP decisions need an approval; a rejection needs a comment; accepted risk expires within 180 days and suppression within 365; nobody grants themselves a key they lack; a privileged grant never has its requester as sole approver. No policy field can express reviewer equals approver, and no Admin, API key, role combination or break-glass overrides it.
- **Access:** password floor and throttling are platform rules (users are global); session lifetime and idle timeout can only be shortened per tenant; `mfaRequired` rejected while no second factor exists.
- **Scan, the superset property:** the final scan task set is a **superset of the deterministic floor** (`computeFloor`, FL-1 to FL-5, fail closed on change-detection failure) and a **subset of the pipeline's enabled types**. A Scan policy can add types inside the enabled set and require that types be enabled in a pipeline; it removes nothing. Secrets stays `any_change`; fork pull requests never run with credentials; the LLM agent only adds and only with consent.
- **Data:** the audit log is never purged or edited; findings and their history are kept for the tenant's life; a retention period can only be **shortened** from today's platform value; the API never deletes (a policy is a versioned setting read by a purge job); shortening needs preview, typed confirmation, second-administrator approval and a grace period. The Findings retention purge job (D-F3) is **built as part of Phase 6, not before, with its own flag `FINDINGS_RETENTION_PURGE_ENABLED`** (owner amendment (d)). Retention minimums stay Open (O-8).

### C. The grant rule and custom roles (decision section; no separate ADR)

8. **Grant-only-what-you-hold.** A role author, an editor and an assigner may include, add, clone or assign only keys they hold in the same scope. The check is made on the **final key set** conferred on the **final subject set** (creating, editing, cloning, assigning to a user, assigning to a group (all members), adding a member to a group, reactivating or extending an assignment), never on role names.
9. **The exemption is exactly two keys.** A **code-constant** `ADMIN_GRANTABLE_WITHOUT_HOLDING = [approval.approve, approval.reject]` lets a **tenant administrator** (a holder of `role.manage` and `role_assignment.manage_tenant`) grant those two keys **to others only, never to themselves**, and **every use is audited** (the audit entry names the exempted keys). This replaces the open-ended "tenant Admins may include any catalogue key" behaviour (Confirmed decision 5 stands, now with a closed list). It resolves conflict R4 and O-5. Whether granting the two approval keys is also a privileged grant is a separate point, Open (O-13).
10. **Role edits** are audited, one action per edit with the **before and after key sets**, and the add-check applies: a key may only be added if the editor holds it, or it is in the exemption list, the editor is a tenant administrator and the editor is not benefiting themselves. Removing keys is allowed to any `role.manage` holder, subject to the last-administrator guard. A role in use is edited in place with immediate effect (permissions are resolved per request), an impact preview, optimistic concurrency and an immutable revision.
11. **Last administrator is the floor; stepping down is allowed.** The tenant always keeps at least one active tenant administrator (`409 LAST_TENANT_ADMIN`, under the tenant advisory lock). An administrator **may revoke, expire or remove their own administrator assignment provided at least one other active administrator remains**; suspending or removing oneself stays refused (`userPolicy.assertNotSelf`). No separate self-lockout block exists. Escalation refusals and last-administrator refusals are audited.
12. **One tenant advisory lock** (`authz:{tenantId}`) serialises every grant-changing mutation with a re-read inside it, so two concurrent requests cannot together produce an escalation neither would allow alone.

### D. Admin-change approval (second administrator)

13. A **privileged grant** (a closed list of privileged keys), a **policy relaxation** and a **retention shortening** create an `admin_change_request` instead of executing, when `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` is on; the original endpoint answers `202`. The stored operation is validated, immutable and hashed.
14. **Eligible approvers** hold `admin_change.approve` and are neither the requester nor the grantee; the decision is by user id. Segregation of duties in three layers (service, projection `canDecide`/`cannotDecideReason`, database trigger). Approval re-validates the whole operation at execution time and runs in one transaction with its audit row and outbox row; a request has one terminal state and expires.
15. **One-administrator tenant.** With no eligible approver the change executes and is recorded as `admin_change.single_admin_waiver`; a persistent banner tells the administrator; the waiver never applies to a self-grant and the escalation guard still applies in full. Whether the flag is on by default at release (O-1) and whether Admin holds `admin_change.approve` (O-2) stay Open; the flag is off for build and tests.

## Alternatives considered

1. **Floors as platform-editable database rows:** a second configuration surface and a new way to weaken the platform; rejected.
2. **Validate on write only:** a row below a raised floor or a hand-edited row would be honoured; rejected for the clamp on read.
3. **Workspace may override freely:** defeats the tenant floor; rejected. **Tenant only, no overrides:** leaves the workspace Policies screens empty; rejected.
4. **Absolute hold rule with no exemption:** breaks Confirmed decision 5 (nobody could ever create an approver role); rejected. **Keep the open-ended exemption:** lets a custom role that holds the two administrator keys mint keys it does not hold; rejected.
5. **Copy-on-write role versions, or draft and publish by a second administrator:** large change to a Confirmed engine, or slows routine edits; rejected (edit in place with preview).
6. **Block an administrator from stepping down:** the first draft's self-lockout guard; withdrawn by the owner (the last-administrator guard is the floor).
7. **Delete data synchronously when a retention policy is saved:** long transactions, no undo; rejected.

## Rationale

Floors are product guarantees and belong in reviewed code, not data. Validate-and-clamp makes a stale or tampered row harmless without a data migration when a release raises a floor. A closed, audited exemption keeps the one deliberate departure from the hold rule visible and reviewable. Making the last-administrator guard the single floor gives one rule that is concurrency-safe and easy to test, and lets an administrator hand over responsibility.

## Consequences

### Positive
- A policy can only tighten what the platform guarantees; the defaults make the module inert until used; the reviewer-approver and scan-floor guarantees are unreachable from any setting; every grant path is checked on the final sets under one lock.

### Negative / trade-offs
- A custom role that holds the two administrator keys but not every other key can no longer mint keys it lacks (arguably a fix; the built-in Admin is unaffected). A new `admin_change_request` table, trigger and a worker-visible flag; satisfiability checks; several settings are stored before they can be enforced; the one-administrator waiver is a deliberate weaker path.

## Security and operational impact

- Tenant on every key and cache key (policy cache TTL 30 seconds with a version epoch; correctness never depends on the event); policy values never contain secrets, free text read by a model or user regular expressions; audit entries with allow-listed metadata; refusals audited outside the failed transaction; flags default off.
- Covered by ADR-008 area 21: Phases 1 and 2 test the grant rule and exemption, the edit add-check and per-edit audit, the clone, group, assignment-race and self-assign escalation paths, the last-administrator floor under concurrency, admin-change approval and the one-administrator behaviour; the floor properties (refused on write, clamped on read, the Approval policy unable to express reviewer equals approver, the scan superset, the Data policy never deleting in the API) are **activated when Phases 3 to 6 are built**.

## Related documents

- `docs/modules/identity-access-admin/SPEC.md` (3.3, 4.2 to 4.5, 5, 6, 7.2, 7.3, 16.0, 17), `SCREENS.md`; `docs/AUTHORIZATION.md` (5.6, 5.8, decisions 34 to 38); ADR-003, ADR-004, ADR-008 (area 21), ADR-011, ADR-015 (precedent for derived data and redaction), ADR-016; `docs/modules/scan-decisioning/SPEC.md` (floor), `docs/modules/findings/SPEC.md` (SOD, retention 7.6, D-F3).
