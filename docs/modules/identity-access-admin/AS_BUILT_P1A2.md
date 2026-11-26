# Identity and Access Administration, Phase 1 part A2: as built

**Status:** built on branch `worktree-agent-ac96dab3a613d5de9` (2026-11-26), not merged. **Scope:** the second-administrator approval mechanism ("admin change requests") and the grant rule. Parts A1 (identity-provider seam, credential tokens, invitation fix) and A3 (hardening of users, groups, roles, assignments, sessions, audit refusals, outbox) are separate. Owner rulings applied: D1 to D7 approved as proposed (SPEC 16), the grant rule (grant-only-what-you-hold plus the closed exemption `{approval.approve, approval.reject}`, others only, audited) Confirmed.

## 1. What was built

| Area | What |
|---|---|
| Key | `admin_change.approve` (tenant scope). The catalogue is **86** keys (tenant 17, workspace 40, platform 29); the Admin bundle is **55** keys (it is "every tenant and workspace key except `approval.approve` and `approval.reject`", so the key entered it automatically); the other six bundles are unchanged (33, 25, 14, 21, 11, 7). No other key was added. The catalogue is mirrored into `permissions` by the seed (no migration): a database that is not re-seeded does not have the key until it is. |
| Grant rule | `findUngrantableKeys` (`packages/shared/src/authorization.js`) now says: every key must be **held** for the target (tenant keys at tenant scope, workspace keys in every workspace or in that workspace); the **only** exemption is the closed list `ADMIN_GRANTABLE_WITHOUT_HOLDING` (`approval.approve`, `approval.reject`, a frozen constant in `@qmentisai/shared`) for a tenant administrator (holds `role.manage` and `role_assignment.manage_tenant`), **never** when `self` is true. `findExemptedKeys` reports the keys that passed only because of the exemption; `assertCanGrant` returns them and `recordGrantExemption` writes one `authz.grant_exemption_used` audit entry per use in the same transaction as the grant. Before this change a tenant administrator could hand out ANY key to others; a custom role that merely held the two administrator keys could mint keys it lacked. |
| Paths covered | role assignment create (tenant and workspace scope) and update (reactivate, extend), group member add, group role assignment (the all-members `self` test), custom role create, clone and edit, self assignment (refused, no exemption), approved admin changes (the same code path as the requester, see 3). |
| Races | `authz.grantTransaction(actor, fn, options)` takes the per-tenant advisory lock `authz:{tenantId}` and **re-reads the actor's effective permissions inside it**; every path above runs in it (the administrator invariants of AUTHZ-010 moved into it as options). |
| Table | `admin_change_requests` (migration `20261201110000_iaa_admin_change`): composite tenant foreign keys on the requester, grantee and decider, CHECKs (kind, status, hash shape, size, 5 to 500 character reason, credential-shape guard, expiry at most 168 h, one shape per status), unique pending operation per requester, three triggers (see 4). |
| Routes | see 2. |
| Audit | `authz.grant_exemption_used`, `admin_change.requested`, `.approved`, `.rejected`, `.withdrawn`, `.expired`, `.failed`, `.approval_denied`, `.single_admin_waiver` (constants in `apps/api/src/audit/actions.js`). |
| Events | `identity.admin_change.requested` and `identity.admin_change.decided` (version 1, strict payloads of ids and enums, queue `notification`, transactional outbox, message ids `identity-admin_change-<requested|decided>-<requestId>`); the notification worker logs them and its ownership check refuses another tenant's request id. |
| Flags | `IAA_ENABLED` (master, default false) and `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` (default false); `config.iaa.adminChangeApprovalEnabled` is true only when **both** are. |
| Tests | ADR-008 area 21 part `IAA2`: 18 checks, `IAA2-01` to `IAA2-18` (section 6). |

## 2. Routes (tenant audience, `/api/v1`, tenant from the session only)

| Route | Permission | Notes |
|---|---|---|
| `GET /access/summary` | `user.view` | read-only: who holds which privileged key (directly, through a role or a group), who holds an approval decision key, administrator and approver counts, `singleAdministrator`, active members, pending invitations, pending admin changes. Needs `IAA_ENABLED`. |
| `GET /admin-change-requests?status=&page=&pageSize=&sort=` | `admin_change.approve` **or** a requesting key (`role_assignment.manage_tenant`, `group.manage`, `role.manage`) | an approver sees every request, a requester only their own; every row carries `canDecide` and `cannotDecideReason`; due requests are expired first |
| `GET /admin-change-requests/{requestId}` | same | another person's request is a 404 for a requester; another tenant's is the identical 404 |
| `POST /admin-change-requests` | same, plus the key of the operation | files a `privileged_grant` explicitly (`202`); validated and probed exactly as the approval will check it (a savepoint that is rolled back); other kinds `400 kind_not_available`; with no eligible approver `409 no_eligible_approver` |
| `POST /admin-change-requests/{requestId}/approve` | `admin_change.approve` | body `{ operationHash }` (required: the approval is bound to the operation the approver saw); idempotent for the same decider; `409 ADMIN_CHANGE_NOT_PENDING`, `410 ADMIN_CHANGE_EXPIRED`, `403 separation_of_duties`, `409 operation_hash_mismatch`, `409 revalidation_failed` (`details.failureCode`) |
| `POST /admin-change-requests/{requestId}/reject` | `admin_change.approve` | body `{ note }` (required) |
| `POST /admin-change-requests/{requestId}/withdraw` | the requester | `403 not_requester` for a visible request of someone else |

Every write accepts `Idempotency-Key`; rate profiles `read` and `write`; Zod `.strict()` on params, query and body (a `tenantId` is a 400). `IAA_ENABLED=false`: all seven answer the identical 404; the six request routes also need the approval flag. The existing grant endpoints gained a `202` answer: `POST /role-assignments` (optional body field `reason`), `PUT /groups/{id}/members/{userId}` and `PATCH /roles/{id}` answer `202 { requestId, kind, status: "pending", expiresAt }` when the change confers a privileged key and the approval flag is on, **without changing anything**.

## 3. Behaviour and decisions taken where the SPEC left room

1. **Privileged keys** (`PRIVILEGED_PERMISSION_KEYS`, frozen): `role.manage`, `role_assignment.manage_tenant`, `user.manage`, `group.manage`, `admin_change.approve` (the keys that exist today; the policy-domain keys of SPEC 3.3 do not exist yet and join the list in the phase that adds them; `policy.manage` of workspace scope is deliberately not privileged, SPEC 3.3).
2. **What is a privileged grant (operation types):** `assign_role` (a tenant-scope assignment of a role holding a privileged key, to a user or a group), `group_member_add` (joining a group whose live tenant-scope assignments confer one), `role_keys_add` (an edit that adds one to a role in use). A role edit that is filed is **not applied at all** (a rename sent in the same PATCH is not applied either; the caller resends it).
3. **Eligible approvers** = active holders of `admin_change.approve` minus the requester minus everyone who would receive the privilege (the user, the members of the receiving group, the holders of the edited role). Decided by user id, never by role.
4. **One-administrator tenant** (SPEC 7.2 point 5, as recommended): with no eligible approver the change executes at once and writes `admin_change.single_admin_waiver` (`reason: no_eligible_approver`, the operation hash, the privileged keys); the waiver never applies to a grant to oneself (`403 self_grant_requires_approver`); the explicit request route refuses with 409 instead of waiving. The owner's open point O-1 (opt-out by contract) is untouched.
5. **Approval** (`decide`): under the tenant grant lock and a row lock; idempotent repeat by the same decider returns the same answer; expiry is checked first (the request becomes `expired`, 410); separation of duties by user id; the body hash must equal the stored hash and the stored operation must still hash to it (else the request is marked `failed` `operation_tampered`); the requester's principal is reloaded (inactive: `requester_inactive`), their permissions are re-resolved now and they must still hold the key of the operation (`requester_lacks_permission`); the REAL grant code path then runs as the requester inside a savepoint of the same transaction with the approval gate skipped (so the escalation guard, the exemption audit, expiry, existence and the administrator invariants apply again). A refusal maps to a stable `failure_code` (`requester_lacks_permission`, `target_not_found`, `invalid_operation`, `guard_refused`, `conflict`); the savepoint is rolled back, the request is marked `failed` (audit, event) and committed, the caller gets `409 revalidation_failed`. Any other error is a 500 and leaves the request pending. The grant and the status change commit together.
6. **Expiry** (72 h, constant; the ceiling is 168 h): **lazy**, no scheduler job: every list, read, approve, reject or withdraw first moves the tenant's due requests to `expired` (audit `admin_change.expired` with no actor, event). A request nobody reads stays `pending` in the table past its expiry, but it can never be approved (410).
7. **Approve needs the operation hash.** SPEC 9.4 does not say so; it is the reading of "operation_hash binds approval to the exact operation". A UI must send `operationHash` from the request it displays.
8. **Read visibility:** the SPEC says "the requester sees their own"; the middleware therefore admits any holder of a requesting key or of `admin_change.approve` and the service filters (an approver sees all). A person with none of those keys gets `403`.
9. **Duplicate filing** is idempotent: the same requester and the same operation return the open request (database unique index, service pre-check under the grant lock).
10. **Reasons:** a `reason` (5 to 500 characters) is optional on `POST /role-assignments`; the other two grant endpoints have no body field and file with a generic reason; the explicit route requires it.

## 4. Segregation of duties, three layers

Service (user ids, before anything is written; refusal `403 separation_of_duties`, audited as `admin_change.approval_denied` outside the transaction) → computed `canDecide` / `cannotDecideReason` in every DTO (`not_pending`, `expired`, `no_permission`, `requester`, `grantee`) → database trigger `guard_admin_change_update` (the decider is neither `requested_by_user_id` nor `subject_user_id`; only a `pending` row changes; only the decision columns change; no delete, no truncate; a request is created `pending` and undecided). The trigger sees only the single grantee column: for a group or a role edit the "everyone who would receive it" test is the service's alone.

## 5. Existing checks and behaviour that changed

- **No existing security check changed.** The full suite run on this branch before the new checks were added (1099 tests) passed except `RPT-S07a`, which is environmental (it compares the listing of the system temp directory before and after and other processes were writing there; not related to this work). No existing check asserted the old open-ended administrator exemption or the catalogue size or bundle sizes.
- **Behaviour narrowed on purpose (the owner's ruling):** a tenant administrator could hand out ANY key to others; now only held keys plus the two approval keys. For the built-in Admin role the observable behaviour is identical (Admin holds every key except the two, and may still hand those out); a custom role that holds just `role.manage` and `role_assignment.manage_tenant` can no longer mint keys it lacks.
- **Bug fixed on the way:** `PATCH /roles/{id}` with only `permissions` (no name or description) answered a false `404` because the repository ran `updateMany` with an empty `data` (`apps/api/src/modules/roles/repositories/index.js`; `updatedAt` is now always set). Found by `IAA2-04`.

## 6. Checks (ADR-008 area 21, part IAA2: 18)

| Id | What |
|---|---|
| IAA2-01 | catalogue 86 (17/40/29), Admin bundle 55, others unchanged, only Admin holds the key, exemption and privileged lists frozen and well-formed |
| IAA2-02 | grant rule, pure engine (held, exemption others only, never self, narrowed custom administrator, exempted-keys report, workspace target) |
| IAA2-03 | grant rule on role assignment paths over HTTP (user, group with and without the actor, custom administrator, non-administrator), exemption audited exactly once per use |
| IAA2-04 | grant rule on group member add, role create, clone and edit, held-role self edit |
| IAA2-05 | assignment race: lock held, key removed meanwhile, the queued grant is refused |
| IAA2-06 | flag on: privileged assignment, group join and role edit are filed (202, nothing granted, hash, 72 h, audit, event, dedupe), benign ones direct |
| IAA2-07 | approval executes in one transaction, hash binding, idempotent, 409 afterwards |
| IAA2-08 | separation of duties at the service (requester, grantee, group member), audited, nothing changes |
| IAA2-09 | separation of duties and integrity in the database (trigger, CHECKs, composite foreign keys, no delete or truncate) |
| IAA2-10 | reject, withdraw, expiry (lazy, 410) |
| IAA2-11 | re-validation at approval (demoted, role deleted, expiry passed, requester inactive) marks `failed` with a safe code |
| IAA2-12 | operation tamper: executes nothing, `operation_tampered` |
| IAA2-13 | one-administrator tenant and the waiver |
| IAA2-14 | tenant isolation (identical 404, cross-tenant references, `tenantId` 400, summary) |
| IAA2-15 | route table and permission matrix |
| IAA2-16 | flags: module off 404, approval off, direct grants unchanged, nothing written |
| IAA2-17 | explicit route validation and the access summary |
| IAA2-18 | events validate, strict payloads, worker ownership check |

## 7. Results and what was NOT verified

Results (real runs on this branch): `pnpm test:security` **1117 of 1117** (baseline on main 1099 + 18 new); `IAA2` alone 18 of 18; `pnpm lint` 0 errors and 11 warnings (the baseline number: 4 in the API test files, 7 in tenant-web); `pnpm build --force` 2 of 2 tasks; `npx prettier --check apps packages docs` clean; `pnpm install --frozen-lockfile --offline` up to date. Mutation tests (the guard removed, the check shown to fail, then reverted): the service-level self-approval check removed (`IAA2-08` fails: the database trigger still refused, so the answer became 500 instead of 403 and nothing was granted); the exemption's others-only condition removed (`IAA2-02`, `IAA2-03`, `IAA2-04` fail); the exemption audit removed (`IAA2-03`, `IAA2-04` fail) and the separation-of-duties branch removed from the trigger (`IAA2-09` fails). A first full run before the new checks existed (1099 tests) failed only `RPT-S07a`, which compares the system temporary directory before and after and was disturbed by other processes writing there at the time; it passed in the later full runs.

The checks share three tenants (shared, B, and one fresh for the exact one-administrator count) because `PAG-018` walks every platform tenant with a limit of 1 and gives up after 80 pages: the world had 71 tenants, so any part that adds many tenants breaks it. Other parts adding checks should reuse tenants too.

**Not verified, or not built:**

- **Real process, real session, real broker.** The checks run the real modules behind a stub authentication chain (permissions come from the database through the real engine); the real second API process with sessions and `Idempotency-Key` for these routes, a RabbitMQ relay and a worker consuming the two events were not exercised (the worker handler and the ownership check are covered in process by `IAA2-18` only for validation and ownership).
- **Reactivating or extending a suspended privileged assignment** (`PATCH /role-assignments/{id}`) is escalation-guarded, locked and audited but is NOT routed to a second administrator (SPEC 7.2 lists "assignment, group membership or role edit"; only creation, group join and role-key addition are filed). Workspace-scope assignments never confer a privileged key (all privileged keys are tenant scope).
- **Policy relaxation and retention shortening** are kinds of the enum and validator whose operations are refused `400 kind_not_available`; no operation exists for them.
- **A role edit that is filed changes nothing**, including a rename sent in the same request (documented in 3).
- **Expiry is lazy**; no scheduler job moves requests the moment they expire and no alert exists (SPEC 13 suggests an alert at 48 h).
- **The seed**: an existing database must be re-seeded to get the key `admin_change.approve` into `permissions` and the Admin bundle (the permission catalogue is mirrored by the seed; no migration does it). Not done on any development database by this work.
- **The UI** (screens T-58, T-59 and the banner) and `docs/api/` (contract snapshot, parity) are not part of this work item; the three grant endpoints now declare a `202` response and `POST /role-assignments` an optional `reason`.
- **Group edits of the privileged test** compute "who would receive it" for a role edit from the live holders at filing and at approval; a person who becomes a holder between the two is caught at approval (the set is recomputed), a very large role (thousands of holders) loads all holder ids in memory.
- **Concurrency at scale** is shown for one deterministic race (lock held, key removed); no load or fuzz test.
