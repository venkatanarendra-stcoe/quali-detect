# Identity and Access Administration, Phase 2 (custom roles): as built

**Status:** built on the branch of this work item (2026-11-27), not pushed, not merged, flag `IAA_ROLES_ENABLED` **OFF by default**. Scope: SPEC 4.3, 7.3, 8, 9.2, 16 D1 and the owner ruling of 2026-11-27 (edit in place with immediate effect, impact preview, revisions, optimistic versioning; remove-any, add-held with the closed two-key exemption; delete in use blocked with a reassign-and-delete flow; role edits audited; built-in roles immutable but cloneable; keys, never names). Phase 1 (identity core) is documented in `AS_BUILT_P1.md` and its parts; Phases 3 to 6 are not built.

## 1. What was built

| Area | What |
|---|---|
| Flag | `IAA_ROLES_ENABLED` (Zod, default false; `config.iaa.rolesEnabled` is true only when `IAA_ENABLED` is also true). Off: the four new routes answer the identical 404 of an unknown route and the existing role routes behave as before the phase (no version, no revisions, no new name rules, no new DTO fields, no new audit actions). |
| Migration | `20261201120000_iaa_custom_roles`: `roles.version` (default 1, CHECK >= 1), `roles.name_normalized` (NOT NULL default `''`), the exact-name unique index `roles_owner_key_name_key` replaced by `UNIQUE (owner_key, name_normalized)`, the SQL function `qm_normalize_role_name` (the same rules as `normalizeRoleName`; ASCII-only fallback on a non-UTF8 database), a trigger that fills `name_normalized` when a row arrives without one (seed, scripts, tests) and keeps it in step when `name` changes without it, and `role_revisions` (below). The backfill fails loudly with a message naming the owner and the colliding names when two roles normalise to the same name (nothing is renamed silently). |
| `role_revisions` | PK `(tenant_id, role_id, version)`; `role_id` and `created_by_user_id` are plain uuids (no foreign key, so history outlives the role and the member); FK on `tenant_id` to `tenants` (restrict); `name`, `description`, `permission_keys text[]`, `change_kind` (`baseline`, `created`, `cloned`, `updated`, `deleted`), `cloned_from_role_id`; CHECKs; insert-only by trigger (UPDATE, DELETE and TRUNCATE refused). A row is written in the SAME transaction as the change. |
| Shared (`packages/shared/src/role-admin`) | `PERMISSION_GROUPS` (the 57 tenant and workspace keys in 13 groups, generated from the catalogue by a rule table; `UNGROUPED_PERMISSION_KEYS` must be empty), `permissionHints`, `roleKeyWarnings` (advisory), `RESERVED_ROLE_NAMES`, `normalizeRoleName`, `isReservedRoleName`, and the Zod schemas (`roleNameSchema`, `roleKeysSchema`, create/clone/update/impact/reassign bodies, the DTO schemas). Platform keys are never assignable. |
| Error codes | `ROLE_VERSION_CONFLICT` 409, `ROLE_NAME_TAKEN` 409, `ROLE_NAME_RESERVED` 409, `PREVIEW_TOO_LARGE` 422 (`@qmentisai/contracts`). |
| Admin-change operation | `role_reassign_delete { roleId, replacementRoleId }` joins the privileged-grant union (see 3.8). |
| Tenant web | `apps/tenant-web/src/features/roles` (T-15 list, T-16 editor with the grouped picker, T-54 impact panel, T-55 delete and reassign-and-delete dialog, T-56 revisions sheet, clone dialog) and an in-memory mock (`services/roles-mock-db.js`, `VITE_IAA_MOCK`, `?mockiaa=default|forbidden|error|off|slow|lastadmin|empty`). |
| Tests | `IAA4-01` to `IAA4-22` (section 5). |

## 2. Routes (tenant audience, `/api/v1`, tenant from the session only)

| Route | Permission | Notes |
|---|---|---|
| `GET /roles`, `GET /roles/{id}` | `role.view` (exist) | with the module on the DTO adds `version`, `keyCount`, `groupCount`, `userAssignmentCount`, `workspaceAssignmentCount`, `memberCount` (`assignmentCount` stays: user plus group rows) |
| `POST /roles` | `role.manage` (exists) | `{ name, description, permissions? , cloneFromRoleId? }`; with the module on: name rules, version 1, revision `created` or `cloned`, audit `role.created` or `role.cloned` |
| `POST /roles/{id}/clone` | `role.manage` | `{ name, description? }`; keys are the source's (built-in or custom); checked like a create; refused 403 `ROLE_ESCALATION` with `details.missingKeys` (the NAMES) and `missingCount` when the caller cannot grant every key (nothing created, refusal audited) |
| `PATCH /roles/{id}` | `role.manage` (exists) | `{ expectedVersion, name?, description?, permissions?, reason? }`; `expectedVersion` is required while the module is on (the controller refuses without it: 400); stale: 409 `ROLE_VERSION_CONFLICT` (`details.currentVersion`); may answer 202 (A2 path, unchanged, no version bump); an edit that changes nothing answers 200 with no new version, revision or audit entry |
| `DELETE /roles/{id}` | `role.manage` (exists) | in use (direct, through a group, or workspace scope): 409 `ROLE_IN_USE` with the counts in `details`; otherwise deleted with a `deleted` revision |
| `POST /roles/{id}/impact` | `role.view` | read-only; `{ permissions? }` (the current set when absent); answers counts and key names only (see 3.5) |
| `GET /roles/{id}/revisions` | `role.view` | newest first, `page`/`pageSize`, each row with `addedKeys` and `removedKeys` against the revision before it; readable after the role is deleted; another tenant's id is 404 |
| `POST /roles/{id}/reassign-and-delete` | `role.manage` and `role_assignment.manage_tenant` | `{ replacementRoleId, expectedVersion?, reason? }`; one transaction; answers `{ deleted, replacementRoleId, moved, merged }` or 202 |

Every write accepts `Idempotency-Key`; rate profiles `read`/`write`; Zod `.strict()` (a `tenantId` is a 400). The four new routes validate the body BEFORE the module gate (the route kit order), so a malformed body is a 400 even while the module is off; a well-formed call is the identical 404.

## 3. Behaviour and decisions taken where the SPEC left room

1. **Route name and permission of the impact preview.** SPEC 9.2 says `POST /roles/{id}/impact-preview` with `role.manage` and names of holders for `user.view`; the work item asked for `POST /roles/{id}/impact` with `role.view`. Built as asked. The answer never names a person (counts only); the SPEC's `holders` list and `warnings` of holders are not built.
2. **One audit entry per edit.** Action `role.updated` carries `changes.permissions {added, removed}`, `changes.keysBefore`, `changes.keysAfter` (key NAMES), the name and description before and after when they changed, and `metadata.versionBefore/versionAfter`; an edit whose ONLY change is the name is `role.renamed` instead (same fields). `role.cloned` (metadata `clonedFromRoleId`, `version`) replaces `role.created` for a clone. `role.reassigned_deleted` (metadata `replacementRoleId`, `replacementName`, `moved`, `merged`, `versionBefore`) plus one `role_assignment.updated` per moved assignment (`via: role_reassign_delete`). No entry carries an email, a person's name or a secret (`IAA4-17`).
3. **Reserved names:** the seven built-in names, their slugs (`dev_lead`, `security_analyst`...), the platform role names and slugs, compared on the normalised form (so `ＡＤＭＩＮ`, `dev   LEAD` and `admin` + zero-width are all `ROLE_NAME_RESERVED` or 400). A role may change only the case or spacing of its own (already stored) name without tripping the reserved check. Names with control or zero-width characters are refused (400), never stripped silently.
4. **Slugs.** `roles.key` stays unique per tenant and is no input to any decision; with the module on a colliding slug gets `-2`, `-3`... instead of failing as "name taken" (two names can share a slug).
5. **Impact preview** (`POST /roles/{id}/impact`): `affected` (distinct people who hold the role now through live assignments, directly or through groups, and the groups), `addedKeys`, `removedKeys`, `privilegedAddedKeys`, `usersGainingPrivilegedKeys` (holders who do not hold the key through another live role), `usersLosingKeys` (holders who lose a key held only through this role), `notGrantableKeys` (the added keys the caller could not grant: the save would be refused), `requiresApproval` (privileged key added to a role in use while the approval flag is on), advisory `warnings`. Tenant scoped on every table, no write. Refused 422 `PREVIEW_TOO_LARGE` beyond 10,000 assignment rows (not exercised: the suite does not create that many rows).
6. **Revisions and the baseline.** A role that existed before the module was turned on has no revision row; its first edit (or delete) first records a `baseline` revision of the state before the change, so the history has a start. A refused edit (conflict, name taken, hold rule) leaves neither a version nor a revision (one transaction). The `deleted` revision has version `role.version + 1`. Revisions of a deleted role stay readable (`IAA4-09`).
7. **Clone refusal wording (CONFIRMED DECISION, owner, 2026-11-27).** SPEC 9.5 said 403 bodies never name a permission key (Q13). The clone refusal keeps naming the missing keys (`details.missingKeys` plus `missingCount`) for a caller who holds `role.manage` (the route requires it, so no one else can reach the refusal): the keys are those of a role the caller can already read. Verified from the code (`createRoleService.create` with `strictClone`, used only by `clone`) and by `IAA4-06` (names and audit `refusedKeys`) and `IAA4-20` (details keys are exactly `missingCount`, `missingKeys`, `reason`); `IAA4-05` shows a create or edit refusal carries the count only. `POST /roles` and `PATCH` refusals still carry only `missingCount`. The audit entry carries `refusedKeys` for both.
8. **Reassign-and-delete.** Under `authz.grantTransaction` with the last-administrator floor. Order: the actor must hold `role_assignment.manage_tenant` (route and service; an approved request runs the service as the requester); the replacement must be visible, different, and, when any assignment is at workspace scope, carry workspace keys (400 otherwise); for every assignment the actor needs `workspace.manage_members` in that workspace (workspace scope) and the grant rule must pass for the replacement's keys with the right `self` flag (the actor's own assignment or a group they belong to gets no exemption); ALL checks run before anything is written; a replacement that newly confers a privileged key (keys the source did not already have) on tenant-scope holders is filed as an admin-change request with the new operation `role_reassign_delete` (202, nothing changes) while the approval flag is on, and executes on approval through the same service; a subject who already holds the replacement in that scope is merged (the later expiry wins, a live old row revives a non-live one) and the old row removed; one `role_assignment.updated` audit entry and one `identity.role_assignment.updated` event per assignment, then the `deleted` revision, the delete, `role.reassigned_deleted` and `identity.role.deleted`. At most 500 assignments per call (422 `PREVIEW_TOO_LARGE`: revoke some first). A failure at any step rolls everything back (`IAA4-13` forces one after the moves).
9. **No permission cache.** Confirmed in the code and by `IAA4-16`: a holder's effective permissions change on the very next request after an edit and after a reassignment. `roles.version` is for concurrency and history only; no `authz_epoch` was added.
10. **Concurrency.** Every role write runs under the tenant grant lock (`authz:{tenantId}`), including the delete; the version is read inside the lock and the update is also conditional on it, so two concurrent edits from one version serialise and exactly one wins (`IAA4-08`).
11. **Events.** No new event type and no payload change (`identity.role.created|updated|deleted` carry `{ roleId }`; moves reuse `identity.role_assignment.updated`). The approved admin-change execution of a role-key addition now runs the role service with the module flag, so it also bumps the version and writes a revision.
12. **The picker's data source.** The Tenant app builds the picker from `PERMISSION_GROUPS` of `@qmentisai/shared` (generated from the catalogue; the same module the API uses) and does not call `GET /permissions`; the endpoint answers group, privileged flag and hints with the module on.

## 4. Existing behaviour and checks that changed

- **No existing security check changed.** The whole suite (all earlier parts included) passes unchanged.
- **Behaviour that changed even with the flag off** (the schema change, unavoidable): the unique index on role names is now case and whitespace insensitive (`UNIQUE (owner_key, name_normalized)`), so two custom roles differing only by case now conflict (409 `CONFLICT`, as an exact duplicate did). Built-in roles are not affected.
- `apps/api/test/security/helpers/iaa/iaa-a2-world.js`: `startApi` is now exported (one word) so part IAA4 can start its own instances.

## 5. Checks (ADR-008 area 21, part IAA4: 22, file `iaa-roles-checks.js`)

| Id | What |
|---|---|
| IAA4-01 | shared definitions: groups complete, privileged flags, hints, reserved names, normalisation, schemas, SQL equals JS normalisation |
| IAA4-02 | database: columns, index swap, normalised uniqueness, trigger fill, `role_revisions` insert-only (UPDATE, DELETE, TRUNCATE), no FK on role_id, CHECKs |
| IAA4-03 | permission matrix: seven built-in roles and four custom roles over every new route |
| IAA4-04 | tenant isolation: identical 404 on every route and as replacement, no list leak, body `tenantId` 400 |
| IAA4-05 | hold rule on create; exemption (two keys, administrators, audited once); platform, unknown, empty |
| IAA4-06 | clone: built-in and custom, revision, audit, exemption, refusal with key names, nothing created |
| IAA4-07 | edit rules: remove-any, add-held, exemption, self never, privileged, audit key names and versions |
| IAA4-08 | optimistic versioning, concurrent edits (exactly one wins), no-op edit |
| IAA4-09 | revisions: same transaction, rollback leaves nothing, diffs, survives deletion, tenant scoped, baseline, paging |
| IAA4-10 | names: reserved, hidden characters, lengths, twins by case, spacing and NFKC, per-tenant, rename |
| IAA4-11 | built-in roles immutable (edit, rename, delete, reassign, impact) and cloneable |
| IAA4-12 | delete in use blocked with counts for direct, group and workspace assignments; delete after |
| IAA4-13 | reassign-and-delete: moves, merge, revision, audit, events, validation, forced late failure rolls back everything |
| IAA4-14 | reassign hold rule, exemption audited, self refused, privileged replacement filed (202) and executed on approval |
| IAA4-15 | the existing 202 path: no bump, no revision; approval bumps and writes a revision |
| IAA4-16 | effective permissions change on the next request (no cache) |
| IAA4-17 | audit completeness and no PII |
| IAA4-18 | impact preview correctness, read-only, `role.view` enough, no person named |
| IAA4-19 | flag off (rolesEnabled and module): identical 404s, old routes unchanged |
| IAA4-20 | DTO no-leak and exact field sets |
| IAA4-21 | outbox events valid, payload ids only, flag-gated |
| IAA4-22 | last-administrator floor under reassign-and-delete: 409 `LAST_TENANT_ADMIN`, full rollback, refusal audited; allowed with a second administrator (the one fresh tenant) |

The checks reuse the shared tenant and tenant B of the IAA world (created once per run by whichever IAA part needs them first) and create ONE fresh tenant of their own (`IAA4-22`, the exact administrator count), so `PAG-018` is not disturbed.

## 6. Results and what was NOT verified

Real runs on this branch are in the work item report (suite count, lint, build, prettier, frozen lockfile, parity, the headless walk). Mutation tests (the guard removed, a check shown to fail, then reverted): the hold check removed on clone (`IAA4-06`, `IAA4-20` fail); the optimistic version check removed (`IAA4-08`, `IAA4-03`, `IAA4-20` fail); group assignments left out of the in-use count (`IAA4-12` fails).

**Not verified, or not built:**

- **Nothing ran against the real API process with sessions.** The checks use the real modules behind a stub authentication chain and the real engine; the Tenant screens were walked only against the in-memory mock (headless Chrome, intercepted `/me`). The service layer of the screens is derived from the backend code but was never exercised against the live routes.
- **The dev database** was not migrated and no seed was run; the migration was applied to the disposable suite database only. An existing database with two roles whose names normalise to the same string will make the migration stop with the colliding names (by design).
- **PREVIEW_TOO_LARGE** (10,000 rows) and the 500-assignment reassign cap are not exercised.
- **Screen-reader and keyboard review** is not done; the dialogs focus Cancel first, the picker groups carry `aria-expanded`, but no assistive technology was run.
- **IAA-049** (the role-combination rule of the Approval policy) belongs to Phase 3 and is not built; `roleKeyWarnings` only warns about review plus approve.
- **Restore from a revision** loads that revision's keys into the editor (same guards, preview and save); there is no server-side "restore" route.
- **Names of affected people** (SPEC 7.3, T-54 for `user.view`) are not offered: the preview returns counts only.
- **Real RabbitMQ relay** for the unchanged `identity.role.*` events and the real worker: not run.
