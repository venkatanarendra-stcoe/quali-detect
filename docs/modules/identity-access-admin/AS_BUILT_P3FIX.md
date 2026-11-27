# Identity and Access Administration, Phase 3 fixes: as built

**Status:** built on the branch of this work item (2026-11-27), not pushed, not merged. No new flag: the users DTO fields follow `IAA_ENABLED`'s existing users routes (always present), the new route follows `IAA_ROLES_ENABLED` like the other Phase 2 routes. No migration (reads only the existing tables and indexes). Three small fixes: (1) the users DTO access summary and the screens wired to it, (2) the clone refusal wording (a confirmed decision, no change of behaviour), (3) the named, read-only reassign-and-delete preview. Statuses of Open decisions are unchanged.

## 1. Users DTO: `tenantRoles`, `groupCount`, `holdsPrivilegedAccess`

| Item | What |
|---|---|
| Fields | on every users DTO (`GET /users`, `GET /users/{id}`, the invite, suspend and activate answers): `tenantRoles [{ id, name }]`, `tenantRolesTruncated` (boolean), `groupCount`, `holdsPrivilegedAccess` |
| Definitions | `tenantRoles`: roles held at TENANT scope directly or through a group of this tenant, assignment `active` and not expired, workspace-scope roles excluded, distinct, sorted by name then id, capped at 20 (`tenantRolesTruncated` says more exist; the cap is a decision, see 4). `groupCount`: groups of THIS tenant the member belongs to (a group with only workspace assignments still counts). `holdsPrivilegedAccess`: any key of `PRIVILEGED_PERMISSION_KEYS` (imported from `@qmentisai/shared`, not copied) among those roles |
| Code | `apps/api/src/modules/users/repositories/access-summary.js` (`loadAccessSummaries`, `withAccess`), used by `list`, `findMembership` and `invite` of `repositories/index.js`; mapper `accessOf` in `mappers/index.js`; Zod `userDto` in `schemas/index.js` |
| Queries | TWO per page, whatever the page size (the way `credential-state.js` does it): one `user_role_assignments` read and one `group_members` read (with each group's tenant-scope assignments nested), both `WHERE tenant_id = ? AND user_id IN (...)`. Roles must be built-in or of this tenant, so a forged assignment row of this tenant that points at another tenant's role is ignored |
| No leak | the DTO adds role ids and names of the member's own tenant only; no hash, token or link; a person of another tenant is still the identical 404 |
| Audit | none new (a read) |
| Contract | `pnpm contract:snapshot` (187 operations); `pnpm contract:parity` 0 differences; `parity-accepted.json` extended ONLY for the new route (section 3), the users DTO change needed no entry. The snapshot also lists `LAST_TENANT_ADMIN` among the codes the role routes may answer (the preview and the action reference it) |

**Screens (`features/users`).** The screens already read `tenantRoles`, `groupCount` and `holdsPrivilegedAccess` (users-page, user-detail-page, user-detail-tabs, bits); the real API did not return them. Fields the screens read that the real DTO does NOT return: none other than these three (everything else, `passwordState`, `invitation`, `joinedAt`, `lastLoginAt`, `status`, `name`, `email`, `userId`, is returned; `PersonCell`, `InviteBadge`, `PasswordState`, `RoleChips` and the actions read only those). Changes: the mock `toUserDto` follows the real definition (live assignments only, sorted by name, cap 20 plus `tenantRolesTruncated`, the shared privileged list); `RoleChips` takes `truncated` ("+n+") and an empty list reads "No organization role" instead of "No access" (workspace roles are not in this list, so "no access" would be wrong for a member who holds only workspace roles).

## 2. Clone refusal: CONFIRMED DECISION (owner, 2026-11-27), no change of behaviour

The clone refusal keeps naming the missing keys: 403 `ROLE_ESCALATION` with `details.missingKeys` and `details.missingCount` (and `reason: clone_missing_keys`). Verified from the code: `createRoleService.create(..., { strictClone: true })` is used only by `clone`, and `POST /roles/{id}/clone` is behind `[rolesOn, manage]`, so only a `role.manage` holder can reach the refusal. Checks: `IAA4-06` (the key NAMES and the audited `refusedKeys`), `IAA4-20` (the details keys are exactly `missingCount`, `missingKeys`, `reason`); `IAA4-05` proves `POST /roles` and `PATCH` refusals carry only a count (the body does not contain the key). Written as the explicit decision in `AS_BUILT_P2.md` 3.7, `SPEC.md` 9.5 and `docs/AUTHORIZATION.md` decision Q13 ("except the clone refusal to a role.manage holder, owner-confirmed 2026-11-27").

## 3. `POST /roles/{id}/reassign-preview` (read-only, names the affected people)

| Item | What |
|---|---|
| Gate | `IAA_ROLES_ENABLED` (flag off or `IAA_ENABLED` off: the identical 404, `IAAD-13`); permissions `role.manage` AND `role_assignment.manage_tenant` (the same as the action; `role.view` alone, `role.manage` alone and assignment alone are 403, `IAAD-05`); rate profile `read`; no idempotency key (a read) |
| Body | `{ replacementRoleId }`, `.strict()` (a `tenantId` is 400) |
| Answer | `roleId, roleName, replacementRoleId, replacementName`; `moves { total, tenant, workspace, user, group }`; `members [{ userId, name, email, via: direct\|group, groupName, scope: tenant\|workspace, workspaceName, gainsPrivileged }]` (at most 200, by name; `name` is null for a member who has not accepted); `total`, `truncated`; `gainingPrivileged { keys, users }`; `outcome` (`ready`, `needs_approval`, `refused`); `singleAdministratorWaiver`; `refusal` (`{ status, code, reason, message, missingKeys?, missingCount?, assignmentCount? }` or null) |
| One implementation | the service now has `loadReassignContext` (authority, role visible and custom, replacement visible and different, version for the action, assignments), `assertReassignCap` (500, 422), `assertReassignGrantable` (the workspace refusals and the grant rule for every subject, self rules included) and `newlyPrivilegedOf`; the ACTION and the PREVIEW both call them. The only difference is the `grant` function: the action's refusal-auditing `grant`, the preview's `namingGrant` (the same `assertCanGrant`, but the refusal also carries `missingKeys`). The second-administrator decision was split out of `gate.screen` into the read-only `gate.decide` (`direct`, `self_refused`, `waiver`, `pending`); `screen` calls it, so the action and the preview cannot disagree. Request errors (unknown or built-in role, same role, unknown or other-tenant replacement) throw the action's own 404 and 400; policy refusals come back in `refusal` with the status and code the action would answer with |
| Last administrator | PREDICTED, not executed: the tenant has administrators now, the replacement does not carry the administration pair, and no administrator remains once this role is gone (`authz.findAdministratorIds(tenantId, undefined, { excludeRoleId })`, a new optional argument of the one definition of "administrator" in `authz/repository.js`). `IAAD-10` checks it against the action |
| Read-only | no write, no audit entry (decision: a read is not audited, like `impact` and the other previews), no tenant grant lock; verified by counting audit, outbox, request, assignment, role and revision rows before and after (`IAAD-08`). It reads with the caller's permissions resolved for the request (the action re-reads them under the lock), so between the preview and the action the answer can change: the action is always authoritative |
| Names | PII-adjacent: only a `role.manage` + `role_assignment.manage_tenant` caller receives them; the people are of THIS tenant only (every query carries `tenantId`; a forged row of another tenant is not listed, `IAAD-11`); `POST /roles/{id}/impact` is unchanged and names nobody (`IAAD-12`) |
| Naming keys in a 200 body | the preview's `refusal.missingKeys` extends the owner-confirmed clone exception to this read for the same audience (`role.manage`); the action's own 403 still carries the count only. This is a decision taken from the work item's wording, listed in section 6 for confirmation |
| UI | `features/roles`: the reassign-and-delete dialog calls the preview when a replacement is chosen and shows the moves, the named people (scrollable list, at most 200, "Showing 200 of n"), who would gain privileged access, the exact refusal or the approval note, and keeps the confirm button disabled while the preview loads, fails or refuses; the plain impact panel stays names-free. Service `reassignPreview`, hook `useReassignPreview`, mock `reassignPreview` with scenarios `escalation` and `many` (230 assignments) beside `lastadmin` |

## 4. Decisions taken where the work item left room

1. `tenantRoles` cap: the item said "return all, cap at 20 and add a flag if it can be large". An assignment limit exists per subject but a member can reach many roles through many groups, so the cap of 20 and `tenantRolesTruncated` are built.
2. Refusals of the preview are returned as data (`200` with `outcome: refused`) so the dialog can word them before the confirm button; only request errors are HTTP errors.
3. When the 500 cap is exceeded the preview still gives the move counts but no names (the action would refuse).
4. The members list is limited to 200 at read time (group members are read with `take`), `total` counts every affected (person, assignment) pair, so a person who holds the role directly and through a group is listed twice (the two ways are different moves).
5. An invited person (membership not yet accepted) is listed without a name, as everywhere else in the tenant's user views.
6. The `IAAD` part uses one fresh tenant (`iaad`, only `IAAD-10`, an exact administrator count) and the shared and B tenants of the scenarios otherwise (PAG-018's 80-step cap is not stressed: one tenant added).

## 5. Checks (ADR-008 area 21, part `IAAD`: 13, file `iaa-d-checks.js`)

| Id | What |
|---|---|
| IAAD-01 | users DTO truth table (list and detail): direct, through a group, same role twice, two groups, expired and suspended excluded, workspace-scope excluded, privileged through a group and through the built-in Admin, workspace-only group, no group |
| IAAD-02 | users DTO tenant isolation: a role, group and privileged key of tenant B are not counted for the same person in tenant A, a forged assignment to another tenant's role is ignored, another tenant's person is 404 |
| IAAD-03 | one assignment query and one group query for a page of 14 (counted), both tenant-scoped |
| IAAD-04 | over the REAL API: exact DTO keys on list, detail and the invite answer, values, `{ id, name }`, no secret-like key, other tenant's person 404 |
| IAAD-05 | preview permission matrix, other-tenant 404s identical to unknown ids, same role 400, strict body |
| IAAD-06 | named members correct (direct, workspace with name, group, group workspace, invited without a name), moves, who gains, DTO keys |
| IAAD-07 | truncation (210 direct, 205 in one group) and the 500 cap as the 422 refusal |
| IAAD-08 | read-only: zero rows written, zero audit rows, zero outbox rows, no request filed |
| IAAD-09 | parity with the real action for seven scenarios (unheld keys named only in the preview, self escalation, workspace 403, workspace-less replacement 400, needs approval 202, ready 200, cap 422) |
| IAAD-10 | last-administrator floor predicted and matched by the action (fresh tenant) |
| IAAD-11 | no member, forged assignment or group of another tenant is named or moved |
| IAAD-12 | the impact route names nobody, the viewer cannot reach the named preview |
| IAAD-13 | flag off (roles off, module off): byte-identical 404 of an unknown route |

Existing checks updated deliberately: `IAA3-13` and `IAAC-09` enumerate the users DTO keys; the constant `DTO_KEYS` of each now also lists `groupCount`, `holdsPrivilegedAccess`, `tenantRoles` and `tenantRolesTruncated`. Mutation test: the preview's grant-rule check replaced by a no-op made `IAAD-08` and `IAAD-09` fail (2 failures); reverted, all pass. Real run numbers are in the work item report.

## 6. What is NOT built or not verified

- Not verified against a real browser session with the real API (the screens were walked against the in-memory mock only); the live test on the dev stack is the owner's next step.
- Not verified: performance of the preview at 500 assignments with large groups (one count query and one bounded read per call; no number measured).
- Not built: a merged-assignment count in the preview (the action still reports `moved` and `merged`), `hasPendingInvitation` list filter, the policy phases.
- To confirm with the owner: naming the missing keys in the preview's `refusal` (section 3); the cap of 20 on `tenantRoles`.
