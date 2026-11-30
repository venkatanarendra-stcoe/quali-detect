# Identity and Access Administration, Phase 4a (the Access policy, backend): as built

**Status:** built in a worktree branch (2026-11-30), not merged, not pushed. Flag `IAA_POLICY_ACCESS_ENABLED` is OFF by default. **Scope:** the BACKEND of the Access policy only (the Tenant App screens are a parallel work item; the Scan and Data phases are not started). Nothing ran against the real dev API, database or browser: see section 8.

## 1. What was built

The owner's instruction was to reuse the proven pattern of the Approval policy (strictest-of-three effective-policy function, SQL/JS equivalence, clamp-flag-audit, explainer, relaxation through a second administrator, reset), enforce what is genuinely enforceable now and never let a field imply a control that is not wired.

| Part | What | Where |
|---|---|---|
| Key | `access_policy.manage`: tenant scope, **Admin only, privileged** (second administrator). Catalogue 88 to **89** (20 tenant, 40 workspace, 29 platform), Admin bundle 57 to **58**, the other six bundles unchanged; Manager keeps `tenant_policy.view` only. `PRIVILEGED_PERMISSION_KEYS` gains it | `packages/shared/src/permissions.js`, `admin-change/constants.js`, `role-admin/permission-groups.js` (`access_policy` in the `policy` group); AUTHORIZATION.md decision 41 |
| Shared module | `access.js`: the seven fields, the strict Zod schema, the domain normaliser, the exact match, the pure helpers (`invitationWindowElapsed`, `privilegedExpiryRefusal`, `accessLimitsOf`). `compute.js` and `relaxation.js` generalised by domain: new kinds `allowList`, `nullableCeiling`, `reserved`; the Approval behaviour is unchanged | `packages/shared/src/policy/` |
| Database | Migration `20261204100000_iaa_policy_access`: `qm_effective_access_limits(tenant)`, `qm_privileged_permission_keys()` and four BEFORE triggers (section 3). No table is created: `tenant_policies` and `policy_versions` already accepted domain `access` by CHECK and `workspace_policy_overrides` refuses it on purpose | `packages/db/prisma/migrations/20261204100000_iaa_policy_access/` |
| API | `GET/PUT /policies/access`, `POST /policies/access/validate`, `GET /policies/access/versions`, `POST /policies/access/reset`, the explainer `GET /policies/effective?domain=access` (section 2) | `apps/api/src/modules/policies/` (`services/access.js`, reader, mappers, routes, controllers, schemas, `lib/db-errors.js`) |
| Relaxation | The `policy_relaxation` operation accepts `domain: "access"`; the executor and the approver description dispatch on the domain; the requester must still hold `access_policy.manage` (not `approval_policy.manage`) at approval | `admin-changes/` (`services/index.js` `requiredKeyOf`, `index.js`), `policies/index.js` facade |
| Enforcement | Invite, resend, both acceptance paths, link lifetime, accept window, privileged assignment expiry, the access summary (section 4) | `users/`, `identity-admin/`, `identity/`, `role-assignments/`, `workspaces/repositories`, `admin-changes/` |
| Config | `IAA_POLICY_ACCESS_ENABLED` (needs `IAA_ENABLED`), `config.iaa.policyAccessEnabled`, `.env.example` | `apps/api/src/config/index.js`, `apps/api/.env.example` |
| Errors, audit, events | `EMAIL_DOMAIN_NOT_ALLOWED` (409, new), audit actions `policy.access_updated`, `policy.access_reset`, `user.invite_refused`, `policy.clamped` (domain access), admin-change failure code `policy_privileged_expiry`; event `policy.updated` with domain `access` (registry enum already had it) | `packages/contracts/src/errors.js`, `audit/actions.js`, `admin-change/constants.js` |

### The fields (tenant scope only, no workspace override; `values` flat; a field equal to its floor default is "no opinion" and not stored)

| Field | Kind | Range | Floor default | Enforced now? |
|---|---|---|---|---|
| `inviteAllowedEmailDomains` | `allowList` | up to 50 lowercase ASCII or punycode domains, normalised and sorted, no wildcard, leading dot or `@`, at least one dot, no duplicates after normalisation | empty = any | **Yes** (service, database, DTO) |
| `credentialLinkTtlHours` | `ceiling` | 1 to 168 (above 72 is below the floor, 422) | 72 | **Yes** (service, database, DTO) |
| `invitationAcceptWithinDays` | `nullableCeiling` | null or 1 to 90 | null (never expires) | **Yes** (service, DTO; no database layer, no job) |
| `privilegedAssignmentMaxDays` | `nullableCeiling` | null or 1 to 365 | null | **Yes** (service, database, DTO) |
| `sessionMaxHours` | `ceiling` | 1 to 8 | 8 | **No: stored, versioned, shown `enforced: false`** with the note "Saved, but nothing applies it yet: sessions still follow the platform limits." |
| `sessionIdleMinutes` | `ceiling` | 5 to 60 | 60 | **No**, as above |
| `mfaRequired` | `reserved` | any body that names it is `422 POLICY_VALUE_NOT_SUPPORTED` (`findReservedAccessValues`) | false | **No**: `supported: false`, `enforced: false`, "Not available yet: the platform has no second factor." |

Strictness: a non-empty list is stricter than the empty one, a strict subset is stricter than its superset, and two lists that are not nested are not comparable (a change between them is a relaxation: a domain was added). Moving empty to non-empty or removing domains is a tightening; adding a domain or clearing the list is a relaxation (second administrator). A nullable ceiling treats `null` as the weakest value: null to N is a tightening, N to null a relaxation. Password rules and sign-in throttling are platform-level and are **not fields**: the explainer lists them read-only in `platformSettings` (section 2).

Clamping (the same rules in JS and SQL): a stored list is cut to its first 50 distinct valid entries after dropping entries that are not canonical lowercase ASCII/punycode names (uppercase, Unicode, wildcard-looking, leading or trailing dots, spaces, newlines, non-strings) and duplicates, then sorted, and flagged; a ceiling is pulled into `[strictest, floor]`, a nullable ceiling into `[1, declared maximum]`; a value of the wrong type is ignored and flagged; `mfaRequired` other than `false`/null is ignored and flagged. `null`, an absent field, `false` and the empty list are "no opinion" and not flagged.

## 2. API (all tenant audience; reads `tenant_policy.view`, the rest `access_policy.manage`)

| Route | Notes |
|---|---|
| `GET /policies/access` | DTO mirrors Approval's: `domain`, `scope: tenant`, `workspaceId: null`, `exists`, `version`, `schemaVersion`, `values`, `effectiveFrom`, `updatedAt`, `updatedBy`, `effective { values, clamped }`, `explainer`, `defaults`, `fields[]` (`id, field, kind, floorDefault, strictest, supported, enforced, enforcedAt, note, min, max`), `floors`, `platformSettings`, `versionSummary` |
| `PUT /policies/access` | `{ values, expectedVersion, changeNote(5..500) }`, strict, `Idempotency-Key` accepted. A tightening commits at once (row, version row, audit, event in one transaction; a failing audit rolls everything back); a relaxation or a mix is `202` with a `policy_relaxation` request for domain `access` (same operation, hash, dedupe, base version, `POLICY_VERSION_CHANGED` and single-administrator waiver as Approval); a no-op is `200 { changed: false }`; with `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` off a relaxation is `409 relaxation_requires_admin_change_approval` |
| `POST /policies/access/validate` | dry run, `valid: false` with the stable code instead of an error |
| `GET /policies/access/versions` | newest first |
| `POST /policies/access/reset` | `{ expectedVersion, changeNote }`; works with the policy flag off (`IAA_ENABLED` only); a relaxation like any reset (`202`, waiver, or direct with `viaFlagOff: true` when the approval flag is off); `200 changed:false` at the defaults |
| `GET /policies/effective?domain=access` | `fields` keyed by name with `{ effective, source, floor, tenant, workspace: null, clamped, enforced, supported, note? }`, `clamped`, `versions { tenant, workspace: null }`, `platformSettings: [{ id, label, value, reason }]` (`passwordLength`, `passwordChecks`, `signInThrottle`, `sessionLifetime`: read from `auth/password.js` and the configuration, never a secret). A `workspaceId` is the identical 404 |
| `GET /access/summary` (`user.view`) | gains `accessPolicy { inviteAllowedEmailDomains: string[], credentialLinkTtlHours, invitationAcceptWithinDays, privilegedAssignmentMaxDays }`, the EFFECTIVE values (one reader call per request); the users DTO is unchanged |

The flag is a **release gate, not a kill-switch**, exactly as for Approval (AS_BUILT_P3D.md, AUTHORIZATION decision 40): off, the routes answer the identical 404 and no NEW policy can be written; a policy already stored keeps being enforced at every layer (the reader reads the row whatever the flag says) and a tenant with no row is unchanged; the reset works.

## 3. SQL functions and triggers

- `qm_effective_access_limits(p_tenant uuid)`: STABLE, SECURITY DEFINER, fixed `search_path`, read-only on `tenant_policies`. Returns `allowed_email_domains` (NULL = any), `credential_link_ttl_hours`, `invitation_accept_within_days`, `privileged_assignment_max_days`, `session_max_hours`, `session_idle_minutes`, `clamped_fields` and the row version. The floors are hard-coded with a comment naming `floors.js`/`access.js`. Entries are accepted by the same pattern as `CANONICAL_DOMAIN_PATTERN` and sorted with `COLLATE "C"`.
- `qm_privileged_permission_keys()`: the privileged list as a constant array. `IAAA-03` asserts it EQUALS `PRIVILEGED_PERMISSION_KEYS`: adding a privileged key without updating the SQL fails the suite.
- `tenant_memberships` (`BEFORE INSERT OR UPDATE OF status`), when the row BECOMES `invited` (an insert as invited, or an update from another status, e.g. a re-invite of a removed member): the person's `users.email` domain (second `@` part, lowercased for ASCII letters only) must be in the effective list, prefix `policy_email_domain_not_allowed:`. A membership created ACTIVE by a platform flow (tenant onboarding) is NOT an invitation and is not touched; neither is the transition invited to active (accepting is not inviting; the service re-checks the list there). An existing account invited into a SECOND tenant is an invite and is covered.
- `credential_setup_tokens` (`BEFORE INSERT`): `expires_at <= created_at + effective hours` when the effective lifetime is below 72 (the 7-day CHECK stays the floor), prefix `policy_link_ttl_too_long:`.
- `user_role_assignments` and `group_role_assignments` (`BEFORE INSERT OR UPDATE OF status, expires_at`), for an ACTIVE row whose role holds a privileged key through `role_permissions` (a built-in role, or a role of this tenant): `expires_at` not null and `<= GREATEST(created_at, now()) + N x 24 hours` (insert) or `GREATEST(updated_at, now())` (an update that ACTIVATES or EXTENDS), prefix `policy_privileged_expiry:`. Hours-based, as fixed in Phase 3D. A suspend, a shortening and an update that changes neither are never refused. **Exemption:** the automatic owner assignment of a NEW workspace sets the transaction-local marker `qm.assignment_exempt = 'workspace_owner'` (only the workspaces repository does, and only for workspace-scope rows), so workspace creation never breaks (section 5, decision 3).
- Every trigger raises ONLY when the effective limit is stricter than the floor, so a policy-less tenant keeps today's exact behaviour and errors. Existing rows are never judged (grandfathered). The UTF8 guard of the hardening migration stays in force.

`toPolicyViolation` maps the three prefixes: `policy_email_domain_not_allowed` to `409 EMAIL_DOMAIN_NOT_ALLOWED`, the other two to `409 POLICY_VIOLATION { reason, limit, field: "expiresAt" }` (`policy_link_ttl_too_long`; `privileged_assignment_expiry_required` / `privileged_assignment_expiry_too_long`).

## 4. Enforcement points and the in-flight rules

The service answers first with the typed error; the trigger is the backstop with the same error.

| Where | Rule |
|---|---|
| `POST /users` (the user service) | the domain must be on the effective list, checked BEFORE the person is touched: `409 EMAIL_DOMAIN_NOT_ALLOWED`, `details { reason: "domain_not_allowed" }`, never the domain or the list in the message; nothing is created; audited `user.invite_refused` (reason `policy_email_domain`, the DOMAIN only, never the address). An invitation of an existing account of another tenant is checked too |
| `POST /users/{id}/invitation/resend` (credential setup `issue`) | the same refusal (no token created, audit `user.invite_refused` via `resend`); a NEW link lives `credentialLinkTtlHours` (default 72) |
| redeem (`POST /auth/credential-setup/redeem`) | allow list and accept window re-checked inside the redeem transaction; any refusal is the generic `400 INVITATION_INVALID` (the token stays pending, no password is set), audited `user.invitation_accept_denied` with reason `policy_email_domain` or `policy_accept_window` and `via: setup_link` |
| `POST /me/invitations/{tenantId}/accept` | the same two checks; the refusal is this path's own generic failure, the `404` it gives for any invalid invitation (a 400 `INVITATION_INVALID` here would tell a person that an invitation exists), same audit |
| role assignments (create; update that reactivates or extends), user and group, tenant and workspace scope | role holds ANY privileged key: `expiresAt` required and `<= now + N x 24 hours`, `409 POLICY_VIOLATION { reason, limit, field: "expiresAt" }`, checked BEFORE a second-administrator request is filed |
| admin-change executor | an approved `assign_role` executes through the SAME service check; a request that no longer satisfies the policy FAILS with `failureCode: policy_privileged_expiry` (nothing granted, request marked failed, a stable `409`) |

**In-flight rules (tightening mid-stream):**

1. A pending invitation to a domain that is no longer allowed is refused at acceptance (both paths). An ACTIVE member of any domain is never touched (the allow list governs invitations and acceptance only).
2. An issued setup link keeps its expiry; the new lifetime applies to links issued after the change.
3. A tightened accept window applies to pending invitations at acceptance (the age is measured from the invitation: the membership's last write while it is pending, i.e. its creation or the latest re-invite; the Users DTO `invitedAt` is the membership creation date, which differs only for a re-invited removed member).
4. Existing privileged assignments are GRANDFATHERED (never shortened retroactively, still suspendable); reactivating or extending one is judged like a new grant.
5. A pending admin-change request is judged when it EXECUTES, not when it was filed.

## 5. Decisions taken

1. **Owner's instruction followed as written** for the fields, the enforcement set and the reserved/stored-only split; the explainer carries `platformSettings` and nothing platform-level is writable.
2. **Invitation age measured from the last write of the pending membership** (`updated_at`), not literally `created_at`: an invite is an upsert that re-invites a removed member by updating the old row, whose `created_at` is the original creation; with `created_at` such a re-invited person would be refused at once. For a fresh invitation the two are equal.
3. **Workspace-owner exemption.** The privileged rule covers workspace-scope assignments as instructed. The automatic assignment of the Admin role to the owner of a NEW workspace is a system grant (and a workspace-scope assignment of a role grants none of the tenant-scope privileged keys it lists); without an exemption, setting `privilegedAssignmentMaxDays` would make workspace creation fail with a database error, or give workspace owners an expiring administrator role (every workspace must keep its administrator). It is exempted through a transaction-local marker the trigger reads. **The owner may overrule this.**
4. **The accept path answers its own generic failure** (the existing `404`), the redeem the `400 INVITATION_INVALID`: each path keeps the failure it already gives for an invalid invitation, so neither reveals the policy.
5. **ASCII-only lowercasing of the email domain** in the service and the trigger (not SQL `lower()`): a lookalike letter such as the Kelvin sign (U+212A) lowercases to `k` in Unicode and must never fold onto an allowed domain. (`users.email` is lowercase by CHECK anyway.)
6. **Allow-list entries are normalised through the WHATWG URL host parser (`new URL`, the same in Node and the browser: `node:url` `domainToASCII` cannot be imported by `@qmentisai/shared`, which the Vite apps bundle; it first broke `pnpm build`) only after a character whitelist** (letters, digits, dots, hyphens, non-ASCII): the parser alone silently drops a path, a port or a newline (`example.com/x` would become `example.com`).
7. **Generalisation without touching Approval:** `compute.js`/`relaxation.js` dispatch on the domain; the Approval service is untouched; the Access service is a tenant-only sibling (`services/access.js`) that shares the repository, reader and mappers; `createPoliciesFromApp` returns a facade whose `applyApproved` and `describeRelaxation` dispatch on the operation's domain. The Approval DTO is unchanged except that the response schemas accept the wider value types (a list, null).

## 6. What the UI wave must do (Tenant App; not part of this work)

Code against the DTOs above: `GET /policies/access` for the editor and `GET /policies/effective?domain=access` for the explainer; render `kind` `allowList` (a domain chips editor, normalised by the server, 50 maximum), `nullableCeiling` (a number or "never"/"no limit") and `reserved`; show a visible **Not enforced yet** badge with the field `note` for `enforced: false` (the two session fields) and **Not available yet** for `supported: false` (`mfaRequired`, not editable); show `platformSettings` read-only with their reasons; handle `202` (relaxation request), `409 POLICY_VERSION_CONFLICT`, `422` codes and the reset (with the flag off the policy routes are 404, the reset still answers). The invite dialog and the assign-role dialog read `GET /access/summary` `accessPolicy` to show the limits and to ask for `expiresAt` when the chosen role holds a privileged key (`privilegedKeys` is in the same summary). `EMAIL_DOMAIN_NOT_ALLOWED` and `POLICY_VIOLATION` (`privileged_assignment_expiry_*`) are the error codes to show.

## 7. Checks (part `IAAA`, 12; ADR-008 area 21)

| Id | What |
|---|---|
| IAAA-01 | key, catalogue 89 (20/40/29), bundles (admin 58, the rest unchanged), Admin only, privileged, Manager view only |
| IAAA-02 | shared module: field table, normaliser, exact match, strictest, tighten-only, clamping, relaxation classification, strict schema, pure helpers |
| IAAA-03 | THE EQUIVALENCE CHECK: SQL function versus JS over 20 fixed cases and 500 seeded random rounds (allow lists with every kind of malformed entry, 0 to 60 entries, number boundaries, wrong types, mfaRequired), values, clamped set and version; `qm_privileged_permission_keys()` equals `PRIVILEGED_PERMISSION_KEYS`. `IAAA_SEED` reproduces |
| IAAA-04 | database layer: the four triggers (stable prefixes, exact limits, scopes, grandfathering, activation and extension, exemptions, policy-less and other tenants), function properties, UTF8, workspace override refused, `toPolicyViolation` mapping |
| IAAA-05 | invite and resend allow list (the service, the refusal audit, nothing created, exact match, existing account of another tenant) |
| IAAA-06 | link lifetime, accept window, tightened list at acceptance on both paths, active members untouched |
| IAAA-07 | privileged assignment expiry (user, group, workspace, update, grandfathering, executor path failure) |
| IAAA-08 | routes, permission matrix (seven built-in roles and custom), isolation, validation, optimistic conflict |
| IAAA-09 | atomic tightening (row, version, audit, event, failing audit rolls back), no-ops, DTO shape |
| IAAA-10 | relaxation requests, second administrator, stale base version, requester key, waiver, reset (flag off, approval flag off) |
| IAAA-11 | release gate: identical 404, stored policy still enforced, reset with the flag off |
| IAAA-12 | explainer, platform settings, clamp-flag-audit exactly once per version, access summary |

Tenants: the shared and B tenants of the IAA scenarios, the world tenants A and B (rolled-back transactions) and **one** fresh tenant (the single-administrator waiver); a check that sets a policy on a shared tenant neutralises it again.

**Existing checks changed (deliberately, 2):** `IAA2-01` and `IAAP-01` assert the catalogue (88 to 89, tenant keys 19 to 20) and the Admin bundle (57 to 58).

**Mutation tests (each shown failing, then reverted):** the SQL list pattern made case-insensitive (`IAAA-03` fails); the membership trigger made prefix-based (`IAAA-04` fails); the service match made prefix-based or case-sensitive (`IAAA-02` fails; `IAAA-05` stays green because the trigger backstop gives the same error, which is the point of two layers); the resend check removed (`IAAA-05` fails, the trigger does not cover tokens by domain); the nullable-ceiling clamp removed (`IAAA-02` and `IAAA-03` fail); the access limits left out of the admin-change executor (`IAAA-07` fails).

## 8. Not verified

Nothing ran against the real dev API, database, RabbitMQ relay or a browser. Not exercised: the real users module routes (the suite calls the real user, credential-setup and identity services over the database, because their HTTP routes need sessions and the entitlement service the stub chain lacks), the real session cookie, a second API process, the `policy.updated` relay for domain `access`, the migration on an existing database with real rows (the triggers only judge new writes; the function reads no existing data), sessions (the two session fields are stored only), the screens. `platformSettings` values from the live configuration are unit-tested with a stand-in configuration object (the stub API has no `auth` section); the real wiring reads `config.auth` and `PASSWORD_POLICY`.
