# Identity and Access Administration — Module Specification

**Status:** **Confirmed by owner ruling, 2026-11-27** (decisions D1 to D7 approved as proposed, with the amendments (a) to (e), the five must-fix items and the IAA-026 rewrite recorded in 16.0; first draft 2026-11-26). Nothing here is built. **Build scope: Phase 1 (identity core) and Phase 2 (custom roles) only; policy Phases 3 to 6 are not built yet and stop for a report (17).** Labels: **Confirmed (brief)** = the owner's brief of 2026-11-26; **Confirmed (ruling 2026-11-27)** = the owner's ruling of that date; an item still marked **Recommended** or **Open** has not been ruled and is not a requirement (status rule of `CLAUDE.md`); 16.8 lists which of O-1 to O-14 the ruling resolved.
**Owner:** Product owner (rulings in section 16)
**Last updated:** 2026-11-27 (owner ruling applied; **Phase 3 wave 1 built**: the Approval policy design (`APPROVAL_SOD_DESIGN.md`) is **Confirmed 2026-11-27 with the owner's Manager change**, `AS_BUILT_P3A.md` is the record)
**Related ADRs:** ADR-003 (tenant isolation), ADR-007 (Express 5), ADR-008 (security suite; **area 21 added 2026-11-27**, 15.2), ADR-009 (SecretStore, read only), ADR-010 (progressive throttling), ADR-011 (outbox and envelope), ADR-014 (scan sandbox; read only), ADR-015 (precedent for a derived-data and redaction design). Two new ADRs written with the ruling: **ADR-016** (identity-provider seam and local credentials) and **ADR-017** (tenant policy floors; the grant rule and the admin-change approval are decision sections of it).
**Companion:** `SCREENS.md` (screens, states, SOD and last-admin messaging, accessibility). **Grounded in:** `docs/AUTHORIZATION.md` (catalogue, decisions log, section 5.12), `docs/modules/access-management/SPEC.md` (the engine and the CRUD that exist), `docs/TENANT_APP_WIREFRAME_SPEC.md` (T-09 to T-12, T-15 to T-17, T-37, T-38), `docs/modules/scan-decisioning/SPEC.md` (the floor), `docs/modules/findings/SPEC.md` (SOD, exceptions, retention 7.6, D-F3), `docs/modules/reporting-dashboards/SPEC.md` (house style, retention constants), `docs/decisions/*`.

Code read for this document (not modified): `packages/shared/src/{permissions,roles,authorization,navigation,platform-permissions}.js`, `packages/shared/src/scan-decisioning/{constants,floor}.js`, `packages/shared/src/findings/constants.js`, `apps/api/src/modules/{users,groups,roles,role-assignments,workspace-members,identity,tenant-ai-settings}`, `apps/api/src/authz/*`, `apps/api/src/auth/*`, `apps/api/src/audit/*`, `apps/api/src/config/index.js` (session, throttle and rate-limit settings), `apps/api/src/middleware/idempotency.js` (head only), `packages/db/prisma/schema/{identity,organization,platform,reporting,llm,scm}.prisma`, `packages/db/src/executions/retention.js`, `apps/workers/src/config.js`, `apps/workers/src/scheduler/{retention,jobs}.js`, `apps/tenant-web/src/app/routes.jsx` and the feature folders listed in 11. Not read line by line: the security-suite helpers, the Findings services beyond the SOD policy, the Root Console.

---

## 0. Summary and what needs your ruling

The module turns the **directory CRUD and the authorization engine that already exist** (users as memberships, flat groups, roles, assignments, the escalation guard, the last-administrator guard, the immutable audit log) into an **administrable, policy-governed identity surface** for the tenant app, and adds four **tenant policy domains** (Approval and segregation of duties, Access, Scan, Data and retention) on top of **floors that live in code and that no setting can lower**.

Recommended shape in one paragraph: **floors are code constants, not stored fields** (`@qmentisai/shared`); the stored policy is a small **versioned JSON of above-floor knobs**, validated on write against ranges whose bound is the floor and **re-evaluated on read** by one pure function (`computeEffectivePolicy`) that clamps and flags a stored value below the floor; the chain is **platform floor, then tenant, then workspace (approval and scan domains only), tighten-only**; the **defaults equal today's behaviour**, so enabling the module changes nothing until an administrator acts; any change that **loosens** a policy, and any grant of a **privileged permission key**, needs a **second administrator** (an `admin_change_request`), with a stated fallback for a tenant that has one administrator; **local invitations** use a copy-link shown once (hash at rest, single use) behind an **identity-provider seam** in which Local is one provider; **SSO and SCIM are designed, not built**; the **retention policy never deletes in the API**, it is a versioned setting read by a scheduled purge job (which also closes D-F3).

### 0.1 What the repository says that differs from the brief (trust the repo; reported, not hidden)

| # | Brief or assumption | Repository | Effect here |
|---|---|---|---|
| R1 | "Catalogue has 85 permissions" | **85 is correct**: 16 tenant, 40 workspace, 29 platform (`PERMISSION_CATALOG`, counted by script, `docs/AUTHORIZATION.md` decision 28). Built-in bundle sizes Admin 54, Manager 33, Lead 25, Security Analyst 14, Dev Lead 21, Developer 11, Viewer 7 (decision 32), also counted | Catalogue after this module: **91** (3.3) |
| R2 | "New keys `user.manage`, `group.manage`, `role.manage`" | **They already exist** (tenant scope, Admin bundle only), with `user.view`, `group.view`, `role.view`, `role_assignment.manage_tenant`. **`policy.view` / `policy.manage` also exist**, but at **workspace** scope ("See / change workspace policy overrides"; `policy.manage` is held by Admin and Manager; `policy.view` by every built-in role). No policy API exists behind them (the Policies nav item is a "planned" page, `routes.jsx`) | Reuse the existing keys; add only the tenant-scope policy keys and one approval key (3.3). **Ruling item 4 (2026-11-27):** keep `policy.view` and `policy.manage`; they are **inert today** (no API behind them) and become the **workspace-override keys of Phase 3**; their catalogue descriptions and every document that implies they do something today are corrected, with no behaviour change (3.1, 18) |
| R3 | "Reporting is a precedent for how a module added keys" | Reporting added **no key** (`SPEC` 3, decision D-2). Its precedents are database roles, a settings table, audit-action constants and an area 20. The precedents for new keys are `pipeline.manage_fork_policy` (decision 28) and `workspace_integration.*` (Q26, Q27) | Key procedure copied from those (3.3) |
| R4 | "Grant-only-what-you-hold, no privilege escalation" as an absolute | **Implemented and Confirmed (decision 5) with an exception**: a "tenant administrator" (holds `role.manage` and `role_assignment.manage_tenant`) may grant **any** tenant or workspace key, never to themselves (`findUngrantableKeys`, `isTenantAdministrator`), so that `approval.approve` and `approval.reject`, absent from the Admin bundle, can be handed to a Lead through a custom role | **RESOLVED by ruling (a), 2026-11-27 (Confirmed).** Grant-only-what-you-hold plus a code-constant, others-only, audited exemption of exactly `ADMIN_GRANTABLE_WITHOUT_HOLDING = [approval.approve, approval.reject]` for a tenant administrator, never to themselves, every use audited; it replaces the open-ended behaviour (observable behaviour for the built-in Admin is identical, because Admin holds every other key). Recorded in ADR-017 and `AUTHORIZATION.md` decision 34 |
| R5 | "Local invite with a set-password link" | **No local credential flow exists.** Tenant sign-in is the **mock provider** with one shared password (`MOCK_AUTH_PASSWORD`; refused in production); `users.password_hash` exists, nullable, and nothing writes it; there is no invitation token, no email transport (the notification worker only logs). An invitation today is a `tenant_memberships` row with `status = invited` that the invitee accepts after signing in (`POST /me/invitations/{tenantId}/accept`) | The Local provider, the token store and the set-password flow are **new work**, not an extension (D6, D7) |
| R6 | "Last-admin guard" | Exists (`transactionKeepingAdministrator`, `409 LAST_TENANT_ADMIN`, advisory lock) and a per-workspace twin. `userPolicy.assertNotSelf` refuses suspend and remove of oneself; revoking or expiring **one's own** administrator assignment is allowed while another administrator remains | **RESOLVED by the ruling of 2026-11-27 (Confirmed): the existing behaviour is the intended one, not a gap.** The last-administrator guard is the floor and voluntary step-down is allowed while another administrator remains; the brief's "cannot strip their own admin" wording is superseded and IAA-026 is rewritten. Suspending or removing oneself stays refused |
| R7 | "Every user/group/role mutation audited" | Yes for successful mutations, in the same transaction (`audit.tenant.record(..., { tx })`). **An escalation or last-admin refusal is not audited** (the services throw before any audit write), although `AUTHORIZATION.md` section 14 lists "escalation attempts are refused **and audited**" as an acceptance criterion | **Must-fix in Phase 1 (ruling item 1):** escalation refusals and last-administrator refusals are audited (12.4) |
| R8 | "Transactional outbox for events" | The users, groups, roles and role-assignments modules **publish nothing** (no `outbox` use; the `identity.*` events of `AUTHORIZATION.md` section 9 are unbuilt; `docs/modules/access-management/SPEC.md` 1 says so). Outbox is used by workspaces, reporting and scm | **Must-fix in Phase 1 (ruling item 5):** outbox events for user, group, role and role-assignment mutations (the `identity.*` family), validated envelope per ADR-011 (10) |
| R9 | "The unbuilt D-F3 purge" | D-F3 is the **Findings retention purge job**: the `SECURITY DEFINER` functions `qm_findings_purge_snippets`, `_advisories`, `_ingestions` and `_tenant` exist (migration `20261123100000_findings_core`), **nothing calls them**; the 90-day retention of evidence excerpts and advisories (Findings SPEC 7.6) is therefore not enforced (`docs/modules/findings/MUTATION_BACKLOG.md` 5). **Other purges are built**: the execution retention purge (`apps/workers/src/scheduler/retention.js`, logs 90 days, raw outputs 90 days, metadata 13 months, behind `EXECUTION_RETENTION_PURGE_ENABLED`, default false), the reporting purge (25 months rollups, 13 months run rows, 30 days files) and the session purge | The Data policy has real consumers for execution and reporting data now, and for findings once D-F3 is built (D5, 6.5) |
| R10 | "Data residency" | **Not in the repository at all**: no region column, no region list, no residency code; the only mention is a "Region filter" in the Root Console wireframe (`ROOT_CONSOLE_WIREFRAME_SPEC.md` T-"Tenants list") with no backing column | Seam only, read-only, and the UI says so (D5) |
| R11 | `docs/AUTHORIZATION.md` says the wireframe specs "do not exist" | `docs/TENANT_APP_WIREFRAME_SPEC.md` **exists**; its navigation tables still use retired keys (`tenant_user.view`, `finding.approve`); `navigation.js` already maps them to `user.view` and `role.view` | Reconciliations listed in 18 |

### 0.2 Owner rulings of 2026-11-27 (full text in section 16)

**D1** custom-role authoring and in-use handling; **D2** hard floors per policy domain; **D3** tenant versus workspace precedence; **D4** access policy versus workspace membership; **D5** data and retention policy, purge and residency; **D6** local-invite delivery; **D7** SSO and SCIM seam: **all seven APPROVED AS PROPOSED (Confirmed, 2026-11-27)**, with the amendments (a) to (e) and the five must-fix items of 16.0. Open points **O-1 to O-14** are in 16.8: **O-5 is resolved** by amendment (a); **O-3** stays Open as to production enablement and is now a **pre-GA gate**; the others are unchanged and remain **Open** (not promoted).

---

## 1. Purpose

Give a tenant administrator one place to **invite and administer people, organise them in groups, define and assign roles, and govern the tenant with policies**, without ever weakening the guarantees the platform enforces for everyone: reviewer is never approver, the scan floor never shrinks, nobody grants what they do not hold, the tenant never loses its last administrator, tenant data never crosses a tenant boundary, and every change is in the immutable audit log.

## 2. Scope

### In scope (**Confirmed (brief)**, 2026-11-26)
- **Users:** local invite and create now (an administrator invites a person, the person sets a password through a one-time link, an administrator assigns roles afterwards). SSO (SAML, OIDC) and SCIM are **deferred**; the **identity-provider seam** is designed so that Local is one provider.
- **Groups:** create, edit, membership, group-role assignments.
- **Roles:** custom and built-in; a custom role is a tenant-scoped bundle of permission keys evaluated by the **existing key-based engine** (never role names); built-in roles are immutable and cloneable.
- **Policies, four domains:** Approval and segregation of duties; Access; Scan; Data and retention.
- Tenant app only (`apps/tenant-web`, `apps/api` tenant routes, `apps/workers` purge job).

### Out of scope
- **SSO, SCIM, MFA enrolment, passkeys:** designed (D7), not built; no migration for them.
- **Email delivery:** there is no notification module; only a transport interface and a development log transport (D6).
- **Platform (Root Console) users, roles and support access:** a separate permission model; untouched. Setting a tenant's data region belongs to the platform side (D5).
- **A password-reset-by-email flow** and any administrator-initiated reset of an **existing** account (a security decision, 12.1 TH-9).
- **Deny rules, role nesting, group nesting** (AUTHZ-019, AUTHZ-021 stay).
- **Access-review campaigns and attestations** (only a read-only access summary, 11).
- **The workspace policy types of T-37/T-38** that are not approval or scan (severity gates, SLA policy, auto-triage OQ-4): left to the future Policies and governance module (O-9).
- **Changing** the meaning of any finding transition, any scan floor rule, any execution state.
- **Docker, CI and deployment** (`CLAUDE.md`).

## 3. Actors and permissions

### 3.1 Existing keys this module uses (catalogue of `docs/AUTHORIZATION.md`, counted from `PERMISSION_CATALOG`)

| Key | Scope | Today held by | Used for |
|---|---|---|---|
| `user.view`, `user.manage` | tenant | Admin | list and open users; invite, resend, revoke, suspend, remove |
| `group.view`, `group.manage` | tenant | Admin | list groups; create, edit, delete, members |
| `role.view`, `role.manage` | tenant | Admin | list roles and the permission catalogue; create, edit, clone, delete custom roles |
| `role_assignment.manage_tenant` | tenant | Admin | tenant-scope assignments |
| `workspace.manage_members`, `workspace.view_roles` | workspace | Admin, Manager | workspace-scope assignments (unchanged) |
| `directory.search` | tenant | Admin, Manager | name-only pickers |
| `tenant_settings.view` / `.manage` | tenant | Admin | read and write the existing settings cards (AI, reporting zone, findings SLA) |
| `audit_log.view_all` | tenant | Admin | the audit log (screen T-19) |
| `policy.view`, `policy.manage` | **workspace** | view: every built-in role; manage: **Admin only** (removed from Manager, owner change of 2026-11-27, `AUTHORIZATION.md` decision 39) | `policy.view` is **enforced** from Phase 3 wave 1 (the workspace policy read and the explainer, `AS_BUILT_P3A.md`); `policy.manage` stays in the catalogue, **required by no route**: workspace overrides are written with the tenant key `approval_policy.manage`. Descriptions say so (O-9 resolved) |

### 3.2 Actors

| Actor | Action | Scope | Permission |
|---|---|---|---|
| Administrator | invite, resend, revoke, suspend, remove a person | tenant | `user.manage` |
| Administrator | create and edit groups, members | tenant | `group.manage` (+ the escalation guard on each member added) |
| Administrator | create, clone, edit, delete a custom role | tenant | `role.manage` (+ escalation guard) |
| Administrator | assign a role to a user or group | tenant or workspace | `role_assignment.manage_tenant` or `workspace.manage_members` (+ escalation guard) |
| Administrator | read the four policy domains and the effective policy | tenant | `tenant_policy.view` (**new**) |
| Administrator | change one policy domain | tenant | `approval_policy.manage`, `access_policy.manage`, `scan_policy.manage`, `data_policy.manage` (**new**, one per domain) |
| Administrator | tighten approval (and, in Phase 5, scan) policy for one workspace | tenant (the override is of one workspace) | `approval_policy.manage` (**not** the workspace `policy.manage`: owner change of 2026-11-27) |
| Manager | read the tenant policy, the version history and the explainer | tenant | `tenant_policy.view` (and the workspace `policy.view`); **no** write key |
| Second administrator | approve or reject a privileged grant or a policy relaxation | tenant | `admin_change.approve` (**new**) |
| Invited person | redeem a one-time link and set a password | public, bound to one tenant and email | the token (not a permission) |
| `retention` purge job | delete expired data under the tenant's policy | platform process, per tenant | database role of the existing scheduler; tenant ownership re-validated per message (ADR-003) |
| Platform admin | nothing in this module | none | separate model; the Root Console cannot read or write tenant policies, roles or users (support access stays scoped and audited) |

### 3.3 New permission keys (exact list, bundles, count) — **Recommended**

Naming follows `resource.action` lower snake_case (`AUTHORIZATION.md` 5.2); resources are `<domain>_policy`, matching `role_assignment`, `workspace_integration`, `pipeline.manage_fork_policy`. All six are **tenant scope** (an organisation-wide governance decision, like `tenant_settings.manage`); there is no new workspace key and no new platform key.

| Key | Scope | Meaning | Default bundle |
|---|---|---|---|
| `tenant_policy.view` | tenant | Read the four tenant policy domains, the floors, the version history and the effective-policy explainer | **Admin and Manager** (owner change, 2026-11-27) |
| `approval_policy.manage` | tenant | Change the Approval and SOD policy of the tenant **and of its workspaces** (strengthen freely; a relaxation needs a second administrator) | **Admin** (built, Phase 3 wave 1; privileged) |
| `access_policy.manage` | tenant | Change the Access policy | **Admin** |
| `scan_policy.manage` | tenant | Change the Scan policy | **Admin** |
| `data_policy.manage` | tenant | Change the Data and retention policy; confirm a shortened retention period | **Admin** |
| `admin_change.approve` | tenant | Approve or reject an `admin_change_request` (a privileged grant, a policy relaxation, a retention shortening) filed by someone else | **Admin** |

**Bundles and justification.** Only the Administrator role holds them. Reason: each one defines or changes **authority** or **data lifetime** for the whole tenant, which is exactly what the existing tenant keys (`role.manage`, `tenant_settings.manage`) already confine to Admin; no workflow role (Manager, Lead, Analyst, Dev Lead, Developer, Viewer) needs them. The built-in Admin bundle is computed as "every tenant and workspace key except `approval.approve` and `approval.reject`" (`roles.js`), so the six keys **enter the Admin bundle automatically when added to the catalogue**; no other bundle changes. **Owner change (2026-11-27, `AUTHORIZATION.md` decision 39):** `tenant_policy.view` is also in the **Manager** bundle (read only) and the workspace key `policy.manage` is REMOVED from Manager (Manager keeps `policy.view`); Manager holds nothing else of the policy keys. Resulting bundle sizes at the end of the module: **Admin 60**, Manager 33 (+`tenant_policy.view`, −`policy.manage`), Lead 25, Security Analyst 14, Dev Lead 21, Developer 11, Viewer 7. **Built so far (counted by script):** after Phase 3 wave 1 the catalogue is **88** (tenant 19, workspace 40, platform 29) and Admin is **57**.

**Catalogue count after the module: 91** (tenant 16 + 6 = **22**, workspace **40**, platform **29**). Documents and checks that quote 85, 54 or 16 must be updated in the same work item (18). Whether Admin should **not** hold `admin_change.approve` by default, in the manner of decision 5 for `approval.approve`, is **Open (O-2)**; recommended: Admin holds it, otherwise a tenant with one administrator can never approve anything and the single-administrator fallback (7.2) is the only path.

**Privileged keys** (a closed list in `@qmentisai/shared`, `PRIVILEGED_PERMISSION_KEYS`): `role.manage`, `role_assignment.manage_tenant`, `user.manage`, `group.manage`, `approval_policy.manage`, `access_policy.manage`, `scan_policy.manage`, `data_policy.manage`, `admin_change.approve`. Granting any of them (by assignment, by adding a member to a group that holds them, or by adding the key to a role in use) is a **privileged grant** (7.2). `policy.manage` (workspace) is deliberately **not** privileged: it can only tighten (6.3) and is already held by Manager.

## 4. Functional requirements

Status column: **Confirmed (brief)** = stated by the owner on 2026-11-26; otherwise **Recommended**. "Floor" means enforced by the API in code, not by a setting.

### 4.1 Users and invitations

| ID | Requirement | Priority | Status |
|---|---|---|---|
| IAA-001 | An administrator can invite a person by email and name (`POST /users`); the invitation creates an inert `invited` membership (no roles, no group, deny by default) and, for an email **without an account**, issues a one-time set-password link shown once | Must | Confirmed (brief); the inert-membership rule Recommended (O-4) |
| IAA-002 | The invite response is **the same shape and status** whether or not the email already has an account (no account enumeration across tenants); for an existing account the link is a sign-in-and-accept link that cannot set a password | Must | Recommended |
| IAA-003 | The link token is 256 bits random, stored only as a SHA-256 hash, single use, expires (default 72 h, platform ceiling 7 days), bound to **tenant_id, user_id and email_normalized** at issue time (ruling (e)); it is shown **once** and is not retrievable afterwards (D6) | Must | Recommended |
| IAA-004 | Redeeming the token (`POST /auth/credential-setup/redeem`, public, `auth` rate limit plus a per-token failure counter) sets the password, activates the membership, sets `email_verified_at` only if an email transport proved delivery (O-3), re-verifies all three bindings, writes the audit entries and does **not** sign the person in | Must | Recommended; the binding Confirmed (ruling 2026-11-27) |
| IAA-005 | Every failure of the redeem (unknown, expired, used, revoked, wrong tenant, account already has a password) returns the same `400` body and takes comparable time | Must | Recommended |
| IAA-006 | Resend issues a new link and revokes the previous pending one; revoke ends the pending link; remove (`DELETE /users/{id}`, existing) also revokes it; at most one pending link per (tenant, user) | Must | Recommended |
| IAA-007 | An administrator **cannot** set, reset or reveal the password of an existing account, and **cannot** issue a set-password link for an account that has a password or another active membership | Must (floor) | Recommended |
| IAA-008 | Suspending a member takes effect on the **next request** (membership check in `resolveTenantContext`, existing) **and, from Phase 1, ends that person's sessions whose active tenant is this tenant and drops their realtime sockets and rooms for this tenant**; the same on remove. A tenant ends only sessions whose active tenant is its own; an administrator can also end them on demand (`POST /users/{id}/sessions/revoke`, **built in Phase 1 part C**, AS_BUILT_P1C.md); a global session revocation is never exposed to a tenant (it would log the person out of other tenants) | Must | **Confirmed (ruling 2026-11-27, must-fix item 3)** |
| IAA-009 | A person cannot suspend, remove or demote **themselves** through the user API (existing `cannot_modify_self`); stepping down from administrator by revoking, expiring or removing one's own administrator assignment is governed by IAA-026 and is allowed while another administrator remains | Must (floor) | Confirmed (brief) for suspend, remove and demote of oneself through the user API; the administrator step-down part is superseded by the ruling of 2026-11-27 |
| IAA-010 | The user list shows status, roles (tenant scope), group count, last sign-in and password state (set or pending), never a hash, a token or another tenant's data | Must | Recommended |
| IAA-011 | An invite is refused when the email domain is outside the tenant's `inviteAllowedEmailDomains` (when set) or the seat limit (`users.max`, existing) is reached | Must | Recommended |
| IAA-012 | The Local provider hashes passwords with scrypt from `node:crypto` (parameters encoded in the stored string, `users.password_hash`; no new dependency), enforces the platform password floor (6.2, Access), uses the existing progressive throttle (ADR-010) and refuses to start in production while `MOCK_AUTH_ENABLED` | Must | Recommended |

### 4.2 Groups, assignments and administrator guards

| ID | Requirement | Priority | Status |
|---|---|---|---|
| IAA-020 | Groups are flat; create, rename, describe, delete; membership add and remove; a member must hold an **active** tenant membership; group membership alone grants nothing | Must | Confirmed (AUTHZ-006, AUTHZ-021) |
| IAA-021 | Group-role assignments (tenant or workspace scope, optional `expiresAt`) are created through the existing assignment API, with the escalation guard evaluated against **every** member of the group at the time (the actor if the actor is a member counts as self) | Must | Confirmed (brief); the all-members evaluation Recommended |
| IAA-022 | Adding a member to a group re-checks the escalation guard for each live assignment of the group (existing) **and** counts as a privileged grant when the group holds a privileged key (7.2) | Must | Recommended |
| IAA-023 | All grant-changing mutations of one tenant take one **tenant advisory lock** (`authz:{tenantId}`) and re-read inside it, so two concurrent requests cannot together produce an escalation neither would allow alone (12.1 TH-3) | Must | Recommended |
| IAA-024 | The tenant always keeps at least one active tenant administrator (`409 LAST_TENANT_ADMIN`, existing) and each workspace at least one workspace administrator (existing); the same guard covers group deletion, group member removal, role key removal, assignment revocation and expiry (including one's own) and membership suspension, and every refusal is audited | Must | Confirmed (brief; AUTHZ-010; refusal audit by ruling item 1) |
| IAA-025 | The last-administrator guard counts only administrators who can actually sign in (active user, active membership, assignment unexpired, assigned role still holding both keys) | Must | Confirmed (existing implementation `findTenantAdministratorIds`) |
| IAA-026 | **Last-administrator floor and voluntary step-down (rewritten by the ruling of 2026-11-27; replaces the self-lockout guard of the first draft).** An administrator MAY revoke, expire or remove their OWN administrator assignment (including by leaving an administrator group or by removing the two administrator keys from a role they hold) **provided at least one OTHER active tenant administrator remains after the mutation**. The existing `409 LAST_TENANT_ADMIN` guard, evaluated under the tenant advisory lock (IAA-023), is the floor and the only check, so two administrators stepping down concurrently can never leave none. Suspending or removing oneself as a member remains refused as today (`userPolicy.assertNotSelf`, `cannot_modify_self`). No `cannot_remove_own_administrator` refusal exists. A `LAST_TENANT_ADMIN` refusal is audited (`authz.last_admin_blocked`) | Must (floor) | **Confirmed (ruling 2026-11-27)** |
| IAA-027 | **Privileged-grant approval.** Granting a privileged key (3.3) needs a second administrator (7.2); the requester can never be the sole approver; the grantee can never approve; with no other eligible approver the single-administrator fallback applies and is audited | Must (floor once enabled) | Confirmed (brief: "define the mechanism"); the mechanism Recommended (O-1) |
| IAA-028 | Nobody can assign themselves, directly or through a group they belong to, a role containing a key they lack (existing SOD-3), with **no administrator exemption** for the self case (existing `self: true`) | Must (floor) | Confirmed (AUTHZ SOD-3) |

### 4.3 Custom roles

| ID | Requirement | Priority | Status |
|---|---|---|---|
| IAA-040 | A custom role is a tenant-owned set of **tenant-scope and workspace-scope** catalogue keys (never `platform.*`, never unknown keys, at least one key, at most the catalogue); it is evaluated by the existing key-based engine; the role name is never an input to any decision | Must | Confirmed (brief) |
| IAA-041 | **Grant-only-what-you-hold:** the author can include, add or clone only keys the author holds in the same scope; the only exception is the closed, code-constant list `ADMIN_GRANTABLE_WITHOUT_HOLDING = [approval.approve, approval.reject]` for a tenant administrator, applying to **others only, never to themselves**, and **every use is audited** (the audit entry names the exempted keys; D1 point 1) | Must (floor) | **Confirmed (brief; ruling (a) 2026-11-27)**; R4 and O-5 resolved |
| IAA-042 | Built-in roles are immutable (existing `built_in_role` 403) and cloneable; a clone is escalation-checked exactly like a create | Must | Confirmed (brief) |
| IAA-043 | Editing a role in use takes effect on the **next request** for every holder (permissions are resolved per request, no cache); the editor sees an **impact preview** (who is affected, which keys added or removed, which privileged keys) and confirms; every edit stores an immutable `role_revisions` row and a key diff in the audit entry | Must | Recommended (D1) |
| IAA-044 | **The add-check applies to edits:** a key may only be ADDED to a role if the editor holds it, or it is in the exemption list, the editor is a tenant administrator and the editor is not themselves a holder of the edited role through any path (never for themselves); an edit that only **removes** keys is allowed to any `role.manage` holder, subject to the last-administrator guard. **Every role edit writes one audit entry with the before and after key sets** (`role.updated`; metadata `added`, `removed`, and `exemptionKeysUsed` when the exemption applied) | Must | **Confirmed (ruling (b), 2026-11-27)** |
| IAA-045 | Optimistic concurrency: `PATCH /roles/{id}` carries `expectedVersion`; a stale edit is `409 ROLE_VERSION_CONFLICT` | Must | Recommended |
| IAA-046 | Delete is refused while assigned (`409 ROLE_IN_USE`, existing); a **reassign-and-delete** flow replaces the assignments with another role the actor may grant, in one transaction, under the same guards | Should | Recommended (D1) |
| IAA-047 | Role names are unique per tenant **case-insensitively after Unicode NFKC normalisation and whitespace collapse**, and never equal to a built-in name (reserved list) | Must | Recommended (D1) |
| IAA-048 | The permission picker is generated from the catalogue (`GET /permissions`), grouped by a code-defined `PERMISSION_GROUPS` map with a completeness check, never hand-listed; the server returns **advisory warnings** (inert workspace keys without `workspace.view`, review plus approve in one role, privileged keys) and rejects only unknown, platform or empty sets | Must | Recommended (D1) |
| IAA-049 | When the Approval policy sets `forbidReviewApproveRoleCombination`, a role holding `finding.review` and (`approval.approve` or `approval.reject`) cannot be created, edited into, or cloned (`409 POLICY_VIOLATION`); this never replaces the user-id SOD floor | Should | Recommended |

### 4.4 Policies (general)

| ID | Requirement | Priority | Status |
|---|---|---|---|
| IAA-060 | Four domains exist per tenant: `approval`, `access`, `scan`, `data`. Each has a **version**, a validated JSON of above-floor values, an immutable version history and an audit entry per change | Must | Confirmed (brief: four domains); the storage Recommended |
| IAA-061 | **Floors are code constants** in `@qmentisai/shared`; a stored value is never able to represent a value below its floor. Validation on write (Zod ranges whose bound is the floor) **and** re-evaluation on read (`computeEffectivePolicy` clamps and flags `clamped: [...]`); a write below the floor is `422 POLICY_BELOW_FLOOR` and audited | Must (floor) | Confirmed (brief) |
| IAA-062 | **Defaults equal today's behaviour:** with no policy row, with every flag off, and after an administrator saves the defaults, the behaviour of every existing endpoint, worker and screen is unchanged | Must | Confirmed (brief) |
| IAA-063 | Tighten-only inheritance: platform floor, then tenant, then workspace (Approval and Scan only); a workspace value is never weaker than the tenant's, a tenant value never below the floor; the effective value and its source (`floor`, `tenant`, `workspace`) are returned by the explainer | Must | Confirmed (brief) |
| IAA-064 | Writing a policy carries `expectedVersion` (`409 POLICY_VERSION_CONFLICT`); the response is the new version or `202` with an `admin_change_request` when the change is a **relaxation** (any value moving toward the floor) | Must | Recommended |
| IAA-065 | A policy that is **unsatisfiable** by current people (for example two approvals required where one eligible approver exists) is refused with `409 POLICY_UNSATISFIABLE` unless the request carries `acknowledgeUnsatisfiable: true` and the writer is a tenant administrator | Should | Recommended |
| IAA-066 | Policy values never contain secrets, credentials, free text read by a model, or user-supplied regular expressions | Must | Recommended |

The domain-specific requirements are the rows of section 6.2 (Approval IAA-080 to IAA-091, Access IAA-095 to IAA-105, Scan IAA-110 to IAA-117, Data IAA-120 to IAA-129). The rest follow.

### 4.5 Admin changes, provider seam, cross-cutting

| ID | Requirement | Priority | Status |
|---|---|---|---|
| IAA-130 | A privileged grant, a policy relaxation and a retention shortening create an `admin_change_request` instead of executing, when `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` is on; the original endpoint answers `202` | Must | Confirmed (brief: second-admin mechanism); details Recommended |
| IAA-131 | Eligible approvers hold `admin_change.approve` and are neither the requester nor the grantee; the decision is made by user id, never by role | Must (floor) | Confirmed (brief) |
| IAA-132 | Approval re-validates the whole operation at execution time (requester still holds what they hand out, escalation and administrator guards, floors, version, expiry) and runs in one transaction with its audit row and outbox row | Must | Recommended |
| IAA-133 | The stored operation is immutable and hashed; a request has exactly one terminal state; it expires after `adminChangeTtlHours` | Must | Recommended |
| IAA-134 | A database trigger refuses a decision by the requester or the grantee, and refuses any change of a terminal request | Must | Recommended |
| IAA-135 | With no eligible approver the change executes and is recorded as `admin_change.single_admin_waiver`; the UI shows the one-administrator banner; the waiver never applies to a self-grant | Must | Recommended (O-1) |
| IAA-140 | Authentication providers implement one contract and return an `AuthResult`; the only code that creates a tenant session is `sessions.tenant.issue`; authorization never reads `authMethod` or the provider | Must | Recommended (D7) |
| IAA-141 | The Local provider is the only production provider; the mock provider stays development-only and is refused in production (exists) | Must | Confirmed (existing) |
| IAA-142 | No table, endpoint, library or setting for SSO, SCIM or MFA exists until its own ADR is accepted; `mfaRequired = true` is rejected while no provider declares MFA | Must | Recommended (D7) |
| IAA-150 | Every mutation of a user, invitation, group, role, assignment, policy, override or admin change writes exactly one audit row in the same transaction; every safety refusal (escalation, last administrator, from Phase 1) writes a refusal row outside it; metadata is allow-listed | Must | Confirmed (brief: audited); the refusal rows Confirmed (ruling item 1, 2026-11-27) |
| IAA-151 | Every state change that other components must see writes an outbox row in the same transaction (section 10); user, group, role and role-assignment mutations publish the `identity.*` family with a validated ADR-011 envelope from Phase 1 | Must | Confirmed (brief: transactional outbox; ruling item 5, 2026-11-27) |
| IAA-152 | Every new route declares its audience, permission, rate-limit profile and Zod schemas in the route kit; every tenant route answers an identical 404 for another tenant's id; `tenantId` in input is a 400 | Must | Confirmed (brief) |
| IAA-153 | Side-effecting POSTs accept `Idempotency-Key`, except link-bearing routes, which must never be replayed from the idempotency store | Must | Confirmed (brief: idempotency keys); the exception Recommended |
| IAA-154 | DTOs come from allow-listed mappers; no Prisma model, password hash, token or token hash is ever returned | Must | Confirmed (CLAUDE.md) |
| IAA-155 | Navigation items are defined once in `@qmentisai/shared`; the new `policies` item needs `tenant_policy.view`; the UI checks no role name | Must | Confirmed (CLAUDE.md) |

## 5. Business rules

1. **Keys, never names.** Every decision uses permission keys through `can()`; no role name, no built-in role identifier and no group name is an input to authorization, to a policy, or to the UI (CLAUDE.md, AUTHZ-017). `TENANT_ADMINISTRATOR_KEYS` and `PRIVILEGED_PERMISSION_KEYS` are capabilities expressed as key sets.
2. **Deny by default for new people.** An invited member has no assignment, no group and therefore no permission (`resolveEffectivePermissions` returns nothing without assignments). Access arrives only through role assignments.
3. **Grant-only-what-you-hold** (IAA-041, IAA-028). The check is made on the **final key set** that a mutation would confer on the **final subject set**, never on role names: creating, editing, cloning, assigning to a user, assigning to a group (all members), adding a member to a group, reactivating or extending an assignment. The only exemption is the closed, audited list of D1 point 1, for others only, never for the actor themselves.
4. **Reviewer is never approver.** The Findings SOD (user ids over every reviewer of every round and every exception requester; service, UI projection and database trigger, `docs/AUTHORIZATION.md` 5.12) is a **floor of the Approval domain**: it has no field, no setting, no Admin or break-glass override and no role combination can bypass it.
5. **Strengthen-only, relative to the floor.** A tenant value may move anywhere between the floor and "stricter"; what it can never do is cross the floor. **Relaxing** a value the tenant itself had set stricter (moving toward the floor) is allowed but **needs a second administrator** when the module's approval flag is on (7.2); tightening is immediate. A workspace value may never be weaker than the tenant's effective value.
6. **The scan floor never shrinks.** The final scan task set is a superset of the deterministic floor (`computeFloor`, rules FL-1 to FL-5) and a subset of the pipeline's enabled types (scan-decisioning DEC-003). A Scan policy can **add** to what must run inside the enabled types and can require that certain types be **enabled** in a pipeline; it can remove nothing (6.2, Scan).
7. **A role edit is effective on the next request** because the engine reads current assignments and role keys per request and there is no permission cache (`docs/AUTHORIZATION.md` 16, "permission caching: not implemented"). If a cache is added later, its key must include a per-tenant `authz_epoch` bumped in the same transaction as every role, assignment, group-member and membership change (10).
8. **Sessions belong to a person, authority to a tenant.** Sessions are global (`sessions.user_id`, an `active_tenant_id`); a tenant action may end or refuse the person's use of **this** tenant (membership check on every request) but never ends their sessions in other tenants.
9. **Every privileged mutation is atomic with its audit row** (`audit.tenant.record(..., { tx })`; if the audit insert fails the change rolls back) and, where it must reach other components, with its outbox row (ADR-011).
10. **Refusals of safety rules are audited too** (escalation, last administrator, SOD in approvals, policy below floor; the first two from Phase 1), written outside the failed transaction, as `finding.approval_denied` is today.
11. **No secret ever enters a policy, an audit entry, a message or a log:** tokens are hashed, links are returned once and never stored in clear (including by the idempotency store), password hashes never leave the repository layer.
12. **Derived does not decide.** Cached effective policies, the access summary and impact previews are advisory; every enforcement point recomputes from the stored rows and the code floors.

## 6. Policy model

### 6.1 Mechanics (one design for four domains)

- **Floors are code.** `@qmentisai/shared/src/policy/floors.js` (new) exports frozen constants per domain, each with the reason and the enforcement point (tables in 6.2). A floor is **not a field**: it cannot appear in a request, a row or a DTO as a settable value.
- **Stored values are above-floor knobs.** Per domain a Zod schema (`.strict()`, `schemaVersion`) whose numeric bounds are the floor on one side and the platform ceiling on the other. Defaults equal today's behaviour (6.2 "Default").
- **Validated on write, re-evaluated on read.** The write path validates; every reader (services, workers, the explainer) calls `computeEffectivePolicy({ domain, tenantRow, workspaceRow })`, a pure function with no I/O that applies `strictest()` per field kind (min, max, union, logical-or), clamps any stored value that is weaker than the current floor (a floor can be raised by a release) and returns `{ values, provenance, clamped[] }`. A clamped value is flagged in the UI, logged once per version and audited as `policy.clamped` (system actor).
- **Versioned and immutable history.** `tenant_policies` holds the current row (`version`, `values`); each change inserts an immutable `tenant_policy_versions` row (insert-only, UPDATE/DELETE/TRUNCATE refused by trigger, like `audit_logs`).
- **Relaxation detection** is computed by comparing the new values with the current ones through the same `strictest()` order (a value is relaxed when the strictest of the two is the old value). A change that mixes tightening and relaxing is a relaxation.
- **Satisfiability** (IAA-065): before saving the Approval domain the service counts the people who could satisfy it in the workspaces it applies to; if the count is below what the rule needs it answers `409 POLICY_UNSATISFIABLE` with the counts (never names).
- **Flags** (default OFF, 17) **are a release gate, not a kill-switch** (owner decision of 2026-11-27, `AS_BUILT_P3D.md`, AUTHORIZATION decision 40): each domain has its own enable flag; with a flag off the policy routes answer the identical `404` and **no NEW policy can be written**, and a tenant with **no stored policy row** gets the floor-and-default policy, so nothing changes for it. A policy row that **already exists keeps being enforced** whatever the flag says: the readers read it, the database triggers (which never knew the flags) refuse a violating insert, and the DTO `effectiveLimits` show it, so the three layers agree. Switching a flag off therefore does **not** roll a policy back. The way back is the **reset** (6.4 point 7), which works with the flag off.

### 6.2 The four domains: floors, configurable values, defaults, enforcement

"Enforced today?" states honestly whether the existing code can already honour the value. **None of the policy values is enforced by any code today**, because no policy store exists; the column says what is needed to enforce it and how much work that is.

#### Approval and segregation of duties (`approval`, key `approval_policy.manage`, workspace overrides allowed)

**Floors (never loosened; code constants and where they are enforced today):**

| ID | Floor | Reason | Enforcement point |
|---|---|---|---|
| IAA-080 | The approver of a TP/FP review is never a reviewer of that finding in any round; the approver of an exception is never its requester nor any reviewer of the finding | SOD-1 to SOD-5 (`AUTHORIZATION.md` 5.8, Findings SPEC 5.6) | `isSodBlocked` and `decideStateOf` (`apps/api/src/modules/findings/policies/lifecycle.js`, in the Findings module, **not** in `@qmentisai/shared`), the approval service, the database trigger on `finding_approvals`. **Already enforced**; this module adds no code to it and adds a check that no policy field can express it |
| IAA-081 | Both TP and FP decisions need an approval (OD-2); a rejection needs a comment; no Admin, API key or role combination overrides SOD | Findings OD-2, SM-5 to SM-7 | the transition table (service and database). Already enforced |
| IAA-082 | Accepted risk expires within 180 days, suppression within 365 | `FINDINGS_LIMITS.acceptRiskMaxDays`, `suppressMaxDays` | request schema (`expiry_out_of_range`). Already enforced as constants; a policy may only lower them |
| IAA-083 | Nobody grants themselves a key they lack (SOD-3), and a privileged grant never has the requester as its only approver (once the approval flag is on) | `AUTHORIZATION.md` 5.8; IAA-027 | `assertCanGrant` (exists) and the admin-change service (new) |
| IAA-084 | An approval decision is made by a holder of `approval.approve` or `approval.reject` in the finding's workspace | catalogue | `authorize()` (exists) |

**Configurable above the floor** (defaults = today):

| ID | Field | Range | Default | Floor of the field | Enforced today? / what is needed |
|---|---|---|---|---|---|
| IAA-085 | `exceptionMaxDays.acceptRisk` | 1 to 180 | 180 | 180 is the ceiling | **Enforced (service, database, DTO)** since Phase 3 wave 2 (`AS_BUILT_P3B.md`): the trigger on `finding_exceptions` (wave 1), the Findings exception service (pre-check `409 POLICY_VIOLATION`, decision-time re-check `409 POLICY_TIGHTENED`) and `effectiveLimits` on the finding detail DTO |
| IAA-086 | `exceptionMaxDays.suppress` | 1 to 365 | 365 | 365 is the ceiling | **Enforced (service, database, DTO)**, as above (a suppression with no expiry is refused once its ceiling is below 365) |
| IAA-087 | `minRationaleChars`, `minJustificationChars` | 10 to 2000, 20 to 2000 | 10, 20 (`FINDINGS_LIMITS`) | the current minimums | **Enforced (service, database, DTO)**: triggers on `finding_reviews` and `finding_exceptions`, the review and exception services read the policy at submission, `effectiveLimits` serves the forms |
| IAA-088 | `requireApproveComment` | bool | false | rejection comment is already required | **Enforced (service, database, DTO)**: trigger on `finding_approvals`, the review and exception decision services, `effectiveLimits.requireApproveComment` |
| IAA-089 | `approvalsRequired.{tpDecision,fpDecision,acceptRisk,suppress}` | 1 to 2 **but the validator accepts only 1 until the Findings module supports a second approval** (`SUPPORTED_MAX_APPROVALS = 1` in code) | 1 | 1 | **Seam, not enforceable:** one `finding_approvals` row moves the state today. A second-approver flow is a Findings amendment (a new state or counter and a trigger extension); the field is reserved, rejected above the supported maximum, and the UI says so |
| IAA-090 | `forbidReviewApproveRoleCombination` | bool | false | today allowed with a UI warning (Q11) | **Enforced (service)** since Phase 3 wave 2: the role service refuses a custom role that would combine the keys (create, clone, edit) while the effective tenant policy says so (IAA-049); existing and built-in roles are not edited; the explainer reports `enforced: true` |
| IAA-091 | `adminChangeTtlHours` | 1 to 168 (a value above 72 is below the floor default) | 72 | 168 | **Service now** (the admin-change gate files a request with the effective lifetime; `IAAP-21`) |

Satisfiability: values above 1 for `approvalsRequired` and tighter limits are checked against the number of distinct holders of `approval.approve` in the affected workspaces minus the reviewers-excluded margin (IAA-065).

#### Access (`access`, key `access_policy.manage`, tenant only)

**Floors (platform, not tenant-configurable; stated so nobody believes otherwise):**

| ID | Floor | Reason | Enforcement point |
|---|---|---|---|
| IAA-095 | Password: minimum 12 characters, maximum 128, no composition rules, checked after Unicode NFKC, rejected if equal to the email local part or on a small built-in list of the most common passwords (list **to be chosen**; not in the repo) | users are **global**: one credential serves every tenant the person belongs to, so a tenant cannot be allowed to set a weaker or "stronger" rule for a credential it does not own (decision 1) | the Local provider (new). The number 12 is Recommended and **Open (O-6)** |
| IAA-096 | Sign-in and code-guess throttling is the platform's progressive throttle (ADR-010, `AUTH_THROTTLE_*`); **no hard lock** (Q24) | sign-in happens before any tenant is known; a per-tenant lock would let one tenant lock a person out of another | `createLoginThrottle` (exists) |
| IAA-097 | Absolute session lifetime and idle timeout can only be **shortened** per tenant, never exceed the platform values (`SESSION_TTL_SECONDS` 28800, `SESSION_IDLE_TIMEOUT_SECONDS` 3600 today) | platform floor of "no longer than the deployment allows" | Not enforced per tenant today (6.2 note) |
| IAA-098 | The membership check on every tenant request and the tenant-scoped session revoke | IAA-008 | exists / new |

**Configurable** (defaults = today):

| ID | Field | Range | Default | Enforced today? / what is needed |
|---|---|---|---|---|
| IAA-099 | `sessionMaxHours` | 1 to 8 (clamped to the platform value) | 8 | **Stored, not enforced** (Phase 4, owner ruling: per-tenant session limits are NOT wired). Validated, stored, versioned and shown by the explainer with `enforced: false` and the note "Saved, but nothing applies it yet: sessions still follow the platform limits." Session lifetime stays one global environment value read in `session-service.js`; enforcing it later needs `resolveTenantContext` to compare `session.createdAt` with the policy of the **active tenant** (a small change, no schema change). **The UI MUST show a visible `Not enforced yet` badge with plain copy on this setting (ruling (c), D4)** |
| IAA-100 | `sessionIdleMinutes` | 5 to 60 | 60 | **Stored, not enforced**, as above (against `session.lastSeenAt` once built) |
| IAA-101 | `mfaRequired` | bool | false | **Reserved, refused.** `requiresMfa({ audience: "tenant" })` returns false and no second-factor provider exists, so a body that NAMES the field is `422 POLICY_VALUE_NOT_SUPPORTED` (the shared `findReservedAccessValues` validator; also for `false`); the explainer shows it `supported: false`, `enforced: false` ("Not available yet"). The policy can never claim an assurance the platform cannot give |
| IAA-102 | `inviteAllowedEmailDomains` | up to 50 lowercase ASCII or punycode domains, no wildcards; empty = any | empty | **Enforced (service, database, DTO)** since Phase 4: `POST /users` and the resend refuse an invitee outside the list with `409 EMAIL_DOMAIN_NOT_ALLOWED` (exact match on the domain part, a subdomain is another domain, ASCII-lowercase only), the acceptance paths re-check it, a BEFORE trigger on `tenant_memberships` is the backstop, `GET /access/summary` shows the effective list |
| IAA-103 | `credentialLinkTtlHours` | 1 to 168 (a value above 72 is below the floor default) | 72 | **Enforced (service, database, DTO)** since Phase 4: a NEW link lives the effective lifetime (an issued link keeps its expiry); a trigger on `credential_setup_tokens` is the backstop, the 7-day CHECK stays the floor |
| IAA-104 | `invitationAcceptWithinDays` | null or 1 to 90 | null (never expires, as today) | **Enforced (service, DTO)** since Phase 4, lazily at acceptance, no job: a pending invitation older than N days, **counted from its ISSUANCE** (the instant of the latest invite, re-invite of a removed member or resend of the setup link; the redeemed link's own `created_at` on the setup-link path, `tenant_memberships.invitation_issued_at` on the accept route; a status change, a profile edit, a role change or any other write never moves it; AS_BUILT_P4C.md), cannot be redeemed or accepted (the generic failure of each path, audited `user.invitation_accept_denied` reason `policy_accept_window`). No database layer |
| IAA-105 | `privilegedAssignmentMaxDays` | null or 1 to 365 | null | **Enforced (service, database, DTO)** since Phase 4: creating, reactivating or extending an assignment (user or group, tenant or workspace scope, including an approved request executed by the admin-change service) of a role that holds ANY `PRIVILEGED_PERMISSION_KEYS` key needs `expiresAt <= now + N x 24 hours` (`409 POLICY_VIOLATION`); triggers on both assignment tables are the backstop; existing assignments are grandfathered |

**Not tenant-configurable, shown read-only with the reason:** password rules (IAA-095), sign-in throttling (IAA-096), session maximum above the platform value.

#### Scan (`scan`, key `scan_policy.manage`, workspace overrides allowed)

**Floors (the deterministic scan floor of `docs/modules/scan-decisioning/SPEC.md` 5.3 and its guards; none is a field):**

| ID | Floor | Enforcement point |
|---|---|---|
| IAA-110 | The final task set is a superset of `computeFloor(...)` and a subset of the enabled types; FL-1 manifests to `sbom` and `sca`, FL-2 code to `sast`, FL-3 any added, modified or renamed file to `secrets`, FL-4 change detection failed or truncated means every enabled type (fail closed), FL-5 a full run means every enabled type | `packages/shared/src/scan-decisioning/floor.js` and the decision worker (exist) |
| IAA-111 | The Secrets rule is `any_change` only (`strict` was removed by the owner, 2026-11-18) | `SECRETS_RULES`, the database CHECK (exist) |
| IAA-112 | A pull request from a fork never runs with credentials and a fork run is floor-only (`skipped_fork`); fork execution is `untrusted_fork` | scan-decisioning AG-1, executions rules (exist) |
| IAA-113 | The LLM agent can only add enabled types, never remove a floor type, and only after the tenant's consent (AP-6, `PUT /settings/ai`) | decision worker (exists). Consent is **not** duplicated here: the Scan and Data pages link to it |

**Configurable above the floor** (defaults = today):

| ID | Field | Values | Default | Effect and enforcement |
|---|---|---|---|---|
| IAA-114 | `alwaysRunScanTypes` | subset of `sbom`, `sca`, `sast`, `secrets` | `[]` | **Adds** to the floor, **inside the pipeline's enabled types** (a type the pipeline has not enabled is never added; the decision rule "never add a disabled type" stands). New floor-rule id `FL-P1` recorded in the decision record with the policy version used. Needs `computeFloor` to accept an optional `policyRequired` input and the decision record a `policy_version` column; this **amends scan-decisioning DEC-002** (the list of inputs of the pure function) and is listed in 18. Not enforced today |
| IAA-115 | `requiredPipelineScanTypes` | subset of the four types | `[]` | **Publish-time compliance:** a pipeline configuration that does not enable every required type is refused at publish and enable with `409 POLICY_VIOLATION` (`details.reason = required_scan_type_missing`, type names only); an existing non-compliant pipeline is **flagged, not changed and not blocked** in v1 (blocking runs would change today's behaviour; Open O-7) |
| IAA-116 | `forkPullRequestsMayRun` | bool | true | `false` locks every pipeline's fork policy at `skip` (`pipeline.manage_fork_policy` can no longer raise it). Enforced in the pipeline publish path |
| IAA-117 | `llmAgentEnabled` | bool | true | `false` makes every decision floor-only (`agent_status = not_configured`), a valid state of scan-decisioning D6. Enforced in the decision worker by reading the effective policy |

#### Data and retention (`data`, key `data_policy.manage`, tenant only)

**Floors:**

| ID | Floor | Reason | Enforcement point |
|---|---|---|---|
| IAA-120 | **The audit log is never purged and never edited** by any policy, purge job or role | Q18 (indefinite retention, no deletion job in v1); immutability triggers | triggers on `audit_logs` (exist); the purge job has no code path to it (checked by `IAA-S11`) |
| IAA-121 | **Findings and their history, reviews, approvals, assignments, remediation, verification, comments and exceptions are kept for the tenant's life** | Findings SPEC 7.6 | immutability triggers; the purge function for them exists only for tenant deletion (not reachable from a policy) |
| IAA-122 | A retention period can only be **shortened** from the platform value (which is today's value), never lengthened; the minimum is the floor below | ceilings are what the platform has committed to hold; extending would silently grow storage | Zod ranges and `computeEffectivePolicy` |
| IAA-123 | The API **never deletes** data for a policy: a policy is a versioned setting; deletion is performed by the purge job (6.5) | CLAUDE.md "no heavy work in the request"; ADR-011 | the data routes have no delete code path; checked by `IAA-S11` |
| IAA-124 | Platform retention that is not tenant data is out of tenant control: sessions (24 h after expiry, `SCHEDULER_SESSION_RETENTION_SECONDS`), `outbox_messages` and `processed_messages` (no purge exists yet, Open) | platform operations | n/a |

**Retention periods that exist today (verified in code) and what the policy may do with them:**

| Class | Today | Where | Tenant may set (shorten only) | Minimum (floor) |
|---|---|---|---|---|
| Execution logs | 90 days | `RETENTION_DEFAULTS.logRetentionDays`, `EXECUTION_LOG_RETENTION_DAYS`; purge built, **off** (`EXECUTION_RETENTION_PURGE_ENABLED=false`) | 7 to 90 | **Open (O-8)**; Recommended 7 days |
| Execution raw outputs (artifacts, scan evidence files) | 90 days | `artifactRetentionDays` | 7 to 90 | Open; 7 |
| Execution metadata (executions, tasks, attempts, scan results, items, events) | 13 months | `metadataRetentionMonths`; metadata purge behind a second flag `EXECUTION_RETENTION_PURGE_METADATA` | 3 to 13 months | Open; 3 |
| Generated report files | 30 days | `REPORTING_LIMITS.fileRetentionDays`; env `REPORTING_EXPORT_RETENTION_DAYS` 1 to 365 | 1 to 30 | 1 day |
| Report run rows | 13 months | `runRetentionMonths` | 3 to 13 | Open |
| Reporting rollups | 25 months | `rollupRetentionMonths` | 13 to 25 (a trend needs a year) | 13 |
| Finding evidence snippet | 90 days after the finding closes (`verified_fixed`, `false_positive`, `suppressed`) | Findings SPEC 7.6; **purge not built (D-F3)** | 7 to 90 | Open; 7 |
| Finding AI advisories | 90 days after close | same; **not built** | 7 to 90 | Open; 7 |
| Finding ingestion rows | 13 months | same; **not built** | 3 to 13 | Open |

All minimums are **Open (O-8)**: the repository has no legal or compliance minimum ("Data retention periods: not finalized", `OPEN_DECISIONS.md`), so no number below is a legal claim. Tenant-wide effect: the Reporting module's own retention constants become the **platform ceiling**; the tenant value lives in the policy.

**Configurable fields (IAA-125 to IAA-129):** `retention.executionLogsDays`, `retention.executionArtifactsDays`, `retention.executionMetadataMonths`, `retention.reportFilesDays`, `retention.reportRunMonths`, `retention.rollupMonths`, `retention.findingSnippetDays`, `retention.findingAdvisoryDays`, `retention.findingIngestionMonths`; defaults = the "Today" column; `purgeGraceHours` (24 to 168, default 72, 6.5). Region (6.6) and redaction (below) are not fields.

**Redaction configuration.** Redaction today is a **platform structural property** (`packages/shared/src/secret-redaction.js`, the reporting `report_*_v` views of ADR-015, ingestion-time redaction of findings). The repository has **no tenant-level redaction setting**. Recommended: **none in this release** (a tenant-supplied pattern is a regular-expression denial-of-service and a way to weaken redaction); the Data page states what is redacted structurally and links nothing. A later, add-only, literal-term list is noted as **Open (O-10)**.

### 6.3 Effective policy, tenant versus workspace, precedence (D3)

- `computeEffectivePolicy(domain, floorDefaults, tenantValues, workspaceValues?)` merges field by field with the field's strictness order: numeric caps and TTLs take the **minimum**, numeric minimums the **maximum**, sets of required items the **union**, booleans "must" the logical or, allow-lists the **intersection** (a workspace may narrow `inviteAllowedEmailDomains` only in a domain that allows overrides, which Access does not).
- **Workspace overrides** exist only for **Approval** and **Scan** (identity, sessions and retention are tenant-wide by nature: one credential, one session, one storage and one legal boundary). The workspace row stores only the fields it tightens; absent fields inherit.
- **Who (owner change of 2026-11-27, decision 39):** a workspace override is written with the TENANT key `approval_policy.manage` (Admin only), not with the workspace key `policy.manage`, which no route requires and which only Admin holds; reading needs the workspace `policy.view` (every built-in role). Manager reads the tenant policy with `tenant_policy.view` and cannot write anything. A workspace value can only tighten against the tenant's EFFECTIVE value (`422 WORKSPACE_WEAKER_THAN_TENANT`); dropping or loosening an override is a relaxation (second administrator). A workspace tightening that makes approvals unsatisfiable is blocked by IAA-065 (a documented no-op while `approvalsRequired` is capped at 1). **O-9 is RESOLVED** (16.8).
- **The explainer** (`GET /policies/effective`) returns per field: effective value, floor, tenant value, workspace value, `source`, `clamped`, and "enforced today: yes/no". The Policies screens render it (SCREENS T-60).
- **Caching.** Readers fetch two small rows by `(tenant_id, domain)` and `(tenant_id, workspace_id, domain)` per request; an optional Redis cache with key `qmentis:t:{tenantId}:policy:{workspaceId|-}:{domain}:{epoch}` and **TTL 30 seconds** (the bound of `AUTHORIZATION.md` Q17) may be added; the epoch is bumped by the `policy.updated` outbox event. **Correctness never depends on the event**: the write path bumps the row version, and no enforcement point trusts a cache older than 30 seconds.

### 6.4 Writes, relaxations and downgrade resistance

1. The writer sends `PUT /policies/{domain}` with `expectedVersion` and `changeNote` (5 to 500 characters).
2. The service validates, loads the current row `FOR UPDATE`, computes tighten/relax, checks satisfiability and floors.
3. **Tightening** commits at once: new version row, audit `policy.<domain>_updated` with before/after values, outbox `policy.updated`.
4. **Relaxation** (or a retention shortening, 6.5) creates an `admin_change_request` and answers `202`; a **second** administrator approves (7.2); the approval re-validates against the then-current version and floors and applies in one transaction.
5. With **one** administrator the single-administrator fallback applies (7.2).
6. A stored row below the floor (floor raised by a release, or a hand-edited row) is clamped on read, flagged, audited once, and the next write must repair it.

7. **Reset (Phase 3D).** `POST /policies/approval/reset` and `POST /workspaces/{id}/policies/approval/reset` (`approval_policy.manage`; body `{ expectedVersion, changeNote }`) set the stored values of the scope back to the floor defaults (an empty values object and a new version row). Undoing anything that was tightened is by definition a relaxation, so the reset goes through the **existing relaxation machinery**: a `policy_relaxation` admin-change request with empty `nextValues`, the base version, `reset: true`, a second administrator, the single-administrator waiver; answer `202 { requestId }`, `409 POLICY_VERSION_CONFLICT` on a stale `expectedVersion`, `409 POLICY_VERSION_CHANGED` at the approval if the version moved. A policy that already equals the defaults answers `200 { changed: false }` and writes nothing. The reset needs `IAA_ENABLED` only (**not** the policy flag, **not** the override flag): it is the way out. With `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` off no second administrator can exist in the deployment, so the reset is applied **directly** by the `approval_policy.manage` holder and **always** audited with `viaFlagOff: true` (a relaxing `PUT` stays refused `409` in that state). Audit `policy.approval_reset` / `policy.workspace_override_reset`, outbox `policy.updated`. Findings: the defaults apply at once; pending exceptions are not touched; approved ones were never touched (grandfathered).
8. **Expiry arithmetic is absolute time.** An exception expiry ceiling of `n` days is `n x 24` hours after `created_at`: `created_at + (n * interval '24 hours')` in SQL (trigger and the static floor CHECKs `4320 hours` and `8760 hours`) and `n * 86400000` ms in JavaScript (`@qmentisai/shared` `findings/expiry.js`), whatever the session time zone. Character limits count **Unicode code points** (not bytes, not UTF-16 units, not grapheme clusters); the deployment requires a **UTF8** database (migration and API start-up guards).
9. **Enablement scan (A6).** Turning `forbidReviewApproveRoleCombination` on answers `warnings { reviewApproveRoles[], truncated }` and `GET /policies/approval/role-combination-scan` lists the current roles that already combine `finding.review` with `approval.approve|reject` (custom and built-in, at most 100); nothing is ever stripped.

### 6.5 Retention policy to purge job (D5)

```mermaid
flowchart TD
  A[Administrator saves a retention policy] --> B{Shorter than the current effective period?}
  B -- no, same or longer up to ceiling --> C[Version row + audit + outbox policy.updated; effective_from = now]
  B -- yes, shortening --> P[Preview: counts per class that WOULD be deleted, read only]
  P --> D[Typed confirmation + admin_change_request for a second administrator]
  D --> E[Approved: version row, effective_from = approval time + purgeGraceHours]
  C --> F
  E --> F[Scheduler tick per tenant: purge_requested message with tenantId and policyVersion]
  F --> G[Purge worker: loads the tenant policy by tenant id, ignores any value in the message, re-validates floors, uses period at effective_from]
  G --> H[Batch delete per class via the existing repository functions or SECURITY DEFINER functions; counts only]
  H --> I[Audit data.retention_purge_completed with counts, system actor, same tenant]
```

- **Versioned setting, never deleted in the request.** The API stores the policy and emits an event; the purge runs in `apps/workers` (the scheduler worker for execution and reporting data, the findings worker for D-F3), behind the existing flag (`EXECUTION_RETENTION_PURGE_ENABLED`) and the new flags `FINDINGS_RETENTION_PURGE_ENABLED` (D-F3) and `DATA_POLICY_PURGE_ENABLED`, all default false. A message alone never enables a purge (the pattern of `createExecutionRetentionHandler`).
- **Per-tenant periods.** Today the periods are process-wide environment values read by one platform-level pass over all tenants. The policy adds a per-tenant override: the purge pass reads `tenant_policies` for each tenant and uses `min(platform value, tenant value)`. The platform value remains the ceiling when no row exists, so the **default behaviour is unchanged**.
- **Grace period.** A shortening takes effect at `effective_from = approval time + purgeGraceHours` (default 72). Until then the previous period applies and the change can be reverted by writing the longer period again (a lengthening, up to the platform ceiling, needs no approval). After the purge has run, deleted data is **not recoverable**; the UI says so before confirming.
- **Dry run.** `POST /policies/data/preview` returns, per class, the **count and oldest-date** of rows older than the proposed period (bounded `COUNT` queries over tenant-scoped indexes, 5 second statement timeout, cached 60 seconds); it never writes and never returns row content.
- **Audit and observability.** The job writes one audit entry per tenant per run (`data.retention_purge_completed` or `_failed`, counts only), platform log lines with counts only, and a metric.
- **D-F3 (ruling (d), 2026-11-27).** The Findings retention purge job is **built as part of Phase 6 (Data and retention), not before**, as an explicit Phase 6 deliverable with its **own flag `FINDINGS_RETENTION_PURGE_ENABLED`** (default false); it calls the four existing `SECURITY DEFINER` functions with a per-tenant period. **Nothing in Phases 1 to 5 depends on it**, and until Phase 6 the 90-day Findings retention (Findings SPEC 7.6) stays unenforced, as today.
- **Out of reach on purpose:** audit logs, outbox, processed messages, sessions (IAA-124).

### 6.6 Data residency (D5): a seam, not a feature

Residency is **not real in this release.** No region exists in the repository. Recommended shape: a platform-owned attribute **`tenants.data_region`** (nullable text), set by the Root Console when it provisions the tenant, validated against a platform-supported list `SUPPORTED_DATA_REGIONS` (a code constant, empty until the owner supplies it), **displayed read-only** on the Data page and **enforcing nothing** (no routing, no storage decision, no check). A tenant administrator cannot change it (changing a region is a data migration, not a setting). The UI copy is exactly: "Region: <value or Not set>. This is a label. QmentisAI does not yet store or process data by region, so this value does not restrict where your data is held." The column and the Root Console field are **outside this module's migration** (platform side); the Data page degrades to "Not set". **Open (O-11):** whether to build real residency later; this document makes no claim of it.

## 7. Workflows

### 7.1 Invite, set password, first sign-in (Local provider; D6)

```mermaid
sequenceDiagram
  participant A as Administrator (user.manage)
  participant API as API
  participant DB as PostgreSQL
  participant P as Invitee (no session)
  A->>API: POST /users {email, name} (no Idempotency-Key replay for the link)
  API->>DB: tx: lock seats, upsert global user (no hash), membership invited, token row (sha256 only), audit user.invited, outbox identity.user.invited
  API-->>A: 201 {user, invitation: {setupLink, expiresAt}} Cache-Control no-store (link shown ONCE)
  A-->>P: out of band (copy link) or, later, the email transport
  P->>API: POST /auth/credential-setup/redeem {token, password} (fragment link, public, auth rate limit)
  API->>DB: tx: hash lookup, check unused/unexpired/bound/no existing hash, set password hash, status pending to used, membership active, audit user.password_set + user.invitation_accepted
  API-->>P: 200 {ok} (no session; the person signs in)
```

- **New email, no account:** token issued, link returned once. **Existing account:** no password can be set; the response has the **same shape** (a link of purpose `accept` that opens "sign in to accept"), the invitee sees the pending invitation after sign-in as today (`GET /me/invitations`). The administrator cannot tell the two cases apart.
- **The link** is `<origin>/accept-invitation#t=<token>`; the token is in the **fragment** (never sent to a server, never in an access log or Referer) and the page POSTs it.
- **Re-invite** of a pending member issues a new token and revokes the previous; **revoke** and **remove** revoke tokens in the same transaction; a **suspended** member's pending link is revoked.
- **Cross-tenant invitation acceptance is closed at the token binding, in Phase 1 (ruling (e), 2026-11-27; 12.1 TH-8).** A token and an invitation are bound to **tenant_id + user_id + email_normalized**; acceptance verifies all three **and that the signed-in account IS that user**; a token or invitation of tenant A can never attach an account to tenant B (the accept route resolves the invitation by the session user and the path tenant, never by an email alone, and a mismatch is the same generic failure). Email verification (a transport that proves control of the address) is a **pre-GA gate** (O-3): production enablement of the link flow (`IAA_LOCAL_CREDENTIALS_ENABLED`, default false) stays **Open (O-3)** but the gate **must be closed before general availability**; it is not optional.
- **First sign-in:** the normal `POST /auth/login`; throttling per ADR-010; the session is minted by the existing `sessions.tenant.issue` with `authMethod = "local"`.

### 7.2 Admin-change approval (privileged grants, policy relaxations, retention shortening; IAA-130 to IAA-139)

1. **Trigger.** A request is an `admin_change_request` when it would (a) confer a privileged key (3.3) by assignment, group membership or role edit, (b) relax a policy (6.4), or (c) shorten a retention period (6.5). The original endpoint answers **`202`** with `{ requestId, status: "pending" }` instead of executing; the **operation is stored validated and immutable** (`operation jsonb`, `operation_hash`).
2. **Eligible approvers** = active holders of `admin_change.approve` in the tenant, **excluding the requester and the grantee** (the person who would receive the key).
3. **Decision.** `POST /admin-change-requests/{id}/approve|reject` (`admin_change.approve`). Approval **re-validates everything** at execution time (the requester must still hold what they asked to hand out, the escalation guard, the last-administrator guard, floors, version, expiry) and executes in one transaction with the audit entry and outbox row; a failed re-validation marks the request `failed` with a stable code and executes nothing. A request expires after `adminChangeTtlHours` (default 72) without effect.
4. **SOD, three layers** (the Findings pattern): the service compares user ids (`decided_by` is neither `requested_by` nor `subject_user_id`); the UI computes `canDecide` and `cannotDecideReason` per caller; a **database trigger** refuses the update if `decided_by_user_id` equals `requested_by_user_id` or `subject_user_id`. A refusal is `403 FORBIDDEN` (`details.reason = separation_of_duties`), audited as `admin_change.approval_denied`.
5. **One-administrator tenant (the fallback).** If there is **no eligible approver** (the requester is the only active holder of `admin_change.approve`, or every other holder is the grantee), the change **executes immediately** and is recorded as `admin_change.single_admin_waiver` with the reason `no_eligible_approver`; the Users and Policies pages show a persistent banner "Your organisation has one administrator: privileged changes are not second-person approved. Add a second administrator." The waiver **never** applies to a self-grant (SOD-3 holds: the requester can never be the grantee) and the escalation guard still applies in full. Rationale: the alternative (always require two) locks a new tenant out of creating its second administrator; a platform-assisted bypass is rejected because Support never bypasses approval (Q21). **Open (O-1)** whether a tenant may opt out of the waiver by contract.
6. **Default.** Behind `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` (default OFF). With it off, a privileged grant behaves as today (immediate, escalation-guarded). **Turning it on is the one deliberate exception to "defaults equal today"**, because the brief makes the second-administrator rule a floor; the owner decides in O-1 whether it is on at release.

### 7.3 Custom-role lifecycle (D1)

1. **Create or clone** (`POST /roles`, `cloneFromRoleId`): keys validated against the catalogue, escalation checked on the actor, name normalised and checked against reserved and existing names, role plus `role_revisions` row 1 plus audit in one transaction.
2. **Edit**: `expectedVersion`; added keys must be held by the editor (exception list only); the **impact preview** (as built `POST /roles/{id}/impact`, counts only; see 9.2) lists affected users and groups (counts always; names only to holders of `user.view`), added and removed keys, privileged keys and warnings; adding a privileged key to a role **in use** is a privileged grant (7.2).
3. **Delete**: blocked while assigned (`ROLE_IN_USE`), or **reassign-and-delete** with a replacement role under the guards; the role row is removed, `role_revisions` and the audit keep the history (revisions carry plain ids, no foreign key).

### 7.4 Group and assignment races (IAA-023)

Every grant-changing mutation (assignment create, update, revoke; group member add; role key addition; membership status change; group delete) runs `SELECT pg_advisory_xact_lock(hashtext('authz:' || tenantId))`, re-reads the actor's effective permissions and the target sets inside the lock, then evaluates the guards. This serialises the add-member / assign-role pair described in 12.1 TH-3 and costs one lock per tenant for low-frequency admin writes. The existing `tenant-admins:{tenantId}` lock stays for the administrator count.

## 8. Data model

One additive migration per phase (17); every new tenant-owned table carries `tenant_id` first in its keys and composite foreign keys to `(tenant_id, ...)`, the pattern of the Findings and Reporting migrations. No existing table changes meaning. **Nothing below is built.**

### 8.1 New tables

| Table | Key and columns | Constraints and indexes | Phase |
|---|---|---|---|
| `credential_setup_tokens` | `id uuid`, `tenant_id`, `user_id`, `purpose` (`set_password`, `accept_invitation`), `email_normalized`, `token_hash` (sha-256 hex), `status` (`pending`, `used`, `revoked`, `expired`), `created_by_user_id`, `created_at`, `expires_at`, `used_at`, `revoked_at` | composite FK `(tenant_id, user_id)` to `tenant_memberships`; `UNIQUE (token_hash)`; **partial unique** `(tenant_id, user_id) WHERE status = 'pending'` (one pending link); CHECK `expires_at > created_at` and `expires_at <= created_at + interval '7 days'`; index `(expires_at)`; used, revoked and expired rows purged 90 days after the change by the platform session-purge pass (not tenant policy) | 1 |
| `admin_change_requests` | `id`, `tenant_id`, `kind` (`privileged_grant`, `policy_relaxation`, `retention_shortening`), `status` (`pending`, `approved`, `rejected`, `expired`, `withdrawn`, `failed`), `requested_by_user_id`, `subject_user_id` null (grantee), `operation jsonb` (a validated discriminated union, no secrets), `operation_hash`, `reason` (5 to 500), `created_at`, `expires_at`, `decided_by_user_id`, `decided_at`, `decision_note`, `executed_at`, `failure_code` | composite FKs to memberships for the three user columns; CHECK `status` transitions by trigger (only `pending` can change; terminal rows immutable); **trigger: `decided_by_user_id` is neither `requested_by_user_id` nor `subject_user_id`** (the third SOD layer); index `(tenant_id, status, created_at desc)`; kept for the tenant's life | 1 |
| `role_revisions` | `tenant_id`, `role_id` (plain uuid, no FK so history outlives the role), `version`, `name`, `description`, `permission_keys text[]`, `created_by_user_id`, `created_at`, `change_kind` (`created`, `cloned`, `updated`, `deleted`) | PK `(tenant_id, role_id, version)`; insert-only (UPDATE, DELETE, TRUNCATE refused by trigger) | 2 |
| `tenant_policies` | PK `(tenant_id, domain)` with `domain` in (`approval`, `access`, `scan`, `data`); `version int >= 1`, `schema_version int`, `values jsonb`, `effective_from timestamptz`, `updated_by_user_id`, `updated_at` | CHECK `jsonb_typeof(values) = 'object'` and `octet_length(values::text) <= 16384`; FK to `tenants` (restrict); one row per tenant and domain, created on the first save (**no row = floor and defaults**) | 3 |
| `workspace_policy_overrides` | PK `(tenant_id, workspace_id, domain)` with `domain` in (`approval`, `scan`) by CHECK; same value columns | composite FK `(tenant_id, workspace_id)` to `workspaces` (cascade); same size CHECK | 3 |
| `policy_versions` | PK `(tenant_id, scope_key, domain, version)`; `scope_key` is `'tenant'` or the workspace id (the `scope_key` pattern of the assignment tables); `values`, `created_by_user_id`, `created_at`, `change_note`, `admin_change_request_id` null | insert-only by trigger; kept for the tenant's life | 3 |

### 8.2 Changes to existing tables

| Table | Change | Why |
|---|---|---|
| `users` | `password_changed_at timestamptz null` (the columns `password_hash` and `email_verified_at` exist); `password_hash` stores a self-describing scrypt string | Local provider |
| `roles` | `version int not null default 1`, `name_normalized text` (NFKC, case-folded, whitespace-collapsed) with `UNIQUE (owner_key, name_normalized)` replacing exact-name uniqueness for custom roles; reserved-name check in code | D1 |
| `scan_decisions` | nullable `policy_version int` and `policy_rules text[]` (the rule ids that a policy added, `FL-P1`) | Scan policy provenance on an immutable record (Phase 5) |
| `tenant_memberships` | none (invitation expiry is checked lazily against `created_at`) | |
| `sessions` | none; a new store method revokes `WHERE user_id = ? AND active_tenant_id = ?` (index `active_tenant_id` exists) | tenant-scoped session revoke |
| `tenants` (platform) | **outside this module:** `data_region text null` (6.6) | seam |

### 8.3 Reserved shapes, **not built** (so the seam is real but nothing drifts)

`identity_providers(id, tenant_id null, kind local|oidc|saml, display_name, status, config_secret_ref, jit_provisioning, enforce_sso, created_by, created_at)`; `user_identities(id, tenant_id, user_id, provider_id, subject, email_at_link, linked_at, last_login_at, unlinked_at)` with `UNIQUE (provider_id, subject)` and a composite FK to `tenant_memberships`; `scim_credentials(id, tenant_id, secret_ref, created_at, revoked_at)`. No migration creates them in this module (D7).

### 8.4 Retention of the module's own data

Policies, policy versions, role revisions and admin-change requests: the tenant's life (a governance record, like the Findings history). Credential tokens: 90 days after terminal state. The audit entries: never purged.

## 9. API contract

REST under `/api/v1` (tenant audience, session cookie, tenant from the session only), the standard envelope with `meta.correlationId`, Zod `.strict()` on params, query and body (a supplied `tenantId` is `400`, as in every tenant route), route kit, DTO mappers, cursor or `page`/`pageSize` pagination as the existing list routes. Rate-limit profile per route in the last column (`read`, `write`, `auth`; limits in `RATE_LIMIT_*`). **Idempotency-Key:** accepted on create and approve POSTs except where the response carries a secret (marked "no replay"): the idempotency store replays stored 2xx responses (`API_STANDARDS.md`), so a link-bearing route must not use it.

### 9.1 Users and invitations (extends `modules/users`)

| Endpoint | Permission | Notes | Limit |
|---|---|---|---|
| `GET /users` | `user.view` (exists) | adds filters `role`, `group`, `lastLoginBefore` (**built**; `hasPendingInvitation` is **not built**: the DTO's `invitation.status` carries the state). Each row carries the DTO fields of the next row | read |
| `GET /users/{userId}` | `user.view` (exists) | DTO (list, detail and the invite/suspend/activate answers) adds, **all built**: `passwordState` (`set`, `pending`, `none`), `invitation { status, expiresAt }` (this tenant's setup-link state), and, computed server-side from this tenant's assignment and group tables (two queries per page, no N+1; `AS_BUILT_P3FIX.md`): `tenantRoles [{ id, name }]` (roles held at TENANT scope directly or through a group of this tenant, active and unexpired only, workspace-scope roles excluded, distinct, sorted by name, at most 20), `tenantRolesTruncated` (more than 20), `groupCount` (groups of this tenant), `holdsPrivilegedAccess` (any `PRIVILEGED_PERMISSION_KEYS` key through those roles). Never a hash, token or link | read |
| `POST /users` | `user.manage` (exists, extended) | `{ email, name }`; `201 { user, invitation: { setupLink, expiresAt, kind } }`, `Cache-Control: no-store`; same shape for new and existing accounts; **no replay**; `409 CONFLICT` already a member; `403 ENTITLEMENT_REQUIRED`/`QUOTA_EXCEEDED` (seats, exists); `422 EMAIL_DOMAIN_NOT_ALLOWED` | write, plus 50 per actor per hour |
| `POST /users/{userId}/invitation/resend` | `user.manage` | new link, previous revoked; only for `invited` members; `409` otherwise; **no replay** | write, 5 per target per hour |
| `POST /users/{userId}/invitation/revoke` | `user.manage` | ends the pending link; the membership stays `invited` | write |
| `PATCH /users/{userId}` | `user.manage` (exists) | `{ status: active|suspended }`; refused on self (`cannot_modify_self`), on the last administrator (`LAST_TENANT_ADMIN`) | write |
| `DELETE /users/{userId}` | `user.manage` (exists) | removes the membership, cancels pending links; same guards | write |
| `POST /users/{userId}/sessions/revoke` | `user.manage` | ends the person's sessions whose active tenant is **this** tenant; returns `{ revoked: n }` | write |
| `GET /users/{userId}/effective-permissions` | `user.view` (exists, audited per Q16) | unchanged | read |
| `POST /auth/credential-setup/redeem` | public | `{ token, password }`; `200 { ok: true }` or the single generic `400 INVITATION_INVALID`; per-IP `auth` limit and a per-token-hash failure counter (progressive, like ADR-010); **no replay** | auth |
| `GET /access/summary` | `user.view` and `role.view` | counts by membership status; holders of privileged keys (names, only for `user.view`); single-administrator flag; users with no assignment; assignments expiring within 14 days; members whose last sign-in is older than 90 days | read |

### 9.2 Groups, roles and assignments (extends the existing modules)

| Endpoint | Permission | Notes | Limit |
|---|---|---|---|
| `GET/POST/PATCH/DELETE /groups`, `/groups/{id}`, `GET /groups/{id}/members`, `PUT/DELETE /groups/{id}/members/{userId}` | `group.view` / `group.manage` (exist) | adds the advisory tenant lock, privileged-grant routing (202) and the audited last-administrator refusal; `GET /groups/{id}` adds `assignmentCount` | read / write |
| `GET/POST/PATCH/DELETE /role-assignments`, `/workspaces/{id}/role-assignments` | exist | `POST` may answer `202` (privileged grant); `privilegedAssignmentMaxDays` enforced; guards as in 4.2 | read / write |
| `GET /permissions` | `role.view` (exists) | adds per key `group`, `privileged: bool`, `hints: [{ kind, key }]` (advisory: `needs_view`, `inert_without_workspace_view`) | read |
| `GET /roles`, `GET /roles/{id}` | `role.view` (exist) | DTO adds `version`, `keyCount`, `assignmentCount` (tenant-wide counts only), `reserved: bool` | read |
| `POST /roles` | `role.manage` (exists) | `{ name, description, permissions? , cloneFromRoleId? }`; `403 ROLE_ESCALATION` (`missingCount` only); `409` name taken or reserved (`details.field = name`); `409 POLICY_VIOLATION` (IAA-049) | write |
| `PATCH /roles/{id}` | `role.manage` (exists) | `{ expectedVersion, name?, description?, permissions? }`; `409 ROLE_VERSION_CONFLICT`; may answer `202` when it adds a privileged key to a role in use | write |
| `POST /roles/{id}/impact` (**built**; the SPEC's draft name was `/impact-preview`) | `role.view` | `{ permissions? }` against the current set; returns counts and key names only: `{ affected: { users, groups }, addedKeys, removedKeys, privilegedAddedKeys, usersGainingPrivilegedKeys, usersLosingKeys, notGrantableKeys, requiresApproval, warnings[] }`; **never names a person** (the draft's `holders` list is not built); read-only, bounded to 10,000 assignments (`422 PREVIEW_TOO_LARGE` beyond) | read |
| `POST /roles/{id}/reassign-preview` (**built**, `AS_BUILT_P3FIX.md`) | `role.manage` **and** `role_assignment.manage_tenant` (as the action) | `{ replacementRoleId }`; read-only (nothing written, no audit row, no lock); what reassign-and-delete WOULD do: `moves` (counts by scope and kind), the NAMED affected `members [{ userId, name, email, via: direct\|group, groupName, scope: tenant\|workspace, workspaceName, gainsPrivileged }]` (at most 200; `total`, `truncated`), `gainingPrivileged { keys, users }`, `outcome` (`ready`, `needs_approval`, `refused`) and the first `refusal { status, code, reason, message, missingKeys?, missingCount?, assignmentCount? }` the action would answer with (grant rule with the key NAMES, last administrator, workspace refusals, 422 cap). Same validation functions as the action. Flag-off: the identical 404 | read |
| `POST /roles/{id}/reassign-and-delete` (**built**; reassign-and-delete is its own route, not a body on `DELETE`) | `role.manage` and `role_assignment.manage_tenant` | `{ replacementRoleId, expectedVersion?, reason? }`; one transaction; 200 `{ deleted, replacementRoleId, moved, merged }` or 202; at most 500 assignments (422) | write |
| `DELETE /roles/{id}` | `role.manage` (exists) | `409 ROLE_IN_USE` (counts in `details`) | write |
| `GET /roles/{id}/revisions` | `role.view` | newest first, keys and diff | read |

### 9.3 Policies

| Endpoint | Permission | Notes | Limit |
|---|---|---|---|
| `GET /policies` | `tenant_policy.view` | all four domains: `{ domain, version, values, floors, defaults, effective, clamped, enforcement }` | read |
| `GET /policies/{domain}` | `tenant_policy.view` | one domain; `domain` in `approval`, `access`, `scan`, `data` | read |
| `PUT /policies/{domain}` | the domain's manage key | `{ expectedVersion, values, changeNote, acknowledgeUnsatisfiable? }`; `200` applied (tightening), `202 { requestId }` (relaxation or shortening), `422 POLICY_BELOW_FLOOR`, `409 POLICY_VERSION_CONFLICT`, `409 POLICY_UNSATISFIABLE`; unknown fields `400`; `Idempotency-Key` accepted | write |
| `POST /policies/{domain}/validate` | the domain's manage key | dry run: `{ valid, errors[], relaxation: bool, unsatisfiable?, diff }`; writes nothing | read |
| `GET /policies/{domain}/versions` | `tenant_policy.view` | history with writer display name, note, diff | read |
| `GET /policies/effective?domain=&workspaceId=` | `tenant_policy.view`, or `policy.view` in that workspace when `workspaceId` is given | the explainer (6.3) | read |
| `POST /policies/data/preview` | `data_policy.manage` | `{ retention: {...} }` returns per class `{ affectedRows, oldestAt }`; bounded; 5 second statement timeout | read |
| `POST /policies/approval/reset`, `POST /workspaces/{workspaceId}/policies/approval/reset` | `approval_policy.manage` | **Phase 3D** `{ expectedVersion, changeNote }`: the stored values back to the floor defaults; a relaxation (`202`), `200 { changed: false }` at the defaults; needs `IAA_ENABLED` only (works with the policy flag off); see 6.4 point 7 | write |
| `GET /policies/approval/role-combination-scan` | `tenant_policy.view` | **Phase 3D** the roles that already combine review and approve: `{ ruleEnabled, reviewApproveRoles[{ roleId, name, kind, keys, assignmentCount }], total, truncated }` (cap 100), read-only; needs the policy flag | read |
| `GET /workspaces/{workspaceId}/policies/approval`, `GET .../versions` | `policy.view` (workspace) | **as built (Phase 3 wave 1; the paths differ from the first draft `policy-overrides`)**: the override of one workspace of the caller's tenant; another tenant's workspace is the identical 404 | read |
| `PUT /workspaces/{workspaceId}/policies/approval` | `approval_policy.manage` (**tenant key**, owner change) | `{ values, expectedVersion, changeNote }`; only the overridable fields; tighter than the tenant only (`422 WORKSPACE_WEAKER_THAN_TENANT`); a loosening or a drop is `202` (relaxation request). No `DELETE`: an empty `values` is the removal and is a relaxation. Needs `IAA_WORKSPACE_OVERRIDES_ENABLED` | write |

### 9.4 Admin-change requests and identity providers

| Endpoint | Permission | Notes | Limit |
|---|---|---|---|
| `GET /admin-change-requests?status=` | `admin_change.approve`, or the requester sees their own | each row carries `canDecide` and `cannotDecideReason` for the caller | read |
| `GET /admin-change-requests/{id}` | same | operation summary (no secret, no password) | read |
| `POST /admin-change-requests/{id}/approve` and `/reject` | `admin_change.approve` | reject needs a comment; `403 FORBIDDEN` `separation_of_duties`; `409 ADMIN_CHANGE_NOT_PENDING`; `410 ADMIN_CHANGE_EXPIRED`; re-validation failure `409` with a stable `details.reason` | write |
| `POST /admin-change-requests/{id}/withdraw` | the requester | | write |
| `GET /identity-providers` | `user.view` | read-only list; today `[ { id: "local", kind: "local", status: "active" } ]` | read |

### 9.5 Errors (stable codes)

Existing and kept: `FORBIDDEN`, `RESOURCE_NOT_FOUND`, `UNAUTHENTICATED`, `CONFLICT`, `LAST_TENANT_ADMIN`, `ROLE_IN_USE`, `ROLE_ESCALATION`, `ENTITLEMENT_REQUIRED`, `QUOTA_EXCEEDED`, `RATE_LIMITED`, `IDEMPOTENCY_CONFLICT`, `VALIDATION_FAILED`. **Proposed additions to `@qmentisai/contracts`:** `POLICY_BELOW_FLOOR` (422), `POLICY_VERSION_CONFLICT` (409), `POLICY_UNSATISFIABLE` (409), `POLICY_VIOLATION` (409), `ROLE_VERSION_CONFLICT` (409), `ADMIN_CHANGE_NOT_PENDING` (409), `ADMIN_CHANGE_EXPIRED` (410), `EMAIL_DOMAIN_NOT_ALLOWED` (422), `EMAIL_NOT_VERIFIED` (409), `INVITATION_INVALID` (400, the one generic redeem failure), `PREVIEW_TOO_LARGE` (422). Refusals that reuse `FORBIDDEN` with `details.reason`: `cannot_modify_self`, `separation_of_duties`, `built_in_role`, `self_escalation`. 403 bodies never name a permission key (Q13), **with one owner-confirmed exception (2026-11-27): the clone refusal (`POST /roles/{id}/clone`, which needs `role.manage`) answers 403 `ROLE_ESCALATION` with `details.missingKeys` and `missingCount`**; `POST /roles` and `PATCH /roles/{id}` refusals carry only `missingCount`. The reassign preview (200, `role.manage` + `role_assignment.manage_tenant`) also lists `missingKeys` in its `refusal`, while the action's own 403 keeps the count only. 404 versus 403 follows `AUTHORIZATION.md` 5.9: another tenant's or an unknown id, role, group, user, request, policy: identical `404`; tenant-scope collections without the key: `403`; a visible resource without the key: `403`.

`docs/api/` snapshots, OpenAPI and `parity-accepted.json` are regenerated in the same work item (`pnpm contract:snapshot`, `pnpm contract:parity`); the module adds about 28 operations to the current 170.

## 10. Events and asynchronous work

All through the transactional outbox in the mutation's transaction (ADR-011); versioned envelope, `.strict()` payloads, validated at producer and consumer, idempotent handlers (`processed_messages`), ownership re-validated by the consumer, **no secret, token, hash or password in any payload**. **None of these exists today** (R8); the user, group, role and role-assignment events are **Phase 1 must-fix item 5** (ruling 2026-11-27), the others arrive with their phase.

| Message (kind) | Producer to consumer | Effect |
|---|---|---|
| `identity.user.invited` v1 (event) `{ userId, invitationKind }` | users service to notification worker | logs now; a future transport sends the link **only if** it can obtain the token from the transport request, never from the event (the token is not in the message) |
| `identity.user.suspended` / `.removed` v1 (event) | users service to the API realtime listener | **Phase 1 must-fix item 3:** end that person's sessions whose active tenant is this tenant and disconnect their sockets, leaving this tenant's rooms (the existing `onSessionRevoked` only handles whole-session revocation; a tenant-scoped variant is new; sessions and sockets of other tenants are never touched) |
| `identity.role.updated` / `.deleted`, `identity.role_assignment.created` / `.revoked`, `identity.group_member.added` / `.removed` v1 (event) | services to the realtime listener | re-validate rooms (the AUTHORIZATION section 9 list) |
| `identity.admin_change.requested` / `.decided` v1 (event) | admin-change service to the notification worker | events only (no notification module) |
| `policy.updated` v1 (event) `{ domain, scopeKey, version }` | policy service to API listeners | bump the optional policy cache epoch |
| `maintenance.retention.purge_requested` v1 (job, platform) `{ policyVersionHint? }` | scheduler worker per tenant | the purge worker (6.5): loads the policy by tenant id and ignores any value in the message |
| `maintenance.credential_tokens.purge_requested` v1 (job, platform) | scheduler | deletes terminal tokens older than 90 days |

Flags: every producer and consumer is OFF by default (17); nothing is queued while the flag is off.

## 11. Frontend requirements (screens in `SCREENS.md`)

Feature folders under `apps/tenant-web/src/features/`: `users/`, `groups/`, `roles/`, `policies/`, `admin-changes/` (each `components/ pages/ hooks/ services/ schemas/ stores/ constants/ index.js`; `features/directory` is the existing picker service). Navigation is defined once in `@qmentisai/shared`: existing items `users` (`user.view`) and `roles` (`role.view`) stay; **new items** in the Administration group: `policies` (`tenant_policy.view`, tenant scope, route `/policies`) and, inside Users, a Groups tab (not a nav item). The workspace layout's existing `policies` item (`policy.view`, `/workspaces/:id/policies`) becomes the home of the **workspace overrides** (screen T-62). TanStack Query owns server state, Zustand only UI state (the picker filter, the open sheet), URL params carry filters and pages; every data view has loading, empty, error and unauthorized states; **no role name is ever checked**; the UI hides or disables for usability, the backend enforces. Server-computed projections drive the UI (`canDecide`, `cannotDecideReason`, `enforced`, `clamped`, `warnings`): the client never re-implements a rule.

## 12. Security and privacy

### 12.1 Threat analysis

"Test family" names the checks proposed for ADR-008 area 21 (15.2). "Control" is the property that must hold; where it is today's behaviour that is said.

| ID | Threat | Path | Control | Test family |
|---|---|---|---|---|
| TH-1 | Privilege escalation through roles | create, edit or clone a role containing keys the author lacks; add a key to a role the author already holds | `assertCanGrant` on the final added set; clone checked like create; edit of a held role re-checked as self (exists); exemption list closed (R4); advisory tenant lock | `IAA-S03` |
| TH-2 | Escalation through groups | add oneself or a friend to a group with strong assignments; assign a strong role to a group one belongs to | group member add checks every live assignment (exists); group assignment checked against every member and the actor; privileged grants routed to approval | `IAA-S03` |
| TH-3 | Assignment race | two concurrent requests (add member, assign role) each pass alone | tenant advisory lock `authz:{tenantId}` and re-read inside it (IAA-023); a test runs the two requests in parallel | `IAA-S03` |
| TH-4 | Self-grant | assign oneself, or via a group, a role with extra keys | `self: true` has no administrator exemption (exists) | `IAA-S03` |
| TH-5 | Abuse of the decision-5 exemption | an administrator hands `approval.approve` to a colluding user, or to themselves | closed code-constant exemption list (ruling (a)); others only, never to self; every use audited; the approval keys are **not** in the privileged set (O-13, still Open), so the audit entry of the assignment carries `grantsApprovalKeys: true` and the access summary lists every holder; the SOD floor still protects each decision | `IAA-S03`, `IAA-S12` |
| TH-6 | Lockout | remove, demote or suspend the last administrator; two administrators step down or remove each other concurrently; an administrator steps down while alone | the last-administrator floor under the advisory lock (serialised, IAA-026): a step-down is allowed only while another active administrator remains after the mutation, and the count includes only able-to-sign-in administrators; the refusal is audited | `IAA-S04` |
| TH-7 | Invitation token theft or guessing | link read from logs, Referer, browser history, proxy, the idempotency store; brute force | 256-bit random; sha-256 at rest; single use; short expiry; **fragment** link; `Cache-Control: no-store`; never logged (the logger redaction list gains `setupLink`, `token`); route excluded from idempotent replay; per-IP and per-token-hash throttling; the redeem body is never in `request-logger` | `IAA-S06` |
| TH-8 | Pre-registration and invitation hijack; cross-tenant invitation acceptance | an administrator of tenant A creates an account for a victim's address, sets the password through their own link, later accepts tenant B's invitation as that account; a token of tenant A replayed against tenant B | **closed at the token binding in Phase 1:** the token is bound to tenant_id + user_id + email_normalized, acceptance verifies all three and that the signed-in account is that user, so no token or invitation of one tenant can attach an account to another; administrators never learn whether an account exists (IAA-002); email verification is a **pre-GA gate** (O-3), enabled-in-production decision stays Open | `IAA-S06` |
| TH-9 | Takeover through an administrative reset | an administrator issues a set-password link for an existing active person | impossible by design: the redeem refuses any account with a password or another active membership (IAA-007) | `IAA-S06` |
| TH-10 | Tenant crossing | another tenant's user, role, group, assignment, policy, request or workspace by id; `tenantId` in a body; tenant-scoped session revoke ending other tenants' sessions | tenant from the session only; every repository query carries `tenantId` and composite FKs (ADR-003); `DAL-` checks per function; the session revoke is `WHERE active_tenant_id = ?` | `IAA-S01`, `DAL-` |
| TH-11 | Stale authorization | a suspended member keeps working; a changed role not applied; a policy cache served after a change | membership checked on **every** request (exists); no permission cache; policy cache TTL 30 s plus epoch and row version; realtime listener drops rooms | `IAA-S07`, `IAA-S09` |
| TH-12 | Policy downgrade | lower a policy then abuse; edit the row directly; floor raised by a release | floors in code, ranges bounded by floors, **clamp on read**, relaxation needs a second administrator, immutable version history, audit | `IAA-S08` |
| TH-13 | Policy lockout | a policy that no one can satisfy; a required scan type that no pipeline enables | satisfiability check (IAA-065); non-compliance flagged, not blocking (O-7); versions revertible | `IAA-S08`, `IAA-S10` |
| TH-14 | Audit tampering or omission | refusals unlogged; change committed without its audit row; secrets in audit metadata | strict in-transaction audit (exists); refusal actions (12.4); metadata allow-lists with a canary test; triggers on `audit_logs` (exist) | `IAA-S12` |
| TH-15 | Destroying evidence through retention | shorten retention to purge records an investigation needs; forge a purge message for another tenant | audit and findings history are floors; shortening needs second-administrator approval, typed confirmation and a grace period; the purge worker ignores any tenant or period in the message and loads the policy by tenant id; flags default off | `IAA-S11` |
| TH-16 | Identity-provider confusion (future) | JIT or email-based linking attaches an IdP identity to an existing person; mock provider in production; downgrade from SSO to local | seam rules (D7): link only by verified email **and** a tenant-verified domain, or admin-initiated; JIT creates inert memberships; `MOCK_AUTH_ENABLED` refused in production (exists); the session carries `authMethod` but authorization never reads it | `IAA-S14` |
| TH-17 | SCIM escalation (future) | a SCIM client adds people to a group that holds strong assignments | SCIM maps to users and groups only, never roles; privileged groups need an admin change | design only |
| TH-18 | Credential brute force | guessing passwords or tokens | progressive throttle per account and IP (ADR-010, exists); redeem throttle | `IAA-S06` |
| TH-19 | Confusable role names | a custom role called "Admin", "Admin " or a homoglyph | NFKC and case-folding, reserved built-in names, control and zero-width characters stripped | `IAA-S03` |
| TH-20 | Information disclosure | email of a person who belongs to other tenants; hash or token in a DTO; effective-permission explain | tenant view = membership (exists); allow-listed DTO mappers; explain is audited (Q16) and needs `user.view`; counts rather than names unless `user.view` | `IAA-S13` |
| TH-21 | Approval bypass | approve one's own request; replay an approval; approve after the approver lost the key; swap the operation after approval | three SOD layers; operation immutable and hashed; re-validation at execution; request terminal after one decision | `IAA-S05` |
| TH-22 | Cross-tenant cache | policy or role data served to another tenant | tenant in every cache key; keys built by one helper | `IAA-S09` |

### 12.2 Tenant isolation (ADR-003)

Every query carries the trusted tenant id; workspace-scoped rows validate the workspace's tenant by composite foreign key; messages carry the tenant but handlers load by tenant and id and ignore body values; cache keys, advisory locks and storage paths include the tenant. Cross-tenant support access stays outside this module.

### 12.3 Privacy

Emails and names are personal data already stored; this module adds none except the `invitation` state. Audit metadata carries ids, enums, counts and key diffs; an email is recorded only in `user.invited` (as today) and never in refusal entries.

### 12.4 Audit actions (new names, `resource.verb`; all in `audit/actions.js`)

Existing: `role.created|updated|deleted`, `role_assignment.created|updated|revoked`, `user.invited|activated|suspended|removed|invitation_accepted`, `group.created|updated|deleted|member_added|member_removed`, `auth.login|logout|tenant_switched`, `tenant.llm_consent_changed`, `tenant.reporting_timezone_changed`.

**New:** `user.invitation_resent`, `user.invitation_revoked`, `user.password_set`, `user.sessions_revoked`, `role.cloned`, `authz.escalation_denied` (targetType role, assignment, group), `authz.last_admin_blocked`, `authz.exemption_used` (the exemption of IAA-041, with the keys), `admin_change.requested`, `admin_change.approved`, `admin_change.rejected`, `admin_change.withdrawn`, `admin_change.expired`, `admin_change.failed`, `admin_change.approval_denied`, `admin_change.single_admin_waiver`, `policy.approval_updated`, `policy.access_updated`, `policy.scan_updated`, `policy.data_updated`, `policy.workspace_override_set`, `policy.workspace_override_removed`, `policy.approval_reset`, `policy.workspace_override_reset` (Phase 3D; metadata `reset: true`, `viaFlagOff: true` on the direct path), `policy.workspace_override_updated`, `policy.floor_violation_denied`, `policy.clamped`, `data.retention_purge_completed`, `data.retention_purge_failed`.

**Safe metadata per action:** ids, enums, counts, key diffs (`added`, `removed`), policy `before` and `after` **values** (no secret exists in a policy), policy version, request id, reason code. **Never:** a token, a link, a password or hash, a free-text justification of someone else, a regular expression, another tenant's id. Entries carry the correlation id and IP as today. Refusal entries are written outside the failed transaction.

## 13. Observability

Pino logs with correlation id for every refusal reason code (`escalation`, `last_admin`, `sod`, `below_floor`, `unsatisfiable`, `invalid_token`), never a token. Metrics: invitations issued and redeemed, redeem failures by reason, admin-change requests by status and age, waiver count, policy writes by domain, clamps, purge counts per class per tenant, purge duration. Alerts (Recommended): spike of `invalid_token`, any `single_admin_waiver`, any `policy.clamped`, an `admin_change_request` pending beyond 48 hours, a purge failing twice.

## 14. Dependencies

`@qmentisai/shared` (catalogue, roles, policy floors, effective-policy function), `@qmentisai/contracts` (errors, message types), `@qmentisai/db`, `@qmentisai/infra` (outbox, Redis). Modules: authz, audit, users, groups, roles, role-assignments, entitlements (seats), findings (policy readers, D-F3), pipelines (publish-time checks), scan decisioning (policy input), executions and reporting (retention constants). **New runtime dependency: none** (scrypt is `node:crypto`; Zod, Express, Prisma exist). Every later provider library (OIDC, SAML, SCIM, TOTP, an email client) is a **new dependency to be justified in its own ADR**; none is added now.

### Non-functional requirements (targets are Recommended and **measured, not asserted**)

| ID | Requirement |
|---|---|
| IAA-160 | Policy reads add at most 2 indexed single-row queries to a request that needs them; effective-policy computation is a pure in-memory function (p95 under 5 ms, measured) |
| IAA-161 | Role impact preview completes within 2 seconds for 10,000 assignments or answers `422 PREVIEW_TOO_LARGE` |
| IAA-162 | Password hashing runs with a cap on concurrent hashes per process (default 4) so sign-in cannot exhaust memory; parameters tuned to roughly 250 to 500 ms on the target host (**not verified**; OWASP scrypt minimums to be re-checked when built) |
| IAA-163 | The purge job is batch-limited and idempotent; one tenant's failure does not stop the pass |
| IAA-164 | Every screen meets `DESIGN_SYSTEM.md` section 5 contrast, keyboard operation and non-colour-only status; screen-reader review is **not verified** until a person does it |
| IAA-165 | With every flag off, the request path, the workers and the screens are byte-for-byte today's behaviour (IAA-062) **for a tenant with no stored policy**. A policy that was stored while a flag was on keeps being enforced with the flag off (release gate, not kill-switch; 6.1, `AS_BUILT_P3D.md`); the reset is the rollback |

## 15. Acceptance criteria and proposed security suite

### 15.1 Acceptance

- [ ] With every IAA flag off, `pnpm test:security` passes unchanged and no existing endpoint answers differently.
- [ ] A user without `role.manage` cannot create, edit or clone a role; a user with it cannot include a key they lack (except the closed list), also through clone, edit, group assignment, assignment to themselves and a concurrent add-member and assign pair.
- [ ] The tenant keeps an administrator under concurrent removals and concurrent step-downs; an administrator may revoke, expire or remove their own administrator assignment while another administrator remains, and is refused with `409 LAST_TENANT_ADMIN` (audited) when none would remain; suspending or removing oneself is refused.
- [ ] A privileged grant needs a second administrator when two exist; the requester, the grantee and a user without `admin_change.approve` cannot approve; a database-level insert that violates this fails.
- [ ] A policy value below a floor is refused on write and clamped and flagged on read; a relaxation needs approval; with no policy row the behaviour equals today's.
- [ ] A scan policy never removes a floor type; the final task set is a superset of `computeFloor` (property test) and inside the enabled types.
- [ ] The Approval policy cannot express reviewer equals approver; the Findings SOD tests still pass.
- [ ] A redeemed token cannot be redeemed again, is bound to tenant and email, never appears in a log, the audit log, the idempotency store or a DTO, and an existing account's password cannot be set through it.
- [ ] The data routes never delete; the purge job deletes only within the tenant's policy period for the classes in the list, never audit data, and ignores a tenant or period supplied in a message.
- [ ] Another tenant's id on every new route answers the same `404` as an unknown id.
- [ ] Every mutation writes its audit row in the same transaction; every refusal writes a refusal row.
- [ ] `docs/api` snapshots regenerated, `pnpm contract:parity`, lint, build and prettier pass.

### 15.2 ADR-008 area 21 (Identity and Access Administration), added 2026-11-27 (owner-approved)

The wording is in `docs/decisions/ADR-008-SECURITY-REGRESSION-SUITE.md` item 21 (the SPEC's proposed wording narrowed to what Phases 1 and 2 test; the properties of Phases 3 to 6 are marked "activated when built"). **Out of scope:** password quality beyond the floor, UI appearance, performance numbers.

Check families (ids reserved, counts set in `apps/api/test/security/helpers/identity-admin/expected.js` by the per-part manner of area 20): `IAA-S01` tenant isolation; `S02` permission matrix; `S03` escalation, clone, groups, races, names; `S04` last administrator (floor, concurrent step-down, step-down allowed while another remains); `S05` admin-change SOD; `S06` invitation tokens and credentials; `S07` sessions and suspension; `S08` policy floors and relaxations (activated when Phase 3 is built); `S09` effective policy, inheritance and cache keys (Phase 3); `S10` scan policy over the floor (Phase 5); `S11` data policy and purge (Phase 6); `S12` audit completeness and metadata; `S13` DTO no-leak; `S14` provider seam. **Phases 1 and 2 test S01 to S07, S12, S13 and S14** (part `IAAD`, `iaa-d-checks.js`, adds `IAAD-01` to `IAAD-13` for the users DTO access summary and the read-only reassign preview: S01, S02, S03, S04, S12, S13) (S03 includes the exemption, the edit add-check and the per-edit audit; S06 includes the token binding and cross-tenant acceptance; S07 includes tenant-scoped session and socket revocation). Plus `DAL-` checks (area 10 pattern) for each new tenant-scoped repository function, and the in-process database checks for the triggers (`IAADB-` family: admin-change SOD trigger, immutability of versions and revisions, token uniqueness).

## 16. Decisions and open points for your ruling

Each decision keeps its original question, options and recommendation; the owner's ruling of 2026-11-27 (16.0) approved every recommendation as proposed, with the amendments below. Sub-points marked **Recommended** inside D1 to D7 are approved with their decision; they are requirements for the phase that builds them. Anything outside D1 to D7 (O-1 to O-14) keeps its own status in 16.8.

### 16.0 Owner ruling of 2026-11-27 (**Confirmed**)

**Decisions D1 to D7: APPROVED AS PROPOSED**, with these amendments:

- **(a) Grant rule (resolves R4, D1 point 1 and O-5).** Grant-only-what-you-hold, plus a **code-constant, others-only, audited exemption of EXACTLY `approval.approve` and `approval.reject`** (the recommended closed list `ADMIN_GRANTABLE_WITHOUT_HOLDING`): never to oneself, every use audited.
- **(b) D1 role edits.** Role edits are audited (one action per edit, with the before and after key sets) and the add-check applies: a key may only be ADDED if the editor holds it, or it is in the exemption list for a tenant administrator and not for themselves.
- **(c) D4.** Settings that are stored but not enforced yet MUST be marked as such IN THE UI (a visible `Not enforced yet` badge with plain copy) as well as in the docs.
- **(d) D5.** The Findings retention purge job (D-F3) is BUILT AS PART OF the Data and retention phase (Phase 6), not before: an explicit Phase 6 deliverable with its own flag `FINDINGS_RETENTION_PURGE_ENABLED`.
- **(e) D6.** The cross-tenant invitation-acceptance risk is closed AT THE TOKEN BINDING in Phase 1 (token bound to tenant_id + user_id + email_normalized; acceptance verifies all three and that the signed-in account IS that user; a token or invitation of tenant A can never attach an account to tenant B). Email verification is tracked as a **pre-GA gate**: O-3 stays Open as to production enablement but is a gate that must be closed before general availability, not optional.

**Must-fix in the build (Phase 1 unless noted):** (1) audit escalation refusals and last-administrator refusals; (2) the token-binding fix of (e); (3) tenant-scoped session AND realtime-socket revocation when a membership is suspended or removed (a tenant ends only sessions whose active tenant is its own); (4) reconcile the stale workspace-scope `policy.view` / `policy.manage` keys: **keep the keys, they become the workspace-override keys of Phase 3; correct their catalogue descriptions and every document that implies they do something today; no behaviour change**; (5) outbox events for user, group, role and role-assignment mutations (the `identity.*` family of `AUTHORIZATION.md` section 9, validated envelope per ADR-011).

**Last-administrator guard is the floor; stepping down is allowed.** An administrator may revoke, expire or remove their OWN administrator assignment provided at least one OTHER active tenant administrator remains (the existing `409 LAST_TENANT_ADMIN` guard under the tenant advisory lock). Suspending or removing oneself stays refused (`userPolicy.assertNotSelf`). IAA-026 is rewritten accordingly; the brief-derived wording "an administrator cannot strip their own admin" is superseded everywhere (SPEC 4.1, 4.2, 12, 15, 17, SCREENS).

**Build scope.** Phase 1 (identity core) and Phase 2 (custom roles). **Policy Phases 3 to 6 are NOT built yet and stop for a report.**

**Resolved by the ruling:** R4, R6, O-5 and the D1 to D7 questions. **Re-stated, still Open:** O-3 (production enablement; pre-GA gate). **Unchanged and still Open:** O-1, O-2, O-4, O-6 to O-14 (the ruling does not address them; 16.8).

### D1. Custom-role authoring model and in-use handling (**APPROVED 2026-11-27**, amendments (a) and (b))

**Question.** How are keys picked, who may author or edit what, and what happens when a role in use is edited, renamed or deleted?

**1. Grant-only-what-you-hold versus the implemented administrator exemption (conflict R4).**

| Option | What | For | Against |
|---|---|---|---|
| A. Keep the exemption as built (open-ended: an administrator may include any tenant or workspace key for others) | `findUngrantableKeys` returns nothing for `isTenantAdministrator` unless `self` | Matches Confirmed decision 5 and the shipped behaviour | The brief's absolute rule is not met in text; and "tenant administrator" is any holder of the two keys through any role, including a custom role that holds far less than the Admin bundle, yet such a holder may mint keys it does not hold |
| **B. Strict hold rule plus a closed, named exemption list (Recommended)** | The actor must hold every key they include or add, **except** `ADMIN_GRANTABLE_WITHOUT_HOLDING = ["approval.approve", "approval.reject"]` for a tenant administrator, never for themselves | Meets the brief's constraint and decision 5 together; observable behaviour for the built-in Admin is **identical** (Admin holds every other key); a custom administrator role can no longer mint keys it lacks; auditable constant | A change to `findUngrantableKeys` (small) and a test for the list; a custom "administrator" role loses today's wider reach (arguably a fix) |
| C. Absolute rule, no exemption | no one can grant `approval.approve` unless they hold it | simplest statement | **Breaks decision 5**: the default Admin cannot approve, so nobody could ever create an approver role; owner reversal needed |

**Recommendation: B.** **Status: Confirmed (ruling (a), 2026-11-27): option B with the exemption list closed to exactly the two approval keys, never to oneself, every use audited; Confirmed decision 5 stands, now with a code-constant list.**

**2. Who may edit a role that holds keys the editor lacks.** Options: (A) anyone with `role.manage` may remove keys (today; additions are held-checked); (B) the editor must hold **all** keys of a role to change anything; (C) hold-all only for key changes. **Recommendation: A, with the additions rule of point 1 (Confirmed, ruling (b): the add-check applies to every edit and every edit is audited with before and after key sets).** Removing keys lowers privilege (an `Admin`-equivalent can already revoke assignments); (B) would stop a legitimate administrator renaming a Lead-style role holding approval keys (the Admin bundle lacks them). Removal remains guarded by the last-administrator guard. **Confirmed (ruling 2026-11-27).**

**3. Key picking.** The catalogue is the only source (`GET /permissions`): 22 tenant and 40 workspace keys after the module, platform keys never offered. The picker groups by a code-defined `PERMISSION_GROUPS` map (the wireframe T-16 groups: Workspace, Repository, Pipeline, Execution, Finding, Review and Approval, Remediation, Policy, Report, Integration, Users and Roles, Settings, Audit) with a completeness check that every catalogue key belongs to exactly one group (so a new key cannot ship ungrouped). **No dependency or implication rules exist in the repo** (the engine is a flat union), **but practical dependencies exist**: a workspace key held without `workspace.view` grants nothing usable (the resolver returns a workspace only when `workspace.view` is held); `*.manage` keys are useful with the matching `*.view`; `finding.assign` needs an assignee with `finding.remediate`. **Recommendation:** advisory **hints** from a code table (never auto-add, never block), returned by the server in `warnings[]` and `GET /permissions`; only unknown, platform and empty sets are errors (as today). **Scope:** a role holds tenant-scope and workspace-scope keys in one list; the assignment scope decides where each applies (existing, `AUTHORIZATION.md` 5.7); the editor shows the two scopes in separate sections and tells the author that tenant keys are ignored when the role is assigned in a workspace. **Recommended.**

**4. A role in use is edited.**

| Option | What | For | Against |
|---|---|---|---|
| **A. Edit in place, immediate effect, with impact preview, confirmation, revision history and optimistic concurrency (Recommended)** | the next request of every holder sees the new keys (no cache); `role_revisions` row; audit diff | matches today's behaviour (`AUTHORIZATION.md` 5.6: "edits apply to all holders immediately"); no new state | a mistaken removal hurts at once (mitigated by the preview, by revisions the editor can restore from, and by the lockout guards) |
| B. Copy-on-write versions; assignments pinned to a version and migrated explicitly | safe rollout | the engine and `role_permissions` assume one current key set; two live versions of one role break "the role in the assignment table" and the union semantics; a tenant-wide migration step | large change to a Confirmed engine |
| C. Draft then publish with a second administrator | maximum control | slows routine edits; reuses the admin-change machinery | heavy for edits that only tighten |

Adding a **privileged** key to a role **in use** goes through the admin-change approval (7.2); other additions are immediate. **Recommended: A.**

**5. Rename.** Allowed; the id is the identity, the name is a label; the audit entry records the before and after; assignments and users are unaffected. The slug `key` is fixed at creation (it is not an input to any decision). **6. Delete.** Blocked while assigned (`ROLE_IN_USE`, exists); **reassign-and-delete** replaces the assignments in one transaction under the escalation, last-administrator and approval guards; no soft delete (revisions and audit keep the history; a deleted role id appears in old audit rows as a plain id, which is the existing convention). **7. Name uniqueness and built-in names.** Unique per tenant after NFKC, case-folding, whitespace collapse and removal of control and zero-width characters (`name_normalized`); built-in names (`Admin`, `Manager`, `Lead`, `Security Analyst`, `Dev Lead`, `Developer`, `Guest / Viewer`, and their slugs) are **reserved** for custom roles; today `UNIQUE (owner_key, name)` is case-sensitive and a tenant can create a custom role named `Admin` (different owner key). **8. Engine and cache.** Today: none, per-request resolution (`resolveFor`), so a changed role is seen at the next request; `roles.version` is for concurrency and history, **not** for cache invalidation. If permission caching is introduced (open in `AUTHORIZATION.md` 16), the key must include a per-tenant `authz_epoch` bumped in the writing transaction; **not built here**. **9. Clone.** Copies the keys of any visible role (built-in or own) into a new custom role named by the author; the escalation check runs on the copy exactly as on a create; a built-in clone is **not linked** to the source (later release changes to a built-in bundle do not flow into the clone; the UI says so); the revision records `clonedFrom`. All **Recommended**.

### D2. Explicit hard floors per policy domain (**APPROVED 2026-11-27**; Approval domain floors and the three-layer enforcement **Confirmed 2026-11-27** in `APPROVAL_SOD_DESIGN.md`, built in Phase 3 wave 1)

**Question.** What can never be loosened, where is it enforced, what is configurable above it, with ranges and defaults that equal today's behaviour?

| Option | What | Verdict |
|---|---|---|
| **A. Floors as code constants; stored values are above-floor knobs; validated on write and re-evaluated (clamped, flagged) on read (Recommended)** | 6.1, 6.2 | A stored row can never express a value below the floor; a release that raises a floor takes effect without a data migration; the clamp makes a hand-edited or stale row harmless; defaults equal today's behaviour so the module is inert until used |
| B. Floors as database rows editable by the platform | a platform admin sets floors | a second configuration surface and a new way to weaken the platform; floors are product guarantees and belong in reviewed code |
| C. Validate on write only | simplest | a stored value below a raised floor, or a direct database edit, would be honoured |

**Floors per domain** (the full tables are in 6.2): **Approval and SOD:** reviewer is never approver and requester is never approver (service, projection, database trigger); both TP and FP need approval; rejection needs a comment; exception expiry within 180 and 365 days; no self-grant and no sole self-approval of a privileged grant; approval needs the approval keys. **Access:** password floor and throttling are platform (users are global); session values can only be shortened; the membership check on every request. **Scan:** the deterministic floor FL-1 to FL-5 (never reduced), `any_change` for Secrets, fork pull requests never with credentials and floor-only, the LLM agent only adds and only with consent. **Data:** audit never purged or edited; findings history kept for the tenant's life; periods can only be shortened from today's values; the API never deletes. **Configurable and defaults:** the tables of 6.2 (each default equals the value the code uses today, which is why a tenant that never saves a policy sees no change). **Honest limits:** `approvalsRequired` above 1 and `mfaRequired` true are **rejected** until the platform can honour them; session values, invite domains and several Approval values are **stored but not enforced** until the small changes named in 6.2 are made, and each such setting carries the visible `Not enforced yet` badge in the UI (amendment (c)). **Recommendation: A. Status: Confirmed (ruling 2026-11-27).**

### D3. Tenant versus workspace policy scope and precedence (**APPROVED 2026-11-27**; the Approval application **Confirmed 2026-11-27 with the Manager change**: workspace overrides are written by the tenant administrator with `approval_policy.manage`, `policy.manage` is Admin only, built in Phase 3 wave 1)

| Option | What | Verdict |
|---|---|---|
| **A. Tighten-only inheritance; workspace overrides only for Approval and Scan (Recommended)** | platform floor, then tenant, then workspace; the stricter wins per field | consistent with the hierarchy (Tenant, Workspace) and the existing workspace key `policy.manage`; a workspace can never weaken what the tenant decided; Access (one credential, one session) and Data (one storage and legal boundary) are tenant-wide by nature |
| B. Workspace may override freely | most flexible | defeats the tenant floor; a Manager could weaken approvals |
| C. Tenant only, no overrides | simplest | the wireframe's workspace Policies screens (T-37, T-38) would have nothing to edit; a team that needs stricter handling cannot have it |

**Effective policy** is computed by one pure function (6.3), shown by the explainer with provenance per field (floor, tenant, workspace), and cached with a 30-second bound and a version epoch. **Recommendation: A. Status: Confirmed (ruling 2026-11-27).** Whether the workspace Policies screens of the wireframe (severity gates, SLA, suppression rules) belong here stays with the future Policies and governance module (the second half of O-9, unchanged); Manager's `policy.manage` is **resolved** (removed, decision 39).

### D4. Access policy versus the existing workspace membership model (**APPROVED 2026-11-27**, amendment (c))

**What the repository's membership model governs today** (read from the schema and services): `tenant_memberships` is the **gate** (status `invited`, `active`, `suspended`, `removed`; every request checks it); `user_role_assignments` and `group_role_assignments` are **access** (scope, expiry, role); `workspace_members` is a **roster for display** ("Access itself comes from role assignments", `organization.prisma`; creating a workspace-scope user assignment also creates the row; group-derived members have none); sessions are **global per person**. The access policy therefore must **not** be a second membership or roster system. It governs only what none of those govern.

| Setting | Governed today by | Access policy adds | Enforceable today? |
|---|---|---|---|
| Who may be in the tenant | membership status, seat limit | allowed invite email domains | No (trivial to add at `POST /users`) |
| How long an invitation stays usable | nothing (never expires) | link TTL (new link), accept-within days | link TTL: new flow; accept-within: lazy check |
| Which roles a person receives | assignments and the escalation guard | nothing new (the guard already limits who can grant what); a **maximum lifetime for privileged assignments** | Yes: `expiresAt` exists |
| Session lifetime and idle timeout | global environment values | per-tenant shortening | **No**: needs a check in `resolveTenantContext` |
| MFA | nothing for tenants (`requiresMfa` false) | `mfaRequired` | **No**: no factor exists; the validator rejects `true` |
| Password rules | nothing (mock provider) | **platform floor only**, because users are global | with the Local provider |
| Failed-login lockout | progressive throttle (ADR-010), no hard lock | nothing (read-only, platform) | exists |

**Options:** (A) the settings above with honest "enforced" markers (Recommended); (B) omit the Access domain until MFA and SSO exist (nothing to enforce, but the tenant has no session or invite control and the wireframe's "Authentication and SSO" tab stays empty); (C) tenant-bound credentials so password and lockout rules could be per tenant (rejects decision 1: users are global). **Recommendation: A.** **Status: Confirmed (ruling 2026-11-27) with amendment (c): every setting that is stored but not yet enforced MUST be marked as such IN THE UI, with a visible `Not enforced yet` badge and the plain copy "Saved, but not applied by the platform yet.", as well as in the docs (6.2 "Enforced today?" columns, SCREENS section 5).**

### D5. Data and retention policy, purge and residency (**APPROVED 2026-11-27**, amendment (d))

**Retention delivery options:** (A) **versioned setting read by a scheduled purge job with outbox events and an audit entry, never deletion in the request, with preview, confirmation, second-administrator approval and a grace period for shortening (Recommended; 6.5)**; (B) delete synchronously when the policy is saved (rejected: long transactions, no undo, violates the rule that heavy work is not in the request); (C) leave retention as deployment environment values (today; no per-tenant choice, no audit). **Recommendation: A.** The retention classes, today's values, which are floors and which tenant-configurable are in 6.2; all minimums are **Open (O-8)**; the grace default (72 hours) is **Recommended**. D-F3 is built **as part of Phase 6, not before** (ruling (d)), as an explicit deliverable with its own flag `FINDINGS_RETENTION_PURGE_ENABLED` (R9). The three recommendations of D5 (A, B, and the grace default) are approved; the retention **minimums** remain **Open (O-8)**.

**Residency options:** (A) a real feature (storage placement, routing, enforcement) — nothing in the repository supports it and it needs infrastructure decisions the owner has not made; (B) **a platform-owned, read-only label `tenants.data_region` shown with plain copy and enforcing nothing (Recommended)**; (C) omit. **Recommendation: B.** The exact UI copy is in 6.6 and SCREENS T-66. **Status: Confirmed (ruling 2026-11-27) for the read-only label; whether to build real residency stays Open (O-11).**

### D6. Local-invite delivery without a notifications feature (**APPROVED 2026-11-27**, amendment (e))

| Option | What | For | Against |
|---|---|---|---|
| A. Copy-link shown once to the administrator | the administrator sends it out of band | works with nothing else built; no email infrastructure | the administrator sees the link (can use it first, TH-8); no proof of email control |
| B. Email adapter only | a transport sends the link | the link never reaches the administrator; proves control of the address | **no email transport or notification module exists**; the notification worker only logs |
| **C. Both: copy-link now, behind a transport interface with a development log transport (Recommended; APPROVED 2026-11-27)** | `InvitationTransport { send({ to, link }) }`; transports: `none` (default: link returned to the administrator), `log` (development only; logs the recipient and the link, **refused when `NODE_ENV=production`**); a real transport plugs in later and then the response no longer carries the link | ships now, upgrades without an API change (the response field `invitation.setupLink` is simply absent once a real transport is on) | the pre-registration risk stays until a real transport exists (O-3) |

**Token security (all Recommended):** 32 random bytes base64url; only its sha-256 stored; single use (status `used` in the same transaction as the password write); expiry default 72 h, ceiling 7 days, tenant-shortenable; bound to tenant_id, user_id and email_normalized at issue time, all three re-verified at acceptance together with the signed-in account being that user (a changed email invalidates it; ruling (e)); redeem is public with the `auth` limit plus a per-token-hash progressive counter; every failure is one `400 INVITATION_INVALID`; comparisons by hash lookup (no early-exit string compare of secrets); **link in the URL fragment**; response `no-store`; the link-bearing routes bypass idempotent replay; the logger redacts `setupLink` and `token`. **Re-invite** issues a new token and revokes the old; **revoke** and **remove** revoke tokens in the same transaction. **Set-password flow:** the page reads the fragment, shows the password rules, POSTs `{ token, password }`; success activates the membership (redeeming proves control of the link, which the administrator also holds, so `email_verified_at` stays null without a real transport) and sends the person to sign in; **first sign-in** is the normal login (throttled), no forced change (the person just chose the password); an existing account that accepts an invitation signs in and accepts as today. **What the administrator sees and when it disappears:** the link appears once in the create or resend response and the dialog ("Copy link. It is shown once and expires <time>."); the server keeps only the hash, so it is **not retrievable** afterwards; closing the dialog or reloading ends visibility; "Resend" generates a new link and invalidates the previous one. **Recommendation: C. Status: Confirmed (ruling 2026-11-27, with amendment (e)); production enablement before email verification stays Open (O-3) and email verification is a pre-GA gate.**

### D7. SSO and SCIM seam shape (**APPROVED 2026-11-27**)

**Provider interface (design, Recommended).** `AuthProvider { id, kind: "local" | "oidc" | "saml", capabilities: { password, redirect, mfa, provisioning }, authenticate(input)?, begin(input)? -> { redirectUrl, state }, complete(callback)? -> AuthResult }`; `AuthResult { subjectId, providerId, authMethod, mfaVerifiedAt?, externalIdentity?: { providerId, subject, email, emailVerified } }`. The existing `AuthProvider` typedef in `apps/api/src/auth/providers/index.js` already says "adding SSO later: implement a provider for the redirect/callback flow ... let its callback route call the same session service with `authMethod: "oidc"`"; this design extends that contract, it does not replace it.

**Registry keyed per tenant.** `providersFor({ tenantId?, email? })`: before sign-in the tenant is unknown, so the registry offers a **home-realm discovery** hook (`POST /auth/discover { email }` returning provider options with the same response for any email); today it returns only Local. A provider row belongs to a tenant (`identity_providers.tenant_id`) except Local, which is implicit and global.

**Session minting regardless of provider.** Every provider returns an `AuthResult`; the **only** code that creates a session is `sessions.tenant.issue({ subjectId, activeTenantId, authMethod, mfaVerifiedAt })` (exists). Authorization resolves from memberships and assignments and **never reads `authMethod`**; `authMethod` is for audit, for the MFA requirement and for display. A test asserts that the same user with sessions of two `authMethod`s resolves identical permissions (`IAA-S14`).

**External identity table.** `user_identities (tenant_id, user_id, provider_id, subject, email_at_link, linked_at, last_login_at, unlinked_at)` with `UNIQUE (provider_id, subject)`; linking and unlinking by an administrator, audited (`user.identity_linked|unlinked`); a person may keep Local and an SSO identity unless the tenant enforces SSO (later).

**JIT versus invite-only.** Recommended default **invite-only**: an IdP login succeeds only for an existing `invited` or `active` membership. JIT, if ever enabled per provider, creates an **inert** membership (no roles, no group; deny by default) and **never** maps IdP claims to roles or groups in v1. **Linking by email** only when the IdP asserts `emailVerified` **and** the tenant has proven control of the email domain (DNS verification, designed later); otherwise an administrator links the identity explicitly. This prevents account takeover through an unverified IdP email.

**SCIM mapping (so it can be added later).** SCIM `User` to `users` plus `tenant_memberships` (`externalId` in `user_identities`; `active=false` becomes membership `suspended`, never `removed`); SCIM `Group` to `groups` and `group_members` (flat only; nested groups unsupported, AUTHZ-021); **no role or entitlement attribute is mapped**: group-role assignments stay in QmentisAI; the SCIM bearer credential is per tenant in the `SecretStore` (ADR-009); the SCIM caller is a system principal (a dedicated non-human actor type) and a SCIM write that would put a person into a group holding **privileged** keys is an `admin_change_request`.

**What the Local provider implements.** `kind: "local"`, `capabilities.password = true`, `authenticate({ identifier, secret })` against `users.password_hash` (scrypt) with the same constant-work failure path as the mock provider, returns `{ subjectId, providerId: "local", authMethod: "local" }`; no redirect, no MFA, no provisioning. The mock provider stays for development only.

**Built now:** the extended provider contract and registry, the Local provider, `authMethod = "local"`, the credential setup tokens, `GET /identity-providers` (read-only list). **Only designed:** the two reserved tables of 8.3, OIDC and SAML providers, discovery, SCIM, domain verification, SSO enforcement. **Must NOT be done now:** a table or endpoint that stores an unused IdP configuration; any OIDC, SAML or SCIM library; JIT provisioning; mapping IdP claims to roles; `enforce_sso` that blocks Local; storing an IdP secret anywhere but the `SecretStore`; any code in authorization or navigation that reads the provider; a SCIM endpoint stub that accepts data. **Recommendation as above. Status: Confirmed (ruling 2026-11-27); recorded in ADR-016 (identity-provider seam and local credentials).**

### 16.8 Further open points (status after the ruling of 2026-11-27: O-5 resolved; O-3 an Open pre-GA gate; all others unchanged and Open)

| ID | Point | Options and recommendation | Status |
|---|---|---|---|
| O-1 | Admin-change approval on by default at release, and whether a tenant may waive the single-administrator fallback | Recommended: flag off for build and tests, **on by default at release**, fallback always allowed and audited; waiver opt-out is a later contract setting | Open |
| O-2 | Should the built-in Admin hold `admin_change.approve` | Recommended: yes (else a one-administrator tenant can never approve and the fallback is the only path); alternative: exclude Admin like decision 5 and require an approver role | Open |
| O-3 | Production enablement of the copy-link flow before an email transport can verify addresses | **Ruling (e), 2026-11-27:** the cross-tenant acceptance risk is closed at the token binding in Phase 1; email verification is a **pre-GA gate** that must be closed before general availability (not optional). Production enablement of the link flow before that stays **Open** | Open (pre-GA gate) |
| O-4 | Roles chosen at invitation (wireframe T-11) | Recommended: **not in v1**: an invitation is inert and roles are assigned after acceptance; deferred grants would create privilege later by a possibly demoted issuer. Alternative: store grants with the invitation and re-validate the issuer at acceptance | Open |
| O-5 | The administrator exemption list (D1 point 1) | **RESOLVED 2026-11-27 (ruling (a)):** exactly `approval.approve` and `approval.reject`, code constant, others only, audited | **Resolved (Confirmed)** |
| O-6 | Password floor number (12), the common-password list, scrypt versus argon2 (a new dependency) | Recommended: 12, a small list, scrypt from `node:crypto` | Open |
| O-7 | Pipelines that violate `requiredPipelineScanTypes`: flagged only, or blocked from running | Recommended: flagged only in v1 (blocking changes today's behaviour); revisit after one release | Open |
| O-8 | Retention minimums per class and the grace period | Recommended minimums 7 days (3 months for metadata classes, 13 for rollups), grace 72 hours; **no legal claim is made** (no compliance input in the repo) | Open |
| O-9 | Manager's `policy.manage` once workspace overrides are real; ownership of the T-37/T-38 policy types other than approval and scan | **RESOLVED 2026-11-27 (owner):** `policy.manage` is Admin only (removed from Manager); Manager may hold `tenant_policy.view` and nothing else of the policy keys; the tenant administrator writes workspace overrides with `approval_policy.manage` (`AUTHORIZATION.md` decision 39). The ownership of the T-37/T-38 types other than approval and scan stays with the future Policies and governance module | Resolved |
| O-10 | Tenant redaction terms | Recommended: none in v1; later an add-only literal-term list applied at display and export only | Open |
| O-11 | Real data residency | not recommended now | Open |
| O-12 | A least-privilege database role for the purge and policy readers (`qm_policy_ro`, the reporting precedent) and whether the optional policy cache is built | Recommended: role yes at Phase 6, cache no until measured | Open |
| O-13 | Should granting `approval.approve` or `approval.reject` be a privileged grant | Recommended: **no** (the Lead built-in carries them and is assigned routinely; the SOD floor protects each decision); visible instead in the access summary and flagged in the audit entry | Open |
| O-14 | A second approver for TP/FP decisions (`approvalsRequired` 2) | needs a Findings amendment; reserved only | Open |

## 17. Phased build plan (approved 2026-11-27; each phase verified by gates, not before; **build scope: Phases 1 and 2 only**)

All flags default **OFF**; nothing is written, queued or changed in behaviour while a flag is off (IAA-165). Sizes are estimates: **small** (days), **medium** (one to two weeks), **large** (several weeks). The catalogue grows with the phase that first gives a key a route: 85, then 86 (Phase 1: `admin_change.approve`), 88 (Phase 3: `tenant_policy.view`, `approval_policy.manage`), 89 (Phase 4), 90 (Phase 5), **91** (Phase 6). Bundle size of Admin follows (55, 57, 58, 59, **60**).

| Phase | Deliverables | Depends on | Security-suite checks added | Flags | Size |
|---|---|---|---|---|---|
| **1 Identity core** | **must-fix items (ruling 2026-11-27):** (1) refusal audits for escalation and last-administrator refusals (`authz.escalation_denied`, `authz.last_admin_blocked`); (2) credential setup token bound to tenant_id + user_id + email_normalized, with acceptance verifying all three and that the signed-in account is that user (cross-tenant acceptance closed); (3) tenant-scoped session **and** realtime-socket revocation on membership suspend or remove; (4) `policy.view` / `policy.manage` catalogue descriptions corrected (keys kept, inert until Phase 3); (5) `identity.*` outbox events for user, group, role and role-assignment mutations. **Also:** tenant advisory lock for grant changes; the last-administrator floor extended to one's own assignments (IAA-026: step-down allowed while another administrator remains); users DTO and list filters; **Local provider and registry** (ADR-016), credential setup tokens, redeem, resend and revoke, logger redaction, non-replayable link routes; `admin_change_requests` with the third-layer trigger, service and routes; key `admin_change.approve`; access summary; screens T-09, T-10, T-11, T-52, T-53 (users, user detail, invite, one-time link, accept invitation), T-12 (groups with assignments), T-58, T-59 (admin-change inbox and detail) | none (the engine, audit, outbox, idempotency exist) | `IAA-S01`, `S02`, `S04`, `S05`, `S06`, `S07`, `S12`, `S13`, `S14`, `DAL-` and `IAADB-` for the new functions | `IAA_ENABLED`, `IAA_LOCAL_CREDENTIALS_ENABLED`, `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` | **large** |
| **2 Custom roles** | strict hold rule and the closed, audited exemption list (`ADMIN_GRANTABLE_WITHOUT_HOLDING`, others only, never self); the add-check on edits and one audit entry per edit with before and after key sets (ruling (b)); `roles.version`, `name_normalized`, reserved names, `role_revisions`; impact preview; reassign-and-delete; `PERMISSION_GROUPS` and hints; revisions and clone UX; screens T-15, T-16, T-54, T-55, T-56 (list, editor with picker and impact preview, delete or reassign, revisions) | Phase 1 (lock, audit, approval for privileged keys in use) | `IAA-S03` (also TH-19 names), `S01`/`S02` extension | `IAA_ROLES_ENABLED` | **medium** |
| **3 Approval and SOD policy** | policy tables and versions; `computeEffectivePolicy` and floors in shared; `GET/PUT /policies/approval`, validate, versions, explainer; satisfiability; relaxation through admin change; Findings readers (exception caps, minimum text lengths, approve comment) and the role-combination rule; **workspace overrides** (approval) and screens T-37/T-38 home; keys `tenant_policy.view`, `approval_policy.manage`; screens T-60, T-61, T-62, T-63. **Wave 1 built 2026-11-27 (`AS_BUILT_P3A.md`):** floors, effective-policy and relaxation modules in shared, tables and versions, the SQL function and the three triggers, the routes, the relaxation kind, the keys, the suite part `IAAP`; **wave 2** (Findings services, `policy_version` in DTOs, A6 in the role service, the screens) follows | Phase 1 (approval flow), Phase 2 (combination rule) | `IAA-S08`, `S09`, `S05` extension; the Findings SOD tests re-run | `IAA_POLICY_APPROVAL_ENABLED`, `IAA_WORKSPACE_OVERRIDES_ENABLED` | **medium** |
| **4 Access policy** | session per-tenant check in `resolveTenantContext`; invite email domains; link TTL; `privilegedAssignmentMaxDays`; `mfaRequired` seam with the rejecting validator; read-only platform rows; key `access_policy.manage`; screen T-64 (and the "Authentication and SSO" tab alias) | Phase 3 (policy engine), Phase 1 (tokens) | `IAA-S07` extension, `S08` | `IAA_POLICY_ACCESS_ENABLED` | **medium** (small code, touches authentication) |
| **5 Scan policy** | `computeFloor` `policyRequired` input and rule `FL-P1`; decision-record columns; pipeline publish checks; fork lock; agent switch; key `scan_policy.manage`; workspace overrides for scan; screen T-65 | Phase 3; scan-decisioning amendment (DEC-002 input list) | `IAA-S10` (property: final is a superset of the floor for random inputs), the existing `DEC-S` checks re-run | `IAA_POLICY_SCAN_ENABLED` | **small to medium** |
| **6 Data and retention** | data policy and preview; per-tenant periods in the execution and reporting purge; **the Findings retention purge job (D-F3) as an explicit Phase 6 deliverable, with its own flag `FINDINGS_RETENTION_PURGE_ENABLED` (ruling (d); not built before this phase)**; shortening through admin change with grace; purge audit; read-only region label; key `data_policy.manage`; screens T-66, T-67; credential-token purge job | Phase 1 (approval), Phase 3 (engine) | `IAA-S11` | `IAA_POLICY_DATA_ENABLED`, `FINDINGS_RETENTION_PURGE_ENABLED`, `DATA_POLICY_PURGE_ENABLED` (the execution flags stay) | **large** |
| 7 (not planned) SSO and SCIM | per the new ADR | an owner decision on protocols | `IAA-S14` extension | | not estimated |

**Stop point (owner, 2026-11-27).** This build covers **Phase 1 and Phase 2**. Phases 3 to 6 (policies, key additions of those phases, the catalogue growth beyond 86, D-F3) are **not built**: after Phase 2 the work stops and reports. **Pre-GA gate (not a phase):** email verification of invited addresses (O-3) must be closed before general availability. The catalogue count after the build scope is **86** (Phase 1 adds `admin_change.approve`; Admin bundle 55).

Order rationale: Approval and SOD first because it is already enforced in code and its floors only need a reader; Access second because its value is small until MFA exists but it touches authentication; Scan third because it needs an amendment of a built module; Data last because it depends on the unbuilt D-F3 and carries irreversible deletion.

## 18. Edits required elsewhere (status after the ruling work item of 2026-11-27: rows marked **Done 2026-11-27** were made then; the others are made when the code lands or by their owners)

| Document | Edit |
|---|---|
| `docs/AUTHORIZATION.md` | **Done 2026-11-27:** decisions log rows 34 to 38 (grant exemption, the key additions by phase, `policy.view` / `policy.manage` reconciliation, the self step-down ruling, the credential-token binding), section 5.6 (hold rule and the closed list, per-edit audit), section 5.8 (admin-change approvals), the `policy.view` / `policy.manage` catalogue description, the stale header sentence. **At build time (counts must match code):** section 5.3 catalogue table rows for the six keys, section 8 API and section 9 events, section 14 criterion wording, catalogue counts (85 to 86 in Phase 1, 91 at Phase 6; Admin 54 to 55 and 60) |
| `docs/decisions/ADR-008-SECURITY-REGRESSION-SUITE.md` | **Done 2026-11-27:** area 21 added (item 21, the `Amended` line, the allowed-scope sentence). The check count and the integrity test are set when the checks are built |
| `CLAUDE.md` | **Done 2026-11-27:** the area 21 clause added to the hard-constraints bullet (the sentence is the standing record), ADR-016 and ADR-017 added to the `docs/` index; nothing else changed |
| New ADR-016 | **Done 2026-11-27:** `ADR-016-IDENTITY-PROVIDER-SEAM-AND-LOCAL-CREDENTIALS.md` (provider contract, registry, `AuthResult`, session minting, scrypt, token design and binding, what is built and not built) |
| New ADR-017 | **Done 2026-11-27:** `ADR-017-TENANT-POLICY-FLOORS-AND-GRANT-RULE.md` (floors in code, above-floor knobs, clamp on read, tighten-only inheritance, reviewer is never approver, scan floor superset, admin-change approval; **the grant rule and the audited exemption are a decision section of it**, no separate ADR) |
| `docs/TENANT_APP_WIREFRAME_SPEC.md` | **Done 2026-11-27 (only):** the navigation row and T-37 and T-38 note that `policy.view` and `policy.manage` are inert until Phase 3 of this module. **Still to reconcile at build time:** navigation tables 4.2 and 4.3 (`tenant_user.view`, `finding.approve` to the catalogue keys, as `navigation.js` already does); T-09 (MFA column and bulk Disable, "Reset MFA", "Sessions" tab: hide until real); T-11 (roles in the invite dialog: see O-4; "Send invitation email" checkbox: removed until a transport exists); T-15/T-16 (permission groups, impact preview, SOD warning kept; the wireframe's `finding.approve` is `approval.approve`); T-17 ("Authentication and SSO" and "Data governance" tabs become links to T-64 and T-66); add rows T-52 to T-66 |
| `docs/modules/access-management/SPEC.md` and `SCREENS.md` | note the new module as the owner of invitations, role hardening and policies; the stale "no Idempotency-Key", "no event publishing", "no wireframe spec" lines |
| `docs/modules/scan-decisioning/SPEC.md` | DEC-002: add the optional policy input and floor rule `FL-P1`; DEC-007: the record stores `policy_version` |
| `docs/modules/findings/SPEC.md` | 5.7/EX caps and minimum text read the effective policy; 7.6 retention periods per tenant policy; D-F3 owner and scheduling (the purge) |
| `docs/modules/executions/SPEC.md`, `reporting-dashboards/SPEC.md` | ER-17 and 8.6: the periods are the platform ceiling; a tenant policy may shorten them |
| `docs/decisions/OPEN_DECISIONS.md` | **Done 2026-11-27:** the row rewritten with the ruling (O-5 resolved, O-3 a pre-GA gate); later: SSO protocols, data retention periods and residency rows reference D5 and D7 |
| `docs/modules/README.md` | order list (done by this work item) |
| `packages/db/README.md`, `docs/api/` | catalogue count 85 to 91; regenerated snapshots with the new operations |
| `docs/development/PROGRESS_TRACKER.md` | **Done 2026-11-27:** one entry for the ruling (docs only, nothing built) |

## 19. Unverified claims and documentation conflicts

**Not verified by me (reading only; no command that changes state was run; the only commands were reads and a script that counted the catalogue):**
1. Whether the **tenant web app** pages for users, groups and roles are all placeholders: `routes.jsx` shows `planned(...)` for users and groups and the policies page; I did not open every feature folder for hidden implementations (`features/directory` has only a service and a hook).
2. That **suspending a membership** also stops realtime sockets promptly: I read that the Findings room "re-validates periodically" (docs) and `onSessionRevoked` for whole sessions; I did not read the realtime code for a tenant-scoped hook.
3. That **no caller of `sessions.tenant.revokeAll`** exists outside the session service (a grep over `apps/api/src` found none besides the definition and the callback plumbing); user deactivation (`users.status = deactivated`) has no API in the tenant app.
4. That the idempotency middleware **stores the full response body** of a 2xx (`API_STANDARDS.md` says the stored response is replayed; I read only the head of `idempotency.js`). The link-route exclusion is required either way.
5. **Scrypt parameters**, memory use and timing on the target host; the OWASP minimum parameter sets and any NIST wording on password length were **not** looked up; 12 characters is a recommendation, not a citation.
6. The **security suite helpers** (counts, the integrity test that quotes the number of checks, any test that asserts the catalogue length or bundle sizes): not read; a change of the catalogue may break such assertions (R1).
7. **Which database role the workers connect as** and its grants (the reporting precedent uses `qm_reporting*` roles; I did not read the scheduler's grants); whether the existing purge functions run under a role that can also read `tenant_policies`.
8. **Execution-metadata purge scope** (which tables it deletes, whether scan results and findings-adjacent rows are inside it): `retention.js` header states logs, artifacts and metadata; I did not read every statement.
9. That **Root Console** can add `tenants.data_region`; the platform module was not read.
10. All sizes and numbers in section 17 are estimates, not measurements.

**Conflicts between documents, or between documents and code (state after the ruling of 2026-11-27):**
- **R4 (resolved by ruling (a)):** Confirmed decision 5 and the implemented administrator exemption versus the brief's absolute grant-only rule: the exemption is now a closed, audited, others-only list of two keys. The code still has the open-ended `isTenantAdministrator` behaviour until Phase 2 changes `findUngrantableKeys`.
- **R6 (resolved by the ruling):** the brief's "an administrator cannot strip their own admin" is superseded; step-down is allowed while another administrator remains.
- `docs/AUTHORIZATION.md` header and `access-management/SCREENS.md` line 3 say the wireframe specs do not exist; they do (R11).
- The wireframe's navigation tables use `tenant_user.view` and `finding.approve`; the catalogue has `user.view`, `role.view`, `approval.*`; `navigation.js` and `FRONTEND_ARCHITECTURE.md` already note it.
- `AUTHORIZATION.md` section 14 "escalation attempts refused **and audited**" versus services that throw without an audit write (R7); and section 9 `identity.*` events versus no outbox use in the identity modules (R8).
- `AUTHORIZATION.md` section 9 `identity.user.deactivated` "revoke sessions" versus a session store whose `revokeAll` has no caller; suspension relies on the per-request membership check, which is sufficient for tenant access but does not end the person's sessions.
- `access-management/SPEC.md` section 6 says "no Idempotency-Key yet" and section 1 "no event publishing"; `AUTHORIZATION.md` section 16 says the key was implemented; both are stale in part.
- `docs/modules/README.md` lists "Identity and authentication", "Roles, permissions and groups" and "Policies and governance" as separate future modules; this module spans all three for the tenant app and leaves the workspace policy types other than approval and scan to the last (O-9).
- `reporting-dashboards/SPEC.md` 8.4 says `tenant_settings.reporting_timezone`; the code has `tenant_reporting_settings` (a per-module settings table), which is also the pattern chosen here (`tenant_policies`); there is **no** generic `tenant_settings` table, contrary to the brief's mention of one.
- The brief's "reporting added keys" (R3) and "catalogue 85" (verified, R1).
- `OPEN_DECISIONS.md` says SSO protocols and retention periods are not decided; this document therefore **designs** SSO and only **parameterises** retention, and promotes nothing.

### 19.1 Application of the ruling (2026-11-27): points that the ruling and the documents leave open, for the owner

These are listed, not decided; each has a proposal.

1. The ruling asks for three ADRs but names two (the grant rule goes inside the policy-floors ADR). Two were written: ADR-016 and ADR-017.
2. **`EMAIL_NOT_VERIFIED` (409).** The first draft used it as the cross-tenant acceptance guard. The ruling closes the risk at the token binding instead. Proposal: drop it as a primary control; keep it only if the owner wants a second guard until email verification exists (the pre-GA gate). The error list in 9.5 still names it and is to be settled at build time.
3. **Refusal of suspending or removing oneself** (`cannot_modify_self`) is not audited today and the ruling does not ask for it (only escalation and last-administrator refusals). Proposal: leave as is.
4. **Ruling item 3 versus IAA-008.** Suspend and remove now end tenant-scoped sessions and sockets automatically; the on-demand `POST /users/{id}/sessions/revoke` stays (it also covers a person who is not suspended). Proposal: keep both. **Status after Phase 1 part C (2026-11-27): the on-demand route is BUILT** (`POST /users/{userId}/sessions/revoke`, AS_BUILT_P1C.md): one tenant-scoped revocation service is shared by suspend, remove and the route (checks IAAC-01..10), the Sessions tab offers the button, and revoking one's own sessions is allowed (the response carries the count). Earlier status (Phase 1, parts A and B): the route had not been built and the tab offered no button.
5. **Ruling item 4 (catalogue descriptions)** needs a code change (`packages/shared/src/permissions.js` describes the two keys as "See workspace policies" and "Change workspace policy overrides"); only documents were changed here. The description change is in the Phase 1 build.
6. **O-13** (are the approval keys a privileged grant) remains Open; the audited exemption of ruling (a) is not an admin-change approval. Proposal: unchanged.
7. **O-1 and O-2** (admin-change approval on by default at release; Admin holds `admin_change.approve`) are not addressed by the ruling and remain Open. Phase 1 builds the mechanism behind `IAA_ADMIN_CHANGE_APPROVAL_ENABLED` (default off).
8. The ruling lists the `identity.*` events as Phase 1; section 10 lists some of that family (`identity.admin_change.*`, `policy.updated`) for later phases; only the user, group, role and role-assignment events are Phase 1 must-fix.
9. The area 21 text of 15.2 spoke of "self-lockout"; it is removed (ADR-008 item 21 states the last-administrator floor and step-down).

## 20. Implementation notes

**Phase 3 fixes built 2026-11-27 (`AS_BUILT_P3FIX.md`):** the users DTO fields `tenantRoles`, `tenantRolesTruncated`, `groupCount`, `holdsPrivilegedAccess` (9.1); `POST /roles/{id}/reassign-preview` with named members for `role.manage` + `role_assignment.manage_tenant` holders, while `POST /roles/{id}/impact` stays names-free (9.2); the clone refusal naming keys is an **owner-confirmed decision** (9.5); checks `IAAD-01` to `IAAD-13` (15.2 area 21, users DTO and reassign preview). **Still NOT built** (unchanged by this work): the policy domains and screens (Phase 3 of the plan: `tenant_policy.*`, `/policies`, T-60 to T-67), the `hasPendingInvitation` list filter, the impact preview's `holders` list (replaced by the separate, permission-gated reassign preview), IAA-049 (role-combination rule of the Approval policy), SSO and SCIM, MFA, e-mail delivery of invitations (the setup link is shown once), and a merged-assignment count in the reassign preview (the action still reports `moved` and `merged`).

**Phase 2 (custom roles) built 2026-11-27, flag `IAA_ROLES_ENABLED` off by default:** `AS_BUILT_P2.md` is the record. Where reality differs from this SPEC: the impact preview is `POST /roles/{id}/impact` (not `/impact-preview`), needs `role.view`, and returns counts and key names only (no `holders`, no `PREVIEW_TOO_LARGE` rehearsal beyond the bound); a role edit that only renames is audited as `role.renamed` (every other edit as `role.updated`); the clone refusal names the missing keys (`details.missingKeys`, a deliberate exception to Q13 because the source role's keys are readable); reassign-and-delete is its own route (`POST /roles/{id}/reassign-and-delete`) rather than a body on `DELETE`; a role that existed before the module gets a `baseline` revision at its first change; IAA-040 to IAA-048 are built and tested (`IAA4-01` to `IAA4-22`), IAA-049 (the Approval policy's role-combination rule) waits for Phase 3.

**Phase 3D (fixes of the Approval and SOD policy phase) built 2026-11-27, flags unchanged and off by default:** `AS_BUILT_P3D.md` is the record: the policy flags are a release gate and the reset is the rollback (6.1, 6.4 points 7 to 9), the UTF8 requirement with its guards, absolute-time expiry arithmetic, the review policy stamp (`finding_reviews.policy_version`, `workspace_policy_version`) and the A6 enablement scan.

**Phase 3 wave 1 (Approval and SOD policy core) built 2026-11-27, flags `IAA_POLICY_APPROVAL_ENABLED` and `IAA_WORKSPACE_OVERRIDES_ENABLED` off by default:** `AS_BUILT_P3A.md` is the record. Where reality differs from this SPEC: the policy store has one `policy_versions` table (tenant and workspace scopes by `scope_key`), not `tenant_policy_versions`; the Approval routes are `/policies/approval...` and `/workspaces/{id}/policies/approval...` (no `GET /policies` or `PUT /policies/{domain}` yet), the workspace write needs `approval_policy.manage`, `PUT` replaces the stored values, a relaxation with the approval mechanism off is refused, and the Findings stamps are two columns (`policy_version`, `workspace_policy_version`). A6 (the role-combination rule) and every Findings service pre-check are wave 2.
