# Screens: Identity and Access Administration (T-09 to T-12 and T-15, T-16 extended; T-52 to T-67 new)

Status: **Draft for owner review (2026-11-26)** with `SPEC.md` of this module. Nothing is built. Screen identifiers T-09 to T-12, T-15, T-16, T-37, T-38 come from `docs/TENANT_APP_WIREFRAME_SPEC.md` (inventory); T-52 to T-67 are new (the highest existing identifier is T-51, Reporting). Tokens come from `docs/design/DESIGN_SYSTEM.md`, rules from `docs/design/UX_GUIDELINES.md`. Stitch generation is suspended, so this file is the written brief for developers and for when it resumes. Today `/users`, `/groups`, `/roles` and the workspace policies page are "planned" placeholders (`apps/tenant-web/src/app/routes.jsx`).

## Decisions applied (all **Recommended** until ruled; see SPEC 16)

| Id | Effect on the screens |
|---|---|
| D1 | The role editor shows an impact preview before saving, a revision list, reserved-name and normalisation messages, hints (not blocks) for dependent keys |
| D2 | Every policy field shows its **floor** and "Enforced today: yes / no"; a floor is never an editable control |
| D3 | The effective-policy explainer shows floor, tenant, workspace and the winner per field; workspace overrides exist for Approval and Scan only |
| D4 | The Access page states which settings are platform-fixed and which are stored but not yet enforced |
| D5 | Retention shortening shows a read-only preview, a typed confirmation and a grace period; the region is a read-only label |
| D6 | The invitation link is shown once, in a dialog, and is not retrievable |
| D7 | The sign-in methods list is read-only and shows only Local; no SSO or SCIM control is rendered (unimplemented items stay hidden) |
| O-4 | The invite dialog has **no role selector** (an invitation is inert; roles are assigned after acceptance) |

## 1. Common rules

- **Feature folders** `apps/tenant-web/src/features/{users,groups,roles,policies,admin-changes}/` (`components/ pages/ hooks/ services/ schemas/ stores/ constants/ index.js`). TanStack Query owns server data (keys start with tenant, then `iaa`); Zustand only UI state (open sheet, picker filter, expanded groups); URL params carry search, filters, sort, tab and page.
- **Permissions and navigation.** Defined once in `@qmentisai/shared` and evaluated by the central engine: existing items `users` (`user.view`) and `roles` (`role.view`); **new** Administration item `policies` (`tenant_policy.view`, route `/policies`); the workspace item `policies` (`policy.view`) keeps its route. **No role names anywhere in UI code**; buttons the viewer may not use are hidden when the whole capability is absent and shown disabled with a reason when the viewer can see the object but lacks the key or a rule blocks the action (the server returns `allowed` and `disabledReason`; the client never re-derives a rule).
- **Every data view** has loading (skeleton shaped like the table or form), empty (what it is and the next step), empty-by-filter (with "Clear filters"), error (message, correlation id, Retry), and unauthorized states. **Unauthorized** is distinct from **not found**: a missing key on a visible tenant route is a 403 page ("You do not have permission to view users"), another tenant's or an unknown id is the standard 404 page (identical wording, `AUTHORIZATION.md` 5.9). 403 text never names a permission key.
- **Server-computed projections drive the UI:** `canDecide` and `cannotDecideReason` (admin changes), `enforced` and `clamped` (policies), `warnings[]` (roles), `allowed` and `disabledReason` (user actions).
- **Mint** only on the page's one primary action ("Invite user", "Create role", "Save policy"), the active navigation item and focus rings. **Status** uses `--status-success` (active, approved), `--status-warning` (pending, relaxation, at risk), `--status-danger` (suspended, rejected, destructive), `--status-neutral` (invited, expired, inactive). Severity tokens are **not** used here. Destructive buttons use `--destructive`. Identifiers (permission keys, ids, correlation ids, policy field names) are in the mono face; names, emails and prose are not. Icons from Lucide (Users, UserPlus, ShieldCheck, Lock, KeyRound, Link2, ClipboardCheck, History, Scale, DatabaseZap).
- **Confirmation dialogs** for dangerous changes use the shared dialog; the destructive confirm button is disabled until the typed phrase matches **and the server checks it again** (the pattern of tenant lifecycle). Dangerous = remove a member, suspend, revoke sessions, delete a role, reassign-and-delete, relax a policy, shorten a retention period, approve a privileged grant.
- **Untrusted text** (names, descriptions, emails, role and group names, change notes) is escaped plain text; no Markdown or HTML; long values truncate with a title and are fully readable in the detail view.
- **Audit visibility.** Each detail page has an "Activity" link that opens the audit log (T-19) pre-filtered by target (`audit_log.view_all`); without that key the link is absent, not disabled.
- **Responsive:** content works at 360 px wide (tables scroll inside their container; sheets become full width), 16 px side gutter, no horizontal page scroll.

## 2. Alignment with the wireframe (and what is deliberately different)

| Wireframe item | Treatment here | Why |
|---|---|---|
| T-09 toolbar: Status, Role, Workspace filters; columns Organization roles, Workspaces count, **MFA**, Last sign-in; bulk "Disable / Add to group"; row actions View, Disable, Resend invite | Filters Status, Role (tenant scope), Group; columns Status, Roles (tenant scope), Groups, Password state, Last sign-in; **no MFA column** (no second factor exists), **no bulk actions in v1** (a bulk privileged change would bypass per-item guards) | SPEC R5, IAA-007 |
| T-10 "Reset MFA", Sessions tab | **No Reset MFA** (nothing to reset); Sessions tab shows only this tenant's sessions with one action "End sessions in this organization" | IAA-008 |
| T-11 invite dialog: multiple emails, organization role, workspace repeater, "Send invitation email" | One person at a time (a link per person is shown once), **no role or workspace**, **no email checkbox** until a transport exists | O-4, D6 |
| T-12 Groups: member table, role assignments | kept; adding a member shows the escalation and approval consequences first | IAA-021, IAA-022 |
| T-15 Roles list: built-in and custom tables, counts, Duplicate | kept; counts are tenant-wide numbers; the Built-in lock badge; "Clone" instead of "Duplicate" (a clone is not linked) | D1 |
| T-16 editor: matrix grouped by domain, summary card with SOD warning | kept, plus impact preview, hints, privileged-key markers, revisions | D1 |
| T-17 "Authentication and SSO" and "Data governance" tabs | become links to T-64 and T-66 (aliases inside Organization Settings); "Authentication and SSO" shows no SSO controls | D7 |
| T-37/T-38 workspace Policies | the workspace page hosts **Approval and Scan overrides** only (T-62); severity gate, SLA and suppression-rule policy types are not part of this module | O-9 |

## 3. Screen inventory

| Id | Screen | Route | Gate (route) | Action keys | Status |
|---|---|---|---|---|---|
| T-09 | Users list and access summary | `/users` | `user.view` | `user.manage` | Wireframe screen; content Recommended |
| T-10 | User detail | `/users/:userId` | `user.view` | `user.manage`, `role_assignment.manage_tenant`, `audit_log.view_all` | Recommended |
| T-11 | Invite user (dialog) | `/users` | `user.manage` | `user.manage` | Recommended |
| T-52 | Invitation link (dialog, shown once) | over T-11 or T-10 | `user.manage` | none | New |
| T-53 | Accept invitation and set password (public page) | `/accept-invitation#t=...` | public | none | New |
| T-12 | Groups list and group detail | `/groups`, `/groups/:groupId` | `group.view` | `group.manage`, `role_assignment.manage_tenant` | Recommended |
| T-15 | Roles list | `/roles` | `role.view` | `role.manage` | Wireframe; Recommended |
| T-16 | Role editor (picker, preview) | `/roles/new`, `/roles/:roleId` | `role.view` (read), `role.manage` (edit) | `role.manage` | Recommended |
| T-54 | Role impact preview (panel inside T-16) | in T-16 | `role.manage` | none | New |
| T-55 | Delete or reassign-and-delete role (dialog) | over T-15 | `role.manage` | `role.manage` | New |
| T-56 | Role revisions (sheet) | over T-16 | `role.view` | `role.manage` (restore) | New |
| T-58 | Admin-change inbox | `/admin-changes` | `admin_change.approve` (all) or any tenant member who filed one (own) | `admin_change.approve` | New |
| T-59 | Admin-change detail (sheet) | over T-58 | same | `admin_change.approve` | New |
| T-60 | Policies overview and effective-policy explainer | `/policies` | `tenant_policy.view` | none | New |
| T-61 | Approval and SOD policy | `/policies/approval` | `tenant_policy.view` | `approval_policy.manage` | New |
| T-62 | Workspace policy overrides | `/workspaces/:id/policies` | `policy.view` (workspace) | `policy.manage` (workspace) | Wireframe T-37/T-38 home; Recommended |
| T-63 | Policy version history (sheet) | over T-61, T-64, T-65, T-66 | `tenant_policy.view` | none | New |
| T-64 | Access policy | `/policies/access` | `tenant_policy.view` | `access_policy.manage` | New |
| T-65 | Scan policy | `/policies/scan` | `tenant_policy.view` | `scan_policy.manage` | New |
| T-66 | Data and retention policy | `/policies/data` | `tenant_policy.view` | `data_policy.manage` | New |
| T-67 | Retention preview and confirmation (dialog) | over T-66 | `data_policy.manage` | `data_policy.manage` | New |

(T-57 is intentionally unused.)

## 4. Screens

### T-09 Users list and access summary

**Route and data.** `/users`; `GET /users` (search `q`, `status`, `role`, `group`, sort, `page`, `pageSize` in the URL), `GET /access/summary`. **Layout.** Page header "Users" with the one primary button **Invite user** (shown when the viewer holds `user.manage`; absent otherwise). Tabs **Users** and **Groups** (the Groups tab routes to T-12). An **access summary strip** (read-only cards): *Active members*, *Pending invitations*, *Holders of privileged access* (opens a popover list; names only when `user.view`), *No access assigned*, *Access ending within 14 days*, *Not signed in for 90 days*. When the tenant has one administrator a persistent warning banner reads: "Your organization has one administrator. Privileged changes are not second-person approved. Add a second administrator." with a link to invite.
**Table columns:** Name and email, Status chip (`Active`, `Invited`, `Suspended`), Roles (tenant-scope role names as chips, "+n"), Groups (count), Password (`Set`, `Pending link`, `Not set`), Last sign-in, row menu (View, Resend invitation, Revoke invitation, Suspend or Reactivate, Remove). Row menu items the viewer cannot use are disabled with the reason; "Suspend" and "Remove" on oneself are disabled ("You cannot change your own access").
**States.** Loading skeleton; empty ("You are the only member. Invite your team." with the primary action); empty by filter; error with correlation id and Retry; unauthorized ("You do not have permission to view users", no data fetched); degraded: if `GET /access/summary` fails the strip shows "Summary unavailable" and the table still works.
**Actions and audit.** Suspend, reactivate, remove, resend, revoke: each opens a confirmation (T-09 dialogs below) and writes `user.suspended`, `user.activated`, `user.removed`, `user.invitation_resent`, `user.invitation_revoked`. **Last administrator:** suspending or removing the last administrator answers `409 LAST_TENANT_ADMIN`; the dialog message is "This is the only administrator. Make another person an administrator first." (no key names). **Privileged status:** a person holding privileged access shows a small `Lock` icon with the accessible name "Holds privileged access".
**Accessibility.** The table is a real `table` with sortable headers (`aria-sort`); row menus are buttons with `aria-haspopup`; status is icon plus text, never colour alone; the summary cards are a list with headings; the banner is `role="status"`, not an alert; keyboard: arrow keys inside menus, Escape closes and returns focus to the trigger; "Load" announcements via a polite live region ("25 users loaded").

### T-11 Invite user (dialog) and T-52 Invitation link (dialog, shown once)

**Route and data.** Dialog over `/users`; `POST /users` (**not** replayed by the idempotency store). **Fields.** Work email (validated; domain checked against the tenant's allowed domains when set), Full name. No role, no workspace, no email checkbox. Helper text: "The person has no access until you assign roles after they accept." **Primary:** Create invitation.
**Result (T-52).** The dialog switches to the link view: heading "Invitation created", a read-only field with the link (mono) and a **Copy link** button, text "This link is shown once. It expires <date and time> and can be used a single time. We cannot show it again; you can create a new link at any time, which cancels this one." A checkbox "I have copied the link" enables **Done**; closing without it shows a confirm ("The link will be lost"). For an email that already has an account the dialog shows the same layout and wording (the link lets the person sign in and accept). Focus moves to the Copy button; copying announces "Link copied" politely. Nothing about the link is kept in the page state after the dialog closes (no browser storage, no query cache entry kept: `gcTime: 0` for this mutation).
**Errors.** `409` already a member or pending ("This person already has access or a pending invitation"); `403 ENTITLEMENT_REQUIRED` / `QUOTA_EXCEEDED` seat limit ("Your plan has no free seats"); `422 EMAIL_DOMAIN_NOT_ALLOWED` ("This email domain is not allowed by your organization's access policy"); validation errors inline; generic error with correlation id.
**Audit.** `user.invited` (email in metadata, as today); the link is never in any entry.

### T-53 Accept invitation and set password (public)

**Route.** `/accept-invitation#t=<token>` (the token is in the fragment; the page reads it, removes it from the address bar with `history.replaceState`, and never sends it to analytics or error reports). **Layout.** Centered card, organization name only when the server returned it from the redeem response (it does not before success). Fields: Password, Confirm password, show/hide toggle, a live checklist of the platform rules ("At least 12 characters"). **Primary:** Set password. **Success:** "Your password is set. Sign in to continue." with a **Sign in** button. **Failure:** one message for every cause, "This link is invalid or has expired. Ask your administrator for a new one." (no hint which); a throttled response shows "Too many attempts. Try again in <n> seconds." **States.** Loading on submit; no unauthorized state (public). **Accessibility.** Labels, `aria-describedby` for the rules, error summary focused on submit failure, password managers allowed, no auto-redirect.

### T-10 User detail

**Route and data.** `/users/:userId`; `GET /users/{id}`, `GET /role-assignments?subjectType=user&subjectId=`, `GET /users/{id}/effective-permissions`, `GET /groups` (for the user's groups). **Header:** name, email, status chip, actions (Resend or Revoke invitation for `invited`; Suspend or Reactivate; Remove). **Tabs.**
- **Overview:** status, joined and last sign-in, password state, invitation state and expiry, groups, a callout "Group membership alone does not grant permissions; roles assigned to the group do."
- **Access:** table of assignments: Role, Scope (Organization or workspace name), Assigned via (Direct, or Group "name"), Expires, Assigned by, Date, Remove. **Assign role** opens a side sheet (Role select limited to roles the viewer may grant, Scope, optional expiry). A role whose keys the viewer lacks is listed disabled with "You cannot grant this role". Selecting a role that holds privileged access shows the notice "This role gives privileged access. A second administrator must approve." and the submit button reads "Request approval"; the result is the admin-change toast with a link to T-58.
- **Effective permissions:** the explain view (`user.view`; an audited read, the screen says "Viewing effective permissions is recorded in the audit log").
- **Sessions:** "Active sessions in this organization: n" and one destructive action **End sessions in this organization** (dialog T-10a: "<Name> will have to sign in again to use this organization. Their sessions in other organizations are not affected.").
- **Activity:** link to T-19 filtered to this user (only with `audit_log.view_all`).
**States.** Loading, not found (identical to an unknown id), unauthorized, error. **SOD and guards in the UI:** removing one's own administrator assignment shows the row's Remove disabled with "You cannot remove your own administrator access. Ask another administrator."; the last administrator row's Remove returns `LAST_TENANT_ADMIN` as above. **Audit:** `role_assignment.created|updated|revoked`, `user.sessions_revoked`, `authz.escalation_denied`, `authz.self_lockout_blocked`, `authz.last_admin_blocked`.
**Accessibility.** Tabs with roles and arrow-key navigation; the assign sheet traps focus, Escape closes and returns focus; each destructive dialog moves focus to the Cancel button first.

### T-12 Groups list and group detail

**Route and data.** `/groups` (also the Groups tab of T-09) and `/groups/:groupId`; `GET /groups`, `GET /groups/{id}`, `GET /groups/{id}/members`, `GET /role-assignments?subjectType=group&subjectId=`. **Layout.** Left list (name, member count, assignment count) and right detail (as the wireframe's 360 px list): description, **Members** table with Add member (a combobox over `directory.search`/`user.view`) and Remove; **Role assignments** table (Role, Scope, Expires) with **Assign role to group**. Create, rename, delete group in the header menu. The callout "Members receive every role assigned to this group." sits above both tables.
**Guards and messaging.** Before **adding a member** the sheet lists the roles the person will gain; if any role holds privileged access the primary button reads "Request approval"; if the viewer would be escalating (the group's roles include keys the viewer lacks) the action is disabled with "You cannot add people to this group because it carries access you do not hold" (a `ROLE_ESCALATION` response shows the same text, with a count and no key names). **Assigning a role to a group** the viewer belongs to is refused ("You cannot give your own group access you do not hold"). Deleting a group or removing the last member that carries the only administrator assignment shows the `LAST_TENANT_ADMIN` message. **Delete group** is a typed confirmation (the group name).
**States and accessibility** as T-09; the two panes collapse to a list-then-detail flow below 1024 px with a back link; each pane is a labelled region.
**Audit:** `group.created|updated|deleted|member_added|member_removed`, `role_assignment.created|revoked`.

### T-15 Roles list

**Route and data.** `/roles`; `GET /roles`, counts from the DTO. **Layout.** Two sections: **Built-in roles** (Admin, Manager, Lead, Security Analyst, Dev Lead, Developer, Guest / Viewer; columns Name, Description, Permissions, Assignments, a Lock badge, View, Clone) and **Custom roles** (Name, Description, Permissions, Assignments, Updated, View, Edit, Clone, Delete) with the primary **Create custom role** (absent without `role.manage`). A footnote: "Built-in roles cannot be changed. Cloning copies the permissions at that moment; later changes to a built-in role do not change your copy."
**States.** Loading, empty custom roles ("No custom roles yet. Clone a built-in role to start."), error, unauthorized. **Messaging.** Delete on a role in use opens T-55. **Audit:** `role.created|updated|deleted|cloned`.
**Accessibility.** Both tables are labelled by their section headings; badges have text; row actions are buttons with names including the role ("Clone Lead").

### T-16 Role editor (with T-54 impact preview and T-56 revisions)

**Route and data.** `/roles/new` and `/roles/:roleId` (read view; Edit toggles to the editor for custom roles with `role.manage`); `GET /permissions`, `GET /roles/{id}`, `POST /roles`, `PATCH /roles/{id}`, `POST /roles/{id}/impact-preview`, `GET /roles/{id}/revisions`.
**Layout.** Fields Role name, Description, "Based on" (None or a visible role; selecting copies the keys and shows "Copied from <name>; it will not stay linked"). Main area: the **permission picker**, generated from the catalogue: collapsible groups (Workspace, Repository, Pipeline, Execution, Finding, Review and approval, Remediation, Policy, Report, Integration, Users and roles, Settings, Audit), each key as a checkbox with the key in mono, a plain description and, on the right, small markers: **Organization** or **Workspace** scope, a `Lock` for privileged keys ("Privileged: giving this needs a second administrator"), and a disabled state with "You do not hold this permission" for keys the editor lacks (the two approval keys are the only exception, labelled "Granting this key is allowed to administrators; you cannot assign it to yourself"). A search field filters keys; "Select all in group" is absent for groups containing keys the editor lacks. Sticky right **summary card**: "n permissions selected" (split Organization and Workspace), the **warnings** from the server (a workspace key without `workspace.view`: "These permissions have no effect without View workspace"; review plus approve in one role: "Segregation of duties: people holding both cannot approve their own decisions, but this combination is risky" or, when the policy forbids it, an error; privileged keys listed), **Preview impact** and the footer **Save** and **Cancel**.
**T-54 Impact preview (panel).** Opens before Save for a role in use: "This change affects n people and m groups immediately." Lists **Added permissions** and **Removed permissions** (mono keys), highlights privileged additions, and, for viewers holding `user.view`, a collapsible list of affected people (names, capped at 50 with "and n more"). If saving requires approval the primary reads "Save and request approval". If the result would leave the tenant without an administrator the panel shows the `LAST_TENANT_ADMIN` message and Save is disabled. Confirm checkbox: "I understand this takes effect immediately."
**T-56 Revisions (sheet).** Newest first: version, who, when, key diff; **Restore this version** (creates a new revision through the same guards and preview).
**States.** Loading (picker skeleton), error, unauthorized (read view without edit controls), stale edit (`409 ROLE_VERSION_CONFLICT`: "This role changed since you opened it. Reload to see the latest." with a Reload button), name taken or reserved ("This name is already used or reserved"). **Audit:** `role.created|updated|cloned`, `authz.escalation_denied`.
**Accessibility.** The picker is a tree of groups with `aria-expanded`; checkboxes have visible labels and descriptions linked by `aria-describedby`; markers have text alternatives; the summary card is an `aside` with a polite live region for counts; Save errors are summarized and focused.

### T-55 Delete or reassign-and-delete role (dialog)

Opens from T-15 or T-16. **Unused role:** "Delete <name>? This cannot be undone." with typed confirmation of the name. **Role in use** (`ROLE_IN_USE`): the dialog lists the numbers of assignments and offers **Reassign and delete**: a Role select (roles the viewer may grant; "None, I will revoke them first" disables the action), the same impact summary as T-54, and the typed confirmation. Messaging for refusals: last administrator ("This would leave the organization without an administrator"), escalation ("You cannot give people a role you do not hold"), approval needed (privileged replacement: "Request approval"). **Audit:** `role.deleted`, `role_assignment.created|revoked`.

### T-58 Admin-change inbox and T-59 detail

**Route and data.** `/admin-changes`; `GET /admin-change-requests?status=` (default Pending); T-59 sheet from `GET /admin-change-requests/{id}`. **Who sees what.** Holders of `admin_change.approve` see all requests; any other member sees only their own (the route is reachable to everyone who filed one; there is no navigation item for people without the key, a badge on the Policies and Users items shows the pending count for approvers). **Table:** Requested, Kind (Privileged grant, Policy relaxation, Retention shortening), Summary (one line, no secrets), Requested by, Status chip, Expires.
**T-59.** The operation in words ("Give Dana Reyes the role 'Release manager' for the whole organization", with the privileged keys marked), the reason, requester, grantee, expiry, history. Buttons **Approve** (primary) and **Reject** (comment required). **SOD messaging:** if the viewer is the requester or the grantee, both buttons are disabled and the text reads "You cannot approve a change you requested or one that gives access to you. Another administrator must decide." (server `cannotDecideReason = separation_of_duties`); a viewer without the key sees the request read-only. **Approve** re-validates on the server; if the requester no longer holds what they asked to hand out, or a guard now refuses, the sheet shows the stable reason and the request moves to **Failed** without effect. An expired request shows "Expired" and no buttons. A **Single-administrator waiver** entry appears in the history of changes that executed without approval ("No other administrator was available").
**States.** Loading, empty ("Nothing is waiting for approval"), error, unauthorized. **Audit:** `admin_change.requested|approved|rejected|withdrawn|expired|failed|approval_denied|single_admin_waiver`.
**Accessibility.** The sheet is a labelled dialog with focus trap; approval buttons state the effect in their accessible names ("Approve: give Dana Reyes the role Release manager"); status chips carry text.

### T-60 Policies overview and effective-policy explainer

**Route and data.** `/policies`; `GET /policies`, `GET /policies/effective`. **Layout.** Four cards (Approval and segregation of duties, Access, Scan, Data and retention), each with the version, last changed by and when, a one-line summary, a chip **Defaults** when no row exists or **Customised**, a chip **Clamped** (warning) when a stored value was below a floor, and a link to the domain page. An **Explainer** panel below: select a domain and, optionally, a workspace; a table lists per setting: Setting (mono), Effective value, Floor, Organization value, Workspace value, **Source** (`Platform floor`, `Organization`, `Workspace`) and **Enforced today** (`Yes`, `Not yet`, `Fixed by the platform`). A header note: "Floors are built into the product and cannot be lowered by any setting."
**States.** Loading, empty is not applicable (defaults always exist), error, unauthorized. Flag off: the nav item and route are absent. **Accessibility.** The explainer table has captions and column headers; chips have text; the workspace select is a labelled combobox.

### T-61 Approval and segregation-of-duties policy

**Route and data.** `/policies/approval`; `GET /policies/approval`, `PUT /policies/approval`, `POST /policies/approval/validate`, `GET /policies/approval/versions`. **Layout.** A **Built-in guarantees** card (read-only, with `Lock` icons): "The person who reviewed a finding can never approve it", "The person who requested an exception can never approve it", "Both true and false positive decisions need approval", "Exceptions expire within 180 days (accepted risk) and 365 days (suppression)", "Nobody can give themselves access they do not hold". Then the **configurable settings** form: Accepted-risk maximum days (1 to 180), Suppression maximum days (1 to 365), Minimum rationale and justification characters, Require a comment on approval, **Approvals required** (rows for the four decision kinds; the control is a select limited to the supported maximum and shows "Currently one approval is the maximum the platform supports" under each), "Forbid roles that combine review and approval", Admin-change request lifetime (hours). Every field shows its floor (small text "Platform minimum: ...") and an "Enforced today: Yes / Not yet" chip. **Primary:** Save policy. **Dangers:** a change that **relaxes** any value shows a warning banner "This change makes the policy less strict. It needs approval from another administrator." and the button reads "Request approval". **Satisfiability:** `409 POLICY_UNSATISFIABLE` shows counts ("Only 1 person can approve in Payments; this setting requires 2") with an acknowledgement checkbox for administrators.
**States.** Loading, error, unauthorized (read-only form when the viewer has `tenant_policy.view` but not `approval_policy.manage`: inputs disabled with "You can view but not change this policy"), stale (`POLICY_VERSION_CONFLICT`: Reload), below floor (server `422`: inline error naming the field and the floor). **Audit:** `policy.approval_updated`, `policy.floor_violation_denied`, `admin_change.requested`.
**Accessibility.** Each field has a visible label, helper text with `aria-describedby`, errors announced; the "Enforced today" chip has text; the read-only state is conveyed with `aria-disabled` and text, not only styling.

### T-62 Workspace policy overrides

**Route and data.** `/workspaces/:id/policies` (the existing workspace nav item `policies`); `GET /workspaces/{id}/policy-overrides`, `GET /policies/effective?workspaceId=`, `PUT/DELETE /workspaces/{id}/policy-overrides/{domain}`. **Layout.** Two cards, **Approval** and **Scan**: each lists the effective value per setting with its source and a **Stricter for this workspace** control that accepts only values at least as strict as the organization's (the control's limits come from the server; a weaker value cannot be typed). A note: "A workspace can only make rules stricter than the organization's." Remove override resets a field. **Gating.** Viewers with `policy.view` see read-only values; `policy.manage` shows the controls; an archived workspace is read-only with a banner. **Errors.** `POLICY_UNSATISFIABLE` with counts; `422` weaker than the organization. **Audit:** `policy.workspace_override_set|removed`. **Accessibility** as T-61.

### T-63 Policy version history (sheet)

Newest first: version, who (display name), when, change note, diff in words and in values, status of any admin change that applied it. No restore button (a restore is a new write through T-61 and the same guards). Labelled dialog, focus trap, Escape closes.

### T-64 Access policy

**Route and data.** `/policies/access`; endpoints as T-61. **Layout.** **Set by the platform** card (read-only, with the reason): password rules ("12 to 128 characters; one password serves every organization a person belongs to"), sign-in throttling ("Repeated failures slow further attempts; accounts are never locked"). **Sign-in methods** list (read-only): "Email and password: active". No SSO, SCIM or MFA control is rendered; a quiet note "Single sign-on and multi-factor authentication are not available yet" appears under the list. **Configurable settings:** Maximum session length (1 to 8 hours), Idle timeout (5 to 60 minutes), Allowed email domains for invitations (chips; empty means any), Invitation link lifetime (hours), Invitation acceptance window (days, optional), Maximum lifetime of privileged access assignments (days, optional), and a **Require multi-factor authentication** switch that is **disabled** with "Not available: no second factor exists yet" (the server rejects `true`). Each setting has the "Enforced today" chip (`Not yet` for the session settings and email domains until the Phase 4 work is built). **States, dangers and audit** as T-61 (`policy.access_updated`); shortening the session length shows "People will have to sign in again sooner. This does not end current sessions until the limit is reached." Accessibility as T-61; the chips input supports keyboard add and remove with announced changes.

### T-65 Scan policy

**Route and data.** `/policies/scan`. **Layout.** **Built-in guarantees** card (read-only): "Changed manifests always trigger dependency and SBOM scans", "Changed code always triggers static analysis", "Any added, modified or renamed file triggers secret scanning", "If changes cannot be determined, everything enabled runs", "Pull requests from forks never run with credentials". **Configurable:** *Always run these scan types* (checkboxes SBOM, SCA, SAST, Secrets; helper "Adds to the built-in rules inside each pipeline's enabled types; never removes one"), *Pipelines must enable these scan types* (checkboxes; helper "Checked when a pipeline is published or enabled; existing pipelines that do not comply are flagged, not stopped"), *Allow pull requests from forks to run* (switch), *Use the AI assistant to add scans* (switch; a link to Organization Settings for consent: "The assistant also needs your data-sharing consent"). A **Compliance** panel lists pipelines that do not meet the required types (name, workspace, missing types; links only to pipelines the viewer can see). **States, dangers and audit** as T-61 (`policy.scan_updated`); relaxations (turning a requirement off) need approval. Accessibility as T-61.

### T-66 Data and retention policy, with T-67 preview and confirmation

**Route and data.** `/policies/data`; `GET /policies/data`, `PUT /policies/data`, `POST /policies/data/preview`. **Layout.** A **Never deleted by a setting** card: "Audit log entries are kept indefinitely", "Findings and their decisions and history are kept for the life of your organization". A **Retention** table, one row per class (Execution logs, Raw scan outputs, Execution records, Report files, Report run records, Reporting history, Finding code excerpts, AI advice on findings, Finding ingestion records): current period, **Platform maximum**, **Minimum**, a number input, and the state of the purge ("Purge enabled", "Purge not enabled by the platform: periods are stored but nothing is deleted", per class, from the server). The input can only shorten. **Region** row: "Region: <value or Not set>. This is a label. QmentisAI does not yet store or process data by region, so this value does not restrict where your data is held." (read-only; there is no edit control). A **Redaction** note: "Secrets are removed from findings, reports and exports by the platform. This cannot be configured." **Primary:** Review and save.
**T-67 Retention preview and confirmation.** Shows, per class affected, "n records older than <period> would be removed, the oldest from <date>" (from the read-only preview; "No records would be removed" when zero; "Preview unavailable" if the bounded query times out, with the option to continue only after acknowledging), the **grace period** ("The shorter period applies from <date and time>; until then you can change it back"), a red notice "Removed records cannot be recovered", and the **typed confirmation** ("Type the name of your organization"). A shortening produces a request for a second administrator (the button reads "Request approval"); with one administrator the waiver text of T-58 applies and the change is scheduled. A lengthening back up to the maximum is immediate.
**States.** Loading, error, unauthorized (read-only), stale. **Audit:** `policy.data_updated`, `admin_change.requested`, and later `data.retention_purge_completed|failed` entries (system actor) visible in T-19. **Accessibility.** The table has per-row labels for the inputs; the preview is a table with a caption; the red notice is `role="alert"` only when it appears after an action; confirmation focus order Cancel first.

## 5. Messages, confirmations and dangerous changes (one place)

| Situation | Where | Text (no permission key is ever named) |
|---|---|---|
| Last administrator | T-09, T-10, T-12, T-16, T-55 | "This would leave the organization without an administrator. Make another person an administrator first." |
| Own administrator access | T-10, T-12 | "You cannot remove your own administrator access. Ask another administrator." |
| Own account | T-09, T-10 | "You cannot change your own access." |
| Escalation | T-10, T-12, T-16 | "You cannot give access you do not hold." (a count may follow: "3 permissions are not available to you") |
| Self-grant | T-10, T-12 | "You cannot give yourself, or a group you belong to, access you do not hold." |
| SOD on approvals | T-58, T-59 | "You cannot approve a change you requested or one that gives access to you." |
| Approval required | T-10, T-12, T-16, T-61, T-66 | "This needs approval from another administrator." |
| One administrator | T-09 banner, T-59 history | "Your organization has one administrator. Privileged changes are not second-person approved." |
| Policy below a platform minimum | T-61 to T-66 | "<Setting> cannot be lower than <floor>. This is a platform guarantee." |
| Not yet enforced | T-61 to T-66 chip | "Saved, but not applied by the platform yet." |
| Retention shortening | T-67 | "Removed records cannot be recovered." |
| Stale write | T-16, T-61 to T-66 | "This changed since you opened it. Reload to see the latest." |
| Link shown once | T-52 | "This link is shown once. We cannot show it again." |

## 6. Accessibility notes shared by all screens

Colour is never the only carrier of status (icon and text); focus rings use the accent token, 2 px; all dialogs and sheets trap focus, close with Escape and return focus to the trigger; destructive dialogs focus Cancel first; tables use native `table` markup with headers and `aria-sort`; form errors are summarised and linked; live regions are polite except a refused destructive action; targets at least 24 px; contrast follows `DESIGN_SYSTEM.md` section 5 (destructive filled buttons use dark text in the dark theme). **Screen-reader and keyboard review is not verified until a person does it.**

## 7. Behaviour rows to run when built (not run; nothing is built)

1. Viewer without `user.view` opens `/users`: 403 page, no request for data beyond the permission check; with the key but not `user.manage`: no Invite button, disabled row actions with reasons.
2. Another tenant's user id in the URL: the standard 404 page, identical to an unknown id.
3. Create an invitation twice for the same email: second attempt 409 message, no new link; resend: new link, first link fails on redeem with the generic message.
4. Redeem a link twice, after expiry, after revoke, for an account that already has a password: the same message each time.
5. Suspend the last administrator, remove oneself, strip one's own administrator assignment: the messages of section 5; nothing changes.
6. Edit a role in use: preview lists affected people; save; a holder's next request reflects it; a stale second tab gets the conflict message.
7. Add oneself to a group with stronger access: refused; the same by two parallel tabs.
8. Request a privileged grant as the only administrator: executes with the waiver banner; with two administrators: pending; the requester cannot approve; the second administrator can.
9. Save the approval policy with a value below a floor (edit the request in the browser tools): 422 inline; the stored version is unchanged.
10. Shorten a retention period: preview, typed confirmation, pending approval, grace date shown; the audit log shows the request and, after approval, the policy entry; nothing is deleted before the grace date.
11. Light and dark themes, 360 px width, keyboard only, reduced motion.
