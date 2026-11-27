# Identity and Access Administration: live test on the real dev stack (2026-11-27)

Status: **run on the owner's real dev stack with the four IAA flags ON** (`IAA_ENABLED`, `IAA_LOCAL_CREDENTIALS_ENABLED`, `IAA_ADMIN_CHANGE_APPROVAL_ENABLED`, `IAA_ROLES_ENABLED`; `IAA_REQUIRE_VERIFIED_EMAIL` stays off). Policy phases 3 to 6 are not started. The flags stay ON in `apps/api/.env` of the dev stack. Nothing was pushed.

## Setup performed

- A backup of the dev database was taken first (`pg_dump`, custom format).
- The three migrations were applied with `prisma migrate deploy`: `20261201100000_iaa_credential_tokens`, `20261201110000_iaa_admin_change`, `20261201120000_iaa_custom_roles`. The roles migration did **not** halt (the seven built-in roles, no names that normalise to the same value).
- The idempotent seed was re-run: the catalogue is 86 permissions and only the Administrator role holds `admin_change.approve`. The demo data (one tenant, 14 members, 497 findings) was untouched.
- The API was restarted (it runs under `node --watch`, which does not watch `.env`; touching `src/server.js` restarts it). The Tenant App needs no restart (Vite serves the code; there is no mock flag in its `.env`).

## What was exercised against the real API (HTTP and a real browser)

Users and invitations: the users list and detail with `passwordState`, `invitation`, `tenantRoles`, `groupCount`, `holdsPrivilegedAccess`; invite, one-time link in the URL fragment (`#t=`), resend (revokes the previous link), revoke, weak-password refusal that leaves the link usable, single use, Local-provider sign-in after redeem; suspend, on-demand revoke and remove each ending the person's session on their next request; reactivation not bringing a session back; the typed confirmation of Remove; the public accept page in a signed-out browser (the token is stripped from the address bar).
Groups: create, add member, assign a role to the group, the user DTO `groupCount`, delete through the actions menu.
Roles: create through the picker; edit with the impact preview and Save (exact version bump); the optimistic 409 handled in the UI (the stale edit is not applied); revisions (History); the case and whitespace twin name (409), the reserved built-in name (409), the immutable built-in role; delete in use blocked with counts; the reassign dialog naming the affected members (direct and through a group) and the typed role name; reassign-and-delete moving the assignments; a caller without `role.manage` getting no named members and a caller without `role.view` no impact.
Grant rule: an administrator may put `approval.approve` (not held) into a role and grant it to **another** person, with the audited exemption; never to themselves (403, audited); cloning a role whose keys the caller lacks names the missing keys to a `role.manage` holder who is not a full administrator, while an administrator cloning Manager is allowed (only the exempt keys are missing); a role editor adding a key they do not hold gets 403 with a count only; remove-any works for keys the editor does not hold.
Last administrator and approval: the sole administrator cannot step down (409, audited); with two administrators a privileged grant becomes a 202 request, the requester cannot approve it (403, separation of duties), a wrong `operationHash` is refused, the second administrator approves it (in the real UI too), reject needs a note, the requester can withdraw, and an administrator may step down while another remains.
Audit: `tenant.last_admin_refused`, `user.escalation_refused` (reasons `escalation`, `clone_missing_keys`, `self_escalation`), `authz.grant_exemption_used` (via role create and via assignment), `admin_change.single_admin_waiver`, the role, group, assignment, session and invitation actions were all present; **0 audit rows contained password, token, secret or setup-link text**.

## Real-payload mismatches found and fixed

- **Approval requests screen (fixed in this work item).** The UI had been built against the SPEC before the API existed and read `summary`, `requestedAt`, `decisionComment`, `failureReason`, `history` and `operation.description`, none of which the real DTO has (it has `createdAt`, `decisionNote`, `failureCode` and a structured `operation`); the approval sheet would have thrown on `summary.charAt`. `features/admin-changes/services/admin-changes-service.js` now maps the real DTO (`toRequestView`): a one-sentence summary derived from the operation type, the renamed fields and a history derived from the timestamps the server keeps (nothing invented), and the failure codes the API returns have readable messages.
- Earlier in this work item (before the walk): approve sends `{ operationHash }`, reject sends `{ note }`, the invite gets its link from the resend route, and the access summary is mapped from the real shape.

## Not verified live

- **Tenant isolation across two tenants:** the dev database has one tenant, so a person with sessions in two tenants keeping the other tenant's session was proven only by the suite (IAAC-01, IAAC-02), not live.
- **Realtime sockets:** disconnecting a person's sockets of this tenant on suspend, remove and revoke was proven only by the suite with the real realtime server (IAAC-02, IAA3-07), not through a browser socket live.
- The accept-invitation page logs one `401` console message on a signed-out browser (the session probe of a public page); harmless, not removed.
- Keyboard and screen-reader review; the email-verification gate (`IAA_REQUIRE_VERIFIED_EMAIL`, SPEC O-3) and any real email transport; RabbitMQ relay of the identity events.

## Small polish items noticed (not fixed)

- After a delete (a role, a group) the screen refetches the entity it just deleted and gets a 404 (console noise only).
- In the Remove and Reassign dialogs the "Type ... to confirm" label sits slightly under the input border.
- Removed members stay in the database as memberships with status `removed` (the application's soft removal); the 30 test accounts of this walk are such rows and are invisible in the UI and the API.
