# Identity and Access Administration: Phase 1 part C as built (security cleanup, 2026-11-27)

Three owner requests on top of Phase 1 (AS_BUILT_P1.md, P1A1, P1A3): one tenant-scoped revocation, invalidation of setup links on suspend and remove, and the credential state in the users DTO. Checks: ADR-008 area 21, part `IAAC`, ids `IAAC-01..10` (`apps/api/test/security/helpers/iaa/iaa-c-checks.js`).

## 1. One tenant-scoped revocation

### Audit of what existed (A3)

`revokeByUserAndTenant` (session store, `WHERE user_id AND active_tenant_id AND revoked_at IS NULL`) and `signalTenantRevoked` (socket signal naming person AND tenant, handled by `disconnectUserTenant`) existed, and the users service called them from `setStatus("suspended")` and `remove`. IAA3-06 and IAA3-07 proved that in process. Part C added end-to-end evidence (IAAC-01, IAAC-02) and found no path that used the global per-person revoke. There is no user "deactivation" path in the users module (suspend is the status change; platform-level user deactivation does not exist in the tenant API).

### Consolidation

`createUserService` now has ONE internal function `revokeTenantAccess(tx, actor, userId, reason)` (reason `admin_action | suspended | removed`) used by suspend, remove and the new route. In the caller's transaction it (a) ends the person's sessions whose active tenant is the actor's tenant, (b) for suspended/removed also ends the member's pending setup links of that tenant (section 2), (c) writes the audit entry. The socket signal is sent after the commit by each caller (`sessions.signalTenantRevoked`). The automatic revocation on suspend and remove stays unconditional (also with `IAA_ENABLED` off; IAAC-05 proves it).

### Route

`POST /api/v1/users/{userId}/sessions/revoke`

- Permission `user.manage`; tenant from the session only (a body naming a tenant is 400, `.strict()`); the target must be a member (not removed) of THIS tenant, otherwise the identical 404 as an unknown id (IAAC-03, IAAC-04).
- Response `{ revoked: <n> }`, the number of sessions ended. Idempotent by nature (a second call answers `{ revoked: 0 }`); `Idempotency-Key` honoured (the replay returns the first answer and writes no second audit row); rate limit profile `write`.
- Revoking ONESELF is allowed (decision): it is tenant-scoped, the response still arrives, the count includes the caller's own session of this tenant (the next request of that session is 401) and the UI warns in the confirm dialog. Suspending or removing oneself stays refused (`cannot_modify_self`, unchanged).
- Gated by `IAA_ENABLED`: flag off is the identical 404 of an unknown route, before authorization (a caller without permission sees the same 404), nothing read or written (IAAC-05). The gate runs after validation and before the permission check, the same order as the credential routes.
- Pending setup links are NOT touched by the route (it is not a membership change).
- Outbox event: none. The `identity.user.*` family has no fitting type (`logged_out` is the person's own sign-out); a new type would need a catalogue change in `@qmentisai/contracts` and a consumer, and no consumer needs it.

### Audit action

`user.sessions_revoked` (target type `user`, actor = the administrator). Metadata: `{ count, reason }` for `admin_action`; `{ count, reason, links }` for `suspended` / `removed` (`links` = pending setup links ended). No token, hash, cookie or secret (IAAC-04 scans the row for the session tokens and secret-like fields).

## 2. Setup links on suspend and remove

`createMembershipEndRevoker` (credential-setup service module, the same function the credential service exposes as `revokeForMembershipEnd`) is now wired into the users service (`credentialTokens` dependency, built in `users/index.js` with the identity-admin repository). Inside the suspend/remove transaction every pending token of (tenant, user) becomes `revoked` with `revoked_at` set (`WHERE tenant_id AND user_id AND status = 'pending'`: another tenant's token of the same person is untouched) and, when any row changed, one `identity.credential_setup.revoked` event (`reason: membership_ended`, no token field) is written through the outbox. The "reason recorded" is the `membership_ended` event payload plus the `links` count and `reason` of the audit entry (the token table has no reason column; no migration was added).

- Re-invite of a removed member: `POST /users` makes the membership `invited` again, a resend issues a fresh token; the old link fails with the same generic 400 `INVITATION_INVALID` as a random token (IAAC-07, body compared).
- Reactivating a suspended member does not bring a link back (IAAC-06); an administrator must issue a new one (resend).
- Transactional: if the audit write inside the transaction fails, the member keeps its status, the link stays pending, the session stays live, no event and no signal exist (IAAC-08).

## 3. Users DTO credential state

Fields on list, detail, invite, update responses (`apps/api/src/modules/users`):

- `passwordState`: `none | pending | set`. `invited` membership: `pending` only when THIS tenant has an unexpired pending token, else `none` (never `set`: an invitation never reveals that the account already has a password, IAAC-09). Other statuses: `set` when `users.password_hash IS NOT NULL`, `pending` for an unexpired pending token (set-password), else `none`.
- `invitation: { status: pending | expired | revoked | none, expiresAt | null }`, only for an `invited` member, from the newest token row of (tenant, user): `pending` (unexpired), `expired` (pending row past its expiry, or status `expired`), `revoked`, otherwise `none` (also when the newest row was `used`). Never the token, its hash or a link.
- Implementation: `repositories/credential-state.js`, ONE query for the whole page (`credentialSetupToken.findMany WHERE tenant_id = ? AND user_id IN (page ids) ORDER BY created_at DESC`); the newest row of each person wins. IAAC-10 counts the token queries for a 12-member page (exactly 1) and checks, with sequential scans disabled, that the plan uses `credential_setup_tokens_tenant_id_user_id_status_idx` (the (tenant_id, user_id, status) index). The query plan on a table this small proves index applicability, not performance numbers.

## 4. Contract

`pnpm contract:snapshot` was run in the worktree: 182 operations (was 181), one extra operation `POST /api/v1/users/{userId}/sessions/revoke`, the four users responses gain `invitation`. One entry was added to `docs/api/parity-accepted.json`; parity: 0 unexplained differences.

## 5. UI (apps/tenant-web/src/features/users)

- "Invite pending" / "Invite expired" badges next to the status on the list and the user detail, from the real DTO field `invitation.status`.
- Row/header menu for invited members: "Resend link" and "Revoke link" (pending or expired links), for `user.manage` holders (others see them disabled with the reason).
- Overview tab reads `invitation.status` (`none` / `pending` / `expired` / `revoked`); the mock-only `accepted` state is gone.
- Sessions tab restored: "End sessions in this organization" with a confirm dialog (a warning for one's own session) and a toast with the count. The wording claims nothing beyond this organization. Suspend/remove dialogs state that sessions of this organization end now and that pending setup links stop working (true since part C, IAAC-01/02/06).
- The in-memory mock (`iaa-mock-db.js`) follows the DTO shape (`invitation` always an object, `passwordState` derived), suspend/remove end its sessions and links.

## 6. Checks (`IAAC`, 10)

| id | proves |
|---|---|
| IAAC-01 | per-tenant revocation over real HTTP (second API, real sessions) for suspend, remove and the route: A sessions refused on the next request, B session valid; count, idempotence, audit rows in A only |
| IAAC-02 | the real realtime server: socket joined to A disconnected, socket joined to B stays, for suspend, remove and the route; signal names person and tenant |
| IAAC-03 | route over HTTP: the seven seeded roles (only the administrator allowed), refused callers end nothing, another tenant's user and an unknown id identical 404, body naming a tenant is 400 |
| IAAC-04 | route in process: permission matrix over every built-in role's permission set and custom sets, non-member and removed member identical 404, counts, Idempotency-Key replay, self-revoke, audit row and no secrets, route table (`user.manage`, rate limit `write`, idempotent) |
| IAAC-05 | flag off: main API and in process, identical 404 before authorization, nothing written; suspend still revokes with the flag off |
| IAAC-06 | links of the tenant revoked on remove/suspend, other tenant untouched, event and audit row, reactivation does not resurrect |
| IAAC-07 | old link after remove and re-invite: generic 400 equal to a random token's, new link redeems |
| IAAC-08 | transactionality: failing audit leaves status, link, session, events unchanged |
| IAAC-09 | DTO truth table over HTTP, invited-with-password no leak, another tenant's link invisible, exact keys, no hash/token/link anywhere |
| IAAC-10 | one query per page (counted), tenant isolation of link state, index in the plan |

Mutation tests run: (1) the session store's tenant revocation made global (`active_tenant_id` dropped from the `WHERE`): IAAC-01 and IAAC-04 failed; (2) the socket signal made global (`disconnectUserTenant` replaced by `disconnectUser`): IAAC-02 failed; (3) token revocation skipped on remove: IAAC-06 and IAAC-07 failed. All reverted.

## 7. Not verified

- Nothing ran against the developer's database or a long-running API. The only real-API runs are the suite's own (ephemeral PostgreSQL, API child processes with the IAA flags on): sessions, HTTP routes and the Idempotency-Key replay were exercised there. The real-API runs have no realtime server (`REALTIME_ENABLED` is off in the suite's API): sockets are verified with the real realtime server in process, not through the API process.
- The screens were exercised against the in-memory mock only (headless Chrome, light and dark, 1440 and 390 px, no console errors); the UI has never run against the real API.
- Real RabbitMQ relay and consumption of the `identity.credential_setup.revoked` event; a real e-mail transport; behaviour under Redis (idempotency and rate limit use the in-process stores in the suite).
- The users DTO fields `tenantRoles`, `groupCount`, `holdsPrivilegedAccess` that the screens read are still not part of the real DTO (pre-existing gap, unchanged by part C).
