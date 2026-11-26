# Identity and Access Administration, Phase 1 part A1 (identity core): as built

**Status:** built and verified by the checks listed in section 9 (2026-11-26). Companion of `SPEC.md` (sections 7.1, 8, 9, 10, 12, 16 D6 and D7) and `SCREENS.md`. Every decision below follows the owner's rulings of 2026-11-26 (D1 to D7 approved as proposed); where the SPEC left room, the choice made is in section 8. Nothing here changes `docs/api/` (the lead regenerates the snapshot).

## 1. What was built

1. **The identity-provider seam (D7).** A provider contract (`apps/api/src/auth/providers/contract.js`: Zod descriptor and `AuthResult` with no role, group or permission field), a registry keyed per tenant (`registry.js`), the **Local provider** (`local.js`: email and password against `users.password_hash`), and a read-only `GET /identity-providers`. Session minting is unchanged and provider-agnostic: the sign-in code tries the registered providers in order (`local`, then the development `mock`) and mints the session with the provider's `authMethod`; the authorization engine never reads it (proved by a check). **Not built, by design (SPEC 8.3, D7 "must not"):** `identity_providers`, `user_identities`, `scim_credentials`, OIDC, SAML, SCIM, JIT, claim-to-role mapping (never), `enforce_sso`.
2. **Credential setup tokens (D6).** Table `credential_setup_tokens`, the issue/resend and revoke routes, the public redeem route, an invitation-transport interface with a development log transport.
3. **The set-password / accept-invitation flow and the cross-tenant fix.** The redeem sets the first password and activates the invitation of the token's tenant only. The existing `POST /me/invitations/{tenantId}/accept` is hardened **unconditionally** (not behind a flag).
4. **Flags, audit actions, outbox events, logger redaction, `.env.example` entries.**

## 2. Routes (all under `/api/v1`; module `identity-admin`)

| Route | Who | Gate | Rate-limit profile | Notes |
|---|---|---|---|---|
| `GET /identity-providers` | `user.view` | `IAA_ENABLED` | read | `[ { id: "local", kind: "local", displayName, status: active|disabled, capabilities } ]` |
| `POST /users/{userId}/invitation/resend` | `user.manage` | `IAA_ENABLED` and `IAA_LOCAL_CREDENTIALS_ENABLED` | write, plus 5 links per target and 50 per administrator per hour (counted from the token table, 429 `RATE_LIMITED`) | issues the first link **and** every later one (the previous pending link is revoked); `201 { userId, invitation: { setupLink, expiresAt, kind: "invitation" } }`, `Cache-Control: no-store`; `409 CONFLICT` (`reason: not_invited`) unless the membership is `invited`; `404` for another tenant's or an unknown member |
| `POST /users/{userId}/invitation/revoke` | `user.manage` | same | write | `200 { revoked: boolean }`; the membership is unchanged |
| `POST /auth/credential-setup/redeem` | public (authorised by the token) | same | auth (per IP) plus a progressive throttle per token hash and per IP (ADR-010 curve: 5 free failures, 30 s base, 15 min cap, IP tolerance x4) | body `{ token, password }` strict; `200 { ok: true }`, `no-store`; **every** failure to prove the token is the same `400 INVITATION_INVALID`; a weak password is `400 VALIDATION_FAILED` (`details.reason`) and only for a valid token |

**No permission key was added** (the catalogue stays at 85: the keys `user.view` and `user.manage` exist). While a gate is closed the route answers the identical 404 of an unknown route, **before** authorization and with nothing read or written (a check sweeps the real main API, flags off). Validation runs before the gate (route-kit order), so a malformed body is still a 400 on a flag-off redeem: the same property the Reporting routes have.

**Link-bearing routes are never replayed.** None of the four routes sets `idempotent: true`, so the `Idempotency-Key` middleware is never attached (the route kit only attaches it on opt-in). The documented bypass is "do not opt in"; a check asserts `idempotent === false` in the route table, that a repeated key yields a different link, and, as a positive control, that the real middleware **does** replay a control route that opts in. The existing `POST /users` (`idempotent: true`) is untouched and does not carry a link (see section 7).

## 3. Token rules (SPEC D6, 8.1, TH-7 to TH-9)

- **Token:** `crypto.randomBytes(32)`, base64url (43 characters, 256 bits). Only its **SHA-256 hex** is stored (`token_hash`, unique); the token exists in the issuing response and the link only.
- **Link:** `<IAA_SETUP_LINK_ORIGIN>/accept-invitation#t=<token>`: the token is in the URL **fragment** (never sent to a server, never in an access log or `Referer`). Shown **once**: the server cannot reproduce it. A transport that delivers the link itself (`deliversLink: true`) removes `setupLink` from the response (none exists yet).
- **Binding:** tenant, user, `email_normalized` at issue time (a changed email invalidates it: the redeem refuses), purpose (`set_password` is the only purpose issued; `accept_invitation` is allowed by the CHECK for the SPEC and never issued).
- **Lifetime:** 72 hours (constant `CREDENTIAL_TOKEN.ttlHours`), database CHECK ceiling 7 days.
- **Status machine** `pending -> used | revoked | expired`: terminal rows are immutable (trigger `credential_setup_tokens_guard_update`), the binding columns never change, and **one pending token per `(tenant, user, purpose)`** (partial unique index). Expiry is recorded lazily; an expired pending token is also refused by the claim query itself.
- **Single use:** the redeem claims the token with one atomic `UPDATE ... WHERE status='pending' AND expires_at > now` (exactly one of any number of concurrent redeems gets a row), inside the transaction that sets the password and activates the membership; any later refusal rolls the claim back (a weak password leaves the link usable).
- **One generic failure:** unknown, malformed, expired, used, revoked, email-changed, membership-no-longer-invited, account-already-has-a-credential, account-with-a-footing-elsewhere, inactive account, unusable tenant: all `400 INVITATION_INVALID`, same body (apart from the correlation id) and headers. All failure paths do one indexed lookup and no password hashing; the (coarse) timing check compares an unknown and a used token.
- **No link for a credentialed account.** The administrator can never learn whether the person already has an account, and can **never obtain a working link** for an account that already has a credential, is inactive, or has an active/suspended membership in another tenant: for those the route answers with the **same shape** and a link of the same form made from a random decoy that matches no row (no token is created, the audit row has the same keys). Redeeming a decoy is the generic failure. (This is how the SPEC's "same shape for new and existing accounts" and the owner's "never issue a link for an account that already has a credential" are reconciled: see 8.1.)
- **Re-invite** (a new issue) revokes the previous pending token in the same transaction; **revoke** ends it; `revokeForMembershipEnd(tx, ...)` is exposed on the service for the users service to call from `remove` and `setStatus` (see 7).
- **Throttling:** per-IP `auth` route limit, the progressive per-token-hash and per-IP counter (the sign-in throttle class, audience `credential-setup`), and the reissue limits above. No hard lock: a different valid token is never locked out by an attacker's failures.

## 4. Local provider and the password policy

- **Hash:** scrypt from `node:crypto` (no new dependency), one self-describing string `scrypt$v=1$N=32768,r=8,p=1,l=64$<salt b64url>$<key b64url>` in `users.password_hash`; parameters live in `PASSWORD_HASH_PARAMS` (`apps/api/src/auth/password.js`) and are **read from the stored string** on verify, bounded by `PASSWORD_HASH_LIMITS`; `passwordNeedsRehash` + a best-effort rehash on a successful sign-in allow raising the cost later. 16-byte random salt, 64-byte key, input NFKC-normalised.
- **Constant-time:** `crypto.timingSafeEqual` on equal-length buffers; a missing, malformed or unknown-scheme hash is verified against a per-process dummy hash, so one derivation runs in every failure. The provider returns `null` for every failure (unknown email, no credential, wrong password, inactive account, platform audience).
- **Policy (chosen; SPEC O-6 Recommended, confirmed):** at least **12** characters (code points), at most 256; the password must not **contain the email local part** (case-folded, NFKC) when the local part is 4 characters or more, nor equal it when shorter; a **deny-list of 37** common 12+ character passwords (compared case-folded, also with trailing digits and symbols stripped); at most two distinct characters is refused. The policy runs only after the token proved valid and never echoes the password. Numbers and wording are outside the security suite's scope (area 21 text).
- **Sign-in:** the existing `POST /auth/login` tries `local` (only registered while both flags are on) and then `mock` (development), the first success wins; the session is minted by the shared session service with `authMethod: "local"`. Throttling is ADR-010 as before. With the flags off the provider map is unchanged (`mock` only).

## 5. The cross-tenant invitation fix (owner must-fix 2), **unconditional**

`identity` module, `acceptInvitation` (`POST /me/invitations/{tenantId}/accept`). Inside the accepting transaction (the account row is locked, so a concurrent redeem and an acceptance serialise) an invitation attaches the signed-in account **only if**:

1. the membership belongs to `(that tenant, this user)` and is `invited` (the repository query was already composite; unchanged);
2. the account's current email still equals the `email_normalized` of every live (pending or used) setup token this tenant issued for it; otherwise refused (`email_changed`);
3. the account was **not credentialed through another tenant's redeemed setup link** while its `email_verified_at` is null; otherwise refused (`credential_bound_to_other_tenant`). A verified email lifts rule 3: once an email transport proves control of the address, an account that has two tenants' invitations may accept both.

Every refusal is the same `404` as "no such invitation" (nothing about the other tenant leaks), is audited **outside** the rolled-back transaction as `user.invitation_accept_denied` with `metadata: { reason }` only (never another tenant's id), and changes nothing. The scenario is proved end to end over HTTP (tenant A's administrator invites the victim's address and sets the password through their own link; accepting tenant B's invitation as that account answers 404, tenant B's membership stays `invited`; tenant B's own link cannot credential an account that already has a credential; an ordinary invitation is still accepted). Mutation test: disabling rule 3 fails both the HTTP and the service-level checks.

**Known consequence (reported, not a bug):** a person who was credentialed through tenant A's link and is also invited to tenant B cannot accept B's invitation until their email is verified. There is no verification mechanism yet (no email transport), so until then B must reach that person with an account that tenant A did not credential. This is the price of closing the hole without a transport and is the reason for the pre-GA gate below.

### The `EMAIL_NOT_VERIFIED` seam (**PRE-GA GATE**, default off)

`IAA_REQUIRE_VERIFIED_EMAIL` (default **false** = do not block). While **true**, an account whose `email_verified_at` is null accepts **no** invitation except of the tenant whose setup link credentialed it, answering `409 EMAIL_NOT_VERIFIED` (audited as `user.invitation_accept_denied`, `reason: email_not_verified`). **Acceptance condition for turning it on in production (owner ruling, SPEC O-3):** a real email transport exists that sends the link to the invitee without showing it to the administrator **and** sets `email_verified_at` when the mailbox is proven; until both are true the copy-link flow in production is limited to staging, or accepted explicitly by the owner (TH-8). Nothing in this part sets `email_verified_at`; the redeem leaves it null because it proves possession of a link the administrator also held.

## 6. Flags, configuration, data

| Name | Default | Effect |
|---|---|---|
| `IAA_ENABLED` | false | the module: `GET /identity-providers` and the gate of everything below |
| `IAA_LOCAL_CREDENTIALS_ENABLED` | false | the Local provider, resend/revoke and redeem (**also needs `IAA_ENABLED`**; `config.iaa.localCredentialsEnabled` is the conjunction) |
| `IAA_REQUIRE_VERIFIED_EMAIL` | false | the seam of section 5 |
| `IAA_INVITATION_TRANSPORT` | `none` | `none` or `log`; `log` is **refused at startup in production** (configuration problem) and the factory also falls back to `none` with a warning that no real email transport exists |
| `IAA_SETUP_LINK_ORIGIN` | `http://localhost:5173` | the Tenant App origin in the link; required in production while the credential flag is on |

**Migration:** `packages/db/prisma/migrations/20261201100000_iaa_credential_tokens` (one, additive, no backfill): `users.password_changed_at`; `credential_setup_tokens` (columns per SPEC 8.1 plus `created_by_user_id`), composite FKs `(tenant_id, user_id)` and `(tenant_id, created_by_user_id)` to `tenant_memberships (tenant_id, user_id)`, `UNIQUE (token_hash)`, the partial unique, CHECKs (purpose, status, lower-case email, 64-hex hash, `expires_at > created_at` and `<= created_at + 7 days`, status/timestamp consistency), the immutability trigger, indexes. Schema: new file `prisma/schema/iaa.prisma`; additive lines in `identity.prisma` (`User.passwordChangedAt` and the two back-relations on `TenantMembership`).

**Error codes** (`@qmentisai/contracts`): `INVITATION_INVALID` (400), `EMAIL_NOT_VERIFIED` (409).

## 7. Audit actions and events

**Audit** (`audit/actions.js`; metadata is ids, enums and the expiry only, never a token, link, hash, password or email; every mutation commits with its audit row, a failing audit or outbox write fails the request and leaves no token): `user.invitation_resent` (metadata `{ expiresAt }`, identical for real and decoy), `user.invitation_revoked` (`{ revoked }`), `user.password_set` (`{ provider: "local" }`, actor the person), `user.invitation_accepted` (existing action, written by the redeem in the token's tenant), `user.invitation_accept_denied` (`{ reason }`, written outside the transaction).

**Events** (transactional outbox, queue `notification`, validated envelope, `.strict()` payloads, written in the mutation's transaction only while the flags are on; **no token, link, hash or password**): `identity.credential_setup.issued` v1 `{ userId, purpose, expiresAt }`, `identity.credential_setup.revoked` v1 `{ userId, reason: revoked|reissued|membership_ended }`, `identity.credential_setup.redeemed` v1 `{ userId, purpose }`. Nothing consumes them yet (the notification worker only logs).

**Logger redaction** (`packages/infra/src/logging.js`, shared by the API and workers): added `setupLink`, `newPassword`, `currentPassword`, `passwordHash`, `password_hash`, `tokenHash`, `token_hash` (top level and one level deep), `*.body.token`, `*.body.password`, `*.invitation.setupLink` (the existing `token` and `password` paths remain). The request logger never logs bodies, query strings or fragments; the error mapper returns no request data; a check runs a full flow and finds no canary in the captured log and in the second API process's real output.

**Delivery:** `InvitationTransport { id, deliversLink, send({ to, link, expiresAt, tenantId }) }`: `none` (default, the link is returned once) and `log` (development: logs the recipient and the link; the link is deliberately in the message text, so this transport must never run in production). No real email transport.

## 8. Decisions taken where the SPEC left room

1. **Existing or credentialed accounts and `kind`.** SPEC 7.1 says the response has the same shape for new and existing accounts; the owner's instruction says an administrator can never issue a link for an account that already has a credential. Both hold: the shape is identical, no token exists for such accounts, the link is a decoy of the same form, and `invitation.kind` is the constant `"invitation"` (the SPEC listed a `kind` that would have been an oracle). The page that reads a failing redeem should therefore say "if you already have an account, sign in to accept your invitations" (a UI follow-up).
2. **One route issues and resends** (`POST /users/{userId}/invitation/resend`), because `POST /users` is hardened by part A3 (`idempotent: true`, no link). The lead may later have `POST /users` call the same service inside its transaction (the service takes the actor and the target); `identityAdminRoutes` constructs it, so wire it by extracting the factory call.
3. **A partial unique per `(tenant, user, purpose)`** (the owner's instruction) rather than per `(tenant, user)` (SPEC 8.1); a new issue still revokes every pending token of the member.
4. **Throttle:** the per-token-hash counter reuses the sign-in throttle class with its own audience; a per-token counter cannot stop random guessing (each guess is a different token), so the effective guards are the 256-bit space, the per-IP route limit and the per-IP progressive counter.
5. **Refusals of the acceptance are `404`** (not `409`) in the unconditional rule, so the hijacking administrator learns nothing; `409 EMAIL_NOT_VERIFIED` exists only behind the seam.
6. **`created_by_user_id` is a composite FK** to the issuing administrator's membership (memberships are never deleted, only marked `removed`).
7. **Gate before authorization**, so a caller without the permission cannot tell the module exists while it is off.

## 9. Security checks (ADR-008 area 21, proposed; the docs agent adds the area text)

`apps/api/test/security/helpers/iaa/` (`index.js`, `expected.js` part `IAA1`: **30**, `iaa-a1-checks.js`, `iaa-a1-fixtures.js`), registered in `security.test.js` as one aggregated block: `IAA1-01` table integrity and triggers, `02` issue and hashing, `03` revoke, `04` redeem, `05` single use under concurrency, `06` expiry, `07` generic parity (nine token kinds, good and weak password), `08` coarse timing, `09` policy after validity, `10` binding of the account, `11` no working link for a credentialed account, `12` isolation (IAA-S01), `13` permission matrix (IAA-S02), `14` flags off, `15` non-replay with a control, `16` log redaction, `17` transports and configuration, `18` audit and outbox atomicity and canary (IAA-S12), `19` DTO no-leak (IAA-S13), `20` provider seam (IAA-S14), `21` Local provider and hash, `22` authorization independent of the provider, `23` end to end over HTTP, `24` the hijack scenario, `25` Idempotency-Key over HTTP, `26` the second API's log output, `27` flag-off sweep of the main API, `28` acceptance binding and the seam, `29` reissue limits, `30` redeem throttle and rate-limit profiles. Two layers: the real routes, services, audit and outbox on a stub authentication chain, and a **second real API process** with the flags on (the Reporting E pattern).

## 10. Files

New: `apps/api/src/auth/password.js`, `auth/providers/{contract,local,registry}.js`, `modules/identity-admin/**`, `test/security/helpers/iaa/**`, `packages/db/prisma/schema/iaa.prisma`, the migration, this file. Edited, **additive**: `apps/api/src/config/index.js`, `src/audit/actions.js`, `src/errors/app-error.js`, `src/modules/index.js`, `src/auth/providers/index.js`, `src/modules/identity/{constants,policies,repositories,services}/index.js` and `index.js` (login provider loop, acceptance binding), `test/security/security.test.js` (one block and the count), `apps/api/.env.example`, `packages/contracts/src/errors.js`, `packages/infra/src/logging.js`, `packages/db/prisma/schema/identity.prisma`.

## 11. Not verified / limitations

- No real email transport, no browser page (`/accept-invitation`), no Redis-backed throttle (the in-process limiter ran); `POST /users` does not return a link (use the resend route) and the users service does not yet call `revokeForMembershipEnd` on `remove` and `setStatus`: a removed member's pending link already fails the redeem (the membership must be `invited`), but if the same person is re-invited before the link expires the old link works again for 72 hours at most (hand-off to part A3).
- The coarse timing check (`IAA1-08`) is a sanity check on a shared machine, not a measurement; scrypt cost quality is out of the area's scope.
- Production enablement of the credential flow before email verification is the owner's open point O-3.
- `docs/api/` and OpenAPI were not regenerated (the lead does).
