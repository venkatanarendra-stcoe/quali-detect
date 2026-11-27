# ADR-016: Identity-provider seam and local credentials

- **Status:** **Accepted (2026-11-27, owner ruling D6 and D7 of `docs/modules/identity-access-admin/SPEC.md` 16, approved as proposed, with amendment (e) on the token binding).** The ruling date is 2026-11-27 although the session clock of the work item may read 2026-11-26.
- **Date:** 2026-11-27
- **Decision owners:** Product owner (decision); Claude Code (proposal)

## Context

Tenant sign-in today is the development-only **mock provider** with one shared password (`MOCK_AUTH_PASSWORD`, refused in production). `users.password_hash` exists, is nullable and nothing writes it; there is no invitation token and no email transport (the notification worker only logs). An invitation is a `tenant_memberships` row with status `invited` that the invitee accepts after signing in. The Identity and Access Administration module needs a real credential for invited people now, and must not make a later move to SSO (OIDC, SAML), SCIM or MFA a rewrite. The repository already has the right seam: `apps/api/src/auth/providers/index.js` documents that a later provider calls the same session service with its own `authMethod`, and `sessions.tenant.issue` is the single place a tenant session is created. Users are **global** (one credential serves every tenant a person belongs to), which constrains password and lockout rules.

## Decision

1. **One provider contract.** `AuthProvider { id, kind: "local" | "oidc" | "saml", capabilities: { password, redirect, mfa, provisioning }, authenticate(input)?, begin(input)?, complete(callback)? }` returning an `AuthResult { subjectId, providerId, authMethod, mfaVerifiedAt?, externalIdentity?: { providerId, subject, email, emailVerified } }`. This extends the existing typedef; it does not replace it.
2. **Registry.** A registry offers providers per request (`providersFor({ tenantId?, email? })`). Before sign-in the tenant is unknown, so a **home-realm discovery** hook is designed (`POST /auth/discover { email }`, the same response for any email); today the registry returns only Local. A provider row belongs to a tenant except Local, which is implicit and global.
3. **Local provider.** `kind: "local"`, `capabilities.password = true`; verifies against `users.password_hash`, a **scrypt** string from `node:crypto` with its parameters encoded in the stored value (no new dependency), with the same constant-work failure path as the mock provider, the progressive throttle of ADR-010 and a cap on concurrent hashes per process. The platform password floor (12 to 128 characters, NFKC, no composition rules, rejects the email local part and a small common-password list) is a platform rule, **not tenant-configurable**, because the credential is global (floor values are Recommended and Open as O-6). The mock provider stays development-only and is refused in production.
4. **Session minting is provider-agnostic.** Every provider returns an `AuthResult`; the **only** code that creates a tenant session is `sessions.tenant.issue`, with `authMethod = "local"` for Local. Authorization resolves from memberships and assignments and **never reads `authMethod` or the provider**; `authMethod` is for audit, for the MFA requirement and for display. A check asserts that one user with sessions of two `authMethod` values resolves identical permissions.
5. **Credential setup token (Local invite).** 32 random bytes, base64url; only the SHA-256 hash is stored; single use (status change in the same transaction as the password write); default 72 hours, ceiling 7 days; delivered once as a copy-link whose token is in the URL fragment; the response is `Cache-Control: no-store`; link-bearing routes are excluded from idempotent replay; the logger redacts `setupLink` and `token`; every redeem failure is one generic `400 INVITATION_INVALID`; redeem is public with the `auth` rate limit and a per-token-hash failure counter; the redeem **does not sign the person in**.
6. **Token binding (owner amendment (e), Phase 1).** The token and the invitation are bound to **tenant_id + user_id + email_normalized**. Acceptance verifies all three and that **the signed-in account is that user**. A token or an invitation of tenant A can never attach an account to tenant B. An administrator can never set, reset or reveal the password of an existing account, and no link can be issued for an account that has a password or another active membership.
7. **Invite-only by default.** A provider login succeeds only for an existing `invited` or `active` membership. Just-in-time provisioning, if ever enabled per provider, creates an **inert** membership (no roles, no group). **Role and group mapping from IdP claims is never done in v1.** Linking an external identity to an existing person only by a verified email **and** a tenant-verified domain, or by an explicit administrator action.
8. **Delivery.** An `InvitationTransport` interface with `none` (default: the link is returned to the administrator once), `log` (development only, refused when `NODE_ENV=production`) and a future real transport; with a real transport the response no longer carries the link. **Email verification (a transport that proves control of the address) is a pre-GA gate** (O-3): production enablement of the link flow before it stays Open, and the gate must be closed before general availability.
9. **Reserved shapes.** `identity_providers`, `user_identities` and `scim_credentials` are described in the SPEC (8.3) and **not created** by any migration.

### Built now versus designed

- **Built (Phases 1):** the extended contract and registry, the Local provider, `authMethod = "local"`, the credential setup tokens and their binding, redeem, resend and revoke, `GET /identity-providers` (read-only list returning Local), the invitation transport interface with `none` and `log`.
- **Designed only:** the two reserved tables and the SCIM table, OIDC and SAML providers, home-realm discovery, SCIM mapping (users and flat groups only, never roles; a SCIM add to a group holding privileged keys is an admin-change request), domain verification, SSO enforcement, MFA enrolment.

### What must NOT be done now

A table or endpoint that stores an unused IdP configuration; any OIDC, SAML, SCIM, TOTP or email-client library (each is a new dependency needing its own ADR); JIT provisioning; mapping IdP claims to roles or groups; an `enforce_sso` that blocks Local; storing an IdP secret anywhere but the `SecretStore` (ADR-009); any authorization or navigation code that reads the provider; a SCIM endpoint stub that accepts data; `mfaRequired = true` accepted while no registered provider declares `capabilities.mfa`.

## Alternatives considered

1. **Keep the mock provider and add roles only:** no real credential; cannot be enabled in production; rejected.
2. **Argon2 or bcrypt (a new dependency):** stronger defaults, but the dependency policy requires a justification and scrypt from `node:crypto` is adequate with tuned parameters; Open as O-6.
3. **Per-tenant credentials and password rules:** rejects Confirmed decision 1 (users are global); one tenant could weaken or lock out a credential it does not own; rejected.
4. **Build the SSO and SCIM tables now "to be ready":** unused configuration storage that can drift and be abused; rejected (designed, not built).
5. **Administrator-issued reset of an existing account:** an account-takeover path; rejected (IAA-007).
6. **Email-only delivery:** no email transport or notification module exists; copy-link now behind a transport interface is the ruling (D6 option C).

## Rationale

The existing session service already isolates "who the person is" from "what they may do"; making the provider only an `AuthResult` supplier keeps authorization untouched by any later protocol. Binding the token to tenant, user and normalised email, and requiring the signed-in account to be that user, removes the pre-registration hijack and cross-tenant acceptance by construction instead of by a verification feature that cannot exist without an email transport.

## Consequences

### Positive
- A real credential flow with no new dependency; SSO and SCIM can be added as providers without touching authorization, navigation or the session store; the cross-tenant acceptance path is closed in Phase 1.

### Negative / trade-offs
- The administrator who issues a link can see it (and so could use it first) until a real transport exists; mitigated by single use, the binding and the rule that the link can only set the first password of an account with no password and no other membership. scrypt parameters need tuning and verification on the target host (not verified). The pre-GA gate (email verification) is an obligation, not a mitigation already in place.

## Security and operational impact

- Tenant and user in every token row, composite foreign key to the membership; hash-only storage; no token, link, password or hash in any log, audit entry, outbox payload, idempotency record or DTO; comparisons by hash lookup; throttling per IP and per token hash; terminal token rows purged 90 days after the change by the platform pass.
- Covered by ADR-008 area 21 (token properties, binding and cross-tenant acceptance, provider independence of authorization, the mock provider refused in production).
- Flags default off: `IAA_LOCAL_CREDENTIALS_ENABLED`.

## Related documents

- `docs/modules/identity-access-admin/SPEC.md` (4.1, 7.1, 8, 12.1 TH-7 to TH-9, TH-16, TH-17, 16 D6 and D7), `SCREENS.md`; ADR-003, ADR-008 (area 21), ADR-009, ADR-010, ADR-011, ADR-017; `docs/AUTHORIZATION.md` decision 1 (global users).
