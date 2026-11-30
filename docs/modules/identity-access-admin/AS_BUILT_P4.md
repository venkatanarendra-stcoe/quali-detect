# Access policy (Phase 4): integration note

Status: **merged to main, flag OFF, not live-tested, nothing pushed.** Written 2026-11-30 by the integrating session. The building parts have their own notes: `AS_BUILT_P4A.md` (backend: shared effective-access function, SQL functions and triggers, enforcement, routes), `AS_BUILT_P4B.md` (the screens and the "Not enforced yet" rules). The Scan and Data and retention phases are **not started**: the owner wants a design note on Scan before it is built.

## Verification on the combined tree

Full security suite **1273 of 1273** (1261 before this phase plus the 12 checks of part IAAA), lint 0 errors (11 warnings, unchanged), build, Prettier and the frozen install clean, contract parity 0 differences (203 operations). The randomized SQL/JS equivalence (IAAA-03, 500 seeded rounds plus hand-written cases) also proves that the SQL list of privileged keys equals the JS constant. The suite does not exercise the users routes over HTTP (the stub chain has no sessions); it calls the real user, credential-setup and identity services directly. The screens were exercised only against the in-memory mock. **Nothing ran against the real dev API or database.**

## What is enforced and what is not

| Setting | Status | Layers |
|---|---|---|
| `inviteAllowedEmailDomains` | **enforced** | service (invite, resend, both acceptance paths), database trigger on `tenant_memberships`, DTO (`GET /access/summary` `accessPolicy`) |
| `credentialLinkTtlHours` | **enforced** | service (credential-setup issuance), database trigger on `credential_setup_tokens`, DTO |
| `invitationAcceptWithinDays` | **enforced** (lazily, at acceptance) | service, DTO; no database layer by design |
| `privilegedAssignmentMaxDays` | **enforced** (create, extend, reactivate; user and group; tenant and workspace; the admin-change executor path) | service, database triggers on both assignment tables, DTO |
| `sessionMaxHours`, `sessionIdleMinutes` | **stored, NOT enforced** (the owner chose not to wire per-tenant session limits) | explainer `enforced:false`; the UI shows "Not enforced yet" on exactly these two, in the table, the editor, the validate result and the save toast |
| `mfaRequired` | **rejected** (`422 POLICY_VALUE_NOT_SUPPORTED`, no MFA exists) | shown "Not available yet" |
| password rules, sign-in throttling | **platform settings**, read-only (`platformSettings`), not fields | never writable here |

Nothing that workspace membership already governs is duplicated. In flight: a pending invite to a now-disallowed domain is refused at acceptance (generic failure, audited `user.invitation_accept_denied`); active members are never touched; issued links keep their expiry; existing privileged assignments are grandfathered.

## Decisions raised by the build (owner may overrule)

1. **Invitation age** was measured from the membership's `updated_at`. **RESOLVED in `AS_BUILT_P4C.md` (fix 1):** the window is anchored to the ISSUANCE of the invitation: the redeemed link's own `created_at` on the setup-link path, the new column `tenant_memberships.invitation_issued_at` (written only by the invite, re-invite and resend) on the accept route. The users DTO `invitedAt` is still `created_at`.
2. **Workspace creation exemption.** The automatic Admin assignment of a new workspace's owner is exempted from the privileged-expiry trigger through a transaction-local marker (`qm.assignment_exempt = 'workspace_owner'`); otherwise setting a limit would make workspace creation fail with a database error. **HARDENED and PROVEN in `AS_BUILT_P4C.md` (fix 2):** the trigger no longer trusts the marker alone (it verifies a workspace created in this very transaction, its owner, the built-in admin role by identity, workspace scope, the user table, INSERT, no expiry), the repository clears the marker right after the single insert, every use that matters is audited (`workspace.owner_assignment_exempted`, written by the trigger in the same transaction), and the suite scans the source for any other writer.
3. **The accept route** `POST /me/invitations/{tenantId}/accept` keeps its generic 404 for a policy refusal; the setup-link redeem answers 400 `INVITATION_INVALID`. Both are generic (no enumeration).
4. **Domain matching** lowercases ASCII letters only (a Kelvin-sign lookalike never folds onto an allowed domain); entries are normalised with the URL parser behind a character whitelist because `node:url` `domainToASCII` cannot be bundled by the Vite apps.
5. **Allow-list clamping** (a hand-written row): malformed entries are dropped and flagged, duplicates removed, the list cut to the first 50 and sorted with `COLLATE "C"`; SQL and JS agree.

## Not verified

The real dev API and database (the migration `20261204100000_iaa_policy_access` has not been applied to the dev database), the real RabbitMQ relay, a browser against the real API, the server's real `409 EMAIL_DOMAIN_NOT_ALLOWED` and `POLICY_VIOLATION` bodies in the UI, the workspace "Add access" dialog change (linted and reviewed only), the migration on an existing database with real rows, keyboard and screen-reader review.
