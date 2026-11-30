# Access policy: live test on the real dev stack (2026-11-30)

Status: **run on the owner's real dev stack.** `IAA_POLICY_ACCESS_ENABLED` was ON for the test and is **OFF again**; the stored policy was reset to the platform defaults; test users, roles, groups and the test workspace (archived) were removed; the identity flags stay ON from the earlier tests and the Approval policy flags are OFF. Nothing was pushed. Scan and Data and retention are not started.

## Setup

A backup of the dev database was taken first (`dev-before-access.dump`, with the env file). Migrations `20261204100000_iaa_policy_access`, `20261205100000_iaa_invitation_issued_at` and `20261205110000_iaa_workspace_owner_exemption` were applied; the seed was re-run (catalogue 89; Admin holds `access_policy.manage`; Manager only `tenant_policy.view`). The four new SQL functions and both new columns exist; the demo data (497 findings, 2 workspaces) was untouched.

## The two fixes, verified live

- **Accept window anchored to issuance.** On the membership accept path a person whose invitation was issued 3 days ago (window 1 day) is refused with the generic 404 and the refusal is audited (`policy_accept_window`); a resend re-arms the window (new issuance) and the same invitation is then accepted; suspending and reactivating the member leaves `invitation_issued_at` unchanged. On the setup-link path the anchor is the token's own `created_at`, which the database makes immutable, so that path **cannot be aged live** (the suite proves it with a service clock).
- **Workspace-creation exemption.** With a 10-day privileged limit set, creating a workspace succeeds, exactly one `workspace.owner_assignment_exempted` audit entry is written (ids and the limit only), extra body fields cannot reach the exemption (the strict body answers 400), and the workspace "Add access" backend still refuses the privileged Admin role without an expiry. The audit of the code (AS_BUILT_P4C) found it was **not reachable from the API but was bypassable at the database level** by anything running SQL as the application role; the trigger now verifies the exemption itself.

## Walked against the real API and in a real browser

- **Validation and rules:** wildcard, malformed (`@`, no dot) and more than 50 domains refused; `mfaRequired` refused 422 `POLICY_VALUE_NOT_SUPPORTED` even as `false`, nothing saved; tightening 200 with the field list; the explainer marks exactly `inviteAllowedEmailDomains`, `credentialLinkTtlHours`, `invitationAcceptWithinDays` and `privilegedAssignmentMaxDays` as enforced and `sessionMaxHours` and `sessionIdleMinutes` as `enforced:false` with the note "Saved, but nothing applies it yet: sessions still follow the platform limits."; `mfaRequired` `supported:false`; the platform's password and throttling rules appear read-only.
- **Invites:** an invite to a disallowed domain is refused `409 EMAIL_DOMAIN_NOT_ALLOWED` with `details.reason: domain_not_allowed` and nothing created; **the refusal body contains no allowed domain, no refused domain, no address and no list**; a subdomain of an allowed domain is refused (exact match); an allowed domain in upper case is accepted; the audit row `user.invite_refused` stores the refused domain only, never the address.
- **Link lifetime:** with a 24-hour policy a resent link expires in 24.00 hours (not 72).
- **Privileged assignments:** no expiry refused (`privileged_assignment_expiry_required`, limit 30), 40 days refused (`_too_long`), 25 days accepted (single-administrator waiver), a non-privileged role untouched, a privileged group assignment refused, extending to 60 days refused and to 28 days accepted; after tightening to 10 days the existing 28-day assignment stayed untouched, **reactivating it was refused** and reactivating with a 5-day expiry worked.
- **Screens:** the policies home (Access live with "2 settings are saved but not enforced yet"; the Approval card "Not turned on for this organization" while its flag is off); the Access effective table with the **"Not enforced yet" badge on exactly the two Session rows** (the third occurrence is the legend), "Not available yet" for MFA, the "Set by the platform" block; the edit tab with the same badges; the chip editor (adding a domain to a non-empty list is gated behind the loosening box); the Reset dialog; the invite dialog ("Your organization only invites people at: live.example", plain refusal wording); the assign-role sheet and the workspace **"Add access"** dialog (choosing a privileged role turns the field into "Expires (required)" with "Your organization requires it to expire within 10 days", submitting without a date is blocked with nothing sent).
- **Release gate:** with the flag off the policy routes answer the identical 404, the reset route is still reachable, invites to any domain work with no policy.

## Real-payload mismatches found

None in the Access screens: the pinned contract matched the real API.

## Polish items noticed (not fixed)

- When a loosening is applied at once through the single-administrator waiver (one administrator in the tenant), the screen shows no confirmation of that; the sentence "a second administrator must approve" then reads as if the change were still pending. Same behaviour as the Approval screens.
- The assign-role sheet says "A second administrator must approve" for a privileged role even in a one-administrator tenant, where the grant runs with an audited waiver (older Phase 1 wording).
- The policies home probes the Approval explainer and logs a harmless 404 in the console while that flag is off.

## Not verified live

The setup-link redeem path's accept window (the token's `created_at` is immutable and the shortest window is 1 day; suite only); workspace creation through the real HTTP route with a browser session beyond the API call; the second-administrator approval of an Access relaxation (one administrator, so every relaxation ran through the waiver; the second-administrator flow was proven for Approval live and for Access in the suite); the session settings are stored only (by the owner's choice); cross-tenant behaviour (one tenant); keyboard and screen-reader review.
