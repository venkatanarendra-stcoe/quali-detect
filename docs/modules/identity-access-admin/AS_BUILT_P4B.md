# AS BUILT: Access Policy, tenant screens (Phase 4, wave 4b)

Scope: `apps/tenant-web` only. The backend (`apps/api`, `packages/*`) is built in parallel (wave 4a); these screens were coded against the
PINNED CONTRACT below, with the Approval policy screens and API as the template (the DTOs of the Access routes mirror the Approval ones).
**Nothing in this work item ran against the real API.** Every screen was walked on the in-repo mock (`VITE_IAA_MOCK=true`).

## Routes and screens

| Route | Screen | Permission |
| --- | --- | --- |
| `/policies` | Policies home: the Access card is LIVE (status line from the explainer, "N settings are saved but not enforced yet"); Scan and Data and retention stay "Not built yet" | `tenant_policy.view` (nav item already existed) |
| `/policies/access?tab=effective\|edit\|versions` | Access policy. No workspace overrides tab. The Edit tab appears only with `access_policy.manage` (read by string from `GET /me` through `useHoldsTenantKey` because the key is not yet in the shared catalogue; the central `can()` refuses unknown keys) | `tenant_policy.view` |

Reused generically from Approval (domain taken from the DTO's `domain`): `EffectiveTable`, `PolicyEditor`, `ResetPolicyControl`, `VersionsPanel`,
hooks (`domain` option, query keys include the domain), service (`serviceFor(domain)`, `accessPolicyService`). New: `policy-field-controls.jsx`
(`DomainChipEditor`, `NullableCeilingControl`), `PlatformSettingsBlock`, `NotEnforcedBadge`, `NotEnforcedLine`, `access-policy-page.jsx`, `access-mock-db.js`.

## Endpoints and fields used (all from the pinned contract, none observed)

- `GET /policies/access` (`tenant_policy.view`): `domain, scope, exists, version, values, effective.values, effective.clamped, explainer{field}, fields[] { field, kind (ceiling|minimum|mustBool|allowList|nullableCeiling), floorDefault, strictest, supported, enforced, note, min, max (also read as declaredMin/declaredMax) }, versionSummary, platformSettings`.
- `GET /policies/effective?domain=access`: `fields{ [path]: { effective, source, floor, tenant, clamped, enforced, supported, note } }, platformSettings[{ id, label, value, reason }], clamped[], versions`.
- `PUT /policies/access` body `{ values, expectedVersion, changeNote }`; 200 `{ changed, version, tightened, relaxed }`, 202 `{ requestId, status: "pending", expiresAt }`. `values` is flat and REPLACES the stored values: every editable field is sent at its edited value (`inviteAllowedEmailDomains` as an array, nullable ceilings as number or `null`). `mfaRequired` and any `supported:false` field are never sent.
- `POST /policies/access/validate` (same body), `GET /policies/access/versions` (page), `POST /policies/access/reset` (`{ expectedVersion, changeNote }`; 202, 200 `{ changed: false }`, 200 applied).
- `GET /access/summary` (existing): `accessPolicy { inviteAllowedEmailDomains, credentialLinkTtlHours, invitationAcceptWithinDays, privilegedAssignmentMaxDays }`, read defensively (absent or malformed means no limits).
- Existing writes that gained refusals: `POST /users` 409 `EMAIL_DOMAIN_NOT_ALLOWED`; `POST /role-assignments` and `POST /workspaces/{id}/role-assignments` 409 `POLICY_VIOLATION` with `details.reason` `privileged_assignment_expiry_required|_too_long`, `details.limit`.
- Admin changes: `operation.domain === "access"`, `operation.reset` (read defensively), `operation.change.changes[{ field, from, to }]`.

## The honesty rules, and where each badge appears

A field is "not enforced" when the API marks it `supported:true, enforced:false` (today `sessionMaxHours`, `sessionIdleMinutes`). The badge reads exactly **Not enforced yet**.

| Where | What |
| --- | --- |
| Effective table (`EffectiveTable`) | badge on the setting label, plus one line ("Saved, but nothing applies it yet: sessions still follow the platform limits."), `data-not-enforced` on the row |
| Edit tab (`PolicyEditor` `FieldRow`) | badge on the label, the same line under the help text, the control stays editable (it is stored) |
| Live sentence in the editor and in the validate result and the save toast | "1 setting you changed is saved but not enforced yet." / "N settings you changed are ..." |
| Policies home card | "N settings are saved but not enforced yet." |
| Admin-change sheet, "What changes" list | badge, from a constant fallback (`notEnforcedFallback` in `ACCESS_FIELD_META`) because the sheet has no explainer to ask; everywhere else the API's `enforced` decides |

`mfaRequired` (and any `supported:false` field) is shown DISABLED with "Not available yet" and the reason, in the table and the editor; when the explainer does not list it a built-in reserved row is shown instead. The server's `platformSettings` render as a read-only "Set by the platform" block with each reason ("These cannot be changed per organization"), never as inputs. The boundary line ("Who belongs to a workspace and what roles they hold is managed under Users and Groups and in each workspace, not here.") sits under the page title.

## Editor behaviour (client mirrors of the server rules, for explanation only)

- Allowed domains: chip editor; input normalised (trim, lower case); rejects wildcard, `@`, no dot / invalid labels, duplicates and more than 50; empty means "Any domain" and says so. Starting a list from "any domain" or removing a domain is a tightening; adding a domain to a non-empty list, or clearing it, is a loosening and is refused in the control until "I want to loosen a setting" is ticked (then "Request approval").
- Ceilings: number input limited to the baseline downward (whole range behind the checkbox). Nullable ceilings: number plus an explicit "No limit" switch; switching to "No limit" is a loosening (switch locked until the checkbox is ticked), switching it off asks for a number.
- Direction is `directionOf` in `policy-mapper.js` (allowList: empty is weakest, subset is tighter; nullableCeiling: null is weakest). The API decides what is a relaxation.
- Change note, "Check this change", "Save policy" / "Request approval", reset dialog (Access wording: links and invitations already issued keep their terms, assigned roles keep their expiry), version-conflict banner, clamped banner, "Request created" panel are the Approval ones.

## Enforcement surfaced in existing screens (additive)

- Invite dialog: "Your organization only invites people at: ..." above the form; a client check with the plain refusal; the server's 409 `EMAIL_DOMAIN_NOT_ALLOWED` maps to the same sentence (the server never lists the domains); "An invitation lapses if it is not accepted within N days. The one-time link is valid for N hours." when set.
- One-time link dialog: "This link expires in N hours." from the response `expiresAt`.
- Assign-role sheet (users and groups, tenant scope) and Add access dialog (workspace scope): when `privilegedAssignmentMaxDays` is set and the chosen role is privileged (`privilegedState`: yes / no / unknown when the role DTO carries no keys), the expiry becomes required with a maximum date and helper text; unknown is "if this role gives privileged access" and relies on the server. 409 `POLICY_VIOLATION` maps to wording that quotes the limit.
- Admin-change sheet: `describeOperation` and the change list handle `domain: "access"` (arrays, nulls shown as "Any domain" / "No limit"; reset wording).

## Decisions

- `access_policy.manage` is read by string (`useHoldsTenantKey`) until the shared catalogue exports it; switch to `useCan()` then.
- `RESERVED_FIELDS` (the `mfaRequired` row that used to appear on the Approval screens) was replaced by `ACCESS_RESERVED_FIELDS`, used only on the Access screens: it no longer shows on the Approval screens (it belongs to Access, which is live now).
- A range is the union of `strictest`, `floorDefault` and the declared `min`/`max`; the API still refuses what it refuses.
- The mock implements the Access rules itself (`@qmentisai/shared` has no Access functions yet) and reuses `directionOf`.
- Mock scenarios (`?mockiaa=`): `default`, `tightened`, `unsupported`, `clamped`, `forbidden`, `error`, `off`, `relaxation202`, `versionconflict`, `slow`, `resetdirect`. The users mock also reads the scenario for `accessPolicy` (invite refusal, link lifetime, privileged expiry) and seeds two Access `policy_relaxation` requests.

## Not verified

- Nothing ran against the real API: field names of `fields[]` min/max, `platformSettings`, `accessPolicy` and the admin-change `operation` for Access are the pinned contract, not observed. The lead's browser run against the real API is the check.
- The workspace "Add access" dialog change was code-reviewed and linted only (no mock for workspace assignments exists).
- Server-side 409 mapping in the invite dialog was walked only for the client check and the generic refusal; the exact server 409 body was not exercised.
