# Identity and Access Administration, Phase 3 wave 2b (policy screens and Findings forms): as built

**Status:** built on a worktree branch of `main` at `3b5100c` (2026-11-27), not merged. **Scope:** `apps/tenant-web` only: the Policies screens (T-60 to T-63) and the additive Approval-policy changes to the Findings forms and the role editor. **No backend file was touched.** Every request and response shape below was read from the REAL backend code (`apps/api/src/modules/policies/**` routes, schemas, mappers, controller and service; `packages/shared/src/policy/**`), not from SPEC or SCREENS.

## 1. Screens and routes

| Screen | Route | Guard | What it shows |
|---|---|---|---|
| T-60 Policies home | `/policies` (organization layout, sidebar item "Policies", id `tenant-policies`) | `tenant_policy.view` | the four domains as cards: Approval and segregation of duties (live; status line from the explainer) and Access, Scan, Data and retention as "Not built yet" cards (shown, not hidden) |
| T-61 Approval policy | `/policies/approval` (`?tab=effective\|edit\|versions\|workspaces`) | `tenant_policy.view`; the Edit tab only for holders of `approval_policy.manage` | effective table, editor, versions, workspace list |
| T-62 Versions | the Versions tab (and the Override versions tab of a workspace) | read | who, when, note, before/after diff per version, paged |
| T-63 Workspace overrides | `/workspaces/:workspaceId/policies` (the existing workspace "Policies" item; the "planned" placeholder is replaced) | workspace `policy.view` | effective table with a Workspace column; Override tab (editor for `approval_policy.manage` holders, read-only text otherwise); Override versions tab |

Navigation: one additive item `tenant-policies` (`tenant_policy.view`, tenant scope, administration group) in `packages/shared/src/navigation.js`; its label and icon in `apps/tenant-web/src/components/layout/nav.js`; the routes in `apps/tenant-web/src/app/routes.jsx`. No role name is checked anywhere.

## 2. The real endpoints and DTO fields each screen uses

One services file against the real routes (`features/policies/services/policies-service.js`) and one mapper (`services/policy-mapper.js`) between the real DTO and what a screen reads. The mock (`policies-mock-db.js`) answers the same DTOs through the same mapper.

| Call | Used by | Fields read |
|---|---|---|
| `GET /policies/effective?domain=approval[&workspaceId=]` | effective tables, home status, workspace page | `fields{<dotted name>}: effective, source (floor/tenant/workspace), floor, tenant, workspace, clamped, enforced, supported, note?, supportedMax?`; `clamped[]`; `versions` |
| `GET /policies/approval` | editor (tenant) | `version` (the `expectedVersion`), `fields[]` (`field`, `kind` ceiling/minimum/mustBool, `floorDefault`, `strictest`, `workspaceOverride`, `supported`, `enforced`, `note`), `effective.values` (the editor's baseline, what "tighter" is measured against), `effective.clamped`, `values`, `updatedBy`, `versionSummary` |
| `GET /workspaces/{id}/policies/approval` | editor (workspace) | same DTO with `scope: workspace`, `workspaceName`; a 404 means "workspace overrides not turned on" |
| `PUT /policies/approval`, `PUT /workspaces/{id}/policies/approval` | Save | body `{ values, expectedVersion, changeNote }`; `200 { changed, version, tightened[], relaxed[] }` or `202 { requestId, kind: "policy_relaxation", status: "pending", expiresAt }` |
| `POST /policies/approval/validate` | "Check this change" | body `{ values, expectedVersion?, changeNote?, workspaceId? }`; `valid`, `errors[{code, message, details}]`, `relaxation`, `requiresSecondAdministrator`, `wouldRespond`, `changed`, `versionMatches`, `tightened[]`, `relaxed[]`, `effective.clamped` |
| `GET /policies/approval/versions`, `GET /workspaces/{id}/policies/approval/versions` | versions | `version`, `values` (sparse), `createdAt`, `createdBy{id,name}`, `changeNote`, `adminChangeRequestId`; paged (`pagination`) |
| `GET /workspaces` (existing) | the workspace list of the Workspace overrides tab | `id`, `name` |

Error mapping (`schemas/errors.js`): 409 `POLICY_VERSION_CONFLICT` -> "This policy changed since you opened it. Reload to see the latest." with a Reload button; 422 `POLICY_VALUE_NOT_SUPPORTED` -> "Not available yet" wording naming the field; 422 `POLICY_BELOW_FLOOR` -> weaker than the platform allows; 422 `WORKSPACE_WEAKER_THAN_TENANT` -> a workspace can only be stricter than the organization; 409 `POLICY_UNSATISFIABLE`; 409 `details.reason: relaxation_requires_admin_change_approval` -> a loosening cannot be requested while administrator approval is off; 404 -> "module not turned on"; 403 -> unauthorized state.

## 3. Decisions taken in the screens

1. **The explainer is the only source of the effective table.** The screens never compute which layer wins; `source`, `clamped`, `supported` are copied as sent.
2. **Strengthen-only controls.** From the API's `kind` and `effective.values`: a ceiling can only go down from its current effective value, a minimum only up, a switch only off to on. The weaker direction is disabled with the reason "Loosening needs a second administrator" and is OFFERED behind the explicit checkbox "I want to loosen a setting": with it on, the whole range between the platform floor and the strictest honourable value is available, a banner says the change becomes a request, the button reads "Request approval", and the `202` shows the "Request created" state linking to `/admin-changes?request=<id>` (the same pattern as the grant 202). Unchecking it puts every loosened field back. The classification is mirrored in the UI only to explain; the API decides (the dry run reports `relaxation` and `wouldRespond`).
3. **A `PUT` replaces the stored values**, so the editor sends EVERY editable field at its edited value (the API stores only what differs from the floor default). Unsupported fields (`approvalsRequired.*`) and `mfaRequired` are never sent.
4. **Unsupported fields** (`supported: false`: the four `approvalsRequired.*`; and `mfaRequired`, which is in no DTO and is added as a constant) are rendered disabled with the visible text "Not available yet" and the reason, in the effective table and the editor, never hidden.
5. **Workspace editor:** only fields with `workspaceOverride: true` are editable (A6 and A7 are shown read-only with "Set for the whole organization only"); the baseline is the workspace's effective value, so the tenant bound is respected by construction and the server's 422 `WORKSPACE_WEAKER_THAN_TENANT` still covers a deliberate loosening below the organization.
6. **Permissions:** the Edit tab and the override editor appear only with `approval_policy.manage` (Manager does not hold it: a Manager with `tenant_policy.view` sees the effective table and the history). Nothing checks a role name.
7. **Version diff** is computed in the mapper from the stored `values` of a version and the next older one in the page (a field absent from a version is "platform default"); the oldest row of a page that is not version 1 says the earlier version is on the next page.
8. **Admin-changes screen:** `describeOperation` gained the `policy_relaxation` sentence, and the request sheet lists `operation.change.changes` (effective value before and after per field, from the real operation summary) and the `stale` warning, and drops the "Gives access to" row for that kind.

## 4. Findings and roles (additive, behaviour unchanged when `effectiveLimits` is absent)

`features/findings/schemas/effective-limits.js` reads `finding.effectiveLimits` defensively and falls back to the floor defaults 180/365/10/20/false.

- **Exception request form:** the date picker bound, the preset buttons, the helper text ("Your organization allows an expiry of at most N days") and the minimum justification length come from `effectiveLimits.exceptionMaxDays` and `minJustificationChars`; a suppression with no expiry is refused client-side once its limit is below the platform maximum, and the "No expiry" button is hidden then.
- **Review form:** the minimum rationale hint and client validation use `minRationaleChars`.
- **Approve dialog:** the comment is required (marked, validated, hint "Your organization requires a comment on every decision.") when `requireApproveComment` is true.
- **`policy_tightened`:** in the approvals queue, an exception with `cannotDecideReason: "policy_tightened"` shows Approve disabled with "The maximum expiry was tightened after this was requested. Reject it or ask the requester to file it again with a shorter expiry." (visible text and tooltip); Reject stays available.
- **Errors** (`schemas/policy-errors.js`, wired into `describeActionError`): 409 `POLICY_VIOLATION` with `details.reason` `policy_expiry_too_long` (quotes `limit` days), `policy_text_too_short` (quotes `limit` characters), `policy_comment_required`; 409 `POLICY_TIGHTENED` -> the wording above plus a Reload offer. The field of the refusal is focused when the form has it.
- **Stamps:** "Decided under policy v<n>" (and the workspace override version) on a decided review block and a decided exception block when `policyVersion` is present.
- **Role editor:** 409 `POLICY_VIOLATION` with `details.reason: role_combination_forbidden` -> "This organization does not allow one role to both review and approve findings (<keys>)." The key names are taken from any string array in `details` because the pinned contract says "key names" without naming the property.

## 5. Mock and shared files

- `VITE_IAA_MOCK=true`, scenarios by `?mockiaa=`: `default`, `tightened`, `clamped`, `unsupported` (every write is refused 422), `forbidden`, `error`, `off` (404), `relaxation202`, `versionconflict`, `workspace-weaker`, `slow`. The mock applies the real rules by calling the pure functions of `@qmentisai/shared` (`computeEffectivePolicy`, `parseApprovalValues`, `tightenAgainstTenant`, `compareEffectivePolicies`).
- Findings mock (`VITE_FINDINGS_MOCK=true`): a development walk hook `window.__findingsPolicy` (`limits`, `tightened`, `refuseNext`) adds `effectiveLimits` to the detail DTO, marks pending exceptions `policy_tightened` and makes the next write answer a 409. Nothing else of the Findings mock changed.
- Shared files touched: `packages/shared/src/navigation.js` (one item). No contract file, no backend file.

## 6. Verification actually run

- Headless Chrome (playwright, `/usr/bin/google-chrome`), `/me` and `/workspaces` stubbed by route interception, policy calls answered by the in-repo mock: **27 policy states x 4 viewports (light and dark, 1440 and 390 px)**: home, effective (default, tightened, clamped, forbidden, error, off, Manager), versions (filled, empty), workspaces tab, edit (default, clamped, Manager sees no editor, tighten and save, loosen to the 202 "Request created" state, stale-version 409, 422 not-supported, short note), workspace page (effective, override, read-only, off, versions, 422 weaker-than-tenant). The first full run was 108 of 108 passing (no console error, no horizontal overflow, expected texts present); after the last layout fixes a second run of light-390 and dark-1440 was 54 of 54. Findings forms (mock with the walk hook): exception dialog and review form with tightened and floor limits, the 409 `POLICY_VIOLATION` expiry message, the client minimum-length message, the approvals sheet with `policy_tightened` (Approve disabled with the exact wording, Reject enabled) and the required approve comment, 4 viewports: all passing (40 and 16 checks).
- Screenshots read and the layout bugs they showed, fixed: the editor's Save bar floated 40 px above the bottom of the scroll area (sticky offset against the container padding), "1 days" (singular unit), a lower-case reason after "Not available yet", and the created-request state hidden above the fold after a long form (scrolls into view and a toast with "View request" is raised).
- `pnpm lint` 0 errors, 11 warnings (the baseline: 4 API, 7 tenant-web); `pnpm build --force` 2 of 2 tasks; `npx prettier --check apps packages` clean; `pnpm install --frozen-lockfile --offline` up to date.

## 7. What is NOT verified

- **Nothing ran against the real API.** The screens ran only against the in-repo mock in headless Chrome. The real DTOs were read from the code; a mismatch is possible where the code was read wrongly (the lead's browser run against the real API is the check).
- Wave 2a was not merged here: the exact shape of `effectiveLimits`, of `cannotDecideReason: policy_tightened`, of the stamped `policyVersion` on the finding detail (the walk assumes `exception.policyVersion` and `review.approval?.policyVersion ?? review.current.policyVersion`) and of the `role_combination_forbidden` key names is the PINNED contract, not observed. The shared Zod response schemas of the Findings DTOs (`packages/shared/src/findings/schemas.js`, `cannotDecideReason` is an enum of two values) must accept the new fields and reason; that file is wave 2a's.
- `policy_relaxation` approval (Admin-changes sheet) was not exercised with a real request.
- The real `/me` of a Manager and an Administrator was stubbed, not fetched.
