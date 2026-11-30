# QmentisAI API Standards

## Route convention

Use versioned REST endpoints under `/api/v1`.

Tenant examples:
- `/api/v1/workspaces`
- `/api/v1/repositories`
- `/api/v1/pipelines`
- `/api/v1/executions`
- `/api/v1/scans`
- `/api/v1/findings`
- `/api/v1/security-reviews`
- `/api/v1/approvals`
- `/api/v1/remediation`
- `/api/v1/integrations`
- `/api/v1/policies`

Platform examples:
- `/api/v1/platform/tenants`
- `/api/v1/platform/plans`
- `/api/v1/platform/subscriptions`
- `/api/v1/platform/licenses`
- `/api/v1/platform/entitlements`
- `/api/v1/platform/usage`

## Request rules

- Validate params, query and body with Zod.
- Authenticate before protected operations.
- Establish trusted tenant context.
- Authorize the action and resource.
- Check entitlement/quota for metered operations.
- Apply pagination to collection endpoints.
- Define filtering and sorting explicitly.
- Use idempotency keys for operations where duplicate submission could cause side effects.

## Response convention

Success example:

```json
{
  "success": true,
  "data": {
    "id": "resource-id"
  },
  "meta": {
    "correlationId": "correlation-id"
  }
}
```

Error example:

```json
{
  "success": false,
  "error": {
    "code": "RESOURCE_NOT_FOUND",
    "message": "The requested resource was not found."
  },
  "meta": {
    "correlationId": "correlation-id"
  }
}
```

## Error rules

Use stable machine-readable error codes. Do not expose stack traces, SQL details, provider secrets or internal implementation details.

## Documentation

Maintain OpenAPI documentation alongside route schemas. Document authentication, permissions, request validation, response structures and error cases.

## Cursor pagination (2026-11-13, owner decision)

Offset pagination (`page`, `pageSize`, `totalItems`, `totalPages`) stays the default and unchanged; since 2026-11-16 the UIs use it for every list (numbered pages), and cursor pagination stays available but unused by them. `GET /executions` takes `page` beside `limit` (25/50/100) with a `page * limit` ceiling of 10 000 (SPEC executions §17.af). Collections that serve a "Load more" list also accept cursor (keyset) pagination, added as a backward-compatible extension. Today: `GET /repositories`, `GET /pipelines`, `GET /repositories/{repositoryId}/pipelines` and `GET /audit-logs` (tenant), and, with the same contract and a platform scope, `GET /platform/tenants` and `GET /platform/audit-logs` (Root Console; added 2026-11-13, owner decision). The other Root Console collection, `GET /platform/plans`, is a small unpaginated catalogue and stays as it is; there are no other platform lists yet (platform users, support sessions, feature flags do not exist), and a future list opts in the same way. A collection opts in with `createCollectionQuerySchema({ cursor: true })`; its repository then uses `findKeysetPage` and its service `cursorContext` (`apps/api/src/lib/keyset.js`).

- **Request:** `cursor` (opaque string, at most 1024 characters) and `limit` (1 to the collection's maximum page size; acts as `pageSize`). `page` cannot be combined with `cursor` (`400 VALIDATION_FAILED`). Filters and `sort` are the endpoint's own and must be repeated unchanged on every page.
- **Response:** `meta.pagination` keeps `page`, `pageSize`, `totalItems`, `totalPages` (totals describe the whole filtered result, not the remainder) and adds `nextCursor` (string, or `null` on the last page) and `hasMore`. Every response of these endpoints carries both, offset requests included, so a client can start a cursor walk from its first page. A cursor request reports `page: 1`.
- **Order:** every supported sort is made total by appending the row `id` as the last sort term (ascending; descending for the audit log, as before), so pages never overlap or skip rows, also when rows are inserted between requests. NULL sort keys follow PostgreSQL (last ascending, first descending) and the keyset predicate mirrors it. `lastRequestedAt` (an aggregate, ordered in memory over at most 5000 pipelines) uses latest request, then name, then id.
- **The cursor is a position, never a scope, and it is signed.** The token is base64url of `[format 1 byte][key id 1 byte][HMAC-SHA256 32 bytes][JSON sort key of the last row]`. The MAC is keyed with a purpose-specific subkey (HKDF-SHA256 over the fixed label `qmentis:cursor:v1` of the server secret `CURSOR_SIGNING_SECRET`; the raw secret never signs) and covers the format, the key id, the payload and a binding hash of endpoint, **scope**, sort, filters and parent. The binding is recomputed from the request, never read from the token. Scope is `tenant:<tenantId>` on tenant lists and `platform:<platformUserId>` on Root Console lists (the authenticated principal, never request input), so a tenant cursor never fits a platform list, a platform cursor never fits a tenant list, and one platform user's cursor never fits another's. Tenant, workspace visibility and permissions are re-applied from the session on every request, never read from the cursor, so even a valid cursor only chooses where in the caller's own scoped result the page starts. A cursor that does not parse, fails the MAC (tampered, forged, signed with another or a retired key, an unkeyed checksum, the old unkeyed layout), has a wrong key type, or was minted for another endpoint, scope, sort, filter set or parent answers `400 INVALID_CURSOR` (`ERROR_CODES.INVALID_CURSOR`, constant-time comparison, no detail on why). A tenant session on a platform list still gets the unchanged `404` before any cursor is looked at, and a platform session on a tenant list the unchanged `401`.
- **Signing key and rotation.** `CURSOR_SIGNING_SECRET` (apps/api config, Zod) is a comma-separated list of 1 to 4 secrets of 32 to 256 characters, newest first: the first signs, all verify. The key id byte is a fingerprint of the derived subkey (first byte of its SHA-256), so a verifier picks the key without positional meaning. Rotation: put the new secret first, keep the old one for as long as cursors signed with it may still be in use (cursors are short-lived "Load more" positions), then remove it; a cursor signed with an unlisted key is refused like any forged one and the client restarts its walk. Required in production; in development and test an unset value generates a random per-process secret (cursors then stop working when the API restarts, same effect as a removed key). Same handling as the other secrets: validated at startup, never logged or returned (`describeConfig` only says `configured` or `ephemeral`), placeholder in `apps/api/.env.example`, value only in the environment. All API instances must share the value.
- **Platform lists (Root Console).** `GET /platform/tenants`: `status`, `plan`, `q`, `sort` (`name`, `slug`, `status`, `createdAt`; default `name:asc`; `status` sorts in the enum's declaration order active, trial, suspended, deactivated), ties by `id` ascending. `GET /platform/audit-logs`: `actor`, `action`, `tenantId`, `from`, `to`, `result`, `sort` (`createdAt`, `action`; default `createdAt:desc`), ties by `id` descending. Both keep `page`/`pageSize` and add `cursor`, `limit` (1 to 100), `meta.pagination.nextCursor` and `hasMore` exactly as above. Platform permissions are unchanged (`platform.tenant.view`, `platform.audit_log.view`).
- **Precision (2026-11-21, owner decision: cursor fix, not column truncation):** timestamp columns are `timestamptz(6)` (microseconds) and some writers (the quarantine operator alert, any database-side default) produce sub-millisecond values, while a JavaScript `Date` holds milliseconds. A date key therefore travels at microsecond precision: the cursor payload holds the six-digit UTC ISO string read from the database with `to_char` (`2026-06-01T10:00:00.123001Z`; never rounded in JavaScript), and `findKeysetPage` resolves the position exactly: rows of the same scoped query whose date falls in the position's millisecond are read with their exact microseconds (bound id array, validated identifiers, a 5000-row fail-closed bound) and split into after, equal and before; the Prisma predicate is rebuilt from filters that are exact by construction (dates outside that millisecond compare as before, rows inside it are chosen by id list, a tie on the exact date falls through to the terms after it). Ordering was always exact (the database orders by the full column). The decoded date is validated strictly (exactly six fractional digits, UTC `Z`, a real calendar instant) and cursors stay signed and bound as above. **Clean break:** cursors minted before this change carry millisecond dates and now answer `400 INVALID_CURSOR` like any malformed cursor; clients restart their walk (cursors are short-lived "Load more" positions). A keyset with a `date` term must name the column (`KeySpec.column`) and the table (`findKeysetPage({ db, table })`), otherwise it throws at the first request. Regression: `PAG-026`..`PAG-028` (ADR-008).
- **Indexes:** keyset predicates keep the tenant (and workspace) prefix of existing indexes; no index was added. The audit log has `(tenant_id, created_at)`; pipelines `(tenant_id, workspace_id, deleted_at, name)`; repositories are bounded per tenant by the repository quota.
- Security suite: `PAG-001..025` (ADR-008): `PAG-016` and `PAG-017` cover the keyed MAC and rotation, `PAG-018..025` the platform lists.

## Contract baseline and transport independence

The API contract is independent of the HTTP framework (ADR-007). The Fastify-era contract is frozen in `docs/api/` as the reference; `pnpm contract:snapshot` writes the Express twins (`openapi-express.json`, `contract-express.*`) and `pnpm contract:parity` diffs them (`parity-report.md`):

- `openapi-fastify-baseline.json`: the OpenAPI document exactly as served.
- `contract-fastify-baseline.json` and `.md`: one record per operation (method, path, audience, permission and its scope, success status, documented error statuses, **transport** error codes (exact) and **domain** error codes (a per-module superset), response envelope and `data` shape).
- Regenerate with `pnpm contract:snapshot`; the script fails if an OpenAPI operation cannot be matched to a route source. A contract change is reviewed as a diff of these files.

Rules the Express migration must preserve:

- Same paths under `/api/v1` (platform under `/api/v1/platform`), statuses, envelopes, cookie names/paths/flags and stable error codes.
- **Authentication precedes validation (ADR-007, changed from the Fastify era):** an unauthenticated caller gets `401` regardless of input, and an unusable tenant `403`, before input is validated; invalid input then answers `400 VALIDATION_FAILED` before authorization (`403`/`404`) is decided. Public routes (login) validate first. Changing this order needs an ADR.
- A route without a declared audience must refuse to register; platform routes only under `/api/v1/platform/`.
- A workspace the caller cannot see answers `404` with a body identical to a missing one; a visible resource without permission answers `403` (see `docs/AUTHORIZATION.md` §5.9). `pnpm test:security` (ADR-008) enforces this.

`Idempotency-Key` is implemented (the stale "known gap" sentence that stood here was wrong): a route opts in with `idempotent: true` and `apps/api/src/lib/route-kit.js` runs the idempotency middleware (see "HTTP edge" below for the rules; the store is Redis, or per process in development). Every create or side-effect POST of the Findings module takes it.

## HTTP edge (Express 5, 2026-11-11)

- **Headers and CORS:** `helmet` on every response. CORS only for the configured origins (`CORS_ALLOWED_ORIGINS`: the tenant-web and Root Console origins, exact `scheme://host[:port]`, no wildcard, validated at startup); credentials are allowed only for those origins. A request from another origin gets no CORS headers, and an unsafe request carrying an unknown `Origin` is refused with `403` (CSRF check).
- **Proxy and bodies:** `TRUST_PROXY` (default off; a hop count or addresses, never `true`). `REQUEST_BODY_LIMIT_BYTES` (413). A request body must be `application/json`; anything else is `415 UNSUPPORTED_MEDIA_TYPE`.
- **Rate limits (Redis-backed, `RATE_LIMIT_*`):** a global per-IP limit, plus per-route profiles with their own counter per route: `auth` (public sign-in endpoints, per IP, strict), `write` (authenticated create/side-effect endpoints, per tenant + user), `webhook` (per IP, ready for provider webhooks). A refusal is `429 RATE_LIMITED` with `RateLimit` and `Retry-After` headers. Sign-in endpoints also have the progressive per-account throttle (ADR-010).
- **Idempotency-Key:** optional header on POST endpoints that create resources or trigger side effects. Keys are scoped by tenant + user + route and stored in Redis for `IDEMPOTENCY_TTL_SECONDS` (default 24 h). Same key and same request: the stored 2xx response is replayed (`Idempotent-Replayed: true`). Same key with a different request, or while the first is still running: `409 IDEMPOTENCY_CONFLICT` (`details.reason`: `different_request` or `in_progress`). Failed requests are not stored.

## Optimistic concurrency, error details and keyset cursors as built (Findings, 2026-11-24)

These conventions were introduced by the Findings routes (`docs/modules/findings/SPEC.md` 8, `AS_BUILT_B.md`) and are the pattern for any later workflow resource.

- **Optimistic concurrency is `expectedRev` in the body, not `If-Match`.** A state-changing request names the revision the client saw (`expectedRev`, an integer). Every response that returns the resource carries an `ETag`; for findings it is `W/"finding-<rev>-<hash>"` where `<hash>` is the SHA-256 (32 hex) of the canonical JSON of the whole DTO as the caller sees it (the detail read and every write that returns the detail use the same function), so state that changes without a `rev` change (advisory, the caller's allowed actions, SLA) changes the tag; `GET` answers `304` on a matching `If-None-Match`. The header is informational for writes: **`If-Match` is not read**. A stale `expectedRev`, a source status the transition does not allow and a lost race answer `409 FINDING_STATE_CONFLICT` with `details.reason` of `stale_revision`, `transition_not_allowed`, `exception_pending` or `already_decided`; another conflict of the workspace (an archived workspace) answers `409 CONFLICT` with `details.reason: workspace_archived`. Observation updates also raise the revision, so a holder of an old revision gets `stale_revision`, which is the intended behaviour.
- **`details.reason` on errors.** `VALIDATION_FAILED` carries the first failing rule's reason (`credential_shape`, `override_requires_tp`, `expiry_out_of_range`, `approver_not_eligible`, `assignee_not_eligible`, `invalid_pull_request_url`) and each issue of `details.issues` keeps its own `params.reason`; `FORBIDDEN` distinguishes `separation_of_duties`, `missing_permission`, `not_reviewer`, `not_requester`, `not_assignee`. The code is stable and machine-readable; the reason refines it and never leaks the data that caused it (a rejected credential is never echoed).
- **Writes answer with the resource as the caller now sees it** (the detail DTO with the caller's `lifecycle.allowedActions` and the new `ETag`), `201` for creates, `200` otherwise, so the UI refreshes in one round trip. A bulk call answers `200 { results: [{ id, ok, errorCode?, reason? }] }` with one result per item (at most 50, distinct); an item of another workspace, another tenant or unknown is `RESOURCE_NOT_FOUND`, never forbidden.
- **Keyset cursor binding of the findings lists.** The cursor of `GET /findings`, `/approvals`, `/review-queue` and `/remediation/board/{column}` is the signed cursor of "Cursor pagination" above and its binding hash covers the endpoint, the tenant scope, the workspace, the sort, every filter and, for `assignee=me`, the **user**; a cursor minted under another filter, workspace, tenant, user or sort, and a tampered one, answers `400 INVALID_CURSOR`. The numbered pages (`page`, `pageSize`) stay the default and are capped at a window of 10,000 rows; deeper pages use the cursor. Severity sorts in declaration order (critical first), not alphabetically.
- **Permission denials are not audited**; segregation-of-duties refusals and lost approval races are (`finding.approval_denied`), outside the failed transaction so the entry survives the rollback.

## Custom roles (IAA Phase 2, 2026-11-27; `docs/modules/identity-access-admin/AS_BUILT_P2.md`)

Behind `IAA_ROLES_ENABLED` (and `IAA_ENABLED`); off: the four new routes answer the identical 404 and the existing role routes behave as before.

- **Routes.** `POST /roles/{id}/clone` (`role.manage`; `{ name, description? }`, keys copied; 403 `ROLE_ESCALATION` with `details.missingKeys` and `missingCount` when the caller cannot grant every key), `POST /roles/{id}/impact` (`role.view`; read-only; counts and key names only; 422 `PREVIEW_TOO_LARGE` beyond 10,000 assignment rows), `GET /roles/{id}/revisions` (`role.view`; paged, newest first, with the key diff of each revision; readable after the role is deleted), `POST /roles/{id}/reassign-preview` (`role.manage` and `role_assignment.manage_tenant`; read-only, not audited; `{ replacementRoleId }`; names the affected members (at most 200) and reports the refusal the action would answer with), `POST /roles/{id}/reassign-and-delete` (`role.manage` and `role_assignment.manage_tenant`; `{ replacementRoleId, expectedVersion?, reason? }`; one transaction; 200 `{ deleted, replacementRoleId, moved, merged }` or 202 `{ requestId, kind, status: "pending", expiresAt }`; at most 500 assignments, 422 beyond).
- **Optimistic concurrency** uses `expectedVersion` in the body (the role's `version`, an integer), required on `PATCH /roles/{id}` while the module is on; a stale value is `409 ROLE_VERSION_CONFLICT` with `details.currentVersion`. An edit that changes nothing answers 200 and creates no version.
- **Error codes.** `ROLE_VERSION_CONFLICT` 409, `ROLE_NAME_TAKEN` 409 (`details.field = name`), `ROLE_NAME_RESERVED` 409, `PREVIEW_TOO_LARGE` 422; `ROLE_IN_USE` 409 carries the counts (`assignmentCount`, `userAssignmentCount`, `groupCount`, `workspaceAssignmentCount`, `memberCount`) in `details`; `LAST_TENANT_ADMIN` 409 and `ROLE_ESCALATION` 403 as before.
- **DTO.** The role DTO adds `version`, `keyCount`, `groupCount`, `userAssignmentCount`, `workspaceAssignmentCount`, `memberCount` while the module is on; `GET /permissions` adds `group`, `privileged` and `hints` per key (same condition).
- **Names** are unique per tenant after Unicode NFKC, case folding, control and zero-width removal and whitespace collapse; the built-in names and slugs are reserved; 3 to 64 characters.

## Reporting conventions (contract frozen 2026-11-26; `docs/modules/reporting-dashboards/SPEC.md` 9, `AS_BUILT_A0.md`)

- **Every reporting response carries `meta.asOf`, `meta.source` (`live` or `rollup`), `meta.stale` and `meta.timeZone`** next to the envelope's `correlationId`; a DTO holds counts, ids, enums and the explicitly listed drill-down strings only. The schemas are `REPORTING_ROUTE_SCHEMAS` in `@qmentisai/shared`.
- **Periods** are a preset (`period=7|30|90`) or `from` and `to` tenant-local days (at most 400), resolved by `resolvePeriod` in the tenant reporting time zone, half-open `[from 00:00, to + 1 day 00:00)`; never both. `REPORT_PERIOD_INVALID` and `REPORT_PERIOD_TOO_LONG` (400).
- **Workspace reads require `workspaceId`**; the Organization Overview (`GET /reporting/overview`) takes none and a supplied `workspaceId` or tenant is a 400. Report files are an authenticated stream (`no-store`), never a bearer URL; `POST /reporting/reports` needs an `Idempotency-Key` and answers `202`. Stable codes: `REPORT_AS_OF_UNAVAILABLE` 409, `REPORT_TOO_LARGE` 422, `REPORT_LIMIT_REACHED` 429, `REPORT_NOT_READY` 409, `REPORT_EXPIRED` 410, `REPORT_TEMPLATE_UNKNOWN` 400.
- **Tenant reporting time zone**: `GET /reporting/settings` (`tenant_settings.view`) and `PUT /reporting/settings` (`tenant_settings.manage`, rate limit `write`, `Idempotency-Key` accepted). Tenant scope, no `tenantId` anywhere (a supplied one is a 400); body `{ reportingTimezone }` must be a canonical runtime name or `UTC` (else `400 VALIDATION_FAILED`); answer `{ reportingTimezone, updatedAt, updatedBy: { displayName } | null, recomputing }`. The same zone is a no-op; a real change is audited and queues a rebuild. While `REPORTING_ENABLED` is off both routes are the identical 404 of every reporting route (`AS_BUILT_TZ.md`).

## Access policy (IAA Phase 4, 2026-11-30; `docs/modules/identity-access-admin/AS_BUILT_P4A.md`)

Behind `IAA_POLICY_ACCESS_ENABLED` (and `IAA_ENABLED`), with the **release-gate semantics of the Approval policy**: off, every route below answers the identical 404 (before any permission is looked at) and no NEW policy can be written, but a stored policy keeps being enforced (service, database trigger, DTO) and the reset still works (`IAA_ENABLED` only). Tenant scope only: the Access domain has no workspace override.

- **Routes.** `GET /policies/access` (`tenant_policy.view`), `PUT /policies/access` (`access_policy.manage`; `Idempotency-Key` accepted; body `{ values, expectedVersion, changeNote }`, strict, note 5 to 500 characters), `POST /policies/access/validate` (dry run, `access_policy.manage`), `GET /policies/access/versions` (`tenant_policy.view`), `POST /policies/access/reset` (`access_policy.manage`; `Idempotency-Key` accepted; body `{ expectedVersion, changeNote }`), and the explainer `GET /policies/effective?domain=access` (`tenant_policy.view`; a `workspaceId` is the identical 404). The DTOs mirror the Approval ones (`version`, `values`, `effective`, `explainer`, `defaults`, `fields[]` with `kind`, `floors`, `versionSummary`) with the new field kinds `allowList`, `nullableCeiling` and `reserved`, `min` and `max` per field and `platformSettings`.
- **Values** (flat, stored only when different from the floor default): `inviteAllowedEmailDomains` (list of up to 50 domains, normalised to lowercase punycode and sorted; empty = any), `credentialLinkTtlHours` (1 to 168, floor 72, lower only), `invitationAcceptWithinDays` (null or 1 to 90), `privilegedAssignmentMaxDays` (null or 1 to 365), `sessionMaxHours` (1 to 8) and `sessionIdleMinutes` (5 to 60) (**stored, not enforced**: `enforced: false` end to end), `mfaRequired` (**reserved**: a body that names it is `422 POLICY_VALUE_NOT_SUPPORTED`). A malformed, wildcard or duplicate domain, more than 50 domains, an unknown field or an out-of-range number is `400 VALIDATION_FAILED`; a link lifetime above 72 is `422 POLICY_BELOW_FLOOR`.
- **Write answers** are those of the Approval policy: `200 { changed, version, values, effective, tightened, relaxed }` for a tightening (adding nothing, removing a domain, an empty list becoming non-empty, lowering a ceiling, setting a nullable limit), `202` with the pending-approval summary for a relaxation (adding a domain, clearing the list, raising a ceiling, removing a limit, or any mix), `409 POLICY_VERSION_CONFLICT`, `409 POLICY_VERSION_CHANGED` at the approval of a request whose base version moved.
- **Explainer.** `fields` keyed by name with `{ effective, source, floor, tenant, workspace: null, clamped, enforced, supported, note? }` (an allow list is an array, a nullable ceiling a number or null), `clamped`, `versions`, and `platformSettings: [{ id, label, value, reason }]`: password rules, throttling and the platform session limits, read from the real constants and configuration, **read-only and not fields**.
- **Enforcement errors.** `409 EMAIL_DOMAIN_NOT_ALLOWED` (`details.reason: domain_not_allowed`; never the domain or the list) from `POST /users` and `POST /users/{id}/invitation/resend`; `409 POLICY_VIOLATION` with `details { reason: privileged_assignment_expiry_required | privileged_assignment_expiry_too_long, limit: <days>, field: expiresAt }` from the role-assignment routes; the generic `400 INVITATION_INVALID` (redeem) and `404` (`POST /me/invitations/{tenantId}/accept`) at acceptance. An approved admin-change request that no longer satisfies the policy fails with `failureCode: policy_privileged_expiry`.
- **`GET /access/summary`** (`user.view`) gains `accessPolicy { inviteAllowedEmailDomains, credentialLinkTtlHours, invitationAcceptWithinDays, privilegedAssignmentMaxDays }` (the EFFECTIVE values) for the invite and assign-role dialogs.

## Approval policy (IAA Phase 3 wave 1, 2026-11-27; `docs/modules/identity-access-admin/AS_BUILT_P3A.md`)

Behind `IAA_POLICY_APPROVAL_ENABLED` (and `IAA_ENABLED`); the workspace override routes also need `IAA_WORKSPACE_OVERRIDES_ENABLED`. Off: every route answers the identical 404 (before any permission is looked at) and nothing is written.

- **Reset and role scan (Phase 3D).** `POST /policies/approval/reset` and `POST /workspaces/{workspaceId}/policies/approval/reset` (`approval_policy.manage`; `Idempotency-Key` accepted; body `{ expectedVersion, changeNote }`, strict): the stored values go back to the floor defaults. `202 { requestId, kind: "policy_relaxation", status, expiresAt }` (a second administrator must approve), `200 { changed: true, ... }` (single-administrator waiver, or the second-administrator approval flag is off: audited `viaFlagOff: true`), `200 { changed: false }` when already at the defaults, `409 POLICY_VERSION_CONFLICT`. Unlike the other policy routes they need `IAA_ENABLED` only: they work while `IAA_POLICY_APPROVAL_ENABLED` is off (the policy flags are a release gate, not a kill-switch). `GET /policies/approval/role-combination-scan` (`tenant_policy.view`, needs the policy flag): `{ ruleEnabled, reviewApproveRoles[{ roleId, name, kind: custom|built_in, keys[], assignmentCount }], total, truncated }`, at most 100 rows, read-only; a `PUT` that turns `forbidReviewApproveRoleCombination` on adds `warnings { reviewApproveRoles[], truncated }` to its 200. The finding detail DTO `review.current` gains `policyVersion`, `workspacePolicyVersion` (submission) and `approval { policyVersion, workspacePolicyVersion } | null` (decision).
- **Routes.** `GET` and `PUT /policies/approval` (`tenant_policy.view`, `approval_policy.manage`), `POST /policies/approval/validate` (dry run), `GET /policies/approval/versions`, `GET /policies/effective?domain=approval[&workspaceId=]` (the explainer; `tenant_policy.view`, or the workspace `policy.view` when a workspace is named), `GET`/`PUT /workspaces/{workspaceId}/policies/approval` and `GET .../versions` (read: workspace `policy.view`; write: the TENANT key `approval_policy.manage`). Strict bodies (`{ values, expectedVersion, changeNote }`; a `tenantId` anywhere is a 400); `Idempotency-Key` accepted on the writes.
- **Write answers.** `200` with `{ changed, version, values, effective, tightened, relaxed }` (a tightening, a repair of a clamped row, or a no-op with `changed: false` and no version); `202 { requestId, kind: "policy_relaxation", status: "pending", expiresAt }` when the change relaxes any effective value (a mix of tightening and relaxing included): nothing changes until a second administrator approves (`POST /admin-change-requests/{id}/approve`).
- **Optimistic concurrency** uses `expectedVersion` in the body (0 when no row exists yet); a stale value is `409 POLICY_VERSION_CONFLICT` with `details.currentVersion`.
- **Error codes.** `POLICY_BELOW_FLOOR` 422 (`details.field`, `floor`, `value`, `issues[]`), `POLICY_VALUE_NOT_SUPPORTED` 422 (`details.field`, `reason: not_supported_yet`, `supportedMax` or `supported: false`; a second approval and `mfaRequired`), `WORKSPACE_WEAKER_THAN_TENANT` 422, `POLICY_VERSION_CONFLICT` 409, `POLICY_VERSION_CHANGED` 409 (a relaxation approved after the policy moved; the request is marked failed), `POLICY_UNSATISFIABLE` 409 (counts, never names; unreachable while approvals are capped at 1), `POLICY_VIOLATION` 409 (a Findings write or a custom-role write refused by the effective approval policy: the Findings services answer first and the database triggers are the backstop with the same shape, `details: { reason, limit, field }` with `reason` one of `policy_expiry_too_long`, `policy_text_too_short`, `policy_comment_required` (`limit` is a number, `true` for the comment, `field` is `expiresAt`, `justification`, `rationale` or `comment`); the role service answers `details: { reason: role_combination_forbidden, keys }`) and `POLICY_TIGHTENED` 409 (approving a pending exception whose expiry now exceeds the effective ceiling: `details: { reason: policy_expiry_too_long, limit, requestedDays }`, `requestedDays` null for a suppression with no expiry; reject and withdraw still work and nothing changes). Unknown fields, wrong types and out-of-range numbers are `400 VALIDATION_FAILED`; a change note with a credential shape is a 400 with `details.reason = credential_shape`. A relaxation while the second-administrator approval is off is `409` with `details.reason = relaxation_requires_admin_change_approval`.
- **DTO.** Every response is allow-listed (no Prisma model, no tenant id). The policy DTO carries the stored sparse `values`, the `effective` policy, the field definitions (`kind`, `floorDefault`, `workspaceOverride`, `supported`, `enforced`, `note`), the documented floors and the version summary; the explainer carries per field `effective, source, floor, tenant, workspace, clamped, enforced, supported` so no screen computes precedence.
- **Findings DTO fields of the policy (Phase 3 wave 2).** The finding detail DTO (`GET /findings/{id}` and every write that returns it) carries `effectiveLimits: { exceptionMaxDays: { acceptRisk, suppress }, minRationaleChars, minJustificationChars, requireApproveComment, policyVersion, workspacePolicyVersion }`, the EFFECTIVE values for the finding's workspace (floor defaults 180, 365, 10, 20, false, null, null with the flag off); `exception` gains `policyVersion` and `workspacePolicyVersion` (the versions in force when it was filed); `GET /approvals` rows and the detail's `approve_exception` action report that a pending exception over the ceiling cannot be approved (`cannotDecideReason: policy_tightened`; `canDecide` stays true only for a caller who can still reject); history entries of an approval or an exception carry the two versions in `detail` when set. A decision that requires a comment is NOT a block: the form reads `effectiveLimits.requireApproveComment` and sends one, the server answers `409 POLICY_VIOLATION` (`policy_comment_required`) otherwise. The UI renders these; the server enforces them.
