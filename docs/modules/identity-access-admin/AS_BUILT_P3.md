# Approval and segregation-of-duties policy (Phase 3): integration note

Status: **merged to main, flags OFF, nothing pushed.** Written 2026-11-27 by the integrating session. The design is `APPROVAL_SOD_DESIGN.md` (owner-approved, with one change: `policy.manage` is Admin-only, Manager keeps only `tenant_policy.view`, and the tenant administrator writes workspace overrides with `approval_policy.manage`). The building parts have their own notes: `AS_BUILT_P3A.md` (policy core: shared effective-policy function, migration, SQL function and triggers, API, explainer, relaxation through second-administrator approval), `AS_BUILT_P3B.md` (Findings enforcement, DTO limits, `POLICY_TIGHTENED`, role-combination rule A6), `AS_BUILT_P3C.md` (policy screens and policy-aware Findings forms). The Access, Scan and Data and retention phases are **not started** (owner stop).

## Verification on the combined tree

Full security suite **1245 of 1245** (the 1207 before this phase plus IAAP 22, IAAF 16), lint 0 errors (11 warnings, unchanged), build, Prettier and the frozen install clean, contract parity 0 differences (195 operations). The randomized equivalence check (IAAP-04, 05) compares the SQL function and the JS function over 400 seeded rounds and a 3762-pair boundary matrix. Nothing ran against the real dev API or database; the screens were exercised only against the in-memory mock.

## Owner decisions raised by the build (not yet answered)

1. **Flag off versus the database triggers.** The three BEFORE INSERT triggers do not know `IAA_POLICY_APPROVAL_ENABLED`. With the flag off but a policy row still present (the flag was on once), the trigger still refuses a violating insert (409 `POLICY_VIOLATION`) while the service does not check. Policy rows can only be written while the flag is on, so this is fail-closed, but "flag off" is therefore "no service check", not "no enforcement". Options: keep (recommended: a stricter policy is never silently dropped), or make the SQL function ignore the rows when a database setting says the flag is off.
2. **Emoji and multi-byte lengths are not proved at database level.** The suite's throwaway PostgreSQL is `SQL_ASCII`, so agreement between the trigger's `char_length` and the service's code-point count is proved only for ASCII; the multi-byte rows are skipped there. The dev database encoding should be checked to be UTF8 before relying on it.
3. **Expiry arithmetic.** The trigger uses `make_interval(days)` and the service uses 24-hour days; they are equal in a UTC database and could differ by an hour across a DST change in another time zone.
4. **Decided-under-policy line for reviews.** Reviews carry no stamp column, so `review.current` and `review.approval` have no `policyVersion`; the decision's stamp is in the history `detail`. The screens fall back harmlessly (the "Decided under policy v<n>" line renders for exceptions, not reviews). Adding a stamp to `finding_reviews` would be one more nullable column.
5. **A6 on edit.** An existing role that already combines review and approve is refused only if an edit ADDS a key of the combination; built-in roles and existing roles are never edited by the rule. The role DTO has no `policyFlags`; the screens use the shared `reviewApproveCombination` helper.

## Not verified

The screens against the real API (the lead's live walk is the next step if you want it), approving a real `policy_relaxation` request in the approvals sheet, the seed against an existing database (the migration deletes `policy.manage` from the built-in Manager bundle of an already-seeded database), any cache (none built), the real RabbitMQ relay of the `policy.updated` event, and `GET /policies` for all domains (only Approval exists).
