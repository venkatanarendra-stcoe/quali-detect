/**
 * The Identity and Access Administration checks of the security suite (ADR-008 area 21, proposed: docs/modules/identity-access-admin/SPEC.md 15.2),
 * split by building part so the parts register their checks in their OWN files and never edit each other's, the manner of
 * `helpers/reporting/expected.js`. `security.test.js` expects `base + sum` checks and the registration block fails with the NAME OF THE PART whose
 * count differs.
 *
 * Ids (the owner of each prefix registers it):
 *  - IAA1 (part A1, identity core: the identity-provider seam, credential setup tokens, set-password redeem, the cross-tenant acceptance fix):
 *    `IAA1-NN`, each tagged with the SPEC 15.2 family it proves (`IAA-S01` isolation, `S02` matrix, `S06` tokens and credentials, `S12` audit,
 *    `S13` DTO, `S14` provider seam).
 *  - IAA2 (part A2, `iaa-a2-checks.js`): `IAA2-01..18`, the second-administrator approval mechanism and the grant rule.
 *  - IAA3 (part A3, `iaa-a3-checks.js`): `IAA3-01..15`, tenant advisory lock, step-down ruling, refusal audit, tenant-scoped session and socket
 *    revocation, identity.* outbox events, reserved policy keys, users DTO and list filters.
 *  - IAA4 (Phase 2, custom roles, `iaa-roles-checks.js`): `IAA4-01..22`, the hold rule on create, clone, edit and reassign, remove-any, optimistic
 *    versions, immutable revisions, name rules, built-in immutability, delete in use, reassign-and-delete, impact preview, audit, DTOs, events, flag.
 *  - IAAD (Phase 3 fixes, `iaa-d-checks.js`): `IAAD-01..13`, the users DTO access summary (`tenantRoles`, `groupCount`, `holdsPrivilegedAccess`) and the
 *    read-only reassign-and-delete preview `POST /roles/{id}/reassign-preview`.
 *  - IAAP (Phase 3 wave 1, the Approval and segregation-of-duties policy, `iaa-p-checks.js` and `iaa-p-api-checks.js`): `IAAP-01..NN` (IAA-S08 and
 *    IAA-S09): keys and bundles, floors, the effective-policy function and its properties, THE EQUIVALENCE CHECK between the SQL function and the
 *    JS function, the database triggers and guards, the API (permission matrix, isolation, validation, versions, tightening, relaxation requests,
 *    the single-administrator waiver, workspace overrides, clamping, the explainer, flags, events).
 *  - IAAF (Phase 3 wave 2, Findings enforcement of the Approval policy and the role-combination rule A6, `iaa-f-checks.js`): `IAAF-01..16` (IAA-S08 and
 *    IAA-S09 completion): the ceilings per kind and per workspace, the minimum lengths, the comment rule, POLICY_TIGHTENED at decision, content rules
 *    not re-checked, the grandfathered approved exception, the SQL/JS boundary agreement and the trigger backstop, `effectiveLimits`, the
 *    `policy_tightened` reason, the stamps, tenant isolation and A6 (create, clone, PATCH, existing and built-in roles, flag, explainer).
 *  - IAAQ (Phase 3D, the five fixes, `iaa-q-checks.js`): `IAAQ-01..15` (IAA-S08 and IAA-S09 completion): the reset routes and the relaxation machinery,
 *    the policy flags as a release gate (a stored policy is enforced with the flag off, the reset works with it off), the UTF8 requirement and its
 *    guards, the code-point equivalence of the limits, the absolute-time expiry arithmetic across daylight-saving changes, the review policy
 *    stamp, the review-and-approve enablement scan.
 * Other parts add add THEIR OWN line here and their own file; a part that is not built counts 0.
 * @type {Readonly<Record<string, number>>}
 */
export const EXPECTED_IAA_CHECKS = Object.freeze({
  IAA1: 30,
  IAA2: 18,
  IAA3: 15,
  IAAC: 11,
  IAA4: 22,
  IAAD: 13,
  IAAP: 22,
  IAAF: 16,
  IAAQ: 15,
  IAAA: 12,
  IAAZ: 9,
});

/** The part names in registration order. */
export const IAA_PARTS = Object.freeze([
  "IAA1",
  "IAA2",
  "IAA3",
  "IAAC",
  "IAA4",
  "IAAD",
  "IAAP",
  "IAAF",
  "IAAQ",
  "IAAA",
  "IAAZ",
]);

/** Sum of the expected counts, added to the base count of the suite. */
export const IAA_CHECKS_TOTAL = Object.values(EXPECTED_IAA_CHECKS).reduce((a, b) => a + b, 0);
