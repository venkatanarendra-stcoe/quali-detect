/**
 * The Identity and Access Administration checks of the security suite (ADR-008 area 21, docs/modules/identity-access-admin/SPEC.md 15.2), split
 * by building part so the parts register their checks in their OWN files and never edit each other's (the manner of
 * `helpers/reporting/expected.js`). `security.test.js` expects `base + IAA_CHECKS_TOTAL` checks and the registration block fails with the
 * NAME OF THE PART whose count differs.
 *
 * `EXPECTED_IAA_CHECKS` is what is BUILT: a part that is not built yet counts 0 and its file exports an empty array. A part sets ITS OWN LINE.
 *  - IAA3 (Phase 1, part A3: tenant advisory lock, step-down ruling, refusal audit, tenant-scoped session and socket revocation, identity.*
 *    outbox events, reserved policy keys, users DTO and list filters): `IAA3-01` to `IAA3-15`, file `iaa-a3-checks.js`.
 * @type {Readonly<Record<string, number>>}
 */
export const EXPECTED_IAA_CHECKS = Object.freeze({
  IAA3: 15,
});

/** The part names in registration order. */
export const IAA_PARTS = Object.freeze(["IAA3"]);

/** Sum of the expected counts, added to the base count of the suite. */
export const IAA_CHECKS_TOTAL = Object.values(EXPECTED_IAA_CHECKS).reduce((a, b) => a + b, 0);
