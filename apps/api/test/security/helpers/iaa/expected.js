/**
 * The Identity and Access Administration checks of the security suite (ADR-008 area 21, docs/modules/identity-access-admin/SPEC.md 15.2),
 * split by building part so the parts register their checks in their OWN files and never edit each other's, the manner of
 * `helpers/findings/expected.js` and `helpers/reporting/expected.js`. `security.test.js` expects `909 + findings + reporting + sum` checks and
 * the registration block fails with the NAME OF THE PART whose count differs.
 *
 * Parts (the owner of each prefix registers it, in its own file and on its own line below):
 *  - IAA2 (Phase 1 part A2, `iaa-a2-checks.js`): `IAA2-01..18`, the second-administrator approval mechanism and the grant rule.
 * Other Phase 1 parts add their own lines (separate lines merge cleanly).
 * @type {Readonly<{ IAA2: number }>}
 */
export const EXPECTED_IAA_CHECKS = Object.freeze({
  IAA2: 18,
});

/** The part names in registration order. */
export const IAA_PARTS = Object.freeze(["IAA2"]);

/** Sum of the expected counts, added to the base count of the suite. */
export const IAA_CHECKS_TOTAL = Object.values(EXPECTED_IAA_CHECKS).reduce((a, b) => a + b, 0);
