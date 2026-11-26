import { EXPECTED_IAA_CHECKS, IAA_PARTS } from "./expected.js";
import { IAA3_CHECKS } from "./iaa-a3-checks.js";

export { EXPECTED_IAA_CHECKS, IAA_CHECKS_TOTAL } from "./expected.js";

/**
 * The world of the IAA checks: the suite's Prisma client. Every check builds its own fresh tenants (nothing is shared with the other
 * groups, so the administrator counts of other checks are never touched).
 * @param {any} db the suite's Prisma client
 */
export const buildIaaWorld = (db) => ({ db });

/** The checks of each part: every part registers in its own file. */
const BY_PART = Object.freeze({ IAA3: IAA3_CHECKS });

/**
 * Every IAA check in registration order. Throws, naming the part, when a part's file holds a different number of checks than its line of
 * `expected.js` says.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */
export const IAA_CHECKS = IAA_PARTS.flatMap((part) => {
  const checks = BY_PART[part];
  if (checks.length !== EXPECTED_IAA_CHECKS[part])
    throw new Error(
      `IAA suite part ${part} registers ${checks.length} checks but expected.js says ${EXPECTED_IAA_CHECKS[part]}`,
    );
  return checks;
});
