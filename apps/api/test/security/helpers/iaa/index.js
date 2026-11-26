import { EXPECTED_IAA_CHECKS, IAA_PARTS } from "./expected.js";
import { IAA2_CHECKS } from "./iaa-a2-checks.js";

export { EXPECTED_IAA_CHECKS, IAA_CHECKS_TOTAL } from "./expected.js";

/** The checks of each part: every part registers in its own file. */
const BY_PART = Object.freeze({
  IAA2: IAA2_CHECKS,
});

/**
 * Every Identity and Access Administration check in registration order. Throws, naming the part, when a part's file holds a different
 * number of checks than its line of `expected.js` says (a forgotten or an unexpected check).
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */
export const IAA_CHECKS = IAA_PARTS.flatMap((part) => {
  const checks = BY_PART[part];
  if (checks.length !== EXPECTED_IAA_CHECKS[part])
    throw new Error(
      `Identity and Access Administration suite part ${part} registers ${checks.length} checks but expected.js says ${EXPECTED_IAA_CHECKS[part]}`,
    );
  return checks;
});
