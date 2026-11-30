import { buildFindingsWorld } from "../findings/findings-world.js";
import { EXPECTED_IAA_CHECKS, IAA_PARTS } from "./expected.js";
import { IAAA_CHECKS } from "./iaa-a-policy-checks.js";
import { IAA1_CHECKS } from "./iaa-a1-checks.js";
import { IAA2_CHECKS } from "./iaa-a2-checks.js";
import { IAA3_CHECKS } from "./iaa-a3-checks.js";
import { IAAC_CHECKS } from "./iaa-c-checks.js";
import { IAAD_CHECKS } from "./iaa-d-checks.js";
import { IAAF_CHECKS } from "./iaa-f-checks.js";
import { IAAP_CHECKS } from "./iaa-p-checks.js";
import { IAAQ_CHECKS } from "./iaa-q-checks.js";
import { IAA4_CHECKS } from "./iaa-roles-checks.js";
import { IAAZ_CHECKS } from "./iaa-z-checks.js";

export { EXPECTED_IAA_CHECKS, IAA_CHECKS_TOTAL } from "./expected.js";

/**
 * The world of the IAA checks: the tenants A and B of the pipelines database world (the Findings world builds on it). A part that needs more
 * builds on it in its own file.
 * @param {any} db the suite's Prisma client
 */
export const buildIaaWorld = (db) => buildFindingsWorld(db);

/** The checks of each part: every part registers in its own file. */
const BY_PART = Object.freeze({
  IAA1: IAA1_CHECKS,
  IAA2: IAA2_CHECKS,
  IAA3: IAA3_CHECKS,
  IAAC: IAAC_CHECKS,
  IAA4: IAA4_CHECKS,
  IAAD: IAAD_CHECKS,
  IAAP: IAAP_CHECKS,
  IAAF: IAAF_CHECKS,
  IAAQ: IAAQ_CHECKS,
  IAAA: IAAA_CHECKS,
  IAAZ: IAAZ_CHECKS,
});

/**
 * Every IAA check in registration order. Throws, naming the part, when a part's file holds a different number of checks than its line of
 * `expected.js` says (a forgotten or an unexpected check).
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
