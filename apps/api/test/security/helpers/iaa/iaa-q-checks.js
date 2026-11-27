import { IAAQ_DB_CHECKS } from "./iaa-q-db-checks.js";
import { IAAQ_RESET_CHECKS } from "./iaa-q-reset-checks.js";
import { IAAQ_SCAN_CHECKS } from "./iaa-q-scan-checks.js";

/**
 * Part IAAQ (Phase 3D, docs/modules/identity-access-admin/AS_BUILT_P3D.md; ADR-008 area 21, IAA-S08 and IAA-S09): the five fixes of the Approval
 * and segregation-of-duties policy phase.
 *  - IAAQ-01..07 (iaa-q-reset-checks.js): the reset routes (matrix, isolation, validation), the relaxation machinery, the version binding,
 *    already-default, the waiver and the approval flag off, the workspace reset, the flag as a release gate (reset works with the flag off).
 *  - IAAQ-08..12 (iaa-q-db-checks.js): the reset in effect on Findings, the UTF8 requirement and its guards, the code-point equivalence of the
 *    limits, the absolute-time expiry arithmetic across daylight-saving changes, the review policy stamp.
 *  - IAAQ-13..15 (iaa-q-scan-checks.js): the review-and-approve enablement scan, its cap and edges, and the flag-off agreement of the service,
 *    the trigger and the DTO.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */
export const IAAQ_CHECKS = [...IAAQ_RESET_CHECKS, ...IAAQ_DB_CHECKS, ...IAAQ_SCAN_CHECKS];
