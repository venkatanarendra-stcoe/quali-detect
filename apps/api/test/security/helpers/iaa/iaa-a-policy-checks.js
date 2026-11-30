import { IAAA_PURE_CHECKS } from "./iaa-aa-pure-checks.js";

/**
 * Part IAAA (Phase 4, the Access policy; docs/modules/identity-access-admin/AS_BUILT_P4A.md; ADR-008 area 21, IAA-S08 and IAA-S09 completion):
 *  - IAAA-01..03 (iaa-aa-pure-checks.js): the key and the bundle counts, the shared module, THE EQUIVALENCE CHECK (SQL function versus JS, 500
 *    seeded rounds) and the SQL list of privileged keys.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */
export const IAAA_CHECKS = [...IAAA_PURE_CHECKS];
