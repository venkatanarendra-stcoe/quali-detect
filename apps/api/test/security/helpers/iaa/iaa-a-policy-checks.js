import { IAAA_DB_CHECKS } from "./iaa-aa-db-checks.js";
import { IAAA_ASSIGN_CHECKS } from "./iaa-aa-assign-checks.js";
import { IAAA_INVITE_CHECKS } from "./iaa-aa-invite-checks.js";
import { IAAA_PURE_CHECKS } from "./iaa-aa-pure-checks.js";

/**
 * Part IAAA (Phase 4, the Access policy; docs/modules/identity-access-admin/AS_BUILT_P4A.md; ADR-008 area 21, IAA-S08 and IAA-S09 completion):
 *  - IAAA-01..03 (iaa-aa-pure-checks.js): the key and the bundle counts, the shared module, THE EQUIVALENCE CHECK (SQL function versus JS, 500
 *    seeded rounds) and the SQL list of privileged keys.
 *  - IAAA-05..06 (iaa-aa-invite-checks.js): the invitation allow list and the resend, the link lifetime, the accept window and the tightened list at
 *    acceptance on both paths.
 *  - IAAA-07 (iaa-aa-assign-checks.js): the privileged assignment expiry (create, update, group, workspace scope, grandfathering) and the admin-change
 *    executor path.
 *  - IAAA-04 (iaa-aa-db-checks.js): the database triggers (the backstop), the stable prefixes, grandfathering and the exemptions.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */
export const IAAA_CHECKS = [
  ...IAAA_PURE_CHECKS,
  ...IAAA_DB_CHECKS,
  ...IAAA_INVITE_CHECKS,
  ...IAAA_ASSIGN_CHECKS,
];
