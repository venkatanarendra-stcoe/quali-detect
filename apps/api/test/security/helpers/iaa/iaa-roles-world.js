import { startApi } from "./iaa-a2-world.js";

export { hex, j, ok, same, scenario } from "./iaa-a2-world.js";

/**
 * The API instances of the custom-role checks (part IAA4): the REAL roles, groups, role-assignment and admin-change modules behind the stub
 * authentication chain of `iaa-a2-world.js` (permissions are resolved from the DATABASE by the real engine). They differ only in
 * configuration: `on` (module, custom roles and approval on), `rolesOff` (module on, IAA_ROLES_ENABLED off) and `moduleOff` (IAA_ENABLED off).
 * @param {any} c the suite context
 */
export function roleApis(c) {
  c.__iaaRoleApis ??= (async () => ({
    on: await startApi(c.db, {
      enabled: true,
      rolesEnabled: true,
      adminChangeApprovalEnabled: true,
    }),
    rolesOff: await startApi(c.db, {
      enabled: true,
      rolesEnabled: false,
      adminChangeApprovalEnabled: true,
    }),
    moduleOff: await startApi(c.db, {
      enabled: false,
      rolesEnabled: false,
      adminChangeApprovalEnabled: false,
    }),
  }))();
  return c.__iaaRoleApis;
}
