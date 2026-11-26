import { usePermissions } from "@/features/authorization/hooks/use-permissions.js";

/**
 * Whether the signed-in user holds a TENANT-scope key, by string. Used for keys that `@qmentisai/shared` does not export yet
 * (`admin_change.approve`): the central `can()` refuses unknown keys, this reads the same permission set from `GET /me`.
 * Usability only; the backend enforces. @param {string} key
 */
export function useHoldsTenantKey(key) {
  const permissions = usePermissions();
  return permissions.tenant?.includes(key) ?? false;
}
