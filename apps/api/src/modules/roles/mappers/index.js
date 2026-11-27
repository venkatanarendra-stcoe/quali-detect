import { partitionPermissionKeys } from "@qmentisai/shared";
import { diffKeys } from "../../../audit/actions.js";

/**
 * @param {any} role role with `permissions` and optional `_count`
 * @param {{ assignmentCount: number, userAssignmentCount: number, groupCount: number, workspaceAssignmentCount: number, memberCount: number }} [usage] present with the custom-role module on
 */
export const toRoleDto = (role, usage) => {
  const keys = role.permissions.map((p) => p.permissionKey);
  const { tenantKeys, workspaceKeys } = partitionPermissionKeys(keys);
  return {
    id: role.id,
    key: role.key,
    name: role.name,
    description: role.description,
    kind: role.kind,
    tenantPermissions: tenantKeys.sort(),
    workspacePermissions: workspaceKeys.sort(),
    assignmentCount: role._count ? role._count.userAssignments + role._count.groupAssignments : 0,
    ...(usage
      ? {
          version: role.version,
          keyCount: keys.length,
          groupCount: usage.groupCount,
          userAssignmentCount: usage.userAssignmentCount,
          workspaceAssignmentCount: usage.workspaceAssignmentCount,
          memberCount: usage.memberCount,
        }
      : {}),
    createdAt: role.createdAt,
    updatedAt: role.updatedAt,
  };
};

/** @param {{ key: string, scope: string, description: string, group?: string, privileged?: boolean, hints?: unknown[] }} permission */
export const toPermissionDto = ({ key, scope, description, group, privileged, hints }) => ({
  key,
  scope,
  description,
  ...(group ? { group, privileged: privileged === true, hints: hints ?? [] } : {}),
});

/** Impact preview: counts and key names only, never a person. */
export const toImpactDto = ({
  role,
  affected,
  added,
  removed,
  privilegedAdded,
  gaining,
  losing,
  notGrantable,
  requiresApproval,
  warnings,
}) => ({
  roleId: role.id,
  version: role.version,
  affected,
  addedKeys: added,
  removedKeys: removed,
  privilegedAddedKeys: privilegedAdded,
  usersGainingPrivilegedKeys: gaining,
  usersLosingKeys: losing,
  notGrantableKeys: notGrantable,
  requiresApproval,
  warnings,
});

/** One revision with its diff against the revision before it (`previous`, undefined for the first). */
export const toRevisionDto = (row, previous) => {
  const diff = previous
    ? diffKeys(previous.permissionKeys, row.permissionKeys)
    : { added: [...row.permissionKeys].sort(), removed: [] };
  return {
    version: row.version,
    changeKind: row.changeKind,
    name: row.name,
    description: row.description,
    permissions: [...row.permissionKeys].sort(),
    addedKeys: diff.added,
    removedKeys: diff.removed,
    clonedFromRoleId: row.clonedFromRoleId,
    createdByUserId: row.createdByUserId,
    createdAt: row.createdAt,
  };
};
