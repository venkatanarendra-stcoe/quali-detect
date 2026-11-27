import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTenantId } from "@/features/auth/hooks/use-session.js";
import { rolesService } from "../services/roles-service.js";

/** Every key starts with the tenant: nothing crosses tenants and one invalidation covers the module. */
export const roleKeys = {
  all: (tenantId) => ["tenant", tenantId, "roles"],
  list: (tenantId, params) => ["tenant", tenantId, "roles", "list", params],
  detail: (tenantId, roleId) => ["tenant", tenantId, "roles", roleId, "detail"],
  revisions: (tenantId, roleId, params) => [
    "tenant",
    tenantId,
    "roles",
    roleId,
    "revisions",
    params,
  ],
};

/** After any change the role screens AND the users, groups and request screens (which read roles under `iaa`) read again. */
function useInvalidateRoles() {
  const queryClient = useQueryClient();
  const tenantId = useTenantId();
  return () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: roleKeys.all(tenantId) }),
      queryClient.invalidateQueries({ queryKey: ["tenant", tenantId, "iaa"] }),
    ]);
}

/** Built-in and custom roles in one call (small tenant-wide lists; the server caps a page at 100). */
export function useRolesList({ enabled = true } = {}) {
  const tenantId = useTenantId();
  const params = { pageSize: 100, sort: "name:asc" };
  return useQuery({
    queryKey: roleKeys.list(tenantId, params),
    queryFn: ({ signal }) => rolesService.list(params, { signal }),
    enabled,
    retry: (count, error) => error?.status !== 403 && error?.status !== 404 && count < 2,
  });
}

export function useRole(roleId) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: roleKeys.detail(tenantId, roleId),
    queryFn: ({ signal }) => rolesService.get(roleId, { signal }),
    enabled: Boolean(roleId),
    retry: (count, error) => error?.status !== 403 && error?.status !== 404 && count < 2,
  });
}

/** The revision history; only read when the sheet is open. */
export function useRevisions(roleId, params, { enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: roleKeys.revisions(tenantId, roleId, params),
    queryFn: ({ signal }) => rolesService.revisions(roleId, params, { signal }),
    enabled: enabled && Boolean(roleId),
    retry: false,
  });
}

/** The impact preview is a read-only POST; it is fetched on demand, never cached. */
export function useImpact(roleId) {
  return useMutation({
    mutationFn: (permissions) => rolesService.impact(roleId, { permissions }),
    gcTime: 0,
    retry: false,
  });
}

/** What reassign-and-delete would do for a chosen replacement (read-only, names people; `role.manage` holders only). Keyed by both roles. */
export function useReassignPreview(roleId, replacementRoleId, { enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: ["tenant", tenantId, "roles", roleId, "reassign-preview", replacementRoleId],
    queryFn: ({ signal }) =>
      rolesService.reassignPreview(roleId, { replacementRoleId }, { signal }),
    enabled: enabled && Boolean(roleId) && Boolean(replacementRoleId),
    gcTime: 0,
    staleTime: 0,
    retry: false,
  });
}

function useRoleMutation(fn) {
  const invalidate = useInvalidateRoles();
  return useMutation({ mutationFn: fn, onSuccess: invalidate, retry: false });
}
export const useCreateRole = () => useRoleMutation((body) => rolesService.create(body));
export const useCloneRole = () =>
  useRoleMutation(({ roleId, ...body }) => rolesService.clone(roleId, body));
export const useUpdateRole = () =>
  useRoleMutation(({ roleId, ...body }) => rolesService.update(roleId, body));
export const useDeleteRole = () => useRoleMutation((roleId) => rolesService.remove(roleId));
export const useReassignAndDelete = () =>
  useRoleMutation(({ roleId, ...body }) => rolesService.reassignAndDelete(roleId, body));
