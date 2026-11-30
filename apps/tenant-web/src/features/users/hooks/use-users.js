import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTenantId } from "@/features/auth/hooks/use-session.js";
import { toAccessPolicyLimits, usersService } from "../services/users-service.js";

/** Every key starts with the tenant, then `iaa`: nothing crosses tenants and one invalidation covers the module. */
export const iaaKeys = {
  all: (tenantId) => ["tenant", tenantId, "iaa"],
  users: (tenantId, params) => ["tenant", tenantId, "iaa", "users", "list", params],
  user: (tenantId, userId) => ["tenant", tenantId, "iaa", "users", userId, "detail"],
  assignments: (tenantId, userId) => ["tenant", tenantId, "iaa", "users", userId, "assignments"],
  effective: (tenantId, userId) => ["tenant", tenantId, "iaa", "users", userId, "effective"],
  summary: (tenantId) => ["tenant", tenantId, "iaa", "summary"],
  roles: (tenantId) => ["tenant", tenantId, "iaa", "roles"],
  groups: (tenantId, ...rest) => ["tenant", tenantId, "iaa", "groups", ...rest],
  changes: (tenantId, ...rest) => ["tenant", tenantId, "iaa", "changes", ...rest],
};

/** After any change of people, access or requests, everything of the module is read again (small lists, server is the authority). */
export function useInvalidateIaa() {
  const queryClient = useQueryClient();
  const tenantId = useTenantId();
  return () => queryClient.invalidateQueries({ queryKey: iaaKeys.all(tenantId) });
}

export function useUsersPage(params, { enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.users(tenantId, params),
    queryFn: ({ signal }) => usersService.list(params, { signal }),
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useUser(userId) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.user(tenantId, userId),
    queryFn: ({ signal }) => usersService.get(userId, { signal }),
    enabled: Boolean(userId),
    retry: (count, error) => error?.status !== 404 && error?.status !== 403 && count < 2,
  });
}

/** The summary strip is advisory: its failure never blocks the table (SCREENS T-09 degraded state). */
export function useAccessSummary({ enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.summary(tenantId),
    queryFn: ({ signal }) => usersService.summary({ signal }),
    enabled,
    retry: false,
  });
}

/** Roles for the assign sheet and the filters (needs `role.view`). */
export function useIaaRoles({ enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.roles(tenantId),
    queryFn: ({ signal }) => usersService.roles({ signal }),
    enabled,
    staleTime: 60_000,
    select: (page) => page.items,
  });
}

export function useUserAssignments(userId, { enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.assignments(tenantId, userId),
    queryFn: ({ signal }) =>
      usersService.assignments(
        { subjectType: "user", subjectId: userId, pageSize: 100 },
        { signal },
      ),
    enabled: enabled && Boolean(userId),
    select: (page) => page.items,
  });
}

/** An audited read (SCREENS T-10): only fetched when the tab is opened. */
export function useEffectivePermissions(userId, { enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.effective(tenantId, userId),
    queryFn: ({ signal }) => usersService.effectivePermissions(userId, { signal }),
    enabled: enabled && Boolean(userId),
    staleTime: 0,
  });
}

/**
 * Invitation mutations. The result of `invite` and `resend` carries the ONE-TIME link: `gcTime: 0` so the cache drops it as soon as no
 * component observes the mutation, and the link is never written to any store (SCREENS T-11/T-52).
 */
export function useInviteUser() {
  const invalidate = useInvalidateIaa();
  return useMutation({
    mutationFn: (body) => usersService.invite(body),
    gcTime: 0,
    onSuccess: invalidate,
  });
}
export function useResendInvitation() {
  const invalidate = useInvalidateIaa();
  return useMutation({
    mutationFn: (userId) => usersService.resendInvitation(userId),
    gcTime: 0,
    onSuccess: invalidate,
  });
}

function useUserMutation(fn) {
  const invalidate = useInvalidateIaa();
  return useMutation({ mutationFn: fn, onSuccess: invalidate });
}
export const useRevokeInvitation = () =>
  useUserMutation((userId) => usersService.revokeInvitation(userId));
export const useSetUserStatus = () =>
  useUserMutation(({ userId, status }) => usersService.setStatus(userId, status));
export const useRemoveUser = () => useUserMutation((userId) => usersService.remove(userId));
/** `POST /users/{id}/sessions/revoke`: the result is `{ revoked }`, the number of sessions ended in this organization. */
export const useRevokeUserSessions = () =>
  useUserMutation((userId) => usersService.revokeSessions(userId));
export const useCreateAssignment = () =>
  useUserMutation((body) => usersService.createAssignment(body));
export const useRevokeAssignment = () =>
  useUserMutation((assignmentId) => usersService.revokeAssignment(assignmentId));

/** Public redeem. No cache, no retry, the token never leaves the call. */
export function useRedeemInvitation() {
  return useMutation({
    mutationFn: (body) => usersService.redeemInvitation(body),
    gcTime: 0,
    retry: false,
  });
}

/** The effective Access policy limits for the invite dialog and the assign-role sheets (no limits while the summary is unavailable). */
export function useAccessPolicyLimits({ enabled = true } = {}) {
  const query = useAccessSummary({ enabled });
  return toAccessPolicyLimits(query.data?.accessPolicy);
}
