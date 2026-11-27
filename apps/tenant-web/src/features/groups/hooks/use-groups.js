import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { useTenantId } from "@/features/auth/hooks/use-session.js";
import { iaaKeys, useInvalidateIaa } from "@/features/users/hooks/use-users.js";
import { groupsService } from "../services/groups-service.js";

export function useGroupsList(params, { enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.groups(tenantId, "list", params),
    queryFn: ({ signal }) => groupsService.list(params, { signal }),
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useGroup(groupId) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.groups(tenantId, groupId, "detail"),
    queryFn: ({ signal }) => groupsService.get(groupId, { signal }),
    enabled: Boolean(groupId),
    retry: (count, error) => error?.status !== 404 && error?.status !== 403 && count < 2,
  });
}

export function useGroupMembers(groupId) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.groups(tenantId, groupId, "members"),
    queryFn: ({ signal }) => groupsService.members(groupId, { signal }),
    enabled: Boolean(groupId),
  });
}

export function useGroupAssignments(groupId, { enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.groups(tenantId, groupId, "assignments"),
    queryFn: ({ signal }) => groupsService.assignments(groupId, { signal }),
    enabled: enabled && Boolean(groupId),
  });
}

function useGroupMutation(fn) {
  const invalidate = useInvalidateIaa();
  return useMutation({ mutationFn: fn, onSuccess: invalidate });
}
export const useCreateGroup = () => useGroupMutation((body) => groupsService.create(body));
export const useUpdateGroup = () =>
  useGroupMutation(({ groupId, body }) => groupsService.update(groupId, body));
export const useDeleteGroup = () => useGroupMutation((groupId) => groupsService.remove(groupId));
export const useAddMember = () =>
  useGroupMutation(({ groupId, userId }) => groupsService.addMember(groupId, userId));
export const useRemoveMember = () =>
  useGroupMutation(({ groupId, userId }) => groupsService.removeMember(groupId, userId));
export const useAssignGroupRole = () =>
  useGroupMutation((body) => groupsService.createAssignment(body));
export const useRevokeGroupRole = () =>
  useGroupMutation((assignmentId) => groupsService.revokeAssignment(assignmentId));
