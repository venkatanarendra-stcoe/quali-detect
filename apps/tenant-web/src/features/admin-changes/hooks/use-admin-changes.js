import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { useTenantId } from "@/features/auth/hooks/use-session.js";
import { iaaKeys, useInvalidateIaa } from "@/features/users/hooks/use-users.js";
import { adminChangesService } from "../services/admin-changes-service.js";

/** A 404 is "the module is not turned on": never retried. */
const retryUnlessFinal = (count, error) => ![403, 404].includes(error?.status) && count < 2;

export function useAdminChanges(params, { enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.changes(tenantId, "list", params),
    queryFn: ({ signal }) => adminChangesService.list(params, { signal }),
    placeholderData: keepPreviousData,
    enabled,
    retry: retryUnlessFinal,
  });
}

export function useAdminChange(id) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.changes(tenantId, id, "detail"),
    queryFn: ({ signal }) => adminChangesService.get(id, { signal }),
    enabled: Boolean(id),
    retry: retryUnlessFinal,
  });
}

/** Pending count for the badge on the inbox link (approvers only). Advisory: its failure shows nothing. */
export function usePendingCount({ enabled }) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: iaaKeys.changes(tenantId, "pending-count"),
    queryFn: ({ signal }) =>
      adminChangesService.list({ status: "pending", pageSize: 1 }, { signal }),
    enabled,
    retry: false,
    select: (page) => page.pagination?.totalItems ?? page.items.length,
  });
}

function useDecision(fn) {
  const invalidate = useInvalidateIaa();
  return useMutation({ mutationFn: fn, onSuccess: invalidate });
}
// the API binds an approval to the exact operation (`operationHash` of the request DTO) and a rejection carries `note` (AS_BUILT_P1A2.md)
export const useApproveChange = () =>
  useDecision(({ id, operationHash }) => adminChangesService.approve(id, { operationHash }));
export const useRejectChange = () =>
  useDecision(({ id, comment }) => adminChangesService.reject(id, { note: comment }));
export const useWithdrawChange = () => useDecision((id) => adminChangesService.withdraw(id));
