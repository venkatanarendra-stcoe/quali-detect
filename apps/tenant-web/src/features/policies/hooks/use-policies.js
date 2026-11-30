import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTenantId } from "@/features/auth/hooks/use-session.js";
import { serviceFor } from "../services/policies-service.js";

/** Every key starts with the tenant and names the scope: nothing crosses tenants or workspaces, one invalidation covers the module. */
export const policyKeys = {
  all: (tenantId) => ["tenant", tenantId, "policies"],
  policy: (tenantId, workspaceId, domain = "approval") => [
    "tenant",
    tenantId,
    "policies",
    workspaceId ?? "tenant",
    "policy",
    domain,
  ],
  effective: (tenantId, workspaceId, domain = "approval") => [
    "tenant",
    tenantId,
    "policies",
    workspaceId ?? "tenant",
    "effective",
    domain,
  ],
  roleScan: (tenantId) => ["tenant", tenantId, "policies", "tenant", "role-scan"],
  versions: (tenantId, workspaceId, params, domain = "approval") => [
    "tenant",
    tenantId,
    "policies",
    workspaceId ?? "tenant",
    "versions",
    domain,
    params,
  ],
};

/** A 403 or 404 is a final answer (no permission, module off): never retried. */
const retryUnlessFinal = (count, error) => ![403, 404].includes(error?.status) && count < 2;

/** The organization policy, or the override of one workspace. @param {string | null} workspaceId */
export function usePolicy(workspaceId = null, { enabled = true, domain = "approval" } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: policyKeys.policy(tenantId, workspaceId, domain),
    queryFn: ({ signal }) =>
      workspaceId
        ? serviceFor(domain).getWorkspace(workspaceId, { signal })
        : serviceFor(domain).get({ signal }),
    enabled,
    retry: retryUnlessFinal,
  });
}

/** The explainer (`GET /policies/effective`): the one source of the effective table. @param {string | null} workspaceId */
export function useEffectivePolicy(
  workspaceId = null,
  { enabled = true, domain = "approval" } = {},
) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: policyKeys.effective(tenantId, workspaceId, domain),
    queryFn: ({ signal }) => serviceFor(domain).effective({ workspaceId, signal }),
    enabled,
    retry: retryUnlessFinal,
  });
}

/** @param {string | null} workspaceId @param {{ page: number, pageSize: number }} params */
export function usePolicyVersions(
  workspaceId,
  params,
  { enabled = true, domain = "approval" } = {},
) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: policyKeys.versions(tenantId, workspaceId, params, domain),
    queryFn: ({ signal }) =>
      workspaceId
        ? serviceFor(domain).workspaceVersions(workspaceId, params, { signal })
        : serviceFor(domain).versions(params, { signal }),
    placeholderData: keepPreviousData,
    enabled,
    retry: retryUnlessFinal,
  });
}

/** The dry run: read-only, never cached. @param {string | null} workspaceId */
export function useValidatePolicy(workspaceId = null, domain = "approval") {
  return useMutation({
    mutationFn: (body) =>
      serviceFor(domain).validate({ ...body, ...(workspaceId ? { workspaceId } : {}) }),
    gcTime: 0,
    retry: false,
  });
}

/**
 * The write. It answers the raw DTO: `{ changed, version, ... }` (200) or `{ requestId, status: "pending" }` (202). Whatever happens, the
 * policy screens read again (a refused write may still mean the policy moved).
 * @param {string | null} workspaceId
 */
export function useSavePolicy(workspaceId = null, domain = "approval") {
  const queryClient = useQueryClient();
  const tenantId = useTenantId();
  return useMutation({
    mutationFn: (body) =>
      workspaceId
        ? serviceFor(domain).putWorkspace(workspaceId, body)
        : serviceFor(domain).put(body),
    retry: false,
    onSettled: () => queryClient.invalidateQueries({ queryKey: policyKeys.all(tenantId) }),
  });
}

/**
 * The reset to the platform defaults (`POST .../reset`): `202 { requestId, status: "pending" }` or `200 { changed }`. Like a write, the policy
 * screens read again whatever happens.
 * @param {string | null} workspaceId
 */
export function useResetPolicy(workspaceId = null, domain = "approval") {
  const queryClient = useQueryClient();
  const tenantId = useTenantId();
  return useMutation({
    mutationFn: (body) =>
      workspaceId
        ? serviceFor(domain).resetWorkspace(workspaceId, body)
        : serviceFor(domain).reset(body),
    retry: false,
    onSettled: () => queryClient.invalidateQueries({ queryKey: policyKeys.all(tenantId) }),
  });
}

/** The read-only scan of the roles that already combine review and approve (A6). @param {{ enabled?: boolean }} [options] */
export function useRoleCombinationScan({ enabled = true } = {}) {
  const tenantId = useTenantId();
  return useQuery({
    queryKey: policyKeys.roleScan(tenantId),
    queryFn: ({ signal }) => serviceFor("approval").roleScan({ signal }),
    enabled,
    retry: retryUnlessFinal,
  });
}
