/**
 * Read-only list of the identity providers available to the tenant (docs/modules/identity-access-admin/SPEC.md 9.4, D7). Today the Local
 * provider only; nothing here is configurable, stores a provider setting or reads a secret. The registry is keyed per tenant, but no
 * tenant-owned provider exists, so the answer is the same for every tenant.
 * @param {{ registry: ReturnType<typeof import("../../../auth/providers/registry.js").createIdentityProviderRegistry> }} deps
 */
export function createIdentityProvidersService({ registry }) {
  return Object.freeze({
    /** @param {{ tenantId: string }} input */
    list: ({ tenantId }) => registry.forTenant({ tenantId }),
  });
}
