import { authResultSchema, providerDescriptorSchema } from "./contract.js";
import { LOCAL_PROVIDER_DESCRIPTOR } from "./local.js";

/**
 * The identity-provider registry, KEYED PER TENANT (docs/modules/identity-access-admin/SPEC.md D7).
 *
 * Before sign-in the tenant is unknown, so a provider is either GLOBAL (Local is implicit and global) or registered for ONE tenant (the
 * shape SSO providers will take; none exists now and no code path creates a tenant-owned provider). `forTenant(tenantId)` returns the
 * global providers plus that tenant's own; it never returns another tenant's provider. Descriptors are validated by Zod at registration.
 * `parseAuthResult` validates what a provider returned before a session is minted from it: the result has no role, group or permission
 * field, so no provider can grant authority (claims are never mapped to roles).
 * @returns {{ registerGlobal: Function, registerForTenant: Function, forTenant: Function, parseAuthResult: Function }}
 */
export function createIdentityProviderRegistry() {
  const globals = new Map();
  const perTenant = new Map();
  return Object.freeze({
    /** @param {unknown} descriptor */
    registerGlobal(descriptor) {
      const parsed = providerDescriptorSchema.parse(descriptor);
      if (globals.has(parsed.id)) throw new Error(`Provider "${parsed.id}" is registered twice.`);
      globals.set(parsed.id, Object.freeze(parsed));
    },
    /** @param {string} tenantId @param {unknown} descriptor */
    registerForTenant(tenantId, descriptor) {
      if (typeof tenantId !== "string" || tenantId === "")
        throw new TypeError("tenantId is required.");
      const parsed = providerDescriptorSchema.parse(descriptor);
      const own = perTenant.get(tenantId) ?? new Map();
      if (own.has(parsed.id) || globals.has(parsed.id))
        throw new Error(`Provider "${parsed.id}" is registered twice.`);
      own.set(parsed.id, Object.freeze(parsed));
      perTenant.set(tenantId, own);
    },
    /** The descriptors available to a tenant: global providers first, then its own. @param {{ tenantId: string }} input */
    forTenant({ tenantId }) {
      return [...globals.values(), ...(perTenant.get(tenantId)?.values() ?? [])];
    },
    /** @param {unknown} result */
    parseAuthResult: (result) => authResultSchema.parse(result),
  });
}

/**
 * The registry of this process: the Local provider (global) when the module and the credential flag are on; its status is `disabled`
 * otherwise (it is then listed as such by `GET /identity-providers`, which itself answers only while IAA_ENABLED).
 * @param {{ config: { iaa: { localCredentialsEnabled: boolean } } }} deps
 */
export function createDefaultIdentityProviderRegistry({ config }) {
  const registry = createIdentityProviderRegistry();
  registry.registerGlobal({
    ...LOCAL_PROVIDER_DESCRIPTOR,
    status: config.iaa?.localCredentialsEnabled ? "active" : "disabled",
  });
  return registry;
}
