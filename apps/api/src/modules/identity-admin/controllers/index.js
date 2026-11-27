import { actorFrom } from "../../../lib/http.js";

/**
 * HTTP adapters. The tenant and the actor come from the SESSION only (`actorFrom`); the redeem route is public and takes nothing but the
 * token and the password from the body. Responses that carry a link or answer a credential operation are `no-store`.
 * @param {{ credentials: ReturnType<typeof import("../services/credential-setup.js").createCredentialSetupService>, providers: ReturnType<typeof import("../services/identity-providers.js").createIdentityProvidersService> }} deps
 */
export function createIdentityAdminController({ credentials, providers }) {
  const noStore = (reply) => reply.set("Cache-Control", "no-store");
  return {
    listProviders: async (request, reply) =>
      reply.success(providers.list({ tenantId: request.principal.tenant.id })),
    issueLink: async (request, reply) => {
      const data = await credentials.issue(actorFrom(request), request.params.userId);
      noStore(reply);
      return reply.code(201).success(data);
    },
    revokeLink: async (request, reply) => {
      const data = await credentials.revoke(actorFrom(request), request.params.userId);
      noStore(reply);
      return reply.success(data);
    },
    redeem: async (request, reply) => {
      const data = await credentials.redeem({
        token: request.body.token,
        password: request.body.password,
        ip: request.ip,
        requestId: request.id,
      });
      noStore(reply);
      return reply.success(data);
    },
  };
}
