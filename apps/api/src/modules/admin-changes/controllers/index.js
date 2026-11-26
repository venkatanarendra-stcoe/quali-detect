import { actorFrom } from "../../../lib/http.js";

/** @param {{ service: ReturnType<typeof import("../services/index.js").createAdminChangeService> }} deps */
export function createAdminChangeController({ service }) {
  return {
    list: async (request, reply) => {
      const { items, pagination } = await service.list(actorFrom(request), request.query);
      return reply.paginated(items, pagination);
    },
    get: async (request, reply) =>
      reply.success(await service.get(actorFrom(request), request.params.requestId)),
    create: async (request, reply) =>
      reply.code(202).success(await service.create(actorFrom(request), request.body)),
    approve: async (request, reply) =>
      reply.success(
        await service.decide(actorFrom(request), request.params.requestId, {
          decision: "approve",
          operationHash: request.body.operationHash,
        }),
      ),
    reject: async (request, reply) =>
      reply.success(
        await service.decide(actorFrom(request), request.params.requestId, {
          decision: "reject",
          note: request.body.note,
        }),
      ),
    withdraw: async (request, reply) =>
      reply.success(await service.withdraw(actorFrom(request), request.params.requestId)),
    accessSummary: async (request, reply) =>
      reply.success(await service.accessSummary(actorFrom(request))),
  };
}
