import { actorFrom } from "../../../lib/http.js";
import { NotFoundError } from "../../../errors/app-error.js";
import { PENDING_APPROVAL } from "../../admin-changes/services/gate.js";
import { toPendingApprovalDto } from "../../admin-changes/mappers/index.js";
import { APPROVAL_DOMAIN } from "../constants/index.js";

/** @param {{ service: ReturnType<typeof import("../services/index.js").createPolicyService> }} deps */
export function createPolicyController({ service }) {
  /** `200` with the result, or `202` with the request summary when a second administrator must approve (nothing changed). */
  const answer = (reply, result) =>
    result[PENDING_APPROVAL]
      ? reply.code(202).success(toPendingApprovalDto(result[PENDING_APPROVAL]))
      : reply.success(result);
  return {
    get: async (request, reply) => reply.success(await service.getTenant(actorFrom(request))),
    put: async (request, reply) =>
      answer(reply, await service.write(actorFrom(request), { body: request.body })),
    reset: async (request, reply) =>
      answer(reply, await service.reset(actorFrom(request), { body: request.body })),
    resetWorkspace: async (request, reply) =>
      answer(
        reply,
        await service.reset(actorFrom(request), {
          workspaceId: request.params.workspaceId,
          body: request.body,
        }),
      ),
    roleCombinationScan: async (request, reply) =>
      reply.success(await service.scanRoleCombination(actorFrom(request))),
    validate: async (request, reply) =>
      reply.success(await service.validate(actorFrom(request), request.body)),
    versions: async (request, reply) => {
      const { items, pagination } = await service.listVersions(
        actorFrom(request),
        null,
        request.query,
      );
      return reply.paginated(items, pagination);
    },
    effective: async (request, reply) => {
      if (request.query.domain !== APPROVAL_DOMAIN) throw new NotFoundError();
      return reply.success(
        await service.explain(actorFrom(request), request.query.workspaceId ?? null),
      );
    },
    getWorkspace: async (request, reply) =>
      reply.success(await service.getWorkspace(actorFrom(request), request.params.workspaceId)),
    putWorkspace: async (request, reply) =>
      answer(
        reply,
        await service.write(actorFrom(request), {
          workspaceId: request.params.workspaceId,
          body: request.body,
        }),
      ),
    workspaceVersions: async (request, reply) => {
      const { items, pagination } = await service.listVersions(
        actorFrom(request),
        request.params.workspaceId,
        request.query,
      );
      return reply.paginated(items, pagination);
    },
  };
}
