import { actorFrom } from "../../../lib/http.js";
import { NotFoundError } from "../../../errors/app-error.js";
import { PENDING_APPROVAL } from "../../admin-changes/services/gate.js";
import { toPendingApprovalDto } from "../../admin-changes/mappers/index.js";
import { ACCESS_DOMAIN, APPROVAL_DOMAIN } from "../constants/index.js";

/** @param {{ service: ReturnType<typeof import("../services/index.js").createPolicyService> }} deps */
export function createPolicyController({ service, accessService }) {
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
      if (request.query.domain === ACCESS_DOMAIN) {
        // the Access domain has no workspace override: a workspace in the query is the identical 404
        if (request.query.workspaceId) throw new NotFoundError();
        return reply.success(await accessService.explain(actorFrom(request)));
      }
      if (request.query.domain !== APPROVAL_DOMAIN) throw new NotFoundError();
      return reply.success(
        await service.explain(actorFrom(request), request.query.workspaceId ?? null),
      );
    },
    // ---- the Access policy (tenant scope only) ----
    getAccess: async (request, reply) => reply.success(await accessService.get(actorFrom(request))),
    putAccess: async (request, reply) =>
      answer(reply, await accessService.write(actorFrom(request), { body: request.body })),
    resetAccess: async (request, reply) =>
      answer(reply, await accessService.reset(actorFrom(request), { body: request.body })),
    validateAccess: async (request, reply) =>
      reply.success(await accessService.validate(actorFrom(request), request.body)),
    accessVersions: async (request, reply) => {
      const { items, pagination } = await accessService.listVersions(
        actorFrom(request),
        request.query,
      );
      return reply.paginated(items, pagination);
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
