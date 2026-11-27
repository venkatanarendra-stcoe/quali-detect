import { actorFrom } from "../../../lib/http.js";
import { ValidationError } from "../../../errors/app-error.js";
import { PENDING_APPROVAL } from "../../admin-changes/services/gate.js";

/**
 * @param {{ service: ReturnType<typeof import("../services/index.js").createRoleService>, rolesEnabled?: boolean }} deps
 * `rolesEnabled`: the custom-role module is on, so an edit must carry `expectedVersion`.
 */
export function createRoleController({ service, rolesEnabled = false }) {
  const answer = (reply, result, status = 200) =>
    result[PENDING_APPROVAL]
      ? reply.code(202).success(result[PENDING_APPROVAL])
      : reply.code(status).success(result);
  return {
    permissions: async (_request, reply) => reply.success(service.listPermissions()),
    list: async (request, reply) => {
      const { items, pagination } = await service.list(actorFrom(request), request.query);
      return reply.paginated(items, pagination);
    },
    get: async (request, reply) =>
      reply.success(await service.get(actorFrom(request), request.params.roleId)),
    create: async (request, reply) =>
      reply.code(201).success(await service.create(actorFrom(request), request.body)),
    update: async (request, reply) => {
      if (rolesEnabled && request.body.expectedVersion === undefined)
        throw new ValidationError(
          [{ path: "expectedVersion", code: "required", message: "expectedVersion is required." }],
          { source: "body" },
        );
      return answer(
        reply,
        await service.update(actorFrom(request), request.params.roleId, request.body),
      );
    },
    delete: async (request, reply) =>
      reply.success(await service.delete(actorFrom(request), request.params.roleId)),
    clone: async (request, reply) =>
      reply
        .code(201)
        .success(await service.clone(actorFrom(request), request.params.roleId, request.body)),
    impact: async (request, reply) =>
      reply.success(await service.impact(actorFrom(request), request.params.roleId, request.body)),
    revisions: async (request, reply) => {
      const { items, pagination } = await service.revisions(
        actorFrom(request),
        request.params.roleId,
        request.query,
      );
      return reply.paginated(items, pagination);
    },
    reassignPreview: async (request, reply) =>
      reply.success(
        await service.reassignPreview(actorFrom(request), request.params.roleId, request.body),
      ),
    reassignAndDelete: async (request, reply) =>
      answer(
        reply,
        await service.reassignAndDelete(actorFrom(request), request.params.roleId, request.body),
      ),
  };
}
