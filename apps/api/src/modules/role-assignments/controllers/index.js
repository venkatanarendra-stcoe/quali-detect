import { actorFrom } from "../../../lib/http.js";
import { PENDING_APPROVAL } from "../../admin-changes/services/gate.js";

const TENANT = Object.freeze({ scopeType: "tenant" });
/** Workspace scope comes from the workspace loaded (with the tenant filter) by `authorize`. */
const scopeOf = (request) =>
  request.authz.scope.type === "workspace"
    ? { scopeType: "workspace", workspace: request.authz.resource }
    : TENANT;

/** @param {{ service: ReturnType<typeof import("../services/index.js").createRoleAssignmentService> }} deps */
export function createRoleAssignmentController({ service }) {
  return {
    list: async (request, reply) => {
      const { items, pagination } = await service.list(
        actorFrom(request),
        scopeOf(request),
        request.query,
      );
      return reply.paginated(items, pagination);
    },
    create: async (request, reply) => {
      const result = await service.create(actorFrom(request), scopeOf(request), request.body);
      // a privileged grant that needs a second administrator is filed, not executed: 202 with the request
      return result[PENDING_APPROVAL]
        ? reply.code(202).success(result[PENDING_APPROVAL])
        : reply.code(201).success(result);
    },
    update: async (request, reply) =>
      reply.success(
        await service.update(
          actorFrom(request),
          scopeOf(request),
          request.params.assignmentId,
          request.body,
        ),
      ),
    revoke: async (request, reply) =>
      reply.success(
        await service.revoke(actorFrom(request), scopeOf(request), request.params.assignmentId),
      ),
  };
}
