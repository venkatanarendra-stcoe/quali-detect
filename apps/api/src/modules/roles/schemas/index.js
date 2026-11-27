import { z } from "zod";
import { createPaginatedSchema, createSuccessSchema } from "@qmentisai/contracts";
import {
  cloneRoleInputSchema,
  reassignAndDeleteInputSchema,
  reassignPreviewDtoSchema,
  reassignPreviewInputSchema,
  roleDtoSchema,
  roleImpactDtoSchema,
  roleImpactInputSchema,
  roleRevisionDtoSchema,
  roleUsageSchema,
} from "@qmentisai/shared";
import { atLeastOne, searchText, text, uuidParams } from "../../../lib/http.js";
import { createCollectionQuerySchema, paginationShape } from "../../../lib/query.js";
import { SORTABLE_FIELDS } from "../constants/index.js";

const permissionKeys = z.array(z.string().trim().min(1).max(100)).max(200);

export const roleParamsSchema = uuidParams("roleId");
export const listRolesQuerySchema = createCollectionQuerySchema({
  sortableFields: SORTABLE_FIELDS,
  defaultSort: [{ field: "name", direction: "asc" }],
  filters: { kind: z.enum(["built_in", "custom"]).optional(), q: searchText },
});
/** `permissions` are flat catalog keys (tenant and workspace scope); `cloneFromRoleId` copies a visible role's keys. */
export const createRoleBodySchema = z
  .object({
    name: text(80),
    description: text(500),
    permissions: permissionKeys.optional(),
    cloneFromRoleId: z.string().uuid().optional(),
  })
  .strict();
/**
 * `expectedVersion` is the version the editor loaded (required while the custom-role module is on: the controller refuses an edit without it);
 * `reason` is the text of a second-administrator request when the edit adds a privileged key to a role in use.
 */
export const updateRoleBodySchema = atLeastOne(
  z.object({
    expectedVersion: z.number().int().min(1).optional(),
    name: text(80).optional(),
    description: text(500).optional(),
    permissions: permissionKeys.optional(),
    reason: z.string().trim().min(5).max(500).optional(),
  }),
);
export const cloneRoleBodySchema = cloneRoleInputSchema;
export const impactBodySchema = roleImpactInputSchema;
export const reassignAndDeleteBodySchema = reassignAndDeleteInputSchema;
export const reassignPreviewBodySchema = reassignPreviewInputSchema;
export const reassignPreviewResponseSchema = createSuccessSchema(reassignPreviewDtoSchema);
export const revisionsQuerySchema = z.object(paginationShape({ defaultPageSize: 25 })).strict();

export const roleResponseSchema = createSuccessSchema(roleDtoSchema);
export const roleListResponseSchema = createPaginatedSchema(roleDtoSchema);
export const deletedResponseSchema = createSuccessSchema(z.object({ deleted: z.literal(true) }));
export const reassignedResponseSchema = createSuccessSchema(
  z.object({
    deleted: z.literal(true),
    replacementRoleId: z.string(),
    moved: z.number().int(),
    merged: z.number().int(),
  }),
);
export const impactResponseSchema = createSuccessSchema(roleImpactDtoSchema);
export const revisionListResponseSchema = createPaginatedSchema(roleRevisionDtoSchema);
/** Details of `409 ROLE_IN_USE` (documented for clients). */
export const roleInUseDetailsSchema = roleUsageSchema;
export const permissionCatalogResponseSchema = createSuccessSchema(
  z.array(
    z.object({
      key: z.string(),
      scope: z.enum(["tenant", "workspace"]),
      description: z.string(),
      group: z.string().optional(),
      privileged: z.boolean().optional(),
      hints: z.array(z.object({ kind: z.string(), key: z.string().optional() })).optional(),
    }),
  ),
);
