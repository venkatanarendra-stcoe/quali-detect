import { z } from "zod";
import { createPaginatedSchema, createSuccessSchema } from "@qmentisai/contracts";
import { searchText, text, uuidParams } from "../../../lib/http.js";
import { createCollectionQuerySchema } from "../../../lib/query.js";
import { LISTED_STATUSES, SORTABLE_FIELDS } from "../constants/index.js";

export const userParamsSchema = uuidParams("userId");
export const listUsersQuerySchema = createCollectionQuerySchema({
  sortableFields: SORTABLE_FIELDS,
  defaultSort: [{ field: "name", direction: "asc" }],
  filters: {
    status: z.enum(LISTED_STATUSES).optional(),
    q: searchText,
    // SPEC identity-access-admin 9.1: members holding a role (directly or through a group), members of a group, members whose last
    // sign-in is before a date (never signed in counts). Ids are checked against THIS tenant by the query itself (tenant-scoped joins).
    role: z.string().uuid().optional(),
    group: z.string().uuid().optional(),
    lastLoginBefore: z.coerce.date().optional(),
  },
});
export const inviteUserBodySchema = z
  .object({ email: z.string().trim().toLowerCase().email().max(254), name: text(120) })
  .strict();
export const updateUserBodySchema = z.object({ status: z.enum(["active", "suspended"]) }).strict();
export const effectivePermissionsQuerySchema = z
  .object({ workspaceId: z.string().uuid().optional() })
  .strict();

const userDto = z.object({
  userId: z.string(),
  email: z.string(),
  name: z.string().nullable(),
  status: z.string(),
  joinedAt: z.string().nullable(),
  invitedAt: z.string(),
  lastLoginAt: z.string().nullable(),
  /** Credential state in this tenant's view: `pending` (an unexpired setup link of THIS tenant is outstanding), `set` (the account has a password; never reported for an invited member), `none`. */
  passwordState: z.enum(["none", "pending", "set"]),
  /** Setup link of an invited member, from this tenant's token row only (never the token, hash or link): `none` for every other status. */
  invitation: z
    .object({
      status: z.enum(["pending", "expired", "revoked", "none"]),
      expiresAt: z.string().nullable(),
    })
    .strict(),
  /** Roles the member holds at TENANT scope, directly or through a group of this tenant (active, not expired; workspace-scope roles excluded), sorted by name, at most 20. */
  tenantRoles: z.array(z.object({ id: z.string(), name: z.string() }).strict()),
  /** More tenant roles than listed. */
  tenantRolesTruncated: z.boolean(),
  /** Groups of THIS tenant the member belongs to. */
  groupCount: z.number().int().min(0),
  /** The member holds, at tenant scope directly or through a group, any privileged key (`PRIVILEGED_PERMISSION_KEYS`). */
  holdsPrivilegedAccess: z.boolean(),
});
export const userResponseSchema = createSuccessSchema(userDto);
export const userListResponseSchema = createPaginatedSchema(userDto);
/** No body is expected; one that names a tenant (or anything else) is refused, the tenant comes from the session only. */
export const emptyBodySchema = z.object({}).strict().optional();
export const sessionsRevokedResponseSchema = createSuccessSchema(
  z.object({ revoked: z.number().int().min(0) }),
);
export const removedResponseSchema = createSuccessSchema(z.object({ removed: z.literal(true) }));
export const effectivePermissionsResponseSchema = createSuccessSchema(
  z.object({
    permissions: z.object({
      tenant: z.array(z.string()),
      allWorkspaces: z.array(z.string()),
      workspaces: z.array(
        z.object({
          id: z.string(),
          name: z.string(),
          status: z.string(),
          permissions: z.array(z.string()),
        }),
      ),
    }),
    assignments: z.array(
      z.object({
        id: z.string(),
        roleId: z.string(),
        roleName: z.string(),
        via: z.enum(["user", "group"]),
        scopeType: z.enum(["tenant", "workspace"]),
        workspaceId: z.string().nullable(),
        expiresAt: z.string().nullable(),
      }),
    ),
  }),
);
