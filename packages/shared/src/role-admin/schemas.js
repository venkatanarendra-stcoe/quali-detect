import { z } from "zod";
import { PERMISSION_CATALOG } from "../permissions.js";
import {
  ROLE_DESCRIPTION_MAX,
  ROLE_NAME_MAX,
  ROLE_NAME_MIN,
  displayRoleName,
  hasHiddenCharacters,
  normalizeRoleName,
} from "./role-names.js";

/**
 * Zod schemas of the custom-role feature (docs/modules/identity-access-admin/SPEC.md 9.2, 16 D1), shared by the API and the Tenant web app.
 * A role holds tenant-scope and workspace-scope catalogue keys; platform keys and unknown keys are never assignable.
 */

const ASSIGNABLE_KEYS = new Set(
  PERMISSION_CATALOG.filter((p) => p.scope !== "platform").map((p) => p.key),
);

/** Whether a key may sit in a tenant role (tenant or workspace scope, in the catalogue). @param {string} key */
export const isAssignableRoleKey = (key) => ASSIGNABLE_KEYS.has(key);

/** A role name: 3 to 64 characters after collapsing whitespace, no hidden or control characters, never empty after normalisation. */
export const roleNameSchema = z
  .string()
  .max(200)
  .superRefine((raw, ctx) => {
    if (hasHiddenCharacters(raw))
      ctx.addIssue({
        code: "custom",
        message: "The name may not contain control or zero-width characters.",
      });
  })
  .transform(displayRoleName)
  .pipe(
    z
      .string()
      .min(ROLE_NAME_MIN, `The name needs at least ${ROLE_NAME_MIN} characters.`)
      .max(ROLE_NAME_MAX, `The name may have at most ${ROLE_NAME_MAX} characters.`)
      .refine((name) => normalizeRoleName(name).length >= ROLE_NAME_MIN, {
        message: `The name needs at least ${ROLE_NAME_MIN} visible characters.`,
      }),
  );

/** A role description: up to 500 characters (may be empty). */
export const roleDescriptionSchema = z.string().trim().max(ROLE_DESCRIPTION_MAX);

/** Distinct tenant or workspace catalogue keys, at least one. A platform key or an unknown key is refused with its own message. */
export const roleKeysSchema = z
  .array(z.string().trim().min(1).max(100))
  .min(1, "A role needs at least one permission.")
  .max(200)
  .superRefine((keys, ctx) => {
    if (new Set(keys).size !== keys.length)
      ctx.addIssue({ code: "custom", message: "Each permission may appear once." });
    const refused = keys.filter((key) => !ASSIGNABLE_KEYS.has(key));
    if (refused.length > 0)
      ctx.addIssue({
        code: "custom",
        message: "Roles may only contain tenant and workspace permissions from the catalogue.",
      });
  });

const version = z.number().int().min(1);

/** Body of `POST /roles` (a custom role from scratch). */
export const createRoleInputSchema = z
  .object({
    name: roleNameSchema,
    description: roleDescriptionSchema,
    permissions: roleKeysSchema,
  })
  .strict();

/** Body of `POST /roles/{id}/clone`: the keys are the source role's, never sent. */
export const cloneRoleInputSchema = z
  .object({ name: roleNameSchema, description: roleDescriptionSchema.optional() })
  .strict();

/** Body of `PATCH /roles/{id}`: `expectedVersion` is the version the editor loaded. */
export const updateRoleInputSchema = z
  .object({
    expectedVersion: version,
    name: roleNameSchema.optional(),
    description: roleDescriptionSchema.optional(),
    permissions: roleKeysSchema.optional(),
    reason: z.string().trim().min(5).max(500).optional(),
  })
  .strict()
  .refine(
    (b) => b.name !== undefined || b.description !== undefined || b.permissions !== undefined,
    {
      message: "Send at least one of name, description or permissions.",
    },
  );

/** Body of `POST /roles/{id}/impact`: the key set the editor proposes (the current set when absent: who holds the role). */
export const roleImpactInputSchema = z.object({ permissions: roleKeysSchema.optional() }).strict();

/** Body of `POST /roles/{id}/reassign-and-delete`. */
export const reassignAndDeleteInputSchema = z
  .object({
    replacementRoleId: z.string().uuid(),
    expectedVersion: version.optional(),
    reason: z.string().trim().min(5).max(500).optional(),
  })
  .strict();

/** Body of `POST /roles/{id}/reassign-preview` (the replacement the confirmation dialog is about to use). */
export const reassignPreviewInputSchema = z
  .object({ replacementRoleId: z.string().uuid() })
  .strict();

/** One named person affected by a reassign-and-delete (PII-adjacent: only a `role.manage` holder receives it). */
export const reassignPreviewMemberSchema = z.object({
  userId: z.string(),
  name: z.string().nullable(),
  email: z.string(),
  via: z.enum(["direct", "group"]),
  groupName: z.string().nullable(),
  scope: z.enum(["tenant", "workspace"]),
  workspaceName: z.string().nullable(),
});

/** The refusal the action would answer with: its HTTP status and stable code; `missingKeys` names the keys the caller cannot grant. */
export const reassignPreviewRefusalSchema = z.object({
  status: z.number().int(),
  code: z.string(),
  reason: z.string().nullable(),
  message: z.string(),
  missingKeys: z.array(z.string()).optional(),
  missingCount: z.number().int().optional(),
  assignmentCount: z.number().int().optional(),
});

/** Answer of `POST /roles/{id}/reassign-preview`. */
export const reassignPreviewDtoSchema = z.object({
  roleId: z.string(),
  roleName: z.string(),
  replacementRoleId: z.string(),
  replacementName: z.string(),
  moves: z.object({
    total: z.number().int(),
    tenant: z.number().int(),
    workspace: z.number().int(),
    user: z.number().int(),
    group: z.number().int(),
  }),
  /** At most 200, by name; `total` counts every affected (person, assignment) pair and `truncated` says the list is cut. */
  members: z.array(reassignPreviewMemberSchema.extend({ gainsPrivileged: z.boolean() })),
  total: z.number().int(),
  truncated: z.boolean(),
  gainingPrivileged: z.object({ keys: z.array(z.string()), users: z.number().int() }),
  outcome: z.enum(["ready", "needs_approval", "refused"]),
  /** A privileged replacement in a tenant with no other eligible approver: the action goes ahead and records a waiver. */
  singleAdministratorWaiver: z.boolean(),
  refusal: reassignPreviewRefusalSchema.nullable(),
});

/** Reasons a role in use cannot be deleted, as counts (never names). */
export const roleUsageSchema = z.object({
  assignmentCount: z.number().int(),
  userAssignmentCount: z.number().int(),
  groupCount: z.number().int(),
  workspaceAssignmentCount: z.number().int(),
  memberCount: z.number().int(),
});

/** The role DTO (list and detail). The Phase 2 fields are present when the custom-role module is on. */
export const roleDtoSchema = z.object({
  id: z.string(),
  key: z.string(),
  name: z.string(),
  description: z.string().nullable(),
  kind: z.enum(["built_in", "custom"]),
  tenantPermissions: z.array(z.string()),
  workspacePermissions: z.array(z.string()),
  assignmentCount: z.number(),
  version: z.number().int().optional(),
  keyCount: z.number().int().optional(),
  groupCount: z.number().int().optional(),
  userAssignmentCount: z.number().int().optional(),
  workspaceAssignmentCount: z.number().int().optional(),
  memberCount: z.number().int().optional(),
  createdAt: z.string(),
  updatedAt: z.string(),
});

const warningSchema = z.object({
  kind: z.enum(["inert_without_workspace_view", "needs_view", "review_and_approve", "privileged"]),
  keys: z.array(z.string()),
  requires: z.string().optional(),
});

/** Answer of `POST /roles/{id}/impact` (counts and key names only: no person is named). */
export const roleImpactDtoSchema = z.object({
  roleId: z.string(),
  version: z.number().int(),
  affected: z.object({ users: z.number().int(), groups: z.number().int() }),
  addedKeys: z.array(z.string()),
  removedKeys: z.array(z.string()),
  privilegedAddedKeys: z.array(z.string()),
  /** People who would hold a privileged key they do not hold through another path (counts only). */
  usersGainingPrivilegedKeys: z.number().int(),
  /** People who would lose a key they hold only through this role. */
  usersLosingKeys: z.number().int(),
  /** Added keys the caller could not grant (the save would be refused). */
  notGrantableKeys: z.array(z.string()),
  requiresApproval: z.boolean(),
  warnings: z.array(warningSchema),
});

/** One revision of a custom role (newest first in the list). */
export const roleRevisionDtoSchema = z.object({
  version: z.number().int(),
  changeKind: z.enum(["baseline", "created", "cloned", "updated", "deleted"]),
  name: z.string(),
  description: z.string().nullable(),
  permissions: z.array(z.string()),
  addedKeys: z.array(z.string()),
  removedKeys: z.array(z.string()),
  clonedFromRoleId: z.string().nullable(),
  createdByUserId: z.string().nullable(),
  createdAt: z.string(),
});
