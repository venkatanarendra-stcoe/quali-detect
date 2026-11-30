import { z } from "zod";
import { ADMIN_CHANGE_KINDS } from "./constants.js";

const uuid = z.string().uuid();
const expiresAt = z
  .string()
  .datetime()
  .nullable()
  .optional()
  .transform((value) => value ?? null);

/**
 * The validated, immutable operation of a `privileged_grant` (a discriminated union on `type`; strict: no unknown field, no secret).
 * It stores ids and enums only; names and keys are resolved at read time.
 */
export const privilegedGrantOperationSchema = z.discriminatedUnion("type", [
  z
    .object({
      type: z.literal("assign_role"),
      subjectType: z.enum(["user", "group"]),
      subjectId: uuid,
      roleId: uuid,
      scopeType: z.literal("tenant"),
      expiresAt,
    })
    .strict(),
  z.object({ type: z.literal("group_member_add"), groupId: uuid, userId: uuid }).strict(),
  z
    .object({
      type: z.literal("role_keys_add"),
      roleId: uuid,
      addedKeys: z.array(z.string().min(3).max(100)).min(1).max(100),
    })
    .strict(),
  // Phase 2 (custom roles): moving every assignment of a role to a replacement that newly confers a privileged key, then deleting the role.
  z
    .object({ type: z.literal("role_reassign_delete"), roleId: uuid, replacementRoleId: uuid })
    .strict(),
]);

/**
 * The validated, immutable operation of a `policy_relaxation` (Phase 3): the domain, the scope (the tenant, or one workspace override),
 * the version of the row the change was computed against (`baseVersion`, 0 when no row existed) and the proposed stored values. The
 * approval re-validates against the then-current version and the floors (`nextValues` are parsed again by the policy module).
 */
export const policyRelaxationOperationSchema = z
  .object({
    type: z.literal("policy_relaxation"),
    domain: z.enum(["approval", "access"]),
    scopeType: z.enum(["tenant", "workspace"]),
    workspaceId: uuid.nullable(),
    baseVersion: z.number().int().min(0),
    nextValues: z.record(z.string(), z.unknown()),
    // true on a RESET to the floor defaults (`POST /policies/approval/reset`): `nextValues` is empty and the executed change is audited as a reset
    reset: z.boolean().optional(),
  })
  .strict()
  .refine((op) => (op.scopeType === "workspace") === (op.workspaceId !== null), {
    message: "workspaceId is required for the workspace scope and forbidden for the tenant scope",
  });

/** The reason a person gives for a request (5 to 500 characters). */
export const adminChangeReasonSchema = z.string().trim().min(5).max(500);

/** Body of `POST /admin-change-requests`. Other kinds validate here and are refused as not available until their phases. */
export const createAdminChangeBodySchema = z
  .object({
    kind: z.enum(ADMIN_CHANGE_KINDS),
    operation: z.record(z.unknown()),
    reason: adminChangeReasonSchema,
  })
  .strict();

/**
 * Canonical JSON of an operation: keys sorted at every level, so the hash does not depend on key order or on a jsonb round trip.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalOperationJson(value) {
  const sort = (v) =>
    Array.isArray(v)
      ? v.map(sort)
      : v && typeof v === "object"
        ? Object.fromEntries(
            Object.keys(v)
              .sort()
              .map((k) => [k, sort(v[k])]),
          )
        : v;
  return JSON.stringify(sort(value));
}
