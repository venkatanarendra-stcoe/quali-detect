import { z } from "zod";
import { POLICY_DOMAINS } from "./floors.js";

/** A policy domain name. */
export const policyDomainSchema = z.enum(POLICY_DOMAINS);

/** The change note every policy write carries (5 to 500 characters, the length of an admin-change reason). */
export const policyChangeNoteSchema = z.string().trim().min(5).max(500);

/**
 * Body of `PUT /policies/approval` and `PUT /workspaces/{id}/policies/approval`. `values` is validated field by field by the service
 * (`parseApprovalValues`, so a structural problem is a 400, an unsupported value a 422 `POLICY_VALUE_NOT_SUPPORTED` and a value below the
 * floor a 422 `POLICY_BELOW_FLOOR`); here it only has to be an object. `expectedVersion` is the version the editor loaded (0: no row yet).
 * Strict: a `tenantId` in the body is a 400.
 */
export const putPolicyBodySchema = z
  .object({
    values: z.record(z.string(), z.unknown()),
    expectedVersion: z.number().int().min(0),
    changeNote: policyChangeNoteSchema,
  })
  .strict();

/** Body of `POST /policies/approval/validate` (dry run): the same as a write, the note and the version are optional. */
export const validatePolicyBodySchema = z
  .object({
    values: z.record(z.string(), z.unknown()),
    expectedVersion: z.number().int().min(0).optional(),
    changeNote: policyChangeNoteSchema.optional(),
    workspaceId: z.string().uuid().optional(),
  })
  .strict();

/**
 * Body of `POST /policies/approval/reset` and `POST /workspaces/{id}/policies/approval/reset`: the way back to the floor defaults (the stored
 * values become an empty object). Always against a version (0: no row) and with a note. Strict.
 */
export const resetPolicyBodySchema = z
  .object({
    expectedVersion: z.number().int().min(0),
    changeNote: policyChangeNoteSchema,
  })
  .strict();

/** Body of `POST /policies/access/validate` (dry run): the same as a write, the note and the version are optional; no workspace (the domain has no override). */
export const validateAccessPolicyBodySchema = z
  .object({
    values: z.record(z.string(), z.unknown()),
    expectedVersion: z.number().int().min(0).optional(),
    changeNote: policyChangeNoteSchema.optional(),
  })
  .strict();
