import { z } from "zod";
import { roleDescriptionSchema, roleNameSchema } from "@qmentisai/shared";

/**
 * Form schemas of the role screens. Name and description rules are the SAME schemas the API uses (`@qmentisai/shared`); the keys
 * are held in the picker's own state and checked server-side (catalogue, scope, hold rule).
 */

/** The role form: the name is trimmed and collapsed by the shared schema; the description is required by the create route. */
export const roleFormSchema = z.object({
  name: roleNameSchema,
  description: roleDescriptionSchema.min(1, "Add a short description."),
});

/** Name and optional description of a clone. */
export const cloneFormSchema = z.object({
  name: roleNameSchema,
  description: roleDescriptionSchema.optional(),
});

/** Reassign-and-delete: the replacement and the typed name. */
export const reassignFormSchema = z.object({
  replacementRoleId: z.string().uuid("Choose the role that takes over."),
});

/** The list filter lives in the URL: `?q=`. @param {URLSearchParams} params */
export const readRoleFilters = (params) => ({ q: params.get("q") ?? "" });
