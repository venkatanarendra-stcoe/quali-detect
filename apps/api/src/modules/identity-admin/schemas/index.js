import { z } from "zod";
import { createSuccessSchema } from "@qmentisai/contracts";
import { uuidParams } from "../../../lib/http.js";
import { providerDescriptorSchema } from "../../../auth/providers/contract.js";

export const userParamsSchema = uuidParams("userId");

/** No body is expected; one that names a tenant (or anything else) is refused, the tenant comes from the session only. */
export const emptyBodySchema = z.object({}).strict().optional();

/**
 * The public redeem body. The token is accepted as ANY string up to 512 characters so a malformed value fails exactly like an unknown
 * one (the one generic failure) instead of a different validation error; the password is only length-bounded here (the policy runs after
 * the token proved valid, so a weak password never tells an attacker the token is good).
 */
export const redeemBodySchema = z
  .object({ token: z.string().min(1).max(512), password: z.string().min(1).max(1024) })
  .strict();

const invitationDto = z.object({
  setupLink: z.string().optional(),
  expiresAt: z.string(),
  kind: z.literal("invitation"),
});

export const issueResponseSchema = createSuccessSchema(
  z.object({ userId: z.string(), invitation: invitationDto }),
);
export const revokeResponseSchema = createSuccessSchema(z.object({ revoked: z.boolean() }));
export const redeemResponseSchema = createSuccessSchema(z.object({ ok: z.literal(true) }));
export const identityProvidersResponseSchema = createSuccessSchema(
  z.array(providerDescriptorSchema),
);
