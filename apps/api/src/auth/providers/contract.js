import { z } from "zod";

/**
 * The identity-provider contract (docs/modules/identity-access-admin/SPEC.md D7). Extends the `AuthProvider` typedef of `./index.js`
 * (it does not replace it): a provider has a stable `id`, a `kind`, declared `capabilities` and returns an `AuthResult`.
 *
 * The ONLY code that creates a session is `auth.sessions.tenant.issue({ subjectId, activeTenantId, authMethod, mfaVerifiedAt })`: the
 * session records HOW the person signed in (`authMethod`) for audit and a future MFA rule, and the authorization engine NEVER reads it
 * (a security check proves the permissions of one user are identical for sessions of two `authMethod`s).
 *
 * Built now: the Local provider (`kind: "local"`). Designed only, deliberately NOT built (SPEC 8.3, 16 D7): `oidc` and `saml` providers
 * (`begin`/`complete`), the reserved `identity_providers` / `user_identities` / SCIM tables, JIT provisioning, claim-to-role mapping (never),
 * `enforce_sso`. The kinds are listed so the contract does not change when they arrive.
 */
export const PROVIDER_KINDS = Object.freeze(["local", "oidc", "saml"]);

export const providerCapabilitiesSchema = z
  .object({
    password: z.boolean(),
    redirect: z.boolean(),
    mfa: z.boolean(),
    provisioning: z.boolean(),
  })
  .strict();

/** What the registry and `GET /identity-providers` know about a provider (no secret, no configuration). */
export const providerDescriptorSchema = z
  .object({
    id: z.string().regex(/^[a-z][a-z0-9_-]{0,63}$/),
    kind: z.enum(PROVIDER_KINDS),
    displayName: z.string().min(1).max(120),
    status: z.enum(["active", "disabled"]),
    capabilities: providerCapabilitiesSchema,
  })
  .strict();

/**
 * What a provider returns for a successful authentication. `externalIdentity` is reserved for the redirect providers (never produced by
 * Local). There is no field for a role, a group or a permission: a provider cannot grant authority.
 */
export const authResultSchema = z
  .object({
    subjectId: z.string().uuid(),
    providerId: z.string().min(1).max(64),
    authMethod: z.string().min(1).max(64),
    mfaVerifiedAt: z.date().nullable().optional(),
    externalIdentity: z
      .object({
        providerId: z.string(),
        subject: z.string(),
        email: z.string(),
        emailVerified: z.boolean(),
      })
      .strict()
      .optional(),
  })
  .strict();

/**
 * @typedef {z.infer<typeof providerDescriptorSchema>} ProviderDescriptor
 * @typedef {z.infer<typeof authResultSchema>} ProviderAuthResult
 */
