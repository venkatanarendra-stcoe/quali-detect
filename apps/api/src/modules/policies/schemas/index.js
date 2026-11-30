import { z } from "zod";
import { createPaginatedSchema, createSuccessSchema } from "@qmentisai/contracts";
import {
  POLICY_DOMAINS,
  putPolicyBodySchema,
  resetPolicyBodySchema,
  validateAccessPolicyBodySchema,
  validatePolicyBodySchema,
} from "@qmentisai/shared";
import { uuidParams } from "../../../lib/http.js";
import { paginationShape } from "../../../lib/query.js";

export {
  putPolicyBodySchema,
  resetPolicyBodySchema,
  validateAccessPolicyBodySchema,
  validatePolicyBodySchema,
};
export const noQuerySchema = z.object({}).strict();
export const workspaceParamsSchema = uuidParams("workspaceId");
export const versionsQuerySchema = z.object(paginationShape({ defaultPageSize: 25 })).strict();
/** `GET /policies/effective?domain=approval[&workspaceId=]` (a domain that is not built answers the identical 404). */
export const effectiveQuerySchema = z
  .object({ domain: z.enum(POLICY_DOMAINS), workspaceId: z.string().uuid().optional() })
  .strict();

const person = z.object({ id: z.string(), name: z.string().nullable() }).nullable();
// a field value: a number or a boolean (Approval), a number or null (the nullable ceilings of Access) or a list of domains (the allow list of Access)
const scalar = z.union([z.number(), z.boolean(), z.null(), z.array(z.string())]);
const explainedField = z
  .object({
    effective: scalar,
    source: z.enum(["floor", "tenant", "workspace"]),
    floor: scalar,
    tenant: scalar,
    workspace: scalar,
    clamped: z.boolean(),
    enforced: z.boolean(),
    supported: z.boolean(),
    note: z.string().optional(),
    supportedMax: z.number().optional(),
  })
  .strict();
const versionsBlock = z.object({
  tenant: z.number().int().nullable(),
  workspace: z.number().int().nullable(),
});
const effectiveBlock = z.object({ values: z.record(z.unknown()), clamped: z.array(z.string()) });
const fieldDefinition = z.object({
  id: z.string(),
  field: z.string(),
  kind: z.enum(["ceiling", "minimum", "mustBool", "allowList", "nullableCeiling", "reserved"]),
  floorDefault: scalar,
  strictest: scalar,
  workspaceOverride: z.boolean(),
  supported: z.boolean(),
  supportedMax: z.number().nullable(),
  enforced: z.boolean(),
  enforcedAt: z.array(z.string()),
  note: z.string().nullable(),
  // the declared range of an Access field (listed for the Access domain only)
  min: z.number().optional(),
  max: z.number().optional(),
});

/** A read-only platform setting listed beside the Access fields (never writable): why it is platform-wide, and its current value. */
const platformSetting = z.object({
  id: z.string(),
  label: z.string(),
  value: z.string(),
  reason: z.string(),
});

const policyDto = z.object({
  domain: z.string(),
  scope: z.enum(["tenant", "workspace"]),
  workspaceId: z.string().nullable(),
  workspaceName: z.string().nullable().optional(),
  exists: z.boolean(),
  version: z.number().int(),
  schemaVersion: z.number().int(),
  values: z.record(z.unknown()),
  effectiveFrom: z.string().nullable(),
  updatedAt: z.string().nullable(),
  updatedBy: person,
  effective: effectiveBlock,
  explainer: z.record(explainedField),
  defaults: z.record(z.unknown()),
  fields: z.array(fieldDefinition),
  floors: z.array(z.object({ id: z.string(), reason: z.string() }).passthrough()),
  platformSettings: z.array(platformSetting).optional(),
  versionSummary: z.object({
    count: z.number().int(),
    latest: z
      .object({ version: z.number().int(), createdAt: z.string(), createdBy: person })
      .nullable(),
  }),
});
export const policyResponseSchema = createSuccessSchema(policyDto);

export const explainerResponseSchema = createSuccessSchema(
  z.object({
    domain: z.string(),
    workspaceId: z.string().nullable(),
    fields: z.record(explainedField),
    clamped: z.array(z.string()),
    versions: versionsBlock,
    // present only while the review-and-approve rule is ON: how many existing roles already combine the two keys
    violatingRoleCount: z.number().int().min(0).optional(),
    // Access domain only: the platform settings that are NOT policy fields (password rules, sign-in throttle, session limits), read-only
    platformSettings: z.array(platformSetting).optional(),
  }),
);

const versionDto = z.object({
  version: z.number().int(),
  scope: z.enum(["tenant", "workspace"]),
  workspaceId: z.string().nullable(),
  domain: z.string(),
  schemaVersion: z.number().int(),
  values: z.record(z.unknown()),
  createdAt: z.string(),
  createdBy: person,
  changeNote: z.string(),
  adminChangeRequestId: z.string().nullable(),
});
export const versionListResponseSchema = createPaginatedSchema(versionDto);

const roleScanRow = z.object({
  roleId: z.string(),
  name: z.string(),
  kind: z.enum(["custom", "built_in"]),
  keys: z.array(z.string()),
  assignmentCount: z.number().int().min(0),
});
const roleScanWarnings = z.object({
  reviewApproveRoles: z.array(roleScanRow),
  truncated: z.boolean(),
});

/** `200`: the write applied (a tightening, a repair or a no-op: `changed` says which). */
export const writeResponseSchema = createSuccessSchema(
  z.object({
    domain: z.string(),
    scope: z.enum(["tenant", "workspace"]),
    workspaceId: z.string().nullable(),
    changed: z.boolean(),
    version: z.number().int(),
    values: z.record(z.unknown()),
    effective: effectiveBlock,
    tightened: z.array(z.string()),
    relaxed: z.array(z.string()),
    // present only when the write turned the review-and-approve rule ON: the roles that already combine the keys (nothing was changed)
    warnings: roleScanWarnings.optional(),
  }),
);

/** `GET /policies/approval/role-combination-scan` (read-only). */
export const roleScanResponseSchema = createSuccessSchema(
  z.object({
    ruleEnabled: z.boolean(),
    reviewApproveRoles: z.array(roleScanRow),
    total: z.number().int().min(0),
    truncated: z.boolean(),
  }),
);

/** The dry run (`valid: false` carries the stable code of the refusal the write would answer with). */
export const validateResponseSchema = createSuccessSchema(
  z
    .object({
      valid: z.boolean(),
      errors: z.array(
        z.object({
          code: z.string(),
          message: z.string(),
          details: z.record(z.unknown()).nullable(),
        }),
      ),
    })
    .passthrough(),
);
