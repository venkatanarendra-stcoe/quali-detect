import { z } from "zod";
import { createPaginatedSchema, createSuccessSchema } from "@qmentisai/contracts";
import { ADMIN_CHANGE_STATUSES, createAdminChangeBodySchema } from "@qmentisai/shared";
import { uuidParams } from "../../../lib/http.js";
import { createCollectionQuerySchema } from "../../../lib/query.js";
import { NOTE_MAX, SORTABLE_FIELDS } from "../constants/index.js";

export { createAdminChangeBodySchema };
export const adminChangeParamsSchema = uuidParams("requestId");
export const listAdminChangesQuerySchema = createCollectionQuerySchema({
  sortableFields: SORTABLE_FIELDS,
  defaultSort: [{ field: "createdAt", direction: "desc" }],
  filters: { status: z.enum(ADMIN_CHANGE_STATUSES).optional() },
});
/** Approval is bound to the operation the approver reviewed: the hash must be the one the request shows. */
export const approveBodySchema = z
  .object({ operationHash: z.string().regex(/^[0-9a-f]{64}$/) })
  .strict();
/** A rejection needs a comment. */
export const rejectBodySchema = z.object({ note: z.string().trim().min(1).max(NOTE_MAX) }).strict();
export const withdrawBodySchema = z.object({}).strict();
export const noQuerySchema = z.object({}).strict();

const person = z.object({ id: z.string(), name: z.string().nullable() }).nullable();
const operationDto = z.object({ type: z.string() }).passthrough();
const adminChangeDto = z.object({
  id: z.string(),
  kind: z.enum(["privileged_grant", "policy_relaxation", "retention_shortening"]),
  status: z.enum(ADMIN_CHANGE_STATUSES),
  requestedBy: person,
  subject: person,
  operation: operationDto,
  operationHash: z.string(),
  reason: z.string(),
  createdAt: z.string(),
  expiresAt: z.string(),
  decidedBy: person,
  decidedAt: z.string().nullable(),
  decisionNote: z.string().nullable(),
  executedAt: z.string().nullable(),
  failureCode: z.string().nullable(),
  isRequester: z.boolean(),
  canDecide: z.boolean(),
  cannotDecideReason: z.string().nullable(),
});
export const adminChangeResponseSchema = createSuccessSchema(adminChangeDto);
export const adminChangeListResponseSchema = createPaginatedSchema(adminChangeDto);
/** What a grant endpoint answers with `202` when it filed a request instead of executing. */
export const pendingApprovalResponseSchema = createSuccessSchema(
  z.object({
    requestId: z.string(),
    kind: z.string(),
    status: z.literal("pending"),
    expiresAt: z.string(),
  }),
);

const holderGrant = z
  .object({ key: z.string(), via: z.object({ type: z.string() }).passthrough() })
  .passthrough();
const holder = z.object({
  userId: z.string(),
  name: z.string(),
  email: z.string(),
  grants: z.array(holderGrant),
});
export const accessSummaryResponseSchema = createSuccessSchema(
  z.object({
    approvalEnabled: z.boolean(),
    administratorCount: z.number(),
    approverCount: z.number(),
    otherApproverCount: z.number(),
    singleAdministrator: z.boolean(),
    activeMembers: z.number(),
    pendingInvitations: z.number(),
    pendingAdminChanges: z.number(),
    privilegedKeys: z.array(z.string()),
    // the EFFECTIVE Access policy values the invite and assign-role dialogs show (AS_BUILT_P4A.md)
    accessPolicy: z.object({
      inviteAllowedEmailDomains: z.array(z.string()),
      credentialLinkTtlHours: z.number().int(),
      invitationAcceptWithinDays: z.number().int().nullable(),
      privilegedAssignmentMaxDays: z.number().int().nullable(),
    }),
    privilegedHolders: z.array(holder),
    approvalKeyHolders: z.array(holder),
  }),
);
