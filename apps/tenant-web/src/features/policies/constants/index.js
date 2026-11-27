/**
 * Constants of the Policies screens (docs/modules/identity-access-admin/APPROVAL_SOD_DESIGN.md sections 3 and 5; AS_BUILT_P3C.md). Labels and
 * wording only: which value is stricter, what is supported and what wins is decided by the API (`fields`, `explainer`), never here. No role
 * name and no permission key appears in any sentence shown to a person.
 */

/** True when the screens run on the in-repo mock instead of the API (`VITE_IAA_MOCK=true`; development only). */
export const POLICIES_MOCK_ENABLED =
  import.meta.env.VITE_IAA_MOCK === "true" && !import.meta.env.PROD;

/** The four policy domains of the product. Only Approval and segregation of duties is built. */
export const POLICY_DOMAIN_CARDS = Object.freeze([
  {
    id: "approval",
    title: "Approval and segregation of duties",
    description:
      "How long an exception may last, how much a reviewer must write, whether a decision needs a comment and who may hold which roles.",
    built: true,
  },
  {
    id: "access",
    title: "Access",
    description: "Sign-in rules such as required multi-factor authentication.",
    built: false,
  },
  {
    id: "scan",
    title: "Scan",
    description: "What the scan engines may do and which scans are required.",
    built: false,
  },
  {
    id: "data",
    title: "Data and retention",
    description: "How long findings, logs and reports are kept.",
    built: false,
  },
]);

/**
 * Presentation of each Approval field, keyed by the field name of the API (`exceptionMaxDays.acceptRisk`). `unit` is the word after a
 * number. The order is the order of the screens.
 */
export const FIELD_META = Object.freeze({
  "exceptionMaxDays.acceptRisk": {
    label: "Accepted risk: longest expiry",
    help: "The furthest ahead an accepted risk may be set to expire.",
    unit: "days",
    group: "Exceptions",
  },
  "exceptionMaxDays.suppress": {
    label: "Suppression: longest expiry",
    help: "The furthest ahead a suppression may be set to expire. A suppression with no expiry is not allowed once this is below the platform maximum.",
    unit: "days",
    group: "Exceptions",
  },
  minRationaleChars: {
    label: "Review rationale: shortest text",
    help: "The fewest characters a reviewer must write to justify a decision.",
    unit: "characters",
    group: "Reviews and decisions",
  },
  minJustificationChars: {
    label: "Exception justification: shortest text",
    help: "The fewest characters a requester must write to justify an exception.",
    unit: "characters",
    group: "Reviews and decisions",
  },
  requireApproveComment: {
    label: "Require a comment on every approval decision",
    help: "An approver or rejecter must write a comment before deciding.",
    unit: null,
    group: "Reviews and decisions",
  },
  forbidReviewApproveRoleCombination: {
    label: "Forbid one role that can both review and approve findings",
    help: "Custom roles may not combine reviewing findings with approving or rejecting them. Roles that already do are flagged, never edited.",
    unit: null,
    group: "Roles",
  },
  adminChangeTtlHours: {
    label: "Approval request lifetime",
    help: "How long a request for a second administrator stays open. Applies to requests filed after the change.",
    unit: "hours",
    group: "Administrator changes",
  },
  "approvalsRequired.tpDecision": {
    label: "Approvals needed: true positive decision",
    help: "How many approvers must agree before a true-positive decision takes effect.",
    unit: "approvals",
    group: "Number of approvers",
  },
  "approvalsRequired.fpDecision": {
    label: "Approvals needed: false positive decision",
    help: "How many approvers must agree before a false-positive decision takes effect.",
    unit: "approvals",
    group: "Number of approvers",
  },
  "approvalsRequired.acceptRisk": {
    label: "Approvals needed: accepted risk",
    help: "How many approvers must agree before an accepted risk takes effect.",
    unit: "approvals",
    group: "Number of approvers",
  },
  "approvalsRequired.suppress": {
    label: "Approvals needed: suppression",
    help: "How many approvers must agree before a suppression takes effect.",
    unit: "approvals",
    group: "Number of approvers",
  },
});

/** The Access-domain field the API refuses on purpose (`mfaRequired`): shown disabled, never hidden. Not part of any DTO. */
export const RESERVED_FIELDS = Object.freeze([
  {
    field: "mfaRequired",
    label: "Require multi-factor sign-in",
    help: "Everyone must use a second factor to sign in.",
    group: "Sign-in (Access policy)",
    reason: "Not available yet: sign-in with a second factor does not exist yet.",
  },
]);

export const FIELD_ORDER = Object.freeze(Object.keys(FIELD_META));

/** `GET /policies/effective` source -> label. */
export const SOURCE_LABELS = Object.freeze({
  floor: "Platform floor",
  tenant: "Organization",
  workspace: "Workspace",
});

export const NOT_AVAILABLE_YET = "Not available yet";

export const POLICY_MESSAGES = Object.freeze({
  loosenLocked: "Loosening needs a second administrator",
  loosenOffer:
    "Allow loosening as a request. Nothing changes until a second administrator approves it.",
  loosenNotice:
    "This change loosens the policy. Submitting files a request that a second administrator must approve. Nothing changes until then.",
  stale: "This policy changed since you opened it. Reload to see the latest.",
  clampedTitle: "A stored value was weaker than the platform allows",
  clampedBody:
    "The platform applies the stricter value shown below. Saving this policy repairs the stored value; that is not a loosening.",
  requestCreated: "Request created",
  requestCreatedBody:
    "A second administrator must approve it before anything changes. The policy stays as it is until then.",
  overridesOff:
    "Workspace overrides are not turned on for this organization, so only the organization policy applies here.",
  moduleOff:
    "The Approval policy is not turned on for this organization yet. The platform defaults apply.",
  weakerThanOrg:
    "A workspace can only be stricter than the organization. Lower the loosening or remove it.",
  approvalMechanismOff:
    "Loosening needs a second administrator, and approval of administrator changes is not turned on for this organization, so it cannot be requested.",
});

/** The permission keys a refusal names (the pinned DTO says "key names" without fixing the property, so every string array counts). @param {any} details */
export const namedKeys = (details) => [
  ...new Set(
    Object.values(details && typeof details === "object" ? details : {})
      .filter((v) => Array.isArray(v) && v.every((x) => typeof x === "string"))
      .flat(),
  ),
];

/** Findings write refusals: stable `details.reason` of 409 `POLICY_VIOLATION` -> a sentence builder. */
export const VIOLATION_TEXT = Object.freeze({
  policy_expiry_too_long: (d) =>
    `This organization allows an expiry of at most ${d?.limit ?? "the allowed number of"} days. Choose an earlier date.`,
  policy_text_too_short: (d) =>
    `This organization requires at least ${d?.limit ?? "more"} characters. Write a little more.`,
  policy_comment_required: () => "This organization requires a comment on every decision.",
  role_combination_forbidden: (d) => {
    const keys = namedKeys(d);
    return `This organization does not allow one role to both review and approve findings${
      keys.length > 0 ? ` (${keys.join(", ")})` : ""
    }.`;
  },
});

/** Shown when an exception was tightened under a pending request (409 `POLICY_TIGHTENED` and `cannotDecideReason: policy_tightened`). */
export const POLICY_TIGHTENED_TEXT =
  "The maximum expiry was tightened after this was requested. Reject it or ask the requester to file it again with a shorter expiry.";
