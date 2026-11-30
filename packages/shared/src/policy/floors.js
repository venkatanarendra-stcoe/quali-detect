/**
 * Hard policy floors (docs/modules/identity-access-admin/APPROVAL_SOD_DESIGN.md section 1, SPEC 6.1; ADR-017).
 *
 * A floor is a code constant: it is never stored, never part of a request or a DTO as a settable value, and it changes only by a release
 * with an ADR amendment. Every constant says WHY it exists and WHERE it is enforced. The numeric floors REUSE `FINDINGS_LIMITS` (imported,
 * never copied) so the Findings request schemas, the Findings database CHECKs and the policy engine cannot drift apart: the SQL function
 * `qm_effective_approval_limits` hard-codes the same numbers and the security suite compares both implementations (IAAP equivalence check).
 */
import { FINDINGS_LIMITS } from "../findings/constants.js";

/** The policy domains (SPEC 6.2). Only `approval` exists in Phase 3; the others join with their phases. */
export const POLICY_DOMAINS = Object.freeze(["approval", "access", "scan", "data"]);
/** The domains that allow a workspace override (SPEC 6.3: identity, sessions and retention are tenant-wide). */
export const WORKSPACE_OVERRIDE_DOMAINS = Object.freeze(["approval", "scan"]);
/** The domains whose policy is built in this release. */
export const AVAILABLE_POLICY_DOMAINS = Object.freeze(["approval", "access"]);

/** F2: a decision needs at least one distinct approver who is not the author; never zero, never auto-approved. */
export const MIN_APPROVALS = 1;
/** F4: accepted risk expires within this many days (ceiling; a policy may only lower it). */
export const ACCEPT_RISK_MAX_DAYS_FLOOR = FINDINGS_LIMITS.acceptRiskMaxDays;
/** F4: suppression expires within this many days (ceiling; a policy may only lower it). */
export const SUPPRESS_MAX_DAYS_FLOOR = FINDINGS_LIMITS.suppressMaxDays;
/** F5: shortest review rationale (minimum; a policy may only raise it). */
export const MIN_RATIONALE_CHARS_FLOOR = FINDINGS_LIMITS.rationaleMin;
/** F5: shortest exception justification (minimum; a policy may only raise it). */
export const MIN_JUSTIFICATION_CHARS_FLOOR = FINDINGS_LIMITS.justificationMin;
/** Longest review rationale and justification the platform stores: a minimum above these would make every request impossible. */
export const MAX_RATIONALE_CHARS = FINDINGS_LIMITS.rationaleMax;
export const MAX_JUSTIFICATION_CHARS = FINDINGS_LIMITS.justificationMax;
/** Platform ceiling: an admin-change request never lives longer than this many hours (database CHECK of `admin_change_requests`). */
export const ADMIN_CHANGE_TTL_MAX_HOURS = 168;
/** A7 floor default: the admin-change time to live of today's behaviour (hours). A policy may only lower it. */
export const ADMIN_CHANGE_TTL_DEFAULT_HOURS = 72;
/** A8: the largest number of approvals per decision the platform can honour today (one `finding_approvals` row moves the state). */
export const SUPPORTED_MAX_APPROVALS = 1;
/** Section 5: no MFA exists (`GET /identity-providers` reports `mfa: false`); `mfaRequired` is refused until it does. */
export const MFA_AVAILABLE = false;

/**
 * The registry of floors with the reason and the enforcement points, for the documentation, the explainer and the suite.
 * @type {ReadonlyArray<Readonly<{ id: string, key: string, value: number | boolean | null, reason: string, enforcedAt: ReadonlyArray<string> }>>}
 */
export const POLICY_FLOORS = Object.freeze(
  [
    {
      id: "F1",
      key: "approverNeverReviewer",
      value: null,
      reason:
        "The approver of a review or exception decision is never a reviewer of that finding (any round) and never the requester of the exception; compared by user id, no role overrides it.",
      enforcedAt: ["service", "database", "dto"],
    },
    {
      id: "F2",
      key: "MIN_APPROVALS",
      value: MIN_APPROVALS,
      reason:
        "A decision needs at least one distinct approver who is not the author; never zero-approver or auto-approved.",
      enforcedAt: ["service", "database"],
    },
    {
      id: "F3",
      key: "rejectionNeedsComment",
      value: true,
      reason: "Both TP and FP decisions need an approval and a rejection needs a comment.",
      enforcedAt: ["service", "database"],
    },
    {
      id: "F4a",
      key: "ACCEPT_RISK_MAX_DAYS_FLOOR",
      value: ACCEPT_RISK_MAX_DAYS_FLOOR,
      reason: "Accepted risk expires within this many days; a policy may only lower it.",
      enforcedAt: ["service", "database"],
    },
    {
      id: "F4b",
      key: "SUPPRESS_MAX_DAYS_FLOOR",
      value: SUPPRESS_MAX_DAYS_FLOOR,
      reason: "Suppression expires within this many days; a policy may only lower it.",
      enforcedAt: ["service", "database"],
    },
    {
      id: "F5a",
      key: "MIN_RATIONALE_CHARS_FLOOR",
      value: MIN_RATIONALE_CHARS_FLOOR,
      reason: "Shortest review rationale; a policy may only raise it.",
      enforcedAt: ["service", "database"],
    },
    {
      id: "F5b",
      key: "MIN_JUSTIFICATION_CHARS_FLOOR",
      value: MIN_JUSTIFICATION_CHARS_FLOOR,
      reason: "Shortest exception justification; a policy may only raise it.",
      enforcedAt: ["service", "database"],
    },
    {
      id: "F6",
      key: "decisionNeedsApprovalKey",
      value: null,
      reason:
        "A decision is made by a holder of approval.approve or approval.reject in the finding's workspace.",
      enforcedAt: ["authorize"],
    },
    {
      id: "F7",
      key: "noSelfGrant",
      value: null,
      reason:
        "Nobody grants themselves a key they lack; the requester of a privileged grant or a policy relaxation is never its approver (single-administrator waiver audited).",
      enforcedAt: ["service", "database"],
    },
    {
      id: "F8",
      key: "decisionsImmutable",
      value: null,
      reason: "A policy never rewrites a past decision or an approved exception.",
      enforcedAt: ["database"],
    },
    {
      id: "F9",
      key: "relaxationNeedsSecondAdministrator",
      value: null,
      reason:
        "A relaxation of any policy value needs a second administrator; a workspace override can only tighten.",
      enforcedAt: ["service"],
    },
    {
      id: "P1",
      key: "ADMIN_CHANGE_TTL_MAX_HOURS",
      value: ADMIN_CHANGE_TTL_MAX_HOURS,
      reason: "Platform ceiling of the admin-change request lifetime.",
      enforcedAt: ["database", "service"],
    },
    {
      id: "P2",
      key: "SUPPORTED_MAX_APPROVALS",
      value: SUPPORTED_MAX_APPROVALS,
      reason:
        "The platform cannot honour a second approval yet; a value above it is refused (422) and clamped on read.",
      enforcedAt: ["service", "computeEffectivePolicy"],
    },
    {
      id: "P3",
      key: "MFA_AVAILABLE",
      value: MFA_AVAILABLE,
      reason: "No MFA exists; mfaRequired is refused until it does.",
      enforcedAt: ["service"],
    },
  ].map((floor) => Object.freeze({ ...floor, enforcedAt: Object.freeze([...floor.enforcedAt]) })),
);
