/**
 * Relaxation detection and satisfiability (SPEC 6.1, 6.4, IAA-065).
 *
 * A change is a RELAXATION when any field's EFFECTIVE value becomes weaker; a change that mixes tightening and relaxing is a relaxation.
 * The test runs through the same strictness order as the composition (`isStricter`), over effective values, so "set a looser value that the
 * floor or the tenant would override anyway" is not a relaxation and "drop a tightened field" is.
 */
import { APPROVAL_FIELDS } from "./approval.js";
import {
  computeEffectivePolicy,
  fieldsOfDomain,
  isStricter,
  sameEffectiveValue,
} from "./compute.js";
import { MIN_APPROVALS } from "./floors.js";

/**
 * Field-by-field comparison of two effective policies.
 * @param {import("./compute.js").EffectivePolicy} before
 * @param {import("./compute.js").EffectivePolicy} after
 * @returns {{ tightened: string[], relaxed: string[], unchanged: string[], relaxation: boolean, changed: boolean }}
 */
export function compareEffectivePolicies(before, after) {
  const tightened = [];
  const relaxed = [];
  const unchanged = [];
  for (const def of fieldsOfDomain(before.domain)) {
    const a = before.provenance[def.field].effective;
    const b = after.provenance[def.field].effective;
    if (sameEffectiveValue(a, b)) unchanged.push(def.field);
    else if (isStricter(def, b, a)) tightened.push(def.field);
    else relaxed.push(def.field);
  }
  return {
    tightened,
    relaxed,
    unchanged,
    relaxation: relaxed.length > 0,
    changed: tightened.length + relaxed.length > 0,
  };
}

/**
 * Whether changing the stored values of a scope from `current` to `next` relaxes the effective policy of that scope. For the tenant scope
 * pass only the two value objects; for a workspace override pass the (current) `tenantValues` too, so the comparison is of the workspace's
 * effective policy.
 * @param {unknown} current stored values before (undefined or null for no row)
 * @param {unknown} next stored values after
 * @param {{ domain?: string, tenantValues?: unknown, scope?: "tenant" | "workspace" }} [options]
 * @returns {boolean}
 */
export function isRelaxation(current, next, { domain = "approval", tenantValues, scope } = {}) {
  return classifyChange(current, next, { domain, tenantValues, scope }).relaxation;
}

/**
 * Like `isRelaxation` with the field lists.
 * @param {unknown} current @param {unknown} next @param {{ domain?: string, tenantValues?: unknown, scope?: "tenant" | "workspace" }} [options]
 */
export function classifyChange(current, next, { domain = "approval", tenantValues, scope } = {}) {
  const workspace = scope === "workspace" || tenantValues !== undefined;
  const effective = (values) =>
    computeEffectivePolicy(
      workspace
        ? { domain, tenantValues, workspaceValues: values }
        : { domain, tenantValues: values },
    );
  return compareEffectivePolicies(effective(current), effective(next));
}

/** Thrown when a policy cannot be satisfied by the people who exist (the API answers `409 POLICY_UNSATISFIABLE` with the counts). */
export class PolicyUnsatisfiableError extends Error {
  /** @param {{ required: number, available: number, workspaceCount?: number }} counts */
  constructor(counts) {
    super("The policy cannot be satisfied by the people who can decide today.");
    this.name = "PolicyUnsatisfiableError";
    this.code = "POLICY_UNSATISFIABLE";
    this.details = Object.freeze({ ...counts });
  }
}

/** The highest number of approvals the effective policy requires for any decision (today always 1: `SUPPORTED_MAX_APPROVALS`). @param {import("./compute.js").EffectivePolicy} policy */
export const requiredApprovalsOf = (policy) =>
  Math.max(
    ...APPROVAL_FIELDS.filter((def) => def.path[0] === "approvalsRequired").map(
      (def) => /** @type {number} */ (policy.provenance[def.field].effective),
    ),
  );

/**
 * Satisfiability of an effective approval policy (SPEC IAA-065): the people who hold an approval key, minus the one margin that F1 needs
 * (the reviewer of a finding can never be its approver), must reach the highest number of approvals the policy requires. Only a requirement
 * ABOVE `MIN_APPROVALS` can be unsatisfiable by this policy (a tenant with no approver at all is a state this policy did not cause).
 * Today `approvalsRequired` is capped at 1 (`SUPPORTED_MAX_APPROVALS`), so this function is a documented no-op that never throws; it
 * exists with its error shape so the phase that lifts the cap needs no new contract.
 * @param {import("./compute.js").EffectivePolicy} policy
 * @param {{ eligibleApprovers: number }} counts distinct holders of approval.approve in the workspaces the policy applies to
 * @returns {{ satisfiable: true, required: number, available: number }}
 * @throws {PolicyUnsatisfiableError}
 */
export function assertSatisfiable(policy, counts) {
  const required = requiredApprovalsOf(policy);
  const available = counts.eligibleApprovers;
  if (required > MIN_APPROVALS && available < required + 1)
    throw new PolicyUnsatisfiableError({ required, available });
  return { satisfiable: true, required, available };
}
