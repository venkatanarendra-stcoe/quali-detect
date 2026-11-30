import { PERMISSION_CATALOG, getPermission } from "../permissions.js";
import { PRIVILEGED_PERMISSION_KEYS } from "../admin-change/constants.js";

/**
 * Grouping and advisory hints for the permission picker (docs/modules/identity-access-admin/SPEC.md 16 D1 point 3, IAA-048).
 * The groups are GENERATED from the catalogue: a rule table maps each catalogue resource (the part of a key before the dot) or a single
 * key to a group, so the picker never hand-lists keys. A key that no rule covers is reported by `UNGROUPED_PERMISSION_KEYS`; the
 * security suite asserts that list is empty, so a key added to the catalogue cannot ship ungrouped. Hints are ADVISORY (never block,
 * never auto-add): they tell the author what a key needs to be useful. Platform keys are never grouped (never assignable to a tenant role).
 * @typedef {{ kind: "needs_view" | "inert_without_workspace_view", key?: string }} PermissionHint
 * @typedef {{ key: string, scope: "tenant" | "workspace", description: string, privileged: boolean, hints: PermissionHint[] }} GroupedPermission
 * @typedef {{ id: string, label: string, keys: GroupedPermission[] }} PermissionGroup
 */

/** The groups in display order (the wireframe T-16 groups). */
export const PERMISSION_GROUP_DEFINITIONS = Object.freeze([
  { id: "workspace", label: "Workspace" },
  { id: "repository", label: "Repository" },
  { id: "pipeline", label: "Pipeline" },
  { id: "execution", label: "Execution" },
  { id: "finding", label: "Finding" },
  { id: "review_approval", label: "Review and approval" },
  { id: "remediation", label: "Remediation" },
  { id: "policy", label: "Policy" },
  { id: "report", label: "Report" },
  { id: "integration", label: "Integration" },
  { id: "users_roles", label: "Users and roles" },
  { id: "settings", label: "Settings" },
  { id: "audit", label: "Audit" },
]);

/** Resource (before the dot) to group. */
const GROUP_BY_RESOURCE = Object.freeze({
  dashboard: "workspace",
  workspace: "workspace",
  repository: "repository",
  pipeline: "pipeline",
  execution: "execution",
  scan: "execution",
  finding: "finding",
  security_review: "review_approval",
  approval: "review_approval",
  remediation: "remediation",
  policy: "policy",
  tenant_policy: "policy",
  approval_policy: "policy",
  access_policy: "policy",
  report: "report",
  integration: "integration",
  workspace_integration: "integration",
  directory: "users_roles",
  user: "users_roles",
  group: "users_roles",
  role: "users_roles",
  role_assignment: "users_roles",
  admin_change: "users_roles",
  tenant_settings: "settings",
  usage: "settings",
  audit_log: "audit",
});

/** Keys whose group differs from their resource's. */
const GROUP_BY_KEY = Object.freeze({
  "finding.review": "review_approval",
  "finding.assign": "remediation",
  "finding.remediate": "remediation",
});

/** The group id of a tenant or workspace key, or `undefined` when no rule covers it. @param {string} key */
export function permissionGroupOf(key) {
  if (GROUP_BY_KEY[key]) return GROUP_BY_KEY[key];
  return GROUP_BY_RESOURCE[key.split(".")[0]];
}

const PRIVILEGED = new Set(PRIVILEGED_PERMISSION_KEYS);
const ASSIGNABLE = PERMISSION_CATALOG.filter((p) => p.scope !== "platform");

/**
 * Advisory hints of one key. `needs_view`: a non-view key of a resource that has a `<resource>.view` key of the same scope (the key is useful
 * with it). `inert_without_workspace_view`: every workspace key but `workspace.view` grants nothing usable in a workspace without it.
 * @param {string} key @returns {PermissionHint[]}
 */
export function permissionHints(key) {
  const definition = getPermission(key);
  if (!definition || definition.scope === "platform") return [];
  const hints = [];
  const [resource, action] = key.split(".");
  const view = `${resource}.view`;
  if (action !== "view" && getPermission(view)?.scope === definition.scope)
    hints.push({ kind: "needs_view", key: view });
  if (definition.scope === "workspace" && key !== "workspace.view")
    hints.push({ kind: "inert_without_workspace_view", key: "workspace.view" });
  return hints;
}

/** Tenant and workspace keys that no group rule covers (must be empty: asserted by the security suite). */
export const UNGROUPED_PERMISSION_KEYS = Object.freeze(
  ASSIGNABLE.filter((p) => !permissionGroupOf(p.key)).map((p) => p.key),
);

/** The catalogue grouped for the picker: every tenant and workspace key exactly once, in catalogue order inside its group. @type {ReadonlyArray<PermissionGroup>} */
export const PERMISSION_GROUPS = Object.freeze(
  PERMISSION_GROUP_DEFINITIONS.map((group) => ({
    ...group,
    keys: Object.freeze(
      ASSIGNABLE.filter((p) => permissionGroupOf(p.key) === group.id).map((p) =>
        Object.freeze({
          key: p.key,
          scope: p.scope,
          description: p.description,
          privileged: PRIVILEGED.has(p.key),
          hints: permissionHints(p.key),
        }),
      ),
    ),
  })),
);

/**
 * Advisory warnings for a proposed key set (never errors): workspace keys without `workspace.view`, keys without their view key, a role that
 * both reviews and decides approvals, and the privileged keys it carries.
 * @param {readonly string[]} keys
 * @returns {Array<{ kind: "inert_without_workspace_view" | "needs_view" | "review_and_approve" | "privileged", keys: string[], requires?: string }>}
 */
export function roleKeyWarnings(keys) {
  const set = new Set(keys);
  const warnings = [];
  const inert = [...set].filter(
    (k) => getPermission(k)?.scope === "workspace" && k !== "workspace.view",
  );
  if (inert.length > 0 && !set.has("workspace.view"))
    warnings.push({
      kind: "inert_without_workspace_view",
      keys: inert.sort(),
      requires: "workspace.view",
    });
  const needsView = [...set].filter((k) =>
    permissionHints(k).some((h) => h.kind === "needs_view" && !set.has(h.key)),
  );
  if (needsView.length > 0) warnings.push({ kind: "needs_view", keys: needsView.sort() });
  if (set.has("finding.review") && (set.has("approval.approve") || set.has("approval.reject")))
    warnings.push({
      kind: "review_and_approve",
      keys: ["finding.review", "approval.approve", "approval.reject"].filter((k) => set.has(k)),
    });
  const privileged = [...set].filter((k) => PRIVILEGED.has(k));
  if (privileged.length > 0) warnings.push({ kind: "privileged", keys: privileged.sort() });
  return warnings;
}
