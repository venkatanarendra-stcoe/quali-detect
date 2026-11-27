import {
  BUILT_IN_ROLES,
  PRIVILEGED_PERMISSION_KEYS,
  isReservedRoleName,
  normalizeRoleName,
  partitionPermissionKeys,
  privilegedKeysIn,
  roleKeyWarnings,
  roleNameSchema,
} from "@qmentisai/shared";
import { ApiError } from "@/lib/api/index.js";

/**
 * In-repo development mock of the custom-role API (`VITE_IAA_MOCK=true`; never in production), the same convention as
 * `features/users/services/iaa-mock-db.js`. The response shapes are the REAL ones of `apps/api/src/modules/roles`. It is NOT a source of
 * truth: it exists so the screens can be walked without the API.
 *
 * Scenario from `?mockiaa=<name>` (default `default`): `forbidden` (every call 403), `error` (every call 500), `off` (the Phase 2 routes
 * answer 404: the module is not turned on), `slow` (1.5 s latency), `lastadmin` (reassign-and-delete and its preview are refused as the last administrator), `escalation` (the preview names the keys
 * the caller cannot grant, the action refuses with a count), `many` (the Release engineer role has 230 direct assignments: the preview list is cut at 200),
 * `empty` (no custom roles). Walk helper: `window.__rolesMock.bump(roleId)` simulates another editor saving (the next save is a stale edit).
 */

const DAY = 86_400_000;
const iso = (offset = 0) => new Date(Date.now() + offset).toISOString();
let scenario = "default";
if (typeof window !== "undefined") {
  const asked = new URLSearchParams(window.location.search).get("mockiaa");
  if (asked) scenario = asked;
}

const id = (n) => `${String(n).padStart(8, "0")}-0000-4000-8000-000000000000`;
const split = (keys) => {
  const { tenantKeys, workspaceKeys } = partitionPermissionKeys(keys);
  return {
    tenantPermissions: [...tenantKeys].sort(),
    workspacePermissions: [...workspaceKeys].sort(),
  };
};
const keysOf = (r) => [...r.tenantPermissions, ...r.workspacePermissions].sort();

function makeRole({ n, key, name, description, kind, keys, version = 1, usage = {}, updated = 0 }) {
  return {
    id: id(n),
    key,
    name,
    description,
    kind,
    ...split(keys),
    version,
    usage: {
      userAssignmentCount: 0,
      groupCount: 0,
      workspaceAssignmentCount: 0,
      memberCount: 0,
      ...usage,
    },
    createdAt: iso(-30 * DAY),
    updatedAt: iso(updated),
  };
}

/** @type {Map<string, any>} */
let roles;
/** @type {Map<string, any[]>} revisions by role id, oldest first */
let revs;
let counter = 100;

function seed() {
  roles = new Map();
  revs = new Map();
  BUILT_IN_ROLES.forEach((r, i) => {
    roles.set(
      id(i + 1),
      makeRole({
        n: i + 1,
        key: r.key,
        name: r.name,
        description: r.description,
        kind: "built_in",
        keys: [...r.permissions],
        usage: {
          userAssignmentCount: i === 0 ? 2 : i + 1,
          groupCount: i === 0 ? 0 : 1,
          memberCount: i === 0 ? 2 : (i + 1) * 3,
        },
      }),
    );
  });
  if (scenario === "empty") return;
  const custom = [
    {
      n: 20,
      key: "release-engineer",
      name: "Release engineer",
      description: "Runs pipelines and executions for release trains.",
      keys: [
        "workspace.view",
        "repository.view",
        "pipeline.view",
        "pipeline.manage",
        "execution.view",
        "execution.run",
        "execution.cancel",
        "integration.view",
      ],
      version: 3,
      usage:
        scenario === "many"
          ? {
              userAssignmentCount: 231,
              groupCount: 1,
              workspaceAssignmentCount: 1,
              memberCount: 233,
            }
          : { userAssignmentCount: 3, groupCount: 1, workspaceAssignmentCount: 1, memberCount: 9 },
      updated: -2 * DAY,
    },
    {
      n: 21,
      key: "auditor",
      name: "Auditor",
      description: "Read-only access to findings, reports and the audit log.",
      keys: [
        "workspace.view",
        "finding.view",
        "report.view",
        "report.export",
        "audit_log.view_all",
      ],
      version: 1,
    },
    {
      n: 22,
      key: "access-steward",
      name: "Access steward",
      description: "Runs user, group and role administration.",
      keys: [
        "role.view",
        "role.manage",
        "role_assignment.manage_tenant",
        "user.view",
        "user.manage",
        "group.view",
        "group.manage",
      ],
      version: 2,
      usage: { userAssignmentCount: 1, groupCount: 0, memberCount: 1 },
      updated: -5 * DAY,
    },
    // two custom roles that already combine review and approve (the review-and-approve rule A6, Phase 3D walk; ids shared with the policies mock scan)
    {
      n: 23,
      key: "triage-lead",
      name: "Triage lead",
      description: "Reviews findings and approves the decisions of others.",
      keys: [
        "workspace.view",
        "finding.view",
        "finding.review",
        "approval.view",
        "approval.approve",
      ],
      version: 1,
      usage: { userAssignmentCount: 4, groupCount: 0, memberCount: 4 },
    },
    {
      n: 24,
      key: "security-reviewer",
      name: "Security reviewer",
      description: "Reviews findings and rejects weak requests.",
      keys: [
        "workspace.view",
        "finding.view",
        "finding.review",
        "approval.view",
        "approval.reject",
      ],
      version: 1,
      usage: { userAssignmentCount: 2, groupCount: 0, memberCount: 2 },
    },
  ];
  for (const c of custom) {
    roles.set(id(c.n), makeRole({ ...c, kind: "custom", description: c.description }));
    revs.set(id(c.n), historyFor(roles.get(id(c.n))));
  }
}

/** A plausible past for a seeded custom role: one revision per version. */
function historyFor(role) {
  const keys = keysOf(role);
  const list = [];
  for (let v = 1; v <= role.version; v += 1) {
    list.push({
      version: v,
      changeKind: v === 1 ? "created" : "updated",
      name: role.name,
      description: role.description,
      permissions:
        v === role.version ? keys : keys.slice(0, Math.max(1, keys.length - (role.version - v))),
      clonedFromRoleId: null,
      createdByUserId:
        v % 2 ? "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" : "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      createdAt: iso(-(role.version - v + 2) * DAY),
    });
  }
  return list;
}
seed();

if (typeof window !== "undefined") {
  window.__rolesMock = {
    reset: seed,
    bump(roleId) {
      const r = roles.get(roleId);
      if (r) r.version += 1;
    },
    ids: () => [...roles.values()].map((r) => [r.name, r.id]),
  };
}

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
/** Latency and the scenarios that fail whole calls. `newEndpoint`: one of the Phase 2 routes (404 in the `off` scenario). */
export async function gate({ newEndpoint = false } = {}) {
  await wait(scenario === "slow" ? 1500 : 120);
  if (scenario === "error")
    throw new ApiError({
      status: 500,
      code: "INTERNAL_ERROR",
      message: "Something went wrong.",
      correlationId: "mock-0001",
    });
  if (scenario === "forbidden")
    throw new ApiError({
      status: 403,
      code: "FORBIDDEN",
      message: "You do not have permission to perform this action.",
    });
  if (scenario === "off" && newEndpoint)
    throw new ApiError({
      status: 404,
      code: "RESOURCE_NOT_FOUND",
      message: "The requested resource was not found.",
    });
}

const fail = (status, code, message, details) => new ApiError({ status, code, message, details });
const notFound = () => fail(404, "RESOURCE_NOT_FOUND", "The requested resource was not found.");

/** The role DTO of the real mapper (module on). */
function dto(r) {
  const keys = keysOf(r);
  return {
    id: r.id,
    key: r.key,
    name: r.name,
    description: r.description,
    kind: r.kind,
    tenantPermissions: r.tenantPermissions,
    workspacePermissions: r.workspacePermissions,
    assignmentCount: r.usage.userAssignmentCount + r.usage.groupCount,
    ...(scenario === "off"
      ? {}
      : {
          version: r.version,
          keyCount: keys.length,
          groupCount: r.usage.groupCount,
          userAssignmentCount: r.usage.userAssignmentCount,
          workspaceAssignmentCount: r.usage.workspaceAssignmentCount,
          memberCount: r.usage.memberCount,
        }),
    createdAt: r.createdAt,
    updatedAt: r.updatedAt,
  };
}
const need = (roleId) =>
  roles.get(roleId) ??
  (() => {
    throw notFound();
  })();
const needCustom = (r) => {
  if (r.kind === "built_in")
    throw fail(
      403,
      "FORBIDDEN",
      "Built-in roles cannot be changed. Clone the role to customize it.",
      { reason: "built_in_role" },
    );
  return r;
};
const inUse = (r) => r.usage.userAssignmentCount + r.usage.groupCount > 0;

function checkName(name, currentId) {
  const parsed = roleNameSchema.safeParse(name);
  if (!parsed.success)
    throw fail(400, "VALIDATION_FAILED", parsed.error.issues[0]?.message ?? "Invalid name.");
  const normalized = normalizeRoleName(parsed.data);
  const current = currentId ? roles.get(currentId) : null;
  if (
    !(current && normalizeRoleName(current.name) === normalized) &&
    isReservedRoleName(parsed.data)
  )
    throw fail(409, "ROLE_NAME_RESERVED", "This name is reserved for a built-in role.", {
      field: "name",
    });
  for (const r of roles.values())
    if (r.kind === "custom" && r.id !== currentId && normalizeRoleName(r.name) === normalized)
      throw fail(409, "ROLE_NAME_TAKEN", "A role with this name already exists.", {
        field: "name",
      });
  return parsed.data;
}

function pushRevision(r, changeKind, clonedFromRoleId = null) {
  const list = revs.get(r.id) ?? [];
  list.push({
    version: r.version,
    changeKind,
    name: r.name,
    description: r.description,
    permissions: keysOf(r),
    clonedFromRoleId,
    createdByUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    createdAt: iso(),
  });
  revs.set(r.id, list);
}

const pageOf = (items, { page = 1, pageSize = 25 } = {}) => {
  const p = Number(page);
  const size = Number(pageSize);
  return {
    items: items.slice((p - 1) * size, p * size),
    pagination: {
      page: p,
      pageSize: size,
      totalItems: items.length,
      totalPages: Math.max(1, Math.ceil(items.length / size)),
    },
  };
};

export function listRoles(params = {}) {
  let rows = [...roles.values()];
  if (params.kind) rows = rows.filter((r) => r.kind === params.kind);
  if (params.q)
    rows = rows.filter((r) => r.name.toLowerCase().includes(String(params.q).toLowerCase()));
  rows.sort((a, b) => a.name.localeCompare(b.name));
  return pageOf(rows.map(dto), params);
}
export const getRole = (roleId) => dto(need(roleId));

export function createRole({ name, description, permissions }) {
  const checked = checkName(name);
  counter += 1;
  const r = makeRole({
    n: counter,
    key: checked.toLowerCase().replace(/\s+/g, "-"),
    name: checked,
    description,
    kind: "custom",
    keys: permissions,
  });
  roles.set(r.id, r);
  pushRevision(r, "created");
  return dto(r);
}
export function cloneRole(roleId, { name, description }) {
  const source = need(roleId);
  const checked = checkName(name);
  counter += 1;
  const r = makeRole({
    n: counter,
    key: checked.toLowerCase().replace(/\s+/g, "-"),
    name: checked,
    description: description ?? source.description,
    kind: "custom",
    keys: keysOf(source),
  });
  roles.set(r.id, r);
  pushRevision(r, "cloned", source.id);
  return dto(r);
}

export function updateRole(roleId, body) {
  const r = needCustom(need(roleId));
  if (body.expectedVersion !== r.version)
    throw fail(
      409,
      "ROLE_VERSION_CONFLICT",
      "This role changed since you loaded it. Reload it and apply your change again.",
      { currentVersion: r.version },
    );
  const before = keysOf(r);
  const after = body.permissions ? [...new Set(body.permissions)].sort() : before;
  const added = after.filter((k) => !before.includes(k));
  if (added.length > 0 && inUse(r) && privilegedKeysIn(added).length > 0)
    return {
      requestId: id(900 + ++counter),
      kind: "privileged_grant",
      status: "pending",
      expiresAt: iso(3 * DAY),
    };
  if (body.name !== undefined) r.name = checkName(body.name, r.id);
  if (body.description !== undefined) r.description = body.description;
  Object.assign(r, split(after));
  r.version += 1;
  r.updatedAt = iso();
  pushRevision(r, "updated");
  return dto(r);
}

export function deleteRole(roleId) {
  const r = needCustom(need(roleId));
  if (inUse(r))
    throw fail(
      409,
      "ROLE_IN_USE",
      "The role is still assigned. Reassign or revoke the assignments first.",
      {
        assignmentCount: r.usage.userAssignmentCount + r.usage.groupCount,
        userAssignmentCount: r.usage.userAssignmentCount,
        groupCount: r.usage.groupCount,
        workspaceAssignmentCount: r.usage.workspaceAssignmentCount,
        memberCount: r.usage.memberCount,
      },
    );
  r.version += 1;
  pushRevision(r, "deleted");
  roles.delete(r.id);
  return { deleted: true };
}

export function impact(roleId, body = {}) {
  const r = needCustom(need(roleId));
  const before = keysOf(r);
  const after = body.permissions ? [...new Set(body.permissions)].sort() : before;
  const added = after.filter((k) => !before.includes(k));
  const removed = before.filter((k) => !after.includes(k));
  const privilegedAdded = privilegedKeysIn(added);
  return {
    roleId: r.id,
    version: r.version,
    affected: { users: r.usage.memberCount, groups: r.usage.groupCount },
    addedKeys: added,
    removedKeys: removed,
    privilegedAddedKeys: privilegedAdded,
    usersGainingPrivilegedKeys: privilegedAdded.length > 0 ? r.usage.memberCount : 0,
    usersLosingKeys: removed.length > 0 ? Math.max(0, r.usage.memberCount - 1) : 0,
    notGrantableKeys: [],
    requiresApproval: privilegedAdded.length > 0 && inUse(r),
    warnings: roleKeyWarnings(after),
  };
}

export function revisions(roleId, params = {}) {
  const list = [...(revs.get(roleId) ?? [])].sort((a, b) => b.version - a.version);
  if (!roles.has(roleId) && list.length === 0) throw notFound();
  const withDiff = list.map((row, i) => {
    const prev = list[i + 1]?.permissions;
    return {
      ...row,
      addedKeys: prev ? row.permissions.filter((k) => !prev.includes(k)) : [...row.permissions],
      removedKeys: prev ? prev.filter((k) => !row.permissions.includes(k)) : [],
    };
  });
  return pageOf(withDiff, params);
}

export function reassignAndDelete(roleId, { replacementRoleId }) {
  const r = needCustom(need(roleId));
  const replacement = need(replacementRoleId);
  if (replacement.id === r.id) throw fail(400, "VALIDATION_FAILED", "Choose a different role.");
  const holdsAdmin = ["role.manage", "role_assignment.manage_tenant"].every((k) =>
    keysOf(r).includes(k),
  );
  if (scenario === "escalation")
    throw fail(403, "ROLE_ESCALATION", "You cannot grant permissions that you do not hold.", {
      missingCount: 2,
      reason: "escalation",
    });
  if (
    scenario === "lastadmin" ||
    (holdsAdmin &&
      !["role.manage", "role_assignment.manage_tenant"].every((k) =>
        keysOf(replacement).includes(k),
      ) &&
      r.usage.memberCount <= 1)
  )
    throw fail(409, "LAST_TENANT_ADMIN", "The tenant must keep at least one administrator.");
  const had = new Set(keysOf(r));
  const newlyPrivileged = privilegedKeysIn(keysOf(replacement).filter((k) => !had.has(k)));
  if (newlyPrivileged.length > 0)
    return {
      requestId: id(900 + ++counter),
      kind: "privileged_grant",
      status: "pending",
      expiresAt: iso(3 * DAY),
    };
  const moved = r.usage.userAssignmentCount + r.usage.groupCount;
  replacement.usage.userAssignmentCount += r.usage.userAssignmentCount;
  replacement.usage.groupCount += r.usage.groupCount;
  replacement.usage.memberCount += r.usage.memberCount;
  r.version += 1;
  pushRevision(r, "deleted");
  roles.delete(r.id);
  return { deleted: true, replacementRoleId: replacement.id, moved, merged: 0 };
}

const PEOPLE = [
  ["Priya Raman", "priya.raman"],
  ["Marcus Lindqvist", "marcus.lindqvist"],
  ["Aiko Tanaka", "aiko.tanaka"],
  ["Daniel Okafor", "daniel.okafor"],
  ["Sofia Almeida", "sofia.almeida"],
  ["Tomasz Kowalski", "tomasz.kowalski"],
  ["Lena Fischer", "lena.fischer"],
  ["Yusuf Demir", "yusuf.demir"],
  ["Grace Mwangi", "grace.mwangi"],
  ["Noah Bergström", "noah.bergstrom"],
];
const GROUPS = ["Platform team", "Security champions", "Release managers", "Contractors"];
const WORKSPACES = ["Payments", "Mobile apps", "Data platform"];
const MAX_NAMED = 200;

/**
 * The real `POST /roles/{id}/reassign-preview` (read-only): the named people behind the role's assignments (made up from the usage
 * counts), the moves by scope, who would gain a privileged key and the refusal or approval the action would answer with. Scenarios:
 * `lastadmin` and `escalation` refuse (the latter names the keys, as the real preview does), `many` gives the Release engineer role 230
 * direct assignments (the list is cut at 200).
 */
export function reassignPreview(roleId, { replacementRoleId }) {
  const r = needCustom(need(roleId));
  const replacement = need(replacementRoleId);
  if (replacement.id === r.id) throw fail(400, "VALIDATION_FAILED", "Choose a different role.");
  const manyUsers = scenario === "many" && r.key === "release-engineer";
  const direct = manyUsers
    ? 230
    : Math.max(0, r.usage.userAssignmentCount - r.usage.workspaceAssignmentCount);
  const wsDirect = manyUsers ? 0 : r.usage.workspaceAssignmentCount;
  const groups = r.usage.groupCount;
  const newlyPrivileged = privilegedKeysIn(
    keysOf(replacement).filter((k) => !new Set(keysOf(r)).has(k)),
  );
  const entries = [];
  let n = 0;
  const person = (via, groupName, scope, workspaceName) => {
    const [name, local] = PEOPLE[n % PEOPLE.length];
    const suffix = n >= PEOPLE.length ? ` ${Math.floor(n / PEOPLE.length) + 1}` : "";
    n += 1;
    return {
      userId: `${String(n).padStart(8, "0")}-0000-4000-8000-0000000000aa`,
      name: n % 9 === 0 ? null : `${name}${suffix}`,
      email: `${local}${suffix.trim()}@example.test`,
      via,
      groupName,
      scope,
      workspaceName,
      gainsPrivileged: scope === "tenant" && newlyPrivileged.length > 0 && n % 4 !== 0,
    };
  };
  for (let i = 0; i < direct; i += 1) entries.push(person("direct", null, "tenant", null));
  for (let i = 0; i < wsDirect; i += 1)
    entries.push(person("direct", null, "workspace", WORKSPACES[i % WORKSPACES.length]));
  for (let g = 0; g < groups; g += 1)
    for (let i = 0; i < 3; i += 1)
      entries.push(person("group", GROUPS[g % GROUPS.length], "tenant", null));
  const members = entries
    .slice(0, MAX_NAMED)
    .sort((a, b) => (a.name ?? a.email).localeCompare(b.name ?? b.email));
  const adminPair = ["role.manage", "role_assignment.manage_tenant"];
  let outcome = "ready";
  let refusal = null;
  if (scenario === "escalation") {
    const missing = keysOf(replacement).slice(0, 2);
    outcome = "refused";
    refusal = {
      status: 403,
      code: "ROLE_ESCALATION",
      reason: "escalation",
      message: "You cannot grant permissions that you do not hold.",
      missingKeys: missing,
      missingCount: missing.length,
    };
  } else if (
    scenario === "lastadmin" ||
    (adminPair.every((k) => keysOf(r).includes(k)) &&
      !adminPair.every((k) => keysOf(replacement).includes(k)) &&
      r.usage.memberCount <= 1)
  ) {
    outcome = "refused";
    refusal = {
      status: 409,
      code: "LAST_TENANT_ADMIN",
      reason: null,
      message: "The tenant must keep at least one administrator.",
    };
  } else if (newlyPrivileged.length > 0) outcome = "needs_approval";
  const gaining = entries.filter((e) => e.gainsPrivileged).length;
  return {
    roleId: r.id,
    roleName: r.name,
    replacementRoleId: replacement.id,
    replacementName: replacement.name,
    moves: {
      total: direct + wsDirect + groups,
      tenant: direct + groups,
      workspace: wsDirect,
      user: direct + wsDirect,
      group: groups,
    },
    members,
    total: entries.length,
    truncated: entries.length > members.length,
    gainingPrivileged: { keys: newlyPrivileged, users: gaining },
    outcome,
    singleAdministratorWaiver: false,
    refusal,
  };
}

export { PRIVILEGED_PERMISSION_KEYS };
