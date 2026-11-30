import { PRIVILEGED_PERMISSION_KEYS } from "@qmentisai/shared";
import { ApiError } from "@/lib/api/index.js";
import { mockAccessPolicySummary } from "@/features/policies/services/access-mock-db.js";

/**
 * In-repo development mock of the Identity and Access API (`VITE_IAA_MOCK=true`; never in production). One in-memory database shared
 * by the users, groups and admin-changes mock services, so a walk is coherent (an invitation appears in the list, an approved
 * request changes the assignment table). Response shapes follow SPEC identity-access-admin 9; nothing here is a source of truth.
 *
 * Scenario from `?mockiaa=<name>` (default `default`): `single` (one administrator), `empty` (only you), `forbidden` (every call 403),
 * `error` (every call 500), `off` (the new endpoints answer 404), `slow` (1.5 s latency).
 * Walk helper: `window.__iaaMock.setActor("mira" | "jon")` switches who the mock treats as the caller (the walk also switches `/me`).
 */

const ids = {
  mira: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  jon: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  dana: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
  priya: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
  tomas: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
  chloe: "ffffffff-ffff-4fff-8fff-ffffffffffff",
  lena: "11111111-aaaa-4aaa-8aaa-111111111111",
  omar: "22222222-aaaa-4aaa-8aaa-222222222222",
};
export const MOCK_IDS = ids;

const DAY = 86_400_000;
const iso = (offsetMs) => new Date(Date.now() + offsetMs).toISOString();
let counter = 100;
const newId = (prefix = "00000000") =>
  `${prefix}-0000-4000-8000-${String(++counter).padStart(12, "0")}`;

let scenario = "default";
let actor = "mira";
if (typeof window !== "undefined") {
  const asked = new URLSearchParams(window.location.search).get("mockiaa");
  if (asked) scenario = asked;
}

export const ROLES = [
  role("e1", "Administrator", "Everything in the organization.", ["user.manage", "role.manage"]),
  role("e2", "Manager", "Runs workspaces.", ["workspace.view"], ["finding.view"]),
  role("e3", "Developer", "Works on findings.", [], ["finding.view", "remediation.view"]),
  role("e4", "Security Analyst", "Reviews findings.", [], ["finding.view", "security_review.view"]),
  role("e5", "Viewer", "Read only.", [], ["workspace.view"]),
  role(
    "e6",
    "Release manager",
    "Custom role for releases.",
    ["role_assignment.manage_tenant"],
    ["pipeline.manage"],
    "custom",
  ),
];
function role(
  id,
  name,
  description,
  tenantPermissions,
  workspacePermissions = [],
  kind = "built_in",
) {
  return {
    id: `${id}000000-0000-4000-8000-000000000000`,
    key: name.toLowerCase().replace(/\s+/g, "_"),
    name,
    description,
    kind,
    tenantPermissions,
    workspacePermissions,
    assignmentCount: 0,
  };
}
const R = Object.fromEntries(ROLES.map((r) => [r.name, r.id]));
export const WORKSPACES = [
  { id: "77777777-7777-4777-8777-777777777771", name: "Payments platform" },
  { id: "77777777-7777-4777-8777-777777777772", name: "Mobile apps" },
];

/** @type {Map<string, any>} */
let users;
let groups;
let assignments;
let changes;
/** one-time links: token -> user id */
const tokens = new Map();
let sessionCounts;

function person(id, email, name, status, extra = {}) {
  return {
    userId: id,
    email,
    name,
    status,
    joinedAt: status === "invited" ? null : iso(-90 * DAY),
    invitedAt: iso(-100 * DAY),
    lastLoginAt: status === "active" ? iso(-2 * DAY) : null,
    password: status === "invited" ? "pending" : "set",
    invitation: null,
    ...extra,
  };
}

export function resetMockDb() {
  users = new Map();
  const seed = [
    person(ids.mira, "mira.keller@acme.example", "Mira Keller", "active"),
    person(ids.jon, "jon.okafor@acme.example", "Jon Okafor", "active"),
    person(ids.dana, "dana.reyes@acme.example", "Dana Reyes", "active"),
    person(ids.priya, "priya.nair@acme.example", "Priya Nair", "active", {
      lastLoginAt: iso(-120 * DAY),
    }),
    person(ids.tomas, "tomas.weber@acme.example", "Tomas Weber", "suspended"),
    person(ids.chloe, "chloe.martin@acme.example", "Chloe Martin", "active"),
    person(ids.lena, "lena.fischer@acme.example", null, "invited", {
      invitedAt: iso(-1 * DAY),
      invitation: { status: "pending", expiresAt: iso(2 * DAY) },
    }),
    person(ids.omar, "omar.haddad@acme.example", null, "invited", {
      password: "none",
      invitedAt: iso(-9 * DAY),
      invitation: { status: "expired", expiresAt: iso(-2 * DAY) },
    }),
  ];
  if (scenario !== "empty")
    for (let i = 1; i <= 22; i += 1)
      seed.push(
        person(
          newId("12121212"),
          `member${i}@acme.example`,
          `Member ${String(i).padStart(2, "0")}`,
          "active",
        ),
      );
  const onlyMe = scenario === "empty" ? seed.slice(0, 1) : seed;
  for (const u of onlyMe) users.set(u.userId, u);

  assignments = [];
  const give = (userId, roleName, extra = {}) =>
    assignments.push({
      id: newId("a5a5a5a5"),
      subjectType: "user",
      subjectId: userId,
      roleId: R[roleName],
      scopeType: "tenant",
      workspaceId: null,
      expiresAt: null,
      createdByUserId: ids.mira,
      createdAt: iso(-60 * DAY),
      ...extra,
    });
  give(ids.mira, "Administrator");
  if (scenario === "empty") {
    groups = [];
    changes = [];
    sessionCounts = new Map();
    return;
  }
  give(ids.jon, scenario === "single" ? "Manager" : "Administrator");
  give(ids.dana, "Developer", { scopeType: "workspace", workspaceId: WORKSPACES[0].id });
  give(ids.priya, "Security Analyst", { scopeType: "tenant" });
  give(ids.priya, "Viewer", { expiresAt: iso(6 * DAY) });

  groups = [
    group("Engineering", "Everyone who writes code.", [ids.dana, ids.priya, ids.chloe]),
    group("Release team", "Can run releases.", [ids.dana]),
    group("Security guild", "", [ids.priya, ids.jon]),
  ];
  assignments.push(
    groupAssignment(groups[0], "Developer", WORKSPACES[0]),
    groupAssignment(groups[1], "Release manager", null),
  );
  sessionCounts = new Map([[ids.dana, 2]]);
  changes = [
    {
      id: newId("c0c0c0c0"),
      kind: "privileged_grant",
      status: "pending",
      summary: "Give Chloe Martin the role 'Release manager' for the whole organization",
      operation: {
        description: "Give Chloe Martin the role 'Release manager' for the whole organization",
        privilegedKeys: ["role_assignment.manage_tenant"],
        roleId: R["Release manager"],
      },
      reason: "Chloe leads the next release train.",
      requestedBy: { id: ids.jon, name: "Jon Okafor" },
      subject: { id: ids.chloe, name: "Chloe Martin" },
      requestedAt: iso(-3 * 3600_000),
      expiresAt: iso(69 * 3600_000),
      decidedBy: null,
      decidedAt: null,
      decisionComment: null,
      failureReason: null,
      history: [{ at: iso(-3 * 3600_000), action: "requested", actor: "Jon Okafor", note: null }],
    },
    accessRelaxation(ids, {
      summary: "Loosen the Access policy of the organization",
      reason: "Contractors from a partner domain need access this week.",
      changes: [
        {
          field: "inviteAllowedEmailDomains",
          from: ["acme.com"],
          to: ["acme.com", "partner.example"],
        },
        { field: "privilegedAssignmentMaxDays", from: 30, to: null },
        { field: "credentialLinkTtlHours", from: 24, to: 72 },
        { field: "sessionMaxHours", from: 4, to: 8 },
      ],
      ago: 5,
    }),
    accessRelaxation(ids, {
      summary: "Reset the Access policy of the organization to the platform defaults",
      reason: "Going back to the defaults after the audit.",
      reset: true,
      changes: [
        { field: "inviteAllowedEmailDomains", from: ["acme.com"], to: [] },
        { field: "invitationAcceptWithinDays", from: 14, to: null },
      ],
      ago: 9,
    }),
  ];
}

/** A pending Access policy relaxation as the real admin-change DTO carries it (`operation.change.changes[]`). */
function accessRelaxation(who, { summary, reason, changes, reset = false, ago }) {
  return {
    id: newId("c0c0c0c0"),
    kind: "policy_relaxation",
    status: "pending",
    summary,
    operation: {
      description: summary,
      privilegedKeys: [],
      domain: "access",
      reset,
      change: { currentVersion: 3, stale: false, relaxed: changes.map((c) => c.field), changes },
    },
    reason,
    requestedBy: { id: who.jon, name: "Jon Okafor" },
    subject: null,
    requestedAt: iso(-ago * 3600_000),
    expiresAt: iso((72 - ago) * 3600_000),
    decidedBy: null,
    decidedAt: null,
    decisionComment: null,
    failureReason: null,
    history: [{ at: iso(-ago * 3600_000), action: "requested", actor: "Jon Okafor", note: null }],
  };
}

function group(name, description, memberIds) {
  return {
    id: newId("9d9d9d9d"),
    name,
    description,
    memberIds: [...memberIds],
    createdAt: iso(-50 * DAY),
    updatedAt: iso(-5 * DAY),
  };
}
function groupAssignment(g, roleName, workspace) {
  return {
    id: newId("a5a5a5a5"),
    subjectType: "group",
    subjectId: g.id,
    roleId: R[roleName],
    scopeType: workspace ? "workspace" : "tenant",
    workspaceId: workspace?.id ?? null,
    expiresAt: null,
    createdByUserId: ids.mira,
    createdAt: iso(-40 * DAY),
  };
}
resetMockDb();

// ---- walk hooks ---------------------------------------------------------------------------------------------------------------
export const setActor = (name) => {
  actor = name;
};
export const setScenario = (name) => {
  scenario = name;
  resetMockDb();
};
export const actorId = () => ids[actor] ?? ids.mira;
export const mockCalls = { redeemBodies: [], requests: [] };
if (typeof window !== "undefined")
  window.__iaaMock = { setActor, setScenario, calls: mockCalls, reset: resetMockDb, ids, tokens };

// ---- infrastructure -----------------------------------------------------------------------------------------------------------
const fail = (status, code, message, details) => {
  throw new ApiError({ status, code, message, details, correlationId: `mock-${status}` });
};
/** Every call goes through here: latency, scenario failures. @param {{ newEndpoint?: boolean }} [options] */
export async function gate({ newEndpoint = false } = {}) {
  await new Promise((resolve) => setTimeout(resolve, scenario === "slow" ? 1500 : 60));
  if (scenario === "forbidden") fail(403, "FORBIDDEN", "You do not have permission to do this.");
  if (scenario === "error") fail(500, "INTERNAL_ERROR", "Something went wrong on our side.");
  if (scenario === "off" && newEndpoint) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
}
export const refuse = fail;
export const page = (items, { page: p = 1, pageSize = 25 } = {}) => {
  const number = Math.max(1, Number(p) || 1);
  const size = Math.max(1, Number(pageSize) || 25);
  return {
    items: items.slice((number - 1) * size, number * size),
    pagination: {
      page: number,
      pageSize: size,
      totalItems: items.length,
      totalPages: Math.ceil(items.length / size),
    },
  };
};

// ---- domain helpers -----------------------------------------------------------------------------------------------------------
const roleOf = (roleId) => ROLES.find((r) => r.id === roleId);
const isPrivileged = (r) =>
  [...r.tenantPermissions, ...r.workspacePermissions].some((k) =>
    PRIVILEGED_PERMISSION_KEYS.includes(k),
  );
/** Same rule as the server: an assignment counts while it has not expired. */
const isLive = (a) => !a.expiresAt || a.expiresAt > iso(0);
const isAdminRole = (r) => r?.name === "Administrator";
const groupsOf = (userId) => groups.filter((g) => g.memberIds.includes(userId));
const allAssignmentsOf = (userId) => [
  ...assignments.filter((a) => a.subjectType === "user" && a.subjectId === userId),
  ...groupsOf(userId).flatMap((g) =>
    assignments.filter((a) => a.subjectType === "group" && a.subjectId === g.id),
  ),
];
const holdsAdmin = (userId) => {
  const u = users.get(userId);
  return (
    u?.status === "active" &&
    allAssignmentsOf(userId).some(
      (a) =>
        a.scopeType === "tenant" &&
        isAdminRole(roleOf(a.roleId)) &&
        (!a.expiresAt || a.expiresAt > iso(0)),
    )
  );
};
const activeAdmins = () => [...users.keys()].filter(holdsAdmin);
const holdsPrivileged = (userId) =>
  allAssignmentsOf(userId).some((a) => a.scopeType === "tenant" && isPrivileged(roleOf(a.roleId)));
const nameOf = (userId) => users.get(userId)?.name ?? users.get(userId)?.email ?? "Unknown";

export function toUserDto(u) {
  // the real DTO: tenant-scope roles, direct or through a group, de-duplicated, sorted by name, at most 20 (`tenantRolesTruncated`)
  const tenantRoles = allAssignmentsOf(u.userId)
    .filter((a) => a.scopeType === "tenant" && isLive(a))
    .map((a) => roleOf(a.roleId))
    .filter(Boolean);
  const unique = [...new Map(tenantRoles.map((r) => [r.id, r])).values()].sort(
    (a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id),
  );
  return {
    userId: u.userId,
    email: u.email,
    name: u.status === "invited" ? null : u.name,
    status: u.status,
    joinedAt: u.joinedAt,
    invitedAt: u.invitedAt,
    lastLoginAt: u.lastLoginAt,
    // the real DTO (AS_BUILT_P1C.md): this tenant's setup-link state of an invited member only, never the token; an invited member
    // reads `pending` or `none` from the link alone
    passwordState:
      u.status === "invited"
        ? u.invitation?.status === "pending"
          ? "pending"
          : "none"
        : u.password,
    invitation:
      u.status === "invited" && u.invitation
        ? { status: u.invitation.status, expiresAt: u.invitation.expiresAt }
        : { status: "none", expiresAt: null },
    tenantRoles: unique.slice(0, 20).map((r) => ({ id: r.id, name: r.name })),
    tenantRolesTruncated: unique.length > 20,
    groupCount: groupsOf(u.userId).length,
    holdsPrivilegedAccess: holdsPrivileged(u.userId),
  };
}

export function listUsers(params = {}) {
  let rows = [...users.values()];
  const q = String(params.q ?? "").toLowerCase();
  if (q) rows = rows.filter((u) => `${u.name ?? ""} ${u.email}`.toLowerCase().includes(q));
  if (params.status) rows = rows.filter((u) => u.status === params.status);
  if (params.role)
    rows = rows.filter((u) => toUserDto(u).tenantRoles.some((r) => r.id === params.role));
  if (params.group)
    rows = rows.filter((u) => groupsOf(u.userId).some((g) => g.id === params.group));
  const [field, dir] = String(params.sort ?? "name:asc").split(":");
  const key = (u) =>
    field === "lastLoginAt"
      ? (u.lastLoginAt ?? "")
      : field === "status"
        ? u.status
        : (u.name ?? u.email).toLowerCase();
  rows.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0) * (dir === "desc" ? -1 : 1));
  const result = page(rows.map(toUserDto), params);
  return result;
}
export function getUser(userId) {
  const u = users.get(userId);
  if (!u) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  return toUserDto(u);
}

const makeLink = (userId) => {
  for (const [token, id] of tokens) if (id === userId) tokens.delete(token);
  const token = `mock-${crypto.randomUUID().replaceAll("-", "")}`;
  tokens.set(token, userId);
  return {
    setupLink: `${window.location.origin}/accept-invitation#t=${token}`,
    expiresAt: iso((mockAccessPolicySummary().credentialLinkTtlHours ?? 72) * 3600_000),
    kind: "setup",
  };
};

export function invite({ email, name }) {
  const allowed = mockAccessPolicySummary().inviteAllowedEmailDomains;
  if (allowed.length > 0 && !allowed.includes(email.split("@")[1]?.toLowerCase()))
    fail(409, "EMAIL_DOMAIN_NOT_ALLOWED", "This email address is not allowed.", {
      reason: "domain_not_allowed",
    });
  if (email.endsWith("@blocked.example"))
    fail(422, "EMAIL_DOMAIN_NOT_ALLOWED", "This email domain is not allowed.");
  if ([...users.values()].some((u) => u.email === email))
    fail(409, "CONFLICT", "This person already has access or a pending invitation.");
  const userId = newId("33333333");
  const link = makeLink(userId);
  users.set(
    userId,
    person(userId, email, name, "invited", {
      password: "pending",
      invitedAt: iso(0),
      invitation: { status: "pending", expiresAt: link.expiresAt },
    }),
  );
  return { user: toUserDto(users.get(userId)), invitation: link };
}
export function resendInvitation(userId) {
  const u = users.get(userId);
  if (!u) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  if (u.status !== "invited") fail(409, "CONFLICT", "Only invited members have an invitation.");
  const link = makeLink(userId);
  u.invitation = { status: "pending", expiresAt: link.expiresAt };
  u.password = "pending";
  return { user: toUserDto(u), invitation: link };
}
export function revokeInvitation(userId) {
  const u = users.get(userId);
  if (!u) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  for (const [token, id] of tokens) if (id === userId) tokens.delete(token);
  u.invitation = { status: "revoked", expiresAt: u.invitation?.expiresAt ?? null };
  u.password = "none";
  return toUserDto(u);
}
function guardUserChange(userId) {
  if (userId === actorId())
    fail(403, "FORBIDDEN", "You cannot change your own access.", { reason: "cannot_modify_self" });
  if (holdsAdmin(userId) && activeAdmins().length <= 1)
    fail(409, "LAST_TENANT_ADMIN", "The organization must keep an administrator.");
}
export function setStatus(userId, status) {
  const u = users.get(userId);
  if (!u) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  if (status === "suspended") guardUserChange(userId);
  u.status = status;
  if (status === "suspended") endAccess(userId);
  return toUserDto(u);
}
/** Suspend and remove end the person's sessions of THIS organization at once (the real API does it in the same transaction). */
function endAccess(userId) {
  sessionCounts.set(userId, 0);
  for (const [token, id] of tokens) if (id === userId) tokens.delete(token);
}
export function removeUser(userId) {
  const u = users.get(userId);
  if (!u) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  guardUserChange(userId);
  endAccess(userId);
  users.delete(userId);
  assignments = assignments.filter((a) => !(a.subjectType === "user" && a.subjectId === userId));
  for (const g of groups) g.memberIds = g.memberIds.filter((id) => id !== userId);
  return { removed: true };
}
export function revokeSessions(userId) {
  if (!users.has(userId)) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  const revoked = sessionCounts.get(userId) ?? 0;
  sessionCounts.set(userId, 0);
  return { revoked };
}
export const sessionCount = (userId) => sessionCounts.get(userId) ?? 0;

export function effectivePermissions(userId) {
  const u = users.get(userId);
  if (!u) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  const list = allAssignmentsOf(userId);
  const tenant = [
    ...new Set(
      list
        .filter((a) => a.scopeType === "tenant")
        .flatMap((a) => roleOf(a.roleId).tenantPermissions),
    ),
  ].sort();
  return {
    permissions: {
      tenant,
      allWorkspaces: [],
      workspaces: WORKSPACES.map((w) => ({
        id: w.id,
        name: w.name,
        status: "active",
        permissions: [
          ...new Set(
            list
              .filter((a) => a.workspaceId === w.id)
              .flatMap((a) => roleOf(a.roleId).workspacePermissions),
          ),
        ].sort(),
      })),
    },
    assignments: list.map((a) => ({
      id: a.id,
      roleId: a.roleId,
      roleName: roleOf(a.roleId).name,
      via: a.subjectType,
      scopeType: a.scopeType,
      workspaceId: a.workspaceId,
      expiresAt: a.expiresAt,
    })),
  };
}

export function accessSummary() {
  const list = [...users.values()];
  const withAssignments = new Set(
    assignments.flatMap((a) =>
      a.subjectType === "user"
        ? [a.subjectId]
        : (groups.find((g) => g.id === a.subjectId)?.memberIds ?? []),
    ),
  );
  const privileged = list.filter((u) => u.status === "active" && holdsPrivileged(u.userId));
  return {
    counts: {
      active: list.filter((u) => u.status === "active").length,
      invited: list.filter((u) => u.status === "invited").length,
      suspended: list.filter((u) => u.status === "suspended").length,
    },
    privilegedHolders: {
      count: privileged.length,
      users: privileged.map((u) => ({ userId: u.userId, name: u.name })),
    },
    singleAdministrator: activeAdmins().length === 1,
    accessPolicy: mockAccessPolicySummary(),
    noAssignment: list.filter((u) => u.status === "active" && !withAssignments.has(u.userId))
      .length,
    expiringWithin14Days: assignments.filter((a) => a.expiresAt && a.expiresAt < iso(14 * DAY))
      .length,
    notSignedIn90Days: list.filter(
      (u) => u.status === "active" && u.lastLoginAt && u.lastLoginAt < iso(-90 * DAY),
    ).length,
  };
}

// ---- assignments and approval --------------------------------------------------------------------------------------------------
export const listRoles = () =>
  ROLES.map((r) => ({
    ...r,
    assignmentCount: assignments.filter((a) => a.roleId === r.id).length,
  }));

const toAssignmentDto = (a) => {
  const r = roleOf(a.roleId);
  const isUser = a.subjectType === "user";
  return {
    id: a.id,
    subjectType: a.subjectType,
    subject: isUser
      ? { id: a.subjectId, name: nameOf(a.subjectId), email: users.get(a.subjectId)?.email ?? null }
      : {
          id: a.subjectId,
          name: groups.find((g) => g.id === a.subjectId)?.name ?? "Group",
          email: null,
        },
    role: { id: r.id, key: r.key, name: r.name, kind: r.kind },
    scopeType: a.scopeType,
    workspaceId: a.workspaceId,
    workspaceName: WORKSPACES.find((w) => w.id === a.workspaceId)?.name ?? null,
    status: "active",
    expiresAt: a.expiresAt,
    createdByUserId: a.createdByUserId,
    createdByName: nameOf(a.createdByUserId),
    createdAt: a.createdAt,
  };
};
export function listAssignments({ subjectType, subjectId } = {}) {
  return assignments
    .filter(
      (a) =>
        (!subjectType || a.subjectType === subjectType) &&
        (!subjectId || a.subjectId === subjectId),
    )
    .map(toAssignmentDto);
}

/** Subjects that would receive the role: the user, or every member of the group. */
const recipients = (subjectType, subjectId) =>
  subjectType === "user" ? [subjectId] : (groups.find((g) => g.id === subjectId)?.memberIds ?? []);

function eligibleApprovers(excludeIds) {
  return activeAdmins().filter((id) => !excludeIds.includes(id));
}

/** Files a request (or, when nobody else can approve, executes with the single-administrator waiver). */
function routePrivileged({ summary, privilegedKeys, subjectUser, execute, reason }) {
  const me = actorId();
  const approvers = eligibleApprovers([me, ...(subjectUser ? [subjectUser] : [])]);
  if (approvers.length === 0) {
    execute();
    return { executed: true, waiver: true };
  }
  const change = {
    id: newId("c0c0c0c0"),
    kind: "privileged_grant",
    status: "pending",
    summary,
    operation: { description: summary, privilegedKeys, execute },
    reason: reason ?? null,
    requestedBy: { id: me, name: nameOf(me) },
    subject: subjectUser ? { id: subjectUser, name: nameOf(subjectUser) } : null,
    requestedAt: iso(0),
    expiresAt: iso(72 * 3600_000),
    decidedBy: null,
    decidedAt: null,
    decisionComment: null,
    failureReason: null,
    history: [{ at: iso(0), action: "requested", actor: nameOf(me), note: reason ?? null }],
  };
  changes.unshift(change);
  return { requestId: change.id, status: "pending" };
}

export function createAssignment({ subjectType, subjectId, roleId, expiresAt }) {
  const r = roleOf(roleId);
  if (!r) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  const me = actorId();
  const maxDays = mockAccessPolicySummary().privilegedAssignmentMaxDays;
  if (maxDays && isPrivileged(r)) {
    if (!expiresAt)
      fail(409, "POLICY_VIOLATION", "An expiry is required.", {
        reason: "privileged_assignment_expiry_required",
        limit: maxDays,
        field: "expiresAt",
      });
    if (new Date(expiresAt).getTime() > Date.now() + maxDays * DAY + 3600_000)
      fail(409, "POLICY_VIOLATION", "The expiry is too far away.", {
        reason: "privileged_assignment_expiry_too_long",
        limit: maxDays,
        field: "expiresAt",
      });
  }
  if (isPrivileged(r) && recipients(subjectType, subjectId).includes(me))
    fail(403, "FORBIDDEN", "You cannot give yourself access you do not hold.", {
      reason: "self_escalation",
    });
  if (
    assignments.some(
      (a) =>
        a.subjectType === subjectType &&
        a.subjectId === subjectId &&
        a.roleId === roleId &&
        a.scopeType === "tenant",
    )
  )
    fail(409, "CONFLICT", "Already assigned.");
  const make = () =>
    assignments.push({
      id: newId("a5a5a5a5"),
      subjectType,
      subjectId,
      roleId,
      scopeType: "tenant",
      workspaceId: null,
      expiresAt: expiresAt ?? null,
      createdByUserId: me,
      createdAt: iso(0),
    });
  if (isPrivileged(r) && scenario !== "approvalsoff") {
    const subject = subjectType === "user" ? subjectId : null;
    const target =
      subjectType === "user"
        ? nameOf(subjectId)
        : (groups.find((g) => g.id === subjectId)?.name ?? "the group");
    const outcome = routePrivileged({
      summary: `Give ${target} the role '${r.name}' for the whole organization`,
      privilegedKeys: [...r.tenantPermissions, ...r.workspacePermissions].filter((k) =>
        isPrivilegedKey(k),
      ),
      subjectUser: subject,
      execute: make,
    });
    if (outcome.requestId) return outcome;
    return { ...toAssignmentDto(assignments.at(-1)), waiver: true };
  }
  make();
  return toAssignmentDto(assignments.at(-1));
}
const isPrivilegedKey = (k) =>
  [
    "role.manage",
    "role_assignment.manage_tenant",
    "user.manage",
    "group.manage",
    "admin_change.approve",
  ].includes(k);

export function revokeAssignment(assignmentId) {
  const a = assignments.find((x) => x.id === assignmentId);
  if (!a) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  if (a.scopeType === "tenant" && isAdminRole(roleOf(a.roleId))) {
    const rest = assignments.filter((x) => x !== a);
    const saved = assignments;
    assignments = rest;
    const left = activeAdmins().length;
    assignments = saved;
    if (left < 1) fail(409, "LAST_TENANT_ADMIN", "The organization must keep an administrator.");
  }
  assignments = assignments.filter((x) => x !== a);
  return { revoked: true };
}

// ---- groups ---------------------------------------------------------------------------------------------------------------------
const toGroupDto = (g) => ({
  id: g.id,
  name: g.name,
  description: g.description,
  memberCount: g.memberIds.length,
  assignmentCount: assignments.filter((a) => a.subjectType === "group" && a.subjectId === g.id)
    .length,
  createdAt: g.createdAt,
  updatedAt: g.updatedAt,
});
const findGroup = (id) =>
  groups.find((g) => g.id === id) ?? fail(404, "RESOURCE_NOT_FOUND", "Not found.");
export function listGroups(params = {}) {
  const q = String(params.q ?? "").toLowerCase();
  const rows = groups
    .filter((g) => !q || g.name.toLowerCase().includes(q))
    .sort((a, b) => a.name.localeCompare(b.name));
  return page(rows.map(toGroupDto), { ...params, pageSize: params.pageSize ?? 100 });
}
export const getGroup = (id) => toGroupDto(findGroup(id));
export function createGroup({ name, description }) {
  if (groups.some((g) => g.name.toLowerCase() === name.toLowerCase()))
    fail(409, "CONFLICT", "That group name is taken.");
  const g = group(name, description ?? "", []);
  groups.push(g);
  return toGroupDto(g);
}
export function updateGroup(id, body) {
  const g = findGroup(id);
  if (body.name !== undefined) g.name = body.name;
  if (body.description !== undefined) g.description = body.description;
  g.updatedAt = iso(0);
  return toGroupDto(g);
}
export function deleteGroup(id) {
  const g = findGroup(id);
  const carriesAdmin = assignments.some(
    (a) => a.subjectType === "group" && a.subjectId === g.id && isAdminRole(roleOf(a.roleId)),
  );
  if (carriesAdmin && activeAdmins().length <= g.memberIds.filter(holdsAdmin).length)
    fail(409, "LAST_TENANT_ADMIN", "The organization must keep an administrator.");
  groups = groups.filter((x) => x !== g);
  assignments = assignments.filter((a) => !(a.subjectType === "group" && a.subjectId === id));
  return { deleted: true };
}
export const listMembers = (id) =>
  findGroup(id).memberIds.map((userId) => ({
    userId,
    email: users.get(userId)?.email,
    name: nameOf(userId),
    addedAt: iso(-20 * DAY),
  }));
export function addMember(id, userId) {
  const g = findGroup(id);
  if (!users.has(userId)) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  if (g.memberIds.includes(userId)) fail(409, "CONFLICT", "Already a member.");
  const carries = assignments.filter(
    (a) =>
      a.subjectType === "group" &&
      a.subjectId === id &&
      a.scopeType === "tenant" &&
      isPrivileged(roleOf(a.roleId)),
  );
  if (userId === actorId() && carries.length > 0)
    fail(
      403,
      "FORBIDDEN",
      "You cannot add yourself to a group that carries access you do not hold.",
      { reason: "self_escalation" },
    );
  const execute = () => {
    g.memberIds.push(userId);
  };
  if (carries.length > 0 && scenario !== "approvalsoff") {
    const outcome = routePrivileged({
      summary: `Add ${nameOf(userId)} to the group '${g.name}', which carries privileged access`,
      privilegedKeys: [
        ...new Set(
          carries
            .flatMap((a) => [
              ...roleOf(a.roleId).tenantPermissions,
              ...roleOf(a.roleId).workspacePermissions,
            ])
            .filter(isPrivilegedKey),
        ),
      ],
      subjectUser: userId,
      execute,
    });
    return outcome.requestId ? outcome : { added: true, waiver: true };
  }
  execute();
  return { added: true };
}
export function removeMember(id, userId) {
  const g = findGroup(id);
  const before = g.memberIds;
  g.memberIds = before.filter((x) => x !== userId);
  if (holdsAdmin(userId) === false && activeAdmins().length === 0) {
    g.memberIds = before;
    fail(409, "LAST_TENANT_ADMIN", "The organization must keep an administrator.");
  }
  return { removed: true };
}

// ---- admin changes ---------------------------------------------------------------------------------------------------------------
const toChangeDto = (c, { full = false } = {}) => {
  const me = actorId();
  const sod = c.requestedBy.id === me || c.subject?.id === me;
  const canDecide = c.status === "pending" && !sod && holdsAdmin(me);
  const base = {
    id: c.id,
    kind: c.kind,
    status: c.status,
    summary: c.summary,
    requestedBy: c.requestedBy,
    subject: c.subject,
    requestedAt: c.requestedAt,
    expiresAt: c.expiresAt,
    canDecide,
    cannotDecideReason:
      c.status !== "pending"
        ? "not_pending"
        : sod
          ? "separation_of_duties"
          : holdsAdmin(me)
            ? null
            : "not_an_approver",
  };
  if (!full) return base;
  return {
    ...base,
    operation: {
      description: c.operation.description,
      privilegedKeys: c.operation.privilegedKeys ?? [],
      ...(c.kind === "policy_relaxation"
        ? {
            type: "policy_relaxation",
            domain: c.operation.domain,
            scopeType: "tenant",
            reset: c.operation.reset === true,
            change: c.operation.change,
          }
        : {}),
    },
    reason: c.reason,
    decidedBy: c.decidedBy,
    decidedAt: c.decidedAt,
    decisionComment: c.decisionComment,
    failureReason: c.failureReason,
    history: c.history,
  };
};
export function listChanges({ status = "pending", page: p, pageSize } = {}) {
  const me = actorId();
  const canSeeAll = holdsAdmin(me);
  const rows = changes.filter(
    (c) => (status === "all" || c.status === status) && (canSeeAll || c.requestedBy.id === me),
  );
  return page(
    rows.map((c) => toChangeDto(c)),
    { page: p, pageSize },
  );
}
export function getChange(id) {
  const c = changes.find((x) => x.id === id);
  const me = actorId();
  if (!c || (!holdsAdmin(me) && c.requestedBy.id !== me))
    fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  return toChangeDto(c, { full: true });
}
function decide(id, status, comment) {
  const c = changes.find((x) => x.id === id);
  if (!c) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  const me = actorId();
  if (!holdsAdmin(me)) fail(403, "FORBIDDEN", "You do not have permission to do this.");
  if (c.requestedBy.id === me || c.subject?.id === me)
    fail(403, "FORBIDDEN", "You cannot decide this request.", { reason: "separation_of_duties" });
  if (c.status !== "pending") fail(409, "ADMIN_CHANGE_NOT_PENDING", "This request is not pending.");
  c.status = status;
  c.decidedBy = { id: me, name: nameOf(me) };
  c.decidedAt = iso(0);
  c.decisionComment = comment ?? null;
  if (status === "approved") {
    try {
      c.operation.execute?.();
    } catch {
      c.status = "failed";
      c.failureReason = "revalidation_failed";
    }
  }
  c.history.push({ at: iso(0), action: c.status, actor: nameOf(me), note: comment ?? null });
  return toChangeDto(c, { full: true });
}
export const approveChange = (id, comment) => decide(id, "approved", comment);
export function rejectChange(id, comment) {
  if (!comment || !comment.trim())
    fail(400, "VALIDATION_FAILED", "A comment is required to reject.");
  return decide(id, "rejected", comment);
}
export function withdrawChange(id) {
  const c = changes.find((x) => x.id === id);
  if (!c || c.requestedBy.id !== actorId()) fail(404, "RESOURCE_NOT_FOUND", "Not found.");
  if (c.status !== "pending") fail(409, "ADMIN_CHANGE_NOT_PENDING", "This request is not pending.");
  c.status = "withdrawn";
  c.history.push({ at: iso(0), action: "withdrawn", actor: nameOf(c.requestedBy.id), note: null });
  return toChangeDto(c, { full: true });
}
export const pendingChangeCount = () => changes.filter((c) => c.status === "pending").length;

// ---- redeem -----------------------------------------------------------------------------------------------------------------------
export function redeem({ token, password }) {
  mockCalls.redeemBodies.push({
    tokenLength: String(token).length,
    passwordLength: String(password).length,
  });
  if (token === "throttled")
    fail(429, "RATE_LIMITED", "Too many attempts.", { retryAfterSeconds: 30 });
  const userId = tokens.get(token);
  const u = userId ? users.get(userId) : null;
  if (!u || String(password).length < 12)
    fail(400, "INVITATION_INVALID", "This link is invalid or has expired.");
  tokens.delete(token);
  u.password = "set";
  u.status = "active";
  u.joinedAt = iso(0);
  u.name = u.name ?? u.email.split("@")[0];
  u.invitation = null;
  return { ok: true };
}
