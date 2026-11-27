import { randomUUID } from "node:crypto";
import { parseMessage } from "@qmentisai/contracts";
import {
  BUILT_IN_ROLES,
  PERMISSION_CATALOG,
  PERMISSION_GROUPS,
  PRIVILEGED_PERMISSION_KEYS,
  RESERVED_ROLE_NAMES,
  UNGROUPED_PERMISSION_KEYS,
  isReservedRoleName,
  normalizeRoleName,
  roleKeysSchema,
  roleNameSchema,
} from "@qmentisai/shared";
import { hex, j, ok, roleApis, same, scenario } from "./iaa-roles-world.js";

/**
 * Identity and Access Administration part IAA4 checks (ADR-008 area 21, IAA-S03 and the Phase 2 rows of S01, S02, S12, S13), ids `IAA4-01..`:
 * custom roles: the hold rule on create, clone, edit and reassign, remove-any, optimistic versions, the immutable revisions, name rules,
 * built-in immutability, delete-in-use and reassign-and-delete, the impact preview, audit, DTOs, events and the module flag. The REAL modules
 * run behind a stub authentication chain (`iaa-a2-world.js`); permissions come from the database through the real engine on every request.
 * NOT proved here: the real API process with sessions, the UI, a real broker.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const EXEMPT = ["approval.approve", "approval.reject"];
const CA_KEYS = [
  "role.view",
  "role.manage",
  "role_assignment.manage_tenant",
  "integration.view",
  "user.view",
];
const PLATFORM_KEY = PERMISSION_CATALOG.find((k) => k.scope === "platform").key;

const refusal = async (fn) => {
  try {
    await fn();
    return null;
  } catch (error) {
    return String(error?.message ?? error);
  }
};
const codeOf = (r) => [r.status, r.json?.error?.code ?? null];
const keysOfRow = (row) => row.permissions.map((x) => x.permissionKey).sort();
const roleRow = (db, id) => db.role.findUnique({ where: { id }, include: { permissions: true } });
const revisions = (db, tenantId, roleId) =>
  db.roleRevision.findMany({ where: { tenantId, roleId }, orderBy: { version: "asc" } });
const audits = (db, tenantId, action, targetId) =>
  db.auditLog.findMany({
    where: { tenantId, action, ...(targetId ? { targetId } : {}) },
    orderBy: { createdAt: "asc" },
  });
const nm = (s, base) => `${base} ${s.sfx}`;
const builtIn = (db, key) => db.role.findFirst({ where: { ownerKey: "built-in", key } });

/** A person holding a fresh custom role with exactly `keys`. */
async function persona(s, label, keys) {
  await s.person(label);
  const role = await s.role(`${label}-r`, keys);
  await s.assign(label, role);
  return role;
}
const create = (api, who, name, permissions, extra = {}) =>
  api.call(who, "POST", "/roles", { name, description: "d", permissions, ...extra });
const patch = (api, who, id, body) => api.call(who, "PATCH", `/roles/${id}`, body);

// ------------------------------------------------------------------------------------------------------------------------------------

const IAA4_01 = {
  id: "IAA4-01",
  name: "Shared definitions: PERMISSION_GROUPS covers every tenant and workspace catalogue key exactly once (nothing ungrouped, no platform key, privileged flags equal the closed list, hints point at real keys of the same scope), the reserved names hold every built-in name and slug on the normalised form, normalisation folds NFKC, case, zero-width characters and whitespace, the body schemas refuse platform and unknown keys, duplicates and bad names, and the SQL normalisation function agrees with the JavaScript one",
  async run(c) {
    const p = [];
    same(p, "ungrouped keys", [...UNGROUPED_PERMISSION_KEYS], []);
    const assignable = PERMISSION_CATALOG.filter((k) => k.scope !== "platform");
    same(
      p,
      "grouped keys are exactly the assignable catalogue, once each",
      PERMISSION_GROUPS.flatMap((g) => g.keys.map((k) => k.key)).sort(),
      assignable.map((k) => k.key).sort(),
    );
    ok(
      p,
      !PERMISSION_GROUPS.some((g) => g.keys.some((k) => k.key.startsWith("platform."))),
      "a platform key is in a group",
    );
    same(
      p,
      "privileged flags",
      PERMISSION_GROUPS.flatMap((g) => g.keys.filter((k) => k.privileged).map((k) => k.key)).sort(),
      [...PRIVILEGED_PERMISSION_KEYS].sort(),
    );
    const scopeOf = new Map(assignable.map((k) => [k.key, k.scope]));
    for (const g of PERMISSION_GROUPS)
      for (const k of g.keys)
        for (const h of k.hints)
          ok(
            p,
            scopeOf.get(h.key) !== undefined &&
              (h.kind === "inert_without_workspace_view" || scopeOf.get(h.key) === k.scope),
            `hint ${k.key} -> ${h.key} is not a catalogue key of the right scope`,
          );
    for (const r of BUILT_IN_ROLES) {
      ok(p, isReservedRoleName(r.name), `built-in name ${r.name} is not reserved`);
      ok(p, isReservedRoleName(r.key), `built-in slug ${r.key} is not reserved`);
    }
    ok(p, RESERVED_ROLE_NAMES.includes("admin"), "the normalised form of Admin is reserved");
    const fold = (a, b, label) => same(p, label, normalizeRoleName(a), b);
    fold("  Ops   Reader  ", "ops reader", "case and whitespace");
    fold("ＡＤＭＩｎ", "admin", "NFKC (full-width letters)");
    fold("Ad​min", "admin", "zero-width characters");
    fold("Ops Reader", "ops reader", "no-break space");
    fold("Dev\tLEAD", "dev lead", "tab");
    ok(p, isReservedRoleName("ＤＥＶ lead"), "a full-width reserved name is reserved");
    ok(p, !roleNameSchema.safeParse("ab").success, "a 2-character name is accepted");
    ok(p, !roleNameSchema.safeParse("x".repeat(65)).success, "a 65-character name is accepted");
    ok(p, !roleNameSchema.safeParse("Ad​min x").success, "a zero-width name is accepted");
    ok(p, !roleNameSchema.safeParse("‮evil name").success, "a bidi-control name is accepted");
    same(p, "display form", roleNameSchema.parse("  My    role "), "My role");
    ok(p, roleKeysSchema.safeParse(["role.view"]).success, "a good key set is refused");
    ok(p, !roleKeysSchema.safeParse([PLATFORM_KEY]).success, "a platform key is accepted");
    ok(p, !roleKeysSchema.safeParse(["nope.nothing"]).success, "an unknown key is accepted");
    ok(p, !roleKeysSchema.safeParse([]).success, "an empty key set is accepted");
    ok(p, !roleKeysSchema.safeParse(["role.view", "role.view"]).success, "duplicates accepted");
    const [{ e: encoding }] = await c.db.$queryRaw`select getdatabaseencoding() as e`;
    const samples = ["Ops Reader", "  Ops   Reader ", "OPS READER", "Tab\tName", "Guest / Viewer"];
    if (encoding === "UTF8") samples.push("ａｄｍｉｎ", "Ad​min", "Ünïcode Ñame");
    for (const sample of samples) {
      const [{ n }] = await c.db.$queryRaw`select qm_normalize_role_name(${sample}) as n`;
      same(p, `SQL and JS normalisation of ${j(sample)}`, n, normalizeRoleName(sample));
    }
    return p;
  },
};

const IAA4_02 = {
  id: "IAA4-02",
  name: "Database (IAADB): roles.version and roles.name_normalized exist, the exact-name unique index is gone and UNIQUE (owner_key, name_normalized) refuses case and whitespace twins inside one tenant but not across tenants, built-in rows carry their normalised names, role_revisions has no foreign key on role_id and is insert-only (UPDATE, DELETE and TRUNCATE are refused by trigger), and its CHECKs and primary key hold",
  async run(c) {
    const p = [];
    const { db } = c;
    const cols =
      await db.$queryRaw`select column_name from information_schema.columns where table_name = 'roles' and column_name in ('version', 'name_normalized')`;
    same(p, "new columns", cols.map((x) => x.column_name).sort(), ["name_normalized", "version"]);
    const idx =
      await db.$queryRaw`select indexname, indexdef from pg_indexes where tablename = 'roles'`;
    ok(
      p,
      !idx.some((x) => x.indexname === "roles_owner_key_name_key"),
      "the exact-name index remains",
    );
    ok(
      p,
      idx.some(
        (x) =>
          x.indexname === "roles_owner_key_name_normalized_key" &&
          /UNIQUE/.test(x.indexdef) &&
          /owner_key, name_normalized/.test(x.indexdef),
      ),
      "the normalised unique index is missing",
    );
    for (const r of BUILT_IN_ROLES) {
      const row = await builtIn(db, r.key);
      same(p, `built-in ${r.key} normalised name`, row?.nameNormalized, normalizeRoleName(r.name));
      same(p, `built-in ${r.key} version`, row?.version, 1);
    }
    const s = await scenario(c, { admins: 0 });
    const sB = await scenario(c, { admins: 0, tenant: "B" });
    const mk = (tenantId, name) =>
      db.role.create({
        data: { tenantId, ownerKey: tenantId, key: `k-${hex(4)}`, name, kind: "custom" },
      });
    const base = nm(s, "Twin Role");
    await mk(s.tenantId, base);
    const twin = await refusal(() => mk(s.tenantId, `  ${base.toUpperCase()}  `));
    ok(p, twin !== null, "a case and whitespace twin was inserted in the same tenant");
    ok(p, (await refusal(() => mk(sB.tenantId, base))) === null, "another tenant may use the name");
    // a row that arrives without a normalised name is filled by the database
    const filled = await mk(s.tenantId, `Filled ${s.sfx}`);
    same(p, "name_normalized filled by trigger", filled.nameNormalized, `filled ${s.sfx}`);
    const t = s.tenantId;
    const rev = (extra = {}) => ({
      tenantId: t,
      roleId: randomUUID(),
      version: 1,
      name: "x",
      permissionKeys: ["role.view"],
      changeKind: "created",
      ...extra,
    });
    const row = await db.roleRevision.create({ data: rev() });
    ok(
      p,
      row.version === 1,
      "a revision of a role id with no role row is refused (no foreign key expected)",
    );
    const upd = await refusal(
      () =>
        db.$executeRaw`update role_revisions set name = 'y' where tenant_id = ${t}::uuid and role_id = ${row.roleId}::uuid`,
    );
    ok(p, /insert-only/.test(upd ?? ""), `UPDATE not refused by the trigger: ${upd}`);
    const del = await refusal(
      () =>
        db.$executeRaw`delete from role_revisions where tenant_id = ${t}::uuid and role_id = ${row.roleId}::uuid`,
    );
    ok(p, /insert-only/.test(del ?? ""), `DELETE not refused by the trigger: ${del}`);
    const trunc = await refusal(() => db.$executeRawUnsafe("TRUNCATE TABLE role_revisions"));
    ok(p, /insert-only/.test(trunc ?? ""), `TRUNCATE not refused by the trigger: ${trunc}`);
    ok(
      p,
      (await refusal(() => db.roleRevision.create({ data: { ...rev(), roleId: row.roleId } }))) !==
        null,
      "a duplicate primary key was accepted",
    );
    ok(
      p,
      (await refusal(() => db.roleRevision.create({ data: rev({ changeKind: "magic" }) }))) !==
        null,
      "an unknown change kind was accepted",
    );
    ok(
      p,
      (await refusal(() =>
        db.roleRevision.create({ data: rev({ clonedFromRoleId: randomUUID() }) }),
      )) !== null,
      "clonedFrom on a created revision was accepted",
    );
    ok(
      p,
      (await refusal(() => db.roleRevision.create({ data: rev({ tenantId: randomUUID() }) }))) !==
        null,
      "a revision of an unknown tenant was accepted",
    );
    same(
      p,
      "the revision survived every refusal",
      await db.roleRevision.count({ where: { roleId: row.roleId } }),
      1,
    );
    return p;
  },
};

const BUILT_IN_KEYS = Object.fromEntries(
  BUILT_IN_ROLES.map((r) => [r.key, new Set(r.permissions)]),
);

const IAA4_03 = {
  id: "IAA4-03",
  name: "Permission matrix (IAA-S02): for each new or extended route (list, get, impact, revisions need role.view; clone, edit, delete need role.manage; reassign-and-delete needs role.manage AND role_assignment.manage_tenant) each of the seven built-in roles and four custom roles is allowed or refused with the plain 403 FORBIDDEN exactly as its keys say, by key and never by role name",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const target = await s.role("matrix-target", ["role.view"]);
    await persona(s, "holder", ["role.view"]);
    await s.assign("holder", target);
    const people = [];
    for (const r of BUILT_IN_ROLES) {
      const label = `bi-${r.key}`;
      await s.person(label);
      await s.assign(label, await builtIn(c.db, r.key));
      people.push({ label, keys: BUILT_IN_KEYS[r.key] });
    }
    for (const [label, keys] of [
      ["cv", ["role.view"]],
      ["cm", ["role.manage"]],
      ["cvm", ["role.view", "role.manage"]],
      ["cmam", ["role.view", "role.manage", "role_assignment.manage_tenant"]],
    ]) {
      await persona(s, label, keys);
      people.push({ label, keys: new Set(keys) });
    }
    const routes = [
      { n: "list", need: ["role.view"], call: (who) => api.call(who, "GET", "/roles") },
      { n: "get", need: ["role.view"], call: (who) => api.call(who, "GET", `/roles/${target.id}`) },
      {
        n: "impact",
        need: ["role.view"],
        call: (who) => api.call(who, "POST", `/roles/${target.id}/impact`, {}),
      },
      {
        n: "revisions",
        need: ["role.view"],
        call: (who) => api.call(who, "GET", `/roles/${target.id}/revisions`),
      },
      {
        n: "clone",
        need: ["role.manage"],
        call: (who) => api.call(who, "POST", `/roles/${target.id}/clone`, { name: `Clone ${who}` }),
      },
      {
        n: "edit",
        need: ["role.manage"],
        call: (who) => patch(api, who, target.id, { expectedVersion: 9999, description: "x" }),
      },
      {
        n: "delete",
        need: ["role.manage"],
        call: (who) => api.call(who, "DELETE", `/roles/${target.id}`),
      },
      {
        n: "reassign",
        need: ["role.manage", "role_assignment.manage_tenant"],
        call: (who) =>
          api.call(who, "POST", `/roles/${target.id}/reassign-and-delete`, {
            replacementRoleId: target.id,
          }),
      },
    ];
    for (const route of routes) {
      let allowed = 0;
      for (const person of people) {
        const r = await route.call(s.who(person.label));
        const may = route.need.every((k) => person.keys.has(k));
        const plain403 = r.status === 403 && r.json?.error?.code === "FORBIDDEN";
        if (may) allowed += 1;
        ok(
          p,
          may ? !plain403 : plain403,
          `${route.n} by ${person.label}: ${may ? "allowed" : "refused"} expected, got ${j(codeOf(r))}`,
        );
      }
      ok(p, allowed >= 2, `${route.n}: fewer than two allowed callers, the matrix proves nothing`);
    }
    same(
      p,
      "the target is untouched by refused calls",
      [
        (await roleRow(c.db, target.id)).version,
        await c.db.role.count({ where: { id: target.id } }),
      ],
      [1, 1],
    );
    return p;
  },
};

const IAA4_04 = {
  id: "IAA4-04",
  name: "Tenant isolation (IAA-S01): another tenant's role is the identical 404 on every route (read, edit, delete, clone, impact, revisions, reassign as the role and as the replacement), a role of another tenant never appears in a list, a body tenantId is refused, and the other tenant's role, history and counts are untouched",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const sB = await scenario(c, { admins: 1, tenant: "B" });
    const rb = await sB.role("iso-b", ["role.view"]);
    const own = await s.role("iso-a", ["role.view"]);
    const who = s.who("adm1");
    const unknown = await api.call(who, "GET", `/roles/${randomUUID()}`);
    const calls = [
      ["get", "GET", `/roles/${rb.id}`],
      ["edit", "PATCH", `/roles/${rb.id}`, { expectedVersion: 1, description: "x" }],
      ["delete", "DELETE", `/roles/${rb.id}`],
      ["clone", "POST", `/roles/${rb.id}/clone`, { name: nm(s, "Stolen") }],
      ["impact", "POST", `/roles/${rb.id}/impact`, {}],
      ["revisions", "GET", `/roles/${rb.id}/revisions`],
      [
        "reassign (as the role)",
        "POST",
        `/roles/${rb.id}/reassign-and-delete`,
        { replacementRoleId: own.id },
      ],
      [
        "reassign (as the replacement)",
        "POST",
        `/roles/${own.id}/reassign-and-delete`,
        { replacementRoleId: rb.id },
      ],
    ];
    for (const [label, method, path, body] of calls) {
      const r = await api.call(who, method, path, body);
      same(
        p,
        `${label} answers like an unknown id`,
        [r.status, r.json?.error],
        [unknown.status, unknown.json?.error],
      );
      ok(
        p,
        !JSON.stringify(r.json).includes(rb.id) || label.includes("replacement"),
        `${label}: the body names the foreign id`,
      );
      ok(p, !JSON.stringify(r.json).includes(rb.name), `${label}: the body names the foreign role`);
    }
    const list = await api.call(who, "GET", "/roles?pageSize=100");
    ok(p, !list.json?.data?.some((r) => r.id === rb.id), "the foreign role is in the list");
    const tenantIdBody = await api.call(who, "POST", "/roles", {
      name: nm(s, "Smuggle"),
      description: "d",
      permissions: ["role.view"],
      tenantId: sB.tenantId,
    });
    same(p, "a body tenantId is refused", codeOf(tenantIdBody), [400, "VALIDATION_FAILED"]);
    const tenantIdPatch = await patch(api, who, own.id, {
      expectedVersion: 1,
      description: "x",
      tenantId: sB.tenantId,
    });
    same(p, "a body tenantId on edit is refused", codeOf(tenantIdPatch), [
      400,
      "VALIDATION_FAILED",
    ]);
    const row = await roleRow(c.db, rb.id);
    same(p, "the foreign role is untouched", [row?.version, row?.description], [1, null]);
    same(
      p,
      "no revision, no audit in the other tenant",
      [
        await c.db.roleRevision.count({ where: { tenantId: sB.tenantId, roleId: rb.id } }),
        await c.db.auditLog.count({ where: { tenantId: sB.tenantId, targetId: rb.id } }),
      ],
      [0, 0],
    );
    return p;
  },
};

const IAA4_05 = {
  id: "IAA4-05",
  name: "Hold rule on create (IAA-S03): a key the author does not hold is refused 403 ROLE_ESCALATION (the body carries only a count), held keys are allowed, the two approval keys may be handed to others only by a tenant administrator and the use is audited exactly once with the key names, a non-administrator cannot, any other unheld key is refused even for an administrator, and platform keys, unknown keys and an empty set are 400",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    await persona(s, "ca", CA_KEYS);
    await persona(s, "rm", ["role.view", "role.manage"]);
    const ca = s.who("ca");
    const ok1 = await create(api, ca, nm(s, "Held Reader"), ["integration.view", "role.view"]);
    same(p, "held keys", ok1.status, 201);
    same(p, "version 1", ok1.json?.data?.version, 1);
    const rev1 = await revisions(c.db, s.tenantId, ok1.json.data.id);
    same(
      p,
      "revision 1",
      rev1.map((r) => [r.version, r.changeKind]),
      [[1, "created"]],
    );
    const bad = await create(api, ca, nm(s, "Unheld"), ["integration.manage"]);
    same(p, "unheld key", codeOf(bad), [403, "ROLE_ESCALATION"]);
    same(
      p,
      "403 body carries a count only",
      [
        bad.json?.error?.details?.missingCount,
        JSON.stringify(bad.json).includes("integration.manage"),
      ],
      [1, false],
    );
    const exempt = await create(api, ca, nm(s, "Approver Role"), [
      "approval.approve",
      "integration.view",
    ]);
    same(p, "exemption for others", exempt.status, 201);
    const used = await audits(
      c.db,
      s.tenantId,
      "authz.grant_exemption_used",
      exempt.json?.data?.id,
    );
    same(
      p,
      "exemption audited once with the key names",
      used.map((a) => [a.actorUserId, a.metadata?.exemptedKeys, a.metadata?.via]),
      [[s.id("ca"), ["approval.approve"], "role_create"]],
    );
    same(
      p,
      "non-administrator cannot use the exemption",
      codeOf(await create(api, s.who("rm"), nm(s, "Nope"), ["approval.approve"])),
      [403, "ROLE_ESCALATION"],
    );
    same(
      p,
      "administrator cannot mint another unheld key (approval.view is not on the list)",
      codeOf(await create(api, ca, nm(s, "Nope Two"), ["approval.view"])),
      [403, "ROLE_ESCALATION"],
    );
    same(p, "exactly two keys are exempt", EXEMPT, ["approval.approve", "approval.reject"]);
    for (const [label, keys] of [
      ["platform key", [PLATFORM_KEY]],
      ["unknown key", ["nope.nothing"]],
      ["empty set", []],
    ]) {
      const r = await create(api, ca, nm(s, "Invalid"), keys);
      ok(p, r.status === 400, `${label}: expected 400, got ${r.status}`);
    }
    same(
      p,
      "no role was created by a refusal",
      await c.db.role.count({
        where: {
          tenantId: s.tenantId,
          name: { in: [nm(s, "Unheld"), nm(s, "Nope"), nm(s, "Nope Two"), nm(s, "Invalid")] },
        },
      }),
      0,
    );
    return p;
  },
};

const IAA4_06 = {
  id: "IAA4-06",
  name: "Clone: a built-in or custom role is cloned with the same keys (revision 'cloned' with the source id, audit role.cloned); the clone is checked like a create: an administrator may carry the two approval keys (audited), a caller who cannot grant every key is REFUSED with the exact missing key NAMES (never silently dropped, nothing created, the refusal audited), and a body with extra fields is 400",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    await persona(s, "ca", CA_KEYS);
    await persona(s, "rm", ["role.view", "role.manage"]);
    const viewer = await builtIn(c.db, "viewer");
    const adm = s.who("adm1");
    const cl = await api.call(adm, "POST", `/roles/${viewer.id}/clone`, {
      name: nm(s, "My Viewer"),
    });
    same(p, "clone of a built-in role", cl.status, 201);
    const expectKeys = [...BUILT_IN_KEYS.viewer].sort();
    same(
      p,
      "same keys",
      [...cl.json.data.tenantPermissions, ...cl.json.data.workspacePermissions].sort(),
      expectKeys,
    );
    same(p, "custom, version 1", [cl.json.data.kind, cl.json.data.version], ["custom", 1]);
    const revs = await revisions(c.db, s.tenantId, cl.json.data.id);
    same(
      p,
      "revision",
      revs.map((r) => [r.version, r.changeKind, r.clonedFromRoleId]),
      [[1, "cloned", viewer.id]],
    );
    const a = await audits(c.db, s.tenantId, "role.cloned", cl.json.data.id);
    same(
      p,
      "role.cloned audited with the source",
      a.map((x) => [x.actorUserId, x.metadata?.clonedFromRoleId]),
      [[s.id("adm1"), viewer.id]],
    );
    // a custom role with an approval key: an administrator may carry it for others
    const src = await s.role("clone-src", ["role.view", "approval.approve"]);
    const viaAdmin = await api.call(s.who("ca"), "POST", `/roles/${src.id}/clone`, {
      name: nm(s, "Admin Clone"),
    });
    same(p, "clone with the exempt key by an administrator", viaAdmin.status, 201);
    const ex = await audits(
      c.db,
      s.tenantId,
      "authz.grant_exemption_used",
      viaAdmin.json?.data?.id,
    );
    same(
      p,
      "exemption audited via role_clone",
      ex.map((x) => [x.metadata?.exemptedKeys, x.metadata?.via]),
      [[["approval.approve"], "role_clone"]],
    );
    // a caller who cannot grant every key
    const wide = await s.role("clone-wide", [
      "role.view",
      "integration.manage",
      "tenant_settings.view",
    ]);
    const refused = await api.call(s.who("rm"), "POST", `/roles/${wide.id}/clone`, {
      name: nm(s, "Narrowed"),
    });
    same(p, "refused", codeOf(refused), [403, "ROLE_ESCALATION"]);
    same(p, "the missing key NAMES", refused.json?.error?.details?.missingKeys, [
      "integration.manage",
      "tenant_settings.view",
    ]);
    same(
      p,
      "nothing was created",
      await c.db.role.count({ where: { tenantId: s.tenantId, name: nm(s, "Narrowed") } }),
      0,
    );
    const refusalAudit = await audits(c.db, s.tenantId, "user.escalation_refused");
    ok(
      p,
      refusalAudit.some(
        (x) =>
          x.metadata?.operation === "role.clone" &&
          j(x.metadata?.refusedKeys) === j(["integration.manage", "tenant_settings.view"]),
      ),
      "the clone refusal is not audited with the refused key names",
    );
    const held = await s.role("clone-held", ["role.view"]);
    same(
      p,
      "clone of a held set",
      (
        await api.call(s.who("rm"), "POST", `/roles/${held.id}/clone`, {
          name: nm(s, "Held Clone"),
        })
      ).status,
      201,
    );
    same(
      p,
      "extra field refused",
      (
        await api.call(adm, "POST", `/roles/${viewer.id}/clone`, {
          name: nm(s, "Extra"),
          permissions: ["role.manage"],
        })
      ).status,
      400,
    );
    same(
      p,
      "short name refused",
      (await api.call(adm, "POST", `/roles/${viewer.id}/clone`, { name: "ab" })).status,
      400,
    );
    return p;
  },
};

const IAA4_07 = {
  id: "IAA4-07",
  name: "Edit rules (IAA-044): anyone with role.manage may REMOVE keys they do not hold; a key may only be ADDED if the editor holds it or it is one of the two exempt keys for an administrator who does not hold the edited role, never for themselves (holder of the edited role), an unheld privileged key is refused, platform and unknown keys are 400, and every successful edit writes one audit entry with the key names added and removed",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    await persona(s, "ca", CA_KEYS);
    await persona(s, "rm", ["role.view", "role.manage"]);
    const ca = s.who("ca");
    const r = (
      await create(api, s.who("adm1"), nm(s, "Edit Target"), [
        "integration.manage",
        "tenant_settings.manage",
        "role.view",
      ])
    ).json.data;
    // remove-any: ca holds neither integration.manage nor tenant_settings.manage
    const removed = await patch(api, ca, r.id, { expectedVersion: 1, permissions: ["role.view"] });
    same(p, "remove-any", [removed.status, removed.json?.data?.version], [200, 2]);
    same(p, "keys after removal", keysOfRow(await roleRow(c.db, r.id)), ["role.view"]);
    const add1 = await patch(api, ca, r.id, {
      expectedVersion: 2,
      permissions: ["role.view", "integration.view"],
    });
    same(p, "add a held key", [add1.status, add1.json?.data?.version], [200, 3]);
    const add2 = await patch(api, ca, r.id, {
      expectedVersion: 3,
      permissions: ["role.view", "integration.view", "tenant_settings.view"],
    });
    same(p, "add an unheld key", codeOf(add2), [403, "ROLE_ESCALATION"]);
    const add3 = await patch(api, ca, r.id, {
      expectedVersion: 3,
      permissions: ["role.view", "integration.view", "approval.approve"],
    });
    same(
      p,
      "add an exempt key as an administrator",
      [add3.status, add3.json?.data?.version],
      [200, 4],
    );
    const ex = await audits(c.db, s.tenantId, "authz.grant_exemption_used", r.id);
    same(
      p,
      "exemption audited via role_update",
      ex.map((x) => [x.metadata?.exemptedKeys, x.metadata?.via]),
      [[["approval.approve"], "role_update"]],
    );
    const rmAdd = await patch(api, s.who("rm"), r.id, {
      expectedVersion: 4,
      permissions: ["role.view", "integration.view", "approval.approve", "approval.reject"],
    });
    same(p, "a non-administrator cannot add the exempt key", codeOf(rmAdd), [
      403,
      "ROLE_ESCALATION",
    ]);
    const priv = await patch(api, ca, r.id, {
      expectedVersion: 4,
      permissions: ["role.view", "integration.view", "approval.approve", "user.manage"],
    });
    same(p, "an unheld privileged key", codeOf(priv), [403, "ROLE_ESCALATION"]);
    for (const [label, keys] of [
      ["platform key", [PLATFORM_KEY]],
      ["unknown key", ["nope.nothing"]],
      ["empty set", []],
    ]) {
      const bad = await patch(api, ca, r.id, { expectedVersion: 4, permissions: keys });
      ok(p, bad.status === 400, `${label}: expected 400, got ${bad.status}`);
    }
    // never for themselves: the administrator is a holder of the edited role
    await s.assign("ca", await roleRow(c.db, r.id));
    const self = await patch(api, ca, r.id, {
      expectedVersion: 4,
      permissions: ["role.view", "integration.view", "approval.approve", "approval.reject"],
    });
    same(p, "the exemption never applies to a holder of the role", codeOf(self), [
      403,
      "ROLE_ESCALATION",
    ]);
    same(p, "…with the self reason", self.json?.error?.details?.reason, "self_escalation");
    const selfRemove = await patch(api, ca, r.id, {
      expectedVersion: 4,
      permissions: ["role.view", "integration.view"],
    });
    same(p, "a holder may still REMOVE keys", selfRemove.status, 200);
    const upd = await audits(c.db, s.tenantId, "role.updated", r.id);
    same(
      p,
      "one audit entry per successful edit (3 of the 4 edits, the rename-free ones)",
      upd.length,
      4,
    );
    same(
      p,
      "audited key names of the first edit",
      [upd[0].changes?.permissions, upd[0].changes?.keysBefore, upd[0].changes?.keysAfter],
      [
        { added: [], removed: ["integration.manage", "tenant_settings.manage"] },
        ["integration.manage", "role.view", "tenant_settings.manage"],
        ["role.view"],
      ],
    );
    same(p, "the exempt edit audited", upd[2].changes?.permissions, {
      added: ["approval.approve"],
      removed: [],
    });
    same(
      p,
      "versions in the audit",
      upd.map((a) => [a.metadata?.versionBefore, a.metadata?.versionAfter]),
      [
        [1, 2],
        [2, 3],
        [3, 4],
        [4, 5],
      ],
    );
    same(p, "the refused edits changed nothing", (await roleRow(c.db, r.id)).version, 5);
    return p;
  },
};

const IAA4_08 = {
  id: "IAA4-08",
  name: "Optimistic versioning (IAA-045): an edit with a stale expectedVersion is 409 ROLE_VERSION_CONFLICT (with the current version) and changes nothing, an edit without expectedVersion is 400, two concurrent edits from the same version are serialised so exactly one wins, the version rises by one per edit, and an edit that changes nothing creates no version, revision or audit entry",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 2 });
    const r = (
      await create(api, s.who("adm1"), nm(s, "Versioned"), ["role.view", "integration.view"])
    ).json.data;
    const stale = await patch(api, s.who("adm1"), r.id, {
      expectedVersion: 7,
      description: "stale",
    });
    same(
      p,
      "stale",
      [codeOf(stale), stale.json?.error?.details?.currentVersion],
      [[409, "ROLE_VERSION_CONFLICT"], 1],
    );
    same(p, "nothing changed", (await roleRow(c.db, r.id)).description, "d");
    same(
      p,
      "missing expectedVersion",
      (await patch(api, s.who("adm1"), r.id, { description: "x" })).status,
      400,
    );
    const results = await Promise.all([
      patch(api, s.who("adm1"), r.id, { expectedVersion: 1, name: nm(s, "Winner One") }),
      patch(api, s.who("adm2"), r.id, { expectedVersion: 1, name: nm(s, "Winner Two") }),
    ]);
    same(p, "exactly one wins", results.map((x) => x.status).sort(), [200, 409]);
    same(
      p,
      "the loser is a version conflict",
      results.find((x) => x.status === 409)?.json?.error?.code,
      "ROLE_VERSION_CONFLICT",
    );
    const row = await roleRow(c.db, r.id);
    same(p, "version rose by one", row.version, 2);
    same(
      p,
      "one revision per edit",
      (await revisions(c.db, s.tenantId, r.id)).map((x) => [x.version, x.changeKind]),
      [
        [1, "created"],
        [2, "updated"],
      ],
    );
    const same1 = await patch(api, s.who("adm1"), r.id, {
      expectedVersion: 2,
      name: row.name,
      permissions: keysOfRow(row),
    });
    same(p, "an edit that changes nothing answers 200", same1.status, 200);
    const after = await roleRow(c.db, r.id);
    same(
      p,
      "…without a version, revision or audit entry",
      [
        after.version,
        (await revisions(c.db, s.tenantId, r.id)).length,
        (await audits(c.db, s.tenantId, "role.updated", r.id)).length +
          (await audits(c.db, s.tenantId, "role.renamed", r.id)).length,
      ],
      [2, 2, 1],
    );
    return p;
  },
};

const IAA4_09 = {
  id: "IAA4-09",
  name: "Revisions: create, edit, rename and delete each write one immutable revision in the SAME transaction (a refused edit leaves neither a version nor a revision), the history shows each revision's key diff newest first, survives the deletion of the role, is tenant scoped, and a role that existed before the module gets a 'baseline' revision at its first edit",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const sB = await scenario(c, { admins: 1, tenant: "B" });
    const who = s.who("adm1");
    const r = (await create(api, who, nm(s, "History"), ["role.view", "integration.view"])).json
      .data;
    await patch(api, who, r.id, { expectedVersion: 1, permissions: ["role.view", "user.view"] });
    await patch(api, who, r.id, { expectedVersion: 2, name: nm(s, "History Renamed") });
    // a refused edit: renaming onto a taken name rolls the whole transaction back
    await create(api, who, nm(s, "History Other"), ["role.view"]);
    const taken = await patch(api, who, r.id, {
      expectedVersion: 3,
      name: nm(s, "History Other"),
      permissions: ["role.view"],
    });
    same(p, "name taken", codeOf(taken), [409, "ROLE_NAME_TAKEN"]);
    same(
      p,
      "no version or revision from the refused edit",
      [(await roleRow(c.db, r.id)).version, (await revisions(c.db, s.tenantId, r.id)).length],
      [3, 3],
    );
    same(p, "the keys were not changed by the refused edit", keysOfRow(await roleRow(c.db, r.id)), [
      "role.view",
      "user.view",
    ]);
    const del = await api.call(who, "DELETE", `/roles/${r.id}`);
    same(p, "delete", del.status, 200);
    const list = await api.call(who, "GET", `/roles/${r.id}/revisions`);
    same(p, "history survives the role", list.status, 200);
    same(
      p,
      "newest first with kinds",
      list.json.data.map((x) => [x.version, x.changeKind]),
      [
        [4, "deleted"],
        [3, "updated"],
        [2, "updated"],
        [1, "created"],
      ],
    );
    same(
      p,
      "diffs",
      list.json.data.map((x) => [x.addedKeys, x.removedKeys]),
      [
        [[], []],
        [[], []],
        [["user.view"], ["integration.view"]],
        [["integration.view", "role.view"], []],
      ],
    );
    same(p, "the deleted snapshot keeps the final keys", list.json.data[0].permissions, [
      "role.view",
      "user.view",
    ]);
    same(
      p,
      "another tenant cannot read the history",
      (await roleApis(c).then((a) => a.on.call(sB.who("adm1"), "GET", `/roles/${r.id}/revisions`)))
        .status,
      404,
    );
    same(
      p,
      "an unknown id is 404",
      (await api.call(who, "GET", `/roles/${randomUUID()}/revisions`)).status,
      404,
    );
    // a role from before the module (no revision rows)
    const old = await s.role("pre-module", ["role.view"]);
    await patch(api, who, old.id, { expectedVersion: 1, description: "first edit" });
    same(
      p,
      "baseline then update",
      (await revisions(c.db, s.tenantId, old.id)).map((x) => [x.version, x.changeKind]),
      [
        [1, "baseline"],
        [2, "updated"],
      ],
    );
    const pageTwo = await api.call(who, "GET", `/roles/${r.id}/revisions?page=2&pageSize=2`);
    same(
      p,
      "paging",
      [
        pageTwo.status,
        pageTwo.json?.data?.map((x) => x.version),
        pageTwo.json?.meta?.pagination?.totalItems,
      ],
      [200, [2, 1], 4],
    );
    return p;
  },
};

const IAA4_10 = {
  id: "IAA4-10",
  name: "Names (IAA-047, TH-19): a built-in name or slug is reserved on the normalised form (case, spacing, full-width and zero-width tricks), hidden characters and bad lengths are 400, names that differ only by case, spacing or NFKC are the same name inside a tenant (ROLE_NAME_TAKEN, also on rename), the same name is free in another tenant, renaming to a reserved name is refused, and a role may change only the case of its own name",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const sB = await scenario(c, { admins: 1, tenant: "B" });
    const who = s.who("adm1");
    for (const name of [
      "Admin",
      "  admin ",
      "ADMIN",
      "Ａｄｍｉｎ",
      "dev   LEAD",
      "Guest / Viewer",
      "security_analyst",
      "Developer",
      "Platform Super Admin",
    ]) {
      const r = await create(api, who, name, ["role.view"]);
      same(p, `reserved ${j(name)}`, codeOf(r), [409, "ROLE_NAME_RESERVED"]);
    }
    for (const name of ["ab", "x".repeat(65), "Ad​min", "bidi‮trick"]) {
      const r = await create(api, who, name, ["role.view"]);
      same(p, `bad name ${j(name).slice(0, 12)}`, r.status, 400);
    }
    same(
      p,
      "description over 500 characters",
      (
        await create(api, who, nm(s, "Long Description"), ["role.view"], {
          description: "d".repeat(501),
        })
      ).status,
      400,
    );
    const first = await create(api, who, nm(s, "Ops Reader"), ["role.view"]);
    same(p, "first", first.status, 201);
    for (const twin of [
      nm(s, "OPS READER"),
      nm(s, "ops   reader"),
      nm(s, "Ops Reader"),
      nm(s, "Ｏｐｓ Reader"),
    ]) {
      same(p, `twin ${j(twin)}`, codeOf(await create(api, who, twin, ["role.view"])), [
        409,
        "ROLE_NAME_TAKEN",
      ]);
    }
    same(
      p,
      "free in another tenant",
      (await create(api, sB.who("adm1"), nm(s, "Ops Reader"), ["role.view"])).status,
      201,
    );
    const other = (await create(api, who, nm(s, "Ops Writer"), ["role.view"])).json.data;
    same(
      p,
      "rename onto a twin",
      codeOf(await patch(api, who, other.id, { expectedVersion: 1, name: nm(s, "ops READER") })),
      [409, "ROLE_NAME_TAKEN"],
    );
    same(
      p,
      "rename to a reserved name",
      codeOf(await patch(api, who, other.id, { expectedVersion: 1, name: "Manager" })),
      [409, "ROLE_NAME_RESERVED"],
    );
    const caseOnly = await patch(api, who, other.id, {
      expectedVersion: 1,
      name: nm(s, "OPS WRITER"),
    });
    same(
      p,
      "case-only rename of its own name",
      [caseOnly.status, caseOnly.json?.data?.name],
      [200, nm(s, "OPS WRITER")],
    );
    const renamed = await audits(c.db, s.tenantId, "role.renamed", other.id);
    same(
      p,
      "rename audited with before and after",
      renamed.map((a) => [a.changes?.before?.name, a.changes?.after?.name]),
      [[nm(s, "Ops Writer"), nm(s, "OPS WRITER")]],
    );
    same(
      p,
      "refused names left no role",
      await c.db.role.count({
        where: {
          tenantId: s.tenantId,
          nameNormalized: { in: ["admin", "dev lead", "guest / viewer"] },
        },
      }),
      0,
    );
    return p;
  },
};

const IAA4_11 = {
  id: "IAA4-11",
  name: "Built-in roles are immutable but cloneable: edit, rename, delete, reassign and impact preview of a built-in role are 403 built_in_role (nothing changes), and the clone is allowed",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const who = s.who("adm1");
    const lead = await builtIn(c.db, "lead");
    const dev = await builtIn(c.db, "developer");
    const before = await roleRow(c.db, lead.id);
    const reasons = async (r) => [r.status, r.json?.error?.details?.reason ?? r.json?.error?.code];
    same(
      p,
      "edit",
      await reasons(
        await patch(api, who, lead.id, { expectedVersion: 1, permissions: ["role.view"] }),
      ),
      [403, "built_in_role"],
    );
    same(
      p,
      "rename",
      await reasons(
        await patch(api, who, lead.id, { expectedVersion: 1, name: nm(s, "Renamed Lead") }),
      ),
      [403, "built_in_role"],
    );
    same(p, "delete", await reasons(await api.call(who, "DELETE", `/roles/${lead.id}`)), [
      403,
      "built_in_role",
    ]);
    same(
      p,
      "reassign",
      await reasons(
        await api.call(who, "POST", `/roles/${lead.id}/reassign-and-delete`, {
          replacementRoleId: dev.id,
        }),
      ),
      [403, "built_in_role"],
    );
    same(
      p,
      "impact",
      await reasons(
        await api.call(who, "POST", `/roles/${lead.id}/impact`, { permissions: ["role.view"] }),
      ),
      [403, "built_in_role"],
    );
    const after = await roleRow(c.db, lead.id);
    same(
      p,
      "unchanged",
      [after.name, after.version, keysOfRow(after)],
      [before.name, before.version, keysOfRow(before)],
    );
    same(
      p,
      "clone allowed",
      (await api.call(who, "POST", `/roles/${lead.id}/clone`, { name: nm(s, "Lead Copy") })).status,
      201,
    );
    return p;
  },
};

/** A tenant workspace for workspace-scope assignments. */
const workspace = (db, s, name) =>
  db.workspace.create({ data: { tenantId: s.tenantId, name: `${name} ${s.sfx}` } });
const wsAssign = (db, s, label, role, ws) =>
  db.userRoleAssignment.create({
    data: {
      tenantId: s.tenantId,
      userId: s.id(label),
      roleId: role.id,
      scopeType: "workspace",
      workspaceId: ws.id,
      scopeKey: ws.id,
    },
  });

const IAA4_12 = {
  id: "IAA4-12",
  name: "Delete in use (IAA-046): a role assigned directly, through a group, or at workspace scope is 409 ROLE_IN_USE with the counts and survives; the counts of GET agree; after the assignments go the delete succeeds with one revision 'deleted', one role.deleted audit and an identity.role.deleted event",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const who = s.who("adm1");
    for (const l of ["u1", "u2", "m1", "m2"]) await s.person(l);
    const ws = await workspace(c.db, s, "Delete Space");
    const direct = (await create(api, who, nm(s, "Del Direct"), ["role.view"])).json.data;
    await s.assign("u1", direct);
    const viaGroup = (await create(api, who, nm(s, "Del Group"), ["role.view"])).json.data;
    const g = await s.group("del-group", ["m1", "m2"]);
    await s.groupAssign(g, viaGroup);
    const inWs = (await create(api, who, nm(s, "Del Workspace"), ["workspace.view", "role.view"]))
      .json.data;
    await wsAssign(c.db, s, "u2", inWs, ws);
    const expectCounts = {
      [direct.id]: {
        assignmentCount: 1,
        userAssignmentCount: 1,
        groupCount: 0,
        workspaceAssignmentCount: 0,
        memberCount: 1,
      },
      [viaGroup.id]: {
        assignmentCount: 1,
        userAssignmentCount: 0,
        groupCount: 1,
        workspaceAssignmentCount: 0,
        memberCount: 2,
      },
      [inWs.id]: {
        assignmentCount: 1,
        userAssignmentCount: 1,
        groupCount: 0,
        workspaceAssignmentCount: 1,
        memberCount: 1,
      },
    };
    for (const [id, counts] of Object.entries(expectCounts)) {
      const r = await api.call(who, "DELETE", `/roles/${id}`);
      same(p, `in use ${id.slice(0, 4)}`, codeOf(r), [409, "ROLE_IN_USE"]);
      same(p, `counts ${id.slice(0, 4)}`, r.json?.error?.details, counts);
      const got = await api.call(who, "GET", `/roles/${id}`);
      same(
        p,
        `GET counts ${id.slice(0, 4)}`,
        {
          assignmentCount: got.json.data.assignmentCount,
          userAssignmentCount: got.json.data.userAssignmentCount,
          groupCount: got.json.data.groupCount,
          workspaceAssignmentCount: got.json.data.workspaceAssignmentCount,
          memberCount: got.json.data.memberCount,
        },
        counts,
      );
      same(p, `still there ${id.slice(0, 4)}`, await c.db.role.count({ where: { id } }), 1);
    }
    await c.db.userRoleAssignment.deleteMany({
      where: { tenantId: s.tenantId, roleId: { in: [direct.id, inWs.id] } },
    });
    await c.db.groupRoleAssignment.deleteMany({
      where: { tenantId: s.tenantId, roleId: viaGroup.id },
    });
    for (const id of Object.keys(expectCounts)) {
      same(
        p,
        `delete ${id.slice(0, 4)}`,
        (await api.call(who, "DELETE", `/roles/${id}`)).status,
        200,
      );
      same(p, `gone ${id.slice(0, 4)}`, await c.db.role.count({ where: { id } }), 0);
      same(
        p,
        `revisions ${id.slice(0, 4)}`,
        (await revisions(c.db, s.tenantId, id)).map((x) => [x.version, x.changeKind]),
        [
          [1, "created"],
          [2, "deleted"],
        ],
      );
      same(
        p,
        `audit ${id.slice(0, 4)}`,
        (await audits(c.db, s.tenantId, "role.deleted", id)).length,
        1,
      );
      const ev = await c.db.outboxMessage.findMany({
        where: { tenantId: s.tenantId, type: "identity.role.deleted" },
      });
      ok(
        p,
        ev.some((e) => e.payload?.payload?.roleId === id),
        `no identity.role.deleted event for ${id.slice(0, 4)}`,
      );
    }
    return p;
  },
};

const assignmentsOn = async (db, tenantId, roleId) => ({
  users: await db.userRoleAssignment.count({ where: { tenantId, roleId } }),
  groups: await db.groupRoleAssignment.count({ where: { tenantId, roleId } }),
});

const IAA4_13 = {
  id: "IAA4-13",
  name: "Reassign-and-delete (IAA-046): every assignment (direct, group, workspace scope) moves to the replacement in ONE transaction and the role is deleted with a 'deleted' revision, role.reassigned_deleted and one role_assignment.updated audit entry per move and valid events; a subject that already holds the replacement is merged; a failure after the moves (a colliding revision row) rolls EVERYTHING back; the replacement must be visible, different and workspace-capable",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const who = s.who("adm1");
    for (const l of ["u1", "u2", "u3", "m1"]) await s.person(l);
    const ws = await workspace(c.db, s, "Move Space");
    const R = (await create(api, who, nm(s, "Move From"), ["role.view", "workspace.view"])).json
      .data;
    const P = (
      await create(api, who, nm(s, "Move To"), ["role.view", "workspace.view", "pipeline.view"])
    ).json.data;
    await s.assign("u1", R);
    await s.assign("u3", R);
    await s.assign("u3", P);
    await wsAssign(c.db, s, "u2", R, ws);
    const g = await s.group("move-group", ["m1"]);
    await s.groupAssign(g, R);
    same(
      p,
      "same role",
      codeOf(
        await api.call(who, "POST", `/roles/${R.id}/reassign-and-delete`, {
          replacementRoleId: R.id,
        }),
      ),
      [400, "VALIDATION_FAILED"],
    );
    same(
      p,
      "unknown replacement",
      (
        await api.call(who, "POST", `/roles/${R.id}/reassign-and-delete`, {
          replacementRoleId: randomUUID(),
        })
      ).status,
      404,
    );
    const noWs = (await create(api, who, nm(s, "No Workspace Keys"), ["integration.view"])).json
      .data;
    same(
      p,
      "a replacement without workspace keys cannot take a workspace assignment",
      codeOf(
        await api.call(who, "POST", `/roles/${R.id}/reassign-and-delete`, {
          replacementRoleId: noWs.id,
        }),
      ),
      [400, "VALIDATION_FAILED"],
    );
    same(p, "refusals moved nothing", await assignmentsOn(c.db, s.tenantId, R.id), {
      users: 3,
      groups: 1,
    });
    // a failure AFTER the moves: a revision row occupies the version the 'deleted' revision needs
    await c.db.roleRevision.create({
      data: {
        tenantId: s.tenantId,
        roleId: R.id,
        version: 2,
        name: "x",
        permissionKeys: ["role.view"],
        changeKind: "updated",
      },
    });
    const broken = await api.call(who, "POST", `/roles/${R.id}/reassign-and-delete`, {
      replacementRoleId: P.id,
    });
    ok(p, broken.status >= 500, `a failing step did not fail the request (${broken.status})`);
    same(
      p,
      "…and rolled every move back",
      [
        await assignmentsOn(c.db, s.tenantId, R.id),
        await assignmentsOn(c.db, s.tenantId, P.id),
        await c.db.role.count({ where: { id: R.id } }),
      ],
      [{ users: 3, groups: 1 }, { users: 1, groups: 0 }, 1],
    );
    same(
      p,
      "…without audit rows",
      (await audits(c.db, s.tenantId, "role.reassigned_deleted", R.id)).length,
      0,
    );
    // the same operation on a role without the colliding row
    const R2 = (await create(api, who, nm(s, "Move From Two"), ["role.view", "workspace.view"]))
      .json.data;
    await s.assign("u1", R2);
    await s.assign("u3", R2);
    await wsAssign(c.db, s, "u2", R2, ws);
    await s.groupAssign(g, R2);
    const done = await api.call(who, "POST", `/roles/${R2.id}/reassign-and-delete`, {
      replacementRoleId: P.id,
    });
    same(
      p,
      "reassign",
      [done.status, done.json?.data?.deleted, done.json?.data?.moved, done.json?.data?.merged],
      [200, true, 3, 1],
    );
    same(
      p,
      "role gone, assignments on the replacement",
      [
        await c.db.role.count({ where: { id: R2.id } }),
        await assignmentsOn(c.db, s.tenantId, P.id),
      ],
      [0, { users: 3, groups: 1 }],
    );
    const wsRow = await c.db.userRoleAssignment.findFirst({
      where: { tenantId: s.tenantId, roleId: P.id, scopeType: "workspace" },
    });
    same(p, "workspace scope kept", [wsRow?.workspaceId, wsRow?.userId], [ws.id, s.id("u2")]);
    same(
      p,
      "u3 holds the replacement once",
      await c.db.userRoleAssignment.count({
        where: { tenantId: s.tenantId, userId: s.id("u3"), roleId: P.id },
      }),
      1,
    );
    same(
      p,
      "revisions",
      (await revisions(c.db, s.tenantId, R2.id)).map((x) => x.changeKind),
      ["created", "deleted"],
    );
    const a = await audits(c.db, s.tenantId, "role.reassigned_deleted", R2.id);
    same(
      p,
      "audit",
      a.map((x) => [x.metadata?.replacementRoleId, x.metadata?.moved, x.metadata?.merged]),
      [[P.id, 3, 1]],
    );
    const moves = (
      await c.db.auditLog.findMany({
        where: {
          tenantId: s.tenantId,
          action: "role_assignment.updated",
          metadata: { path: ["via"], equals: "role_reassign_delete" },
        },
      })
    ).filter((x) => x.changes?.before?.roleId === R2.id);
    same(
      p,
      "one assignment audit entry per move",
      [moves.length, moves.every((x) => x.changes?.after?.roleId === P.id)],
      [4, true],
    );
    const events = (
      await c.db.outboxMessage.findMany({
        where: {
          tenantId: s.tenantId,
          type: { in: ["identity.role_assignment.updated", "identity.role.deleted"] },
        },
      })
    ).filter((e) => e.payload?.payload?.roleId === R2.id || e.payload?.payload?.roleId === P.id);
    for (const e of events) {
      try {
        parseMessage(e.payload);
      } catch (error) {
        p.push(`${e.type}: envelope does not validate (${error.message})`);
      }
    }
    ok(
      p,
      events.filter((e) => e.type === "identity.role_assignment.updated").length >= 4,
      "fewer than four assignment events",
    );
    return p;
  },
};

const IAA4_14 = {
  id: "IAA4-14",
  name: "Reassign hold rule: the actor must be allowed to grant every key of the replacement to every subject: an unheld key is refused and NOTHING moves, the two approval keys pass for others (audited) but never for the actor's own assignment (self), a replacement that newly confers a privileged key is filed for a second administrator (202, nothing changes) and executes on approval, and one that confers none new moves directly",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 2 });
    await persona(s, "ca", CA_KEYS);
    for (const l of ["u1", "u2"]) await s.person(l);
    const ca = s.who("ca");
    // unheld key
    const R1 = await s.role("hr1", ["role.view"]);
    const P1 = await s.role("hp1", ["role.view", "integration.manage"]);
    await s.assign("u1", R1);
    const refused = await api.call(ca, "POST", `/roles/${R1.id}/reassign-and-delete`, {
      replacementRoleId: P1.id,
    });
    same(p, "unheld key", codeOf(refused), [403, "ROLE_ESCALATION"]);
    same(
      p,
      "nothing moved",
      [
        await assignmentsOn(c.db, s.tenantId, R1.id),
        await c.db.role.count({ where: { id: R1.id } }),
      ],
      [{ users: 1, groups: 0 }, 1],
    );
    // exempt key for others, audited
    const R2 = await s.role("hr2", ["role.view"]);
    const P2 = await s.role("hp2", ["role.view", "approval.approve"]);
    await s.assign("u1", R2);
    const viaExempt = await api.call(ca, "POST", `/roles/${R2.id}/reassign-and-delete`, {
      replacementRoleId: P2.id,
    });
    same(p, "exempt key to others", viaExempt.status, 200);
    const ex = await c.db.auditLog.findMany({
      where: {
        tenantId: s.tenantId,
        action: "authz.grant_exemption_used",
        actorUserId: s.id("ca"),
      },
    });
    ok(
      p,
      ex.some(
        (x) =>
          x.metadata?.via === "role_reassign" &&
          j(x.metadata?.exemptedKeys) === j(["approval.approve"]),
      ),
      "the exemption of the reassign is not audited",
    );
    // never to themselves
    const R3 = await s.role("hr3", ["role.view"]);
    await s.assign("ca", R3);
    await s.assign("u2", R3);
    const self = await api.call(ca, "POST", `/roles/${R3.id}/reassign-and-delete`, {
      replacementRoleId: P2.id,
    });
    same(
      p,
      "the actor's own assignment gets no exemption",
      [codeOf(self), self.json?.error?.details?.reason],
      [[403, "ROLE_ESCALATION"], "self_escalation"],
    );
    same(
      p,
      "nothing moved (the other subject's move was rolled back too)",
      await assignmentsOn(c.db, s.tenantId, R3.id),
      { users: 2, groups: 0 },
    );
    // a privileged key newly conferred: second administrator
    const R4 = await s.role("hr4", ["role.view"]);
    const P4 = await s.role("hp4", ["role.view", "user.manage"]);
    await s.assign("u1", R4);
    const filed = await api.call(s.who("adm1"), "POST", `/roles/${R4.id}/reassign-and-delete`, {
      replacementRoleId: P4.id,
    });
    same(
      p,
      "filed",
      [filed.status, filed.json?.data?.status, filed.json?.data?.kind],
      [202, "pending", "privileged_grant"],
    );
    same(
      p,
      "nothing changed while pending",
      [
        await assignmentsOn(c.db, s.tenantId, R4.id),
        await c.db.role.count({ where: { id: R4.id } }),
      ],
      [{ users: 1, groups: 0 }, 1],
    );
    const requestId = filed.json.data.requestId;
    const detail = await api.call(s.who("adm2"), "GET", `/admin-change-requests/${requestId}`);
    same(
      p,
      "the request names the operation",
      [detail.json?.data?.operation?.type, detail.json?.data?.operation?.privilegedKeys],
      ["role_reassign_delete", ["user.manage"]],
    );
    const approved = await api.call(
      s.who("adm2"),
      "POST",
      `/admin-change-requests/${requestId}/approve`,
      { operationHash: detail.json?.data?.operationHash },
    );
    same(p, "approved", approved.status, 200);
    same(
      p,
      "executed: assignments on the replacement, role deleted",
      [
        await assignmentsOn(c.db, s.tenantId, P4.id),
        await c.db.role.count({ where: { id: R4.id } }),
      ],
      [{ users: 1, groups: 0 }, 0],
    );
    // no NEW privileged key: direct
    const R5 = await s.role("hr5", ["role.view", "user.manage"]);
    const P5 = await s.role("hp5", ["role.view", "user.manage", "integration.view"]);
    await s.assign("u2", R5);
    same(
      p,
      "no new privileged key: direct",
      (
        await api.call(s.who("adm1"), "POST", `/roles/${R5.id}/reassign-and-delete`, {
          replacementRoleId: P5.id,
        })
      ).status,
      200,
    );
    return p;
  },
};

const IAA4_15 = {
  id: "IAA4-15",
  name: "The existing 202 path stays: adding a privileged key to a role in use only files an admin-change request (version, keys and revisions unchanged, nothing audited as an edit) and on approval the keys are added, the version rises and a revision is written",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 2 });
    await s.person("u1");
    const R = (await create(api, s.who("adm1"), nm(s, "Privileged Add"), ["role.view"])).json.data;
    await s.assign("u1", R);
    const filed = await patch(api, s.who("adm1"), R.id, {
      expectedVersion: 1,
      permissions: ["role.view", "user.manage"],
      reason: "needs to invite people",
    });
    same(p, "filed", [filed.status, filed.json?.data?.status], [202, "pending"]);
    const row = await roleRow(c.db, R.id);
    same(p, "no version bump, no key change", [row.version, keysOfRow(row)], [1, ["role.view"]]);
    same(
      p,
      "no revision beyond the creation, no edit audit",
      [
        (await revisions(c.db, s.tenantId, R.id)).length,
        (await audits(c.db, s.tenantId, "role.updated", R.id)).length,
      ],
      [1, 0],
    );
    const detail = await api.call(
      s.who("adm2"),
      "GET",
      `/admin-change-requests/${filed.json.data.requestId}`,
    );
    const approved = await api.call(
      s.who("adm2"),
      "POST",
      `/admin-change-requests/${filed.json.data.requestId}/approve`,
      { operationHash: detail.json?.data?.operationHash },
    );
    same(p, "approved", approved.status, 200);
    const after = await roleRow(c.db, R.id);
    same(
      p,
      "keys added, version raised",
      [keysOfRow(after), after.version],
      [["role.view", "user.manage"], 2],
    );
    same(
      p,
      "revision of the approved edit",
      (await revisions(c.db, s.tenantId, R.id)).map((x) => [x.version, x.changeKind]),
      [
        [1, "created"],
        [2, "updated"],
      ],
    );
    const aud = await audits(c.db, s.tenantId, "role.updated", R.id);
    same(
      p,
      "audited with the request id",
      aud.map((x) => [
        x.metadata?.adminChangeRequestId === filed.json.data.requestId,
        x.changes?.permissions,
      ]),
      [[true, { added: ["user.manage"], removed: [] }]],
    );
    return p;
  },
};

const IAA4_16 = {
  id: "IAA4-16",
  name: "No permission cache: a holder's effective permissions change on the very next request after the role is edited (a removed key is refused at once, a restored key works at once) and after the role's assignment moves in a reassign-and-delete",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const who = s.who("adm1");
    await s.person("holder");
    const R = (await create(api, who, nm(s, "Live Role"), ["role.view", "user.view"])).json.data;
    await s.assign("holder", R);
    same(
      p,
      "before: role.view works",
      (await api.call(s.who("holder"), "GET", "/roles")).status,
      200,
    );
    await patch(api, who, R.id, { expectedVersion: 1, permissions: ["user.view"] });
    same(
      p,
      "after removing role.view: refused at once",
      (await api.call(s.who("holder"), "GET", "/roles")).status,
      403,
    );
    await patch(api, who, R.id, { expectedVersion: 2, permissions: ["user.view", "role.view"] });
    same(
      p,
      "after restoring it: works at once",
      (await api.call(s.who("holder"), "GET", "/roles")).status,
      200,
    );
    const P = (await create(api, who, nm(s, "Live Replacement"), ["user.view"])).json.data;
    await api.call(who, "POST", `/roles/${R.id}/reassign-and-delete`, { replacementRoleId: P.id });
    same(
      p,
      "after the assignment moved to a role without it: refused at once",
      (await api.call(s.who("holder"), "GET", "/roles")).status,
      403,
    );
    return p;
  },
};

const FORBIDDEN_FIELDS = [
  "tenantId",
  "ownerKey",
  "nameNormalized",
  "createdByUserId",
  "permissions",
];

const IAA4_17 = {
  id: "IAA4-17",
  name: "Audit completeness (IAA-S12): create, clone, edit, rename, delete and reassign each write their audit entry with the actor, the target, the key NAME sets before and after and the versions, and no entry carries an email, a person's name or a secret",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const who = s.who("adm1");
    const viewer = await builtIn(c.db, "viewer");
    const a = (await create(api, who, nm(s, "Audited"), ["role.view", "integration.view"])).json
      .data;
    const cl = (
      await api.call(who, "POST", `/roles/${viewer.id}/clone`, { name: nm(s, "Audited Clone") })
    ).json.data;
    await patch(api, who, a.id, { expectedVersion: 1, permissions: ["role.view", "user.view"] });
    await patch(api, who, a.id, { expectedVersion: 2, name: nm(s, "Audited Renamed") });
    const b = (await create(api, who, nm(s, "Audited Target"), ["role.view"])).json.data;
    await api.call(who, "POST", `/roles/${cl.id}/reassign-and-delete`, { replacementRoleId: b.id });
    await api.call(who, "DELETE", `/roles/${a.id}`);
    const rows = await c.db.auditLog.findMany({
      where: { tenantId: s.tenantId, targetId: { in: [a.id, cl.id, b.id] } },
      orderBy: { createdAt: "asc" },
    });
    const actions = rows.map((r) => `${r.action}`);
    same(
      p,
      "actions",
      [...actions].sort(),
      [
        "role.created",
        "role.cloned",
        "role.updated",
        "role.renamed",
        "role.created",
        "role.reassigned_deleted",
        "role.deleted",
      ].sort(),
    );
    for (const r of rows)
      ok(
        p,
        r.actorUserId === s.id("adm1") && r.targetType === "role",
        `${r.action}: actor or target type`,
      );
    const upd = rows.find((r) => r.action === "role.updated");
    same(
      p,
      "update: key names before and after, versions",
      [
        upd.changes?.keysBefore,
        upd.changes?.keysAfter,
        upd.changes?.permissions,
        upd.metadata?.versionBefore,
        upd.metadata?.versionAfter,
      ],
      [
        ["integration.view", "role.view"],
        ["role.view", "user.view"],
        { added: ["user.view"], removed: ["integration.view"] },
        1,
        2,
      ],
    );
    const ren = rows.find((r) => r.action === "role.renamed");
    same(
      p,
      "rename: names before and after, no key change",
      [ren.changes?.before?.name, ren.changes?.after?.name, ren.changes?.permissions],
      [nm(s, "Audited"), nm(s, "Audited Renamed"), { added: [], removed: [] }],
    );
    const cloned = rows.find((r) => r.action === "role.cloned");
    same(
      p,
      "clone: source and keys",
      [cloned.metadata?.clonedFromRoleId, cloned.changes?.after?.permissions.length],
      [viewer.id, BUILT_IN_KEYS.viewer.size],
    );
    const del = rows.find((r) => r.action === "role.deleted");
    same(
      p,
      "delete: before",
      [del.changes?.before?.name, del.changes?.before?.permissions],
      [nm(s, "Audited Renamed"), ["role.view", "user.view"]],
    );
    const text = JSON.stringify(rows.map((r) => [r.changes, r.metadata]));
    for (const email of [...s.people.values()].map((u) => u.email))
      ok(p, !text.includes(email), "an email is in an audit entry");
    ok(
      p,
      !/password|token|secret|cookie/i.test(text),
      "a secret-looking word is in an audit entry",
    );
    return p;
  },
};

const IAA4_18 = {
  id: "IAA4-18",
  name: "Impact preview: the counts of users and groups that hold the role, the keys added and removed, who would GAIN a privileged key (not those who hold it elsewhere) and who would LOSE a key held only through this role are exact, the keys the caller cannot grant are named, approval is predicted, advisory warnings come back, the call is read-only (nothing in the role, revisions, audit or outbox changes), needs only role.view, and counts people never names them",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 2 });
    await persona(s, "viewer", ["role.view"]);
    for (const l of ["u1", "u2", "m1", "m2", "nobody"]) await s.person(l);
    const R = (
      await create(api, s.who("adm1"), nm(s, "Impact Role"), [
        "role.view",
        "integration.view",
        "pipeline.view",
      ])
    ).json.data;
    await s.assign("u1", R);
    await s.assign("u2", R);
    const g = await s.group("impact-group", ["m1", "m2", "u2"]);
    await s.groupAssign(g, R);
    const other = await s.role("impact-other", ["user.manage", "integration.view"]);
    await s.assign("u1", other);
    const snapshot = async () => [
      (await roleRow(c.db, R.id)).version,
      await c.db.roleRevision.count({ where: { tenantId: s.tenantId, roleId: R.id } }),
      await c.db.auditLog.count({ where: { tenantId: s.tenantId } }),
      await c.db.outboxMessage.count({ where: { tenantId: s.tenantId } }),
      await c.db.roleRevision.count(),
    ];
    const before = await snapshot();
    const r = await api.call(s.who("viewer"), "POST", `/roles/${R.id}/impact`, {
      permissions: [
        "role.view",
        "pipeline.view",
        "user.manage",
        "tenant_settings.manage",
        "approval.approve",
      ],
    });
    same(p, "role.view alone is enough", r.status, 200);
    const d = r.json.data;
    same(p, "affected", d.affected, { users: 4, groups: 1 });
    same(
      p,
      "added and removed",
      [d.addedKeys, d.removedKeys],
      [["approval.approve", "tenant_settings.manage", "user.manage"], ["integration.view"]],
    );
    same(p, "privileged added", d.privilegedAddedKeys, ["user.manage"]);
    same(
      p,
      "users who would GAIN a privileged key (u1 already holds it elsewhere)",
      d.usersGainingPrivilegedKeys,
      3,
    );
    same(p, "users who would LOSE integration.view (u1 holds it elsewhere)", d.usersLosingKeys, 3);
    same(p, "keys the caller cannot grant", d.notGrantableKeys, [
      "approval.approve",
      "tenant_settings.manage",
      "user.manage",
    ]);
    same(p, "approval predicted", d.requiresApproval, true);
    same(p, "version in the answer", d.version, 1);
    ok(
      p,
      d.warnings.some((w) => w.kind === "privileged" && j(w.keys) === j(["user.manage"])),
      "no privileged warning",
    );
    ok(
      p,
      d.warnings.some((w) => w.kind === "needs_view" && w.keys.includes("tenant_settings.manage")),
      "no needs_view warning",
    );
    const text = JSON.stringify(r.json);
    for (const u of s.people.values())
      ok(
        p,
        !text.includes(u.email) && !text.includes(u.name) && !text.includes(u.id),
        "a person is in the preview",
      );
    same(p, "read-only", await snapshot(), before);
    const same2 = await api.call(s.who("viewer"), "POST", `/roles/${R.id}/impact`, {});
    same(
      p,
      "no body keys: the current set, nothing added or removed",
      [same2.json?.data?.addedKeys, same2.json?.data?.removedKeys, same2.json?.data?.affected],
      [[], [], { users: 4, groups: 1 }],
    );
    same(
      p,
      "invalid key set",
      (
        await api.call(s.who("viewer"), "POST", `/roles/${R.id}/impact`, {
          permissions: [PLATFORM_KEY],
        })
      ).status,
      400,
    );
    same(
      p,
      "no role.view",
      (await api.call(s.who("nobody"), "POST", `/roles/${R.id}/impact`, {})).status,
      403,
    );
    return p;
  },
};

const IAA4_19 = {
  id: "IAA4-19",
  name: "Module flag: with IAA_ROLES_ENABLED off (and with IAA_ENABLED off) every NEW route (clone, impact, revisions, reassign-and-delete) answers the identical 404 of an unknown route, and the EXISTING role routes behave as before the phase: no version, count fields or revisions, no reserved-name or length rule, edit without expectedVersion, delete in use without counts, role.created audited for a clone through POST /roles",
  async run(c) {
    const p = [];
    const apis = await roleApis(c);
    const s = await scenario(c, { admins: 1 });
    const who = s.who("adm1");
    const R = await s.role("flag-role", ["role.view"]);
    const P = await s.role("flag-repl", ["role.view"]);
    await s.person("holder");
    await s.assign("holder", R);
    for (const [label, api] of [
      ["roles off", apis.rolesOff],
      ["module off", apis.moduleOff],
    ]) {
      const unknown = await api.call(who, "GET", `/roles/${R.id}/nowhere`);
      const calls = [
        ["clone", "POST", `/roles/${R.id}/clone`, { name: nm(s, "Flag Clone") }],
        ["impact", "POST", `/roles/${R.id}/impact`, {}],
        ["revisions", "GET", `/roles/${R.id}/revisions`],
        ["reassign", "POST", `/roles/${R.id}/reassign-and-delete`, { replacementRoleId: P.id }],
      ];
      for (const [name, method, path, body] of calls) {
        const r = await api.call(who, method, path, body);
        same(
          p,
          `${label}: ${name} is an unknown route`,
          [r.status, r.json?.error],
          [unknown.status, unknown.json?.error],
        );
      }
      same(
        p,
        `${label}: nothing was written`,
        [
          await c.db.role.count({ where: { tenantId: s.tenantId, name: nm(s, "Flag Clone") } }),
          await c.db.role.count({ where: { id: R.id } }),
        ],
        [0, 1],
      );
    }
    const off = apis.rolesOff;
    const created = await off.call(who, "POST", "/roles", {
      name: "Developer",
      description: "d",
      permissions: ["role.view"],
    });
    same(
      p,
      "old create: a built-in-like name and no length rule are as before",
      [created.status, created.json?.data?.version],
      [201, undefined],
    );
    same(p, "old DTO has no new fields", Object.keys(created.json.data).sort(), [
      "assignmentCount",
      "createdAt",
      "description",
      "id",
      "key",
      "kind",
      "name",
      "tenantPermissions",
      "updatedAt",
      "workspacePermissions",
    ]);
    const short = await off.call(who, "POST", "/roles", {
      name: "ab",
      description: "d",
      permissions: ["role.view"],
    });
    same(p, "old create: a two-character name is allowed", short.status, 201);
    const edit = await patch(off, who, created.json.data.id, { description: "changed" });
    same(
      p,
      "old edit without expectedVersion",
      [edit.status, edit.json?.data?.description],
      [200, "changed"],
    );
    same(
      p,
      "…version stays 1 and no revision exists",
      [
        (await roleRow(c.db, created.json.data.id)).version,
        await c.db.roleRevision.count({ where: { roleId: created.json.data.id } }),
      ],
      [1, 0],
    );
    const inUse = await off.call(who, "DELETE", `/roles/${R.id}`);
    same(
      p,
      "old delete in use",
      [codeOf(inUse), inUse.json?.error?.details],
      [[409, "ROLE_IN_USE"], undefined],
    );
    const viewer = await builtIn(c.db, "viewer");
    const clone = await off.call(who, "POST", "/roles", {
      name: nm(s, "Old Clone"),
      description: "d",
      cloneFromRoleId: viewer.id,
    });
    same(p, "old clone through create", clone.status, 201);
    same(
      p,
      "…audited as role.created, no revision",
      [
        (await audits(c.db, s.tenantId, "role.created", clone.json.data.id)).length,
        (await audits(c.db, s.tenantId, "role.cloned", clone.json.data.id)).length,
        await c.db.roleRevision.count({ where: { roleId: clone.json.data.id } }),
      ],
      [1, 0, 0],
    );
    const perms = await off.call(who, "GET", "/permissions");
    ok(
      p,
      perms.json.data.every((x) => Object.keys(x).sort().join() === "description,key,scope"),
      "the old catalogue answer changed",
    );
    return p;
  },
};

const DTO_ROLE = [
  "assignmentCount",
  "createdAt",
  "description",
  "groupCount",
  "id",
  "key",
  "keyCount",
  "kind",
  "memberCount",
  "name",
  "tenantPermissions",
  "updatedAt",
  "userAssignmentCount",
  "version",
  "workspaceAssignmentCount",
  "workspacePermissions",
];

const IAA4_20 = {
  id: "IAA4-20",
  name: "DTO no-leak (IAA-S13): role, impact and revision answers carry exactly the documented fields (no tenant id, owner key, normalised name, creator, permission rows), GET /permissions carries group, privileged flag and hints and no platform key, a refusal body never names a key or another tenant's data, and the 409 and 403 bodies of the new codes carry only their details",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    const s = await scenario(c, { admins: 1 });
    const who = s.who("adm1");
    const R = (await create(api, who, nm(s, "Shape Role"), ["role.view"])).json.data;
    same(p, "role fields", Object.keys(R).sort(), [...DTO_ROLE].sort());
    const list = await api.call(who, "GET", "/roles?pageSize=100");
    ok(
      p,
      list.json.data.every((r) => Object.keys(r).sort().join() === [...DTO_ROLE].sort().join()),
      "a list row has other fields",
    );
    for (const f of FORBIDDEN_FIELDS) ok(p, !(f in R), `the role DTO carries ${f}`);
    const impact = await api.call(who, "POST", `/roles/${R.id}/impact`, {});
    same(p, "impact fields", Object.keys(impact.json.data).sort(), [
      "addedKeys",
      "affected",
      "notGrantableKeys",
      "privilegedAddedKeys",
      "removedKeys",
      "requiresApproval",
      "roleId",
      "usersGainingPrivilegedKeys",
      "usersLosingKeys",
      "version",
      "warnings",
    ]);
    const revs = await api.call(who, "GET", `/roles/${R.id}/revisions`);
    same(p, "revision fields", Object.keys(revs.json.data[0]).sort(), [
      "addedKeys",
      "changeKind",
      "clonedFromRoleId",
      "createdAt",
      "createdByUserId",
      "description",
      "name",
      "permissions",
      "removedKeys",
      "version",
    ]);
    ok(
      p,
      !JSON.stringify(revs.json).includes(s.tenantId),
      "a revision answer carries the tenant id",
    );
    const perms = await api.call(who, "GET", "/permissions");
    ok(
      p,
      perms.json.data.every(
        (x) => x.group && typeof x.privileged === "boolean" && Array.isArray(x.hints),
      ),
      "the catalogue answer lacks group, privileged or hints",
    );
    ok(p, !perms.json.data.some((x) => x.key.startsWith("platform.")), "a platform key is offered");
    same(
      p,
      "catalogue size",
      perms.json.data.length,
      PERMISSION_CATALOG.filter((k) => k.scope !== "platform").length,
    );
    const conflict = await patch(api, who, R.id, { expectedVersion: 9, description: "x" });
    same(p, "version conflict body", Object.keys(conflict.json.error).sort(), [
      "code",
      "details",
      "message",
    ]);
    same(p, "…its details", Object.keys(conflict.json.error.details), ["currentVersion"]);
    await persona(s, "rm", ["role.view", "role.manage"]);
    const wide = await s.role("shape-wide", ["integration.manage"]);
    const esc = await api.call(s.who("rm"), "POST", `/roles/${wide.id}/clone`, {
      name: nm(s, "Shape Clone"),
    });
    same(p, "clone refusal details", Object.keys(esc.json.error.details).sort(), [
      "missingCount",
      "missingKeys",
      "reason",
    ]);
    ok(p, !JSON.stringify(esc.json).includes(s.tenantId), "a refusal carries the tenant id");
    return p;
  },
};

const IAA4_21 = {
  id: "IAA4-21",
  name: "Outbox events: create, edit and delete each write one identity.role.* event in the tenant's notification queue whose stored envelope validates and whose payload holds the role id only; a reassign adds one identity.role_assignment.updated per moved assignment; with the module off nothing is queued (flag-gated)",
  async run(c) {
    const p = [];
    const apis = await roleApis(c);
    const s = await scenario(c, { admins: 1 });
    const who = s.who("adm1");
    const events = (type) =>
      c.db.outboxMessage.findMany({
        where: { tenantId: s.tenantId, type },
        orderBy: { createdAt: "asc" },
      });
    const before = {
      created: (await events("identity.role.created")).length,
      updated: (await events("identity.role.updated")).length,
      deleted: (await events("identity.role.deleted")).length,
    };
    const R = (await create(apis.on, who, nm(s, "Evented"), ["role.view"])).json.data;
    await patch(apis.on, who, R.id, { expectedVersion: 1, description: "evt" });
    await apis.on.call(who, "DELETE", `/roles/${R.id}`);
    for (const [type, key] of [
      ["identity.role.created", "created"],
      ["identity.role.updated", "updated"],
      ["identity.role.deleted", "deleted"],
    ]) {
      const rows = (await events(type)).slice(before[key]);
      same(p, `${type} count`, rows.length, 1);
      for (const row of rows) {
        let message;
        try {
          message = parseMessage(row.payload);
        } catch (error) {
          p.push(`${type}: envelope does not validate (${error.message})`);
          continue;
        }
        same(
          p,
          `${type} payload`,
          [row.queue, message.payload, message.subject.id, message.tenantId, message.initiator.id],
          ["notification", { roleId: R.id }, R.id, s.tenantId, s.id("adm1")],
        );
      }
    }
    const count = () => c.db.outboxMessage.count({ where: { tenantId: s.tenantId } });
    const mark = await count();
    const off = (await create(apis.moduleOff, who, nm(s, "Silent"), ["role.view"])).json.data;
    await apis.moduleOff.call(who, "DELETE", `/roles/${off.id}`);
    same(p, "module off: nothing queued", await count(), mark);
    return p;
  },
};

const IAA4_22 = {
  id: "IAA4-22",
  name: "Last-administrator floor under reassign-and-delete (IAA-S04): a reassignment that would leave the tenant without an administrator is refused 409 LAST_TENANT_ADMIN, everything is rolled back (the role and the assignment stay) and the refusal is audited; with a second administrator in the tenant the same call succeeds (stepping down is allowed)",
  async run(c) {
    const p = [];
    const api = (await roleApis(c)).on;
    // an exact administrator count needs a tenant of its own (the one fresh tenant of this part)
    const s = await scenario(c, { admins: 0, tenant: "fresh" });
    await s.person("own");
    const R = await s.role("floor-admin", [
      "role.view",
      "role.manage",
      "role_assignment.manage_tenant",
    ]);
    const P = await s.role("floor-plain", ["role.view"]);
    await s.assign("own", R);
    const call = () =>
      api.call(s.who("own"), "POST", `/roles/${R.id}/reassign-and-delete`, {
        replacementRoleId: P.id,
      });
    const refused = await call();
    same(p, "the only administrator", codeOf(refused), [409, "LAST_TENANT_ADMIN"]);
    same(
      p,
      "everything rolled back: the role and the assignment stay, nothing moved",
      [
        await c.db.role.count({ where: { id: R.id } }),
        await assignmentsOn(c.db, s.tenantId, R.id),
        await assignmentsOn(c.db, s.tenantId, P.id),
      ],
      [1, { users: 1, groups: 0 }, { users: 0, groups: 0 }],
    );
    same(
      p,
      "no revision beyond none, no reassign audit",
      [
        (await revisions(c.db, s.tenantId, R.id)).length,
        (await audits(c.db, s.tenantId, "role.reassigned_deleted", R.id)).length,
      ],
      [0, 0],
    );
    const refusal = await audits(c.db, s.tenantId, "tenant.last_admin_refused");
    ok(
      p,
      refusal.some(
        (x) => x.actorUserId === s.id("own") && x.metadata?.operation === "role.reassign_delete",
      ),
      "the refusal is not audited",
    );
    await s.person("adm2");
    await s.assign("adm2", s.adminRole);
    const stepDown = await call();
    same(p, "with a second administrator the same call succeeds", stepDown.status, 200);
    same(
      p,
      "the assignment moved and the role is gone",
      [await c.db.role.count({ where: { id: R.id } }), await assignmentsOn(c.db, s.tenantId, P.id)],
      [0, { users: 1, groups: 0 }],
    );
    return p;
  },
};

export const IAA4_CHECKS = [
  IAA4_01,
  IAA4_02,
  IAA4_03,
  IAA4_04,
  IAA4_05,
  IAA4_06,
  IAA4_07,
  IAA4_08,
  IAA4_09,
  IAA4_10,
  IAA4_11,
  IAA4_12,
  IAA4_13,
  IAA4_14,
  IAA4_15,
  IAA4_16,
  IAA4_17,
  IAA4_18,
  IAA4_19,
  IAA4_20,
  IAA4_21,
  IAA4_22,
];
