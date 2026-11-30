import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createOutboxRepository } from "@qmentisai/db";
import { createOutbox } from "@qmentisai/infra";
import { WORKSPACE_ADMINISTRATOR_KEYS } from "@qmentisai/shared";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import { AppError, NotFoundError } from "../../../../src/errors/app-error.js";
import { createWorkspaceBodySchema } from "../../../../src/modules/workspaces/schemas/index.js";
import { createWorkspaceRepository } from "../../../../src/modules/workspaces/repositories/index.js";
import { createWorkspaceService } from "../../../../src/modules/workspaces/services/index.js";
import {
  accessApis,
  actorOf,
  auditRows,
  credentialService,
  data,
  freshTenant,
  hex,
  identityService,
  inRolledBack,
  ok,
  resetAccessPolicy,
  same,
  scenario,
  silent,
  sorted,
  trial,
  usersService,
  writeRawAccessPolicy,
} from "./iaa-aa-world.js";

/**
 * Part IAAZ (Phase 4 fix, docs/modules/identity-access-admin/AS_BUILT_P4C.md): the accept window anchored to the ISSUANCE of the invitation and the
 * verified, audited workspace-creation exemption. The REAL services run over the suite's database; the database checks run inside transactions that are
 * rolled back. Tenants: the shared and B tenants of the IAA scenarios, the world tenant B, and the ONE fresh tenant of part IAAA (a real workspace is
 * created there, committed, and its policy neutralised again).
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../../../..");
const MIGRATION_1 =
  "packages/db/prisma/migrations/20261205100000_iaa_invitation_issued_at/migration.sql";
const MIGRATION_2 =
  "packages/db/prisma/migrations/20261205110000_iaa_workspace_owner_exemption/migration.sql";
const HOUR = 3_600_000;
const EXPIRY = "policy_privileged_expiry:";
const EXEMPTED = "workspace.owner_assignment_exempted";
const PASSWORD = () => `Zq-${hex(6)}-Ok-${hex(4)}`;

/** Splits a migration file into statements: `--` comments are dropped, a `$$ ... $$` body is kept whole (no other quoting in these files hides a `;`). */
function splitSql(sql) {
  const out = [];
  let cur = "";
  let inBody = false;
  for (let i = 0; i < sql.length;) {
    if (!inBody && sql.startsWith("--", i)) {
      const nl = sql.indexOf("\n", i);
      i = nl < 0 ? sql.length : nl;
    } else if (sql.startsWith("$$", i)) {
      inBody = !inBody;
      cur += "$$";
      i += 2;
    } else if (sql[i] === ";" && !inBody) {
      if (cur.trim()) out.push(cur.trim());
      cur = "";
      i += 1;
    } else {
      cur += sql[i];
      i += 1;
    }
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}
const applyMigration = async (tx, file) => {
  for (const statement of splitSql(readFileSync(path.join(ROOT, file), "utf8")))
    await tx.$executeRawUnsafe(statement);
};

/** Every source file (not tests, not migrations, not generated or installed code) under the given roots. */
function sourceFiles(roots) {
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      if (
        ["node_modules", "dist", "build", "test", "migrations", "generated", ".turbo"].includes(
          name,
        )
      )
        continue;
      const full = path.join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else if (/\.(js|jsx|mjs|cjs|sql)$/.test(name)) out.push(full);
    }
  };
  for (const root of roots) walk(path.join(ROOT, root));
  return out;
}
const SOURCE_ROOTS = [
  "apps/api/src",
  "apps/api/scripts",
  "apps/workers/src",
  "packages/db/src",
  "packages/db/prisma",
  "packages/infra/src",
  "packages/shared/src",
  "packages/contracts/src",
];
const rel = (file) => path.relative(ROOT, file).split(path.sep).join("/");
const filesContaining = (needle) =>
  sourceFiles(SOURCE_ROOTS)
    .filter((file) => readFileSync(file, "utf8").includes(needle))
    .map(rel)
    .sort();

const refused = (r) => !r.ok && r.message.includes(EXPIRY);
const caught = async (call) => {
  try {
    await call();
    return null;
  } catch (error) {
    return error;
  }
};

// ---------------------------------------------------------------------------------------------------------------------------------------------
// Fix 1: the accept window is anchored to the issuance of the invitation
// ---------------------------------------------------------------------------------------------------------------------------------------------

const IAAZ_01 = {
  id: "IAAZ-01",
  name: "Accept window anchored to the ISSUANCE of the invitation (SPEC IAA-104, AS_BUILT_P4C.md fix 1): the window of invitationAcceptWithinDays runs from the LATEST invite, re-invite (a removed member invited again) or resend (a new link) and from nothing else: on POST /me/invitations/{tenantId}/accept an invitation issued longer ago than N days is refused with the generic 404 and audited policy_accept_window, however fresh the membership's updated_at is; touching updated_at directly, editing the membership's other columns and the person's profile, and a status flip in SQL neither move nor extend the window (invitation_issued_at stays exactly as it was), a suspend or activate of an invited member is refused by the service (409) and cannot move it either; a resend re-arms the window (the person then accepts) and so does the re-invite of a removed member (whose old issuance was long past); on the setup-link redeem the anchor is the REDEEMED TOKEN's own created_at (immutable by a database trigger): a 60-hour-old link under a 2-day window answers the generic 400 INVITATION_INVALID, leaves the token pending, audited policy_accept_window via setup_link, even when the membership row is fresh and was touched, and a resent link redeems",
  async run(c) {
    const p = [];
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const actor = actorOf(s, "adm1");
    const users = usersService(c);
    const creds = credentialService(c);
    const identity = identityService(c);
    const mail = (label) => `${label}-${s.sfx}@corp.example.com`;
    const policy = (values) =>
      writeRawAccessPolicy(c.db, { tenantId: s.tenantId, userId: s.id("adm1"), values });
    const membership = (userId) =>
      c.db.tenantMembership.findFirst({ where: { tenantId: s.tenantId, userId } });
    const idOf = async (email) => (await c.db.user.findUnique({ where: { email } })).id;
    const setIssued = (userId, hours) =>
      c.db
        .$executeRaw`UPDATE tenant_memberships SET invitation_issued_at = now() - (${hours} * interval '1 hour') WHERE tenant_id = ${s.tenantId}::uuid AND user_id = ${userId}::uuid`;
    const accept = async (userId) => {
      const error = await caught(() =>
        identity.acceptInvitation({
          userId,
          tenantId: s.tenantId,
          requestId: "z1",
          ip: "127.0.0.1",
        }),
      );
      return error === null ? "accepted" : error instanceof NotFoundError ? 404 : String(error);
    };
    const denials = async (userId) =>
      (await auditRows(c, s.tenantId, "user.invitation_accept_denied"))
        .filter((r) => r.targetId === userId)
        .map((r) => [r.metadata?.reason, r.metadata?.via ?? null]);
    const linkToken = (issued) => new URL(issued.invitation.setupLink).hash.split("=")[1];
    const credsAgo = (hours) => credentialService(c, () => new Date(Date.now() - hours * HOUR));
    try {
      await policy({ invitationAcceptWithinDays: 3 });

      // ---- the accept route ----
      const before = Date.now();
      await users.invite(actor, { email: mail("u1"), name: "U1" });
      const u1 = await idOf(mail("u1"));
      const first = await membership(u1);
      ok(
        p,
        first.invitationIssuedAt !== null && first.invitationIssuedAt.getTime() >= before - 2000,
        "the invite stamps the issuance",
      );
      await setIssued(u1, 24 * 5); // five days ago: outside the 3-day window (updated_at stays fresh)
      const stamped = (await membership(u1)).invitationIssuedAt.getTime();
      ok(
        p,
        Date.now() - (await membership(u1)).updatedAt.getTime() < 10 * 60_000,
        "the membership's updated_at is fresh (the old anchor would have accepted)",
      );
      same(p, "issued 5 days ago, window 3 days: refused (generic 404)", await accept(u1), 404);
      same(p, "audited policy_accept_window", await denials(u1), [["policy_accept_window", null]]);

      // unrelated writes of the row never move or extend the window
      await c.db
        .$executeRaw`UPDATE tenant_memberships SET updated_at = now(), invited_by_user_id = ${s.id("adm2")}::uuid WHERE tenant_id = ${s.tenantId}::uuid AND user_id = ${u1}::uuid`;
      await c.db.user.update({ where: { id: u1 }, data: { name: `Renamed ${s.sfx}` } });
      await c.db
        .$executeRaw`UPDATE tenant_memberships SET status = 'suspended'::membership_status WHERE tenant_id = ${s.tenantId}::uuid AND user_id = ${u1}::uuid`;
      await c.db
        .$executeRaw`UPDATE tenant_memberships SET status = 'invited'::membership_status WHERE tenant_id = ${s.tenantId}::uuid AND user_id = ${u1}::uuid`;
      same(
        p,
        "touching updated_at, the inviter, the profile and flipping the status leave the issuance as it was",
        (await membership(u1)).invitationIssuedAt.getTime(),
        stamped,
      );
      same(p, "still refused after the unrelated writes", await accept(u1), 404);
      for (const to of ["suspended", "active"]) {
        const error = await caught(() => users.setStatus(actor, u1, to));
        same(
          p,
          `the service refuses to ${to === "active" ? "activate" : "suspend"} an invited member`,
          error instanceof AppError ? [error.statusCode, error.code] : String(error),
          [409, "CONFLICT"],
        );
      }
      same(
        p,
        "the issuance is untouched by those refusals",
        (await membership(u1)).invitationIssuedAt.getTime(),
        stamped,
      );

      // a resend re-arms
      const resendAt = Date.now();
      await creds.issue(actor, u1);
      ok(
        p,
        (await membership(u1)).invitationIssuedAt.getTime() >= resendAt - 2000,
        "a resend stamps a new issuance",
      );
      same(p, "after the resend the person accepts", await accept(u1), "accepted");

      // a re-invite of a removed member re-arms
      await users.invite(actor, { email: mail("u2"), name: "U2" });
      const u2 = await idOf(mail("u2"));
      await setIssued(u2, 24 * 10);
      await users.remove(actor, u2);
      const removed = await membership(u2);
      same(p, "a removed member keeps its old issuance", removed.status, "removed");
      ok(p, Date.now() - removed.invitationIssuedAt.getTime() > 9 * 24 * HOUR, "(ten days old)");
      const reinviteAt = Date.now();
      await users.invite(actor, { email: mail("u2"), name: "U2" });
      ok(
        p,
        (await membership(u2)).invitationIssuedAt.getTime() >= reinviteAt - 2000,
        "the re-invite stamps a new issuance",
      );
      same(p, "after the re-invite the person accepts", await accept(u2), "accepted");

      // ---- the setup-link redeem: the anchor is the redeemed token ----
      await policy({ invitationAcceptWithinDays: 2 });
      await users.invite(actor, { email: mail("u3"), name: "U3" });
      const u3 = await idOf(mail("u3"));
      const oldLink = await credsAgo(60).issue(actor, u3); // issued 60 hours ago: inside its own 72-hour life, outside the 2-day window
      await c.db
        .$executeRaw`UPDATE tenant_memberships SET invitation_issued_at = now(), updated_at = now() WHERE tenant_id = ${s.tenantId}::uuid AND user_id = ${u3}::uuid`;
      const denied = await caught(() =>
        creds.redeem({ token: linkToken(oldLink), password: PASSWORD(), ip: "127.0.0.1" }),
      );
      same(
        p,
        "a 60-hour-old link under a 2-day window: the generic failure although the membership row is fresh",
        denied instanceof AppError ? [denied.statusCode, denied.code] : String(denied),
        [400, "INVITATION_INVALID"],
      );
      same(
        p,
        "the token is still pending and the member still invited",
        [
          (
            await c.db.credentialSetupToken.findFirst({
              where: { tenantId: s.tenantId, userId: u3 },
              orderBy: { createdAt: "desc" },
            })
          ).status,
          (await membership(u3)).status,
        ],
        ["pending", "invited"],
      );
      same(p, "audited via the setup link", await denials(u3), [
        ["policy_accept_window", "setup_link"],
      ]);
      const fresh = await creds.issue(actor, u3);
      same(
        p,
        "a resent link redeems",
        await creds.redeem({ token: linkToken(fresh), password: PASSWORD(), ip: "127.0.0.1" }),
        { ok: true },
      );
      same(p, "and the member is active", (await membership(u3)).status, "active");
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
    }
    return p;
  },
};

const IAAZ_02 = {
  id: "IAAZ-02",
  name: "Only the invite, re-invite and resend paths write the issuance (AS_BUILT_P4C.md fix 1): a source scan finds invitationIssuedAt / invitation_issued_at in exactly the users repository (invite and re-invite upsert), the identity-admin repository (the resend), the platform tenant repository (the first administrator's invitation) and the identity repository (the READER of the accept route); the status-changing, removing and accepting repository functions never mention it; the users DTO invitedAt keeps its meaning (the membership's creation) and is unchanged by a resend and by a re-invite",
  async run(c) {
    const p = [];
    same(
      p,
      "the files that mention the issuance",
      filesContaining("nvitationIssuedAt")
        .concat(filesContaining("invitation_issued_at"))
        .filter((f, i, a) => a.indexOf(f) === i)
        .sort(),
      [
        "apps/api/src/modules/identity-admin/repositories/index.js",
        "apps/api/src/modules/identity/repositories/index.js",
        "apps/api/src/modules/platform-tenants/repositories/index.js",
        "apps/api/src/modules/users/repositories/index.js",
      ],
    );
    const usersRepository = readFileSync(
      path.join(ROOT, "apps/api/src/modules/users/repositories/index.js"),
      "utf8",
    );
    for (const fn of ["transition", "removeMembership"]) {
      const start = usersRepository.indexOf(`async ${fn}(`);
      const body = usersRepository.slice(start, usersRepository.indexOf("\n    },", start) + 8);
      ok(
        p,
        start > 0 && !body.includes("nvitationIssuedAt"),
        `users repository ${fn} does not write it`,
      );
    }
    const identityRepository = readFileSync(
      path.join(ROOT, "apps/api/src/modules/identity/repositories/index.js"),
      "utf8",
    );
    const accepting = identityRepository.slice(
      identityRepository.indexOf("async acceptInvitation("),
      identityRepository.indexOf("async loadAcceptanceBinding("),
    );
    ok(
      p,
      accepting.length > 0 && !accepting.includes("nvitationIssuedAt"),
      "accepting does not write it",
    );

    // the DTO keeps its meaning
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const actor = actorOf(s, "adm1");
    const users = usersService(c);
    const creds = credentialService(c);
    const email = `dto-${s.sfx}@corp.example.com`;
    await users.invite(actor, { email, name: "Dto" });
    const id = (await c.db.user.findUnique({ where: { email } })).id;
    const dto = async () => (await users.get(actor, id)).invitedAt;
    const createdAt = async () =>
      (
        await c.db.tenantMembership.findFirst({ where: { tenantId: s.tenantId, userId: id } })
      ).createdAt.toISOString();
    same(p, "invitedAt is the membership's creation", await dto(), await createdAt());
    await creds.issue(actor, id);
    same(p, "unchanged by a resend", await dto(), await createdAt());
    await users.remove(actor, id);
    await users.invite(actor, { email, name: "Dto" });
    same(p, "unchanged by a re-invite (the pre-existing meaning)", await dto(), await createdAt());
    return p;
  },
};

const IAAZ_03 = {
  id: "IAAZ-03",
  name: "The backfill and the migration 20261205100000_iaa_invitation_issued_at (AS_BUILT_P4C.md fix 1): applied a SECOND time to the suite's database (in a rolled-back transaction) it errors nowhere and, for rows left without an issuance, fills an INVITED membership with the created_at of its latest PENDING credential token of the SAME tenant (another tenant's token, a revoked token never counts), else with the membership's created_at; a membership of any other status keeps NULL; a row that already has an issuance is never overwritten; it changes no updated_at and fires no status trigger; a third pass changes nothing",
  async run(c) {
    const p = [];
    const tenantId = c.B.tenant.id;
    const otherTenantId = c.A.tenant.id;
    const adminUserId = c.B.user.id;
    const sfx = hex(4);
    await inRolledBack(c.db, async (tx) => {
      const exec = (strings, ...values) => tx.$executeRaw(strings, ...values);
      for (const [tenant, user] of [
        [tenantId, adminUserId],
        [otherTenantId, c.A.user.id],
      ])
        await tx.tenantMembership.upsert({
          where: { tenantId_userId: { tenantId: tenant, userId: user } },
          create: { tenantId: tenant, userId: user, status: "active", joinedAt: new Date() },
          update: { status: "active" },
        });
      const person = (label) =>
        tx.user.create({
          data: { email: `bf-${label}-${sfx}@example.test`, name: `${label} ${sfx}` },
        });
      const daysAgo = (n) => new Date(Date.now() - n * 24 * HOUR);
      const member = async (label, status, createdAt, tenant = tenantId) => {
        const user = await person(label);
        await tx.tenantMembership.create({
          data: { tenantId: tenant, userId: user.id, status, createdAt },
        });
        return user;
      };
      const token = (userId, tenant, creator, createdAt, status, hours = 24) =>
        exec`INSERT INTO credential_setup_tokens (id, tenant_id, user_id, purpose, email_normalized, token_hash, status, created_by_user_id, created_at, expires_at, revoked_at)
          VALUES (gen_random_uuid(), ${tenant}::uuid, ${userId}::uuid, 'set_password', 'x@example.test', md5(random()::text) || md5(random()::text), ${status}, ${creator}::uuid, ${createdAt}::timestamptz, ${new Date(createdAt.getTime() + hours * HOUR)}::timestamptz, ${status === "revoked" ? createdAt : null}::timestamptz)`;
      const withToken = await member("tok", "invited", daysAgo(9));
      await token(withToken.id, tenantId, adminUserId, daysAgo(5), "revoked"); // revoked: never counts
      await token(withToken.id, tenantId, adminUserId, daysAgo(2), "pending"); // the (only possible) pending one: the unique key allows one
      const otherTenantToken = await member("oth", "invited", daysAgo(8));
      await tx.tenantMembership.create({
        data: { tenantId: otherTenantId, userId: otherTenantToken.id, status: "invited" },
      });
      await token(otherTenantToken.id, otherTenantId, c.A.user.id, daysAgo(1), "pending"); // a token of ANOTHER tenant never counts
      const noToken = await member("not", "invited", daysAgo(7));
      const active = await member("act", "active", daysAgo(6));
      const removed = await member("rem", "removed", daysAgo(5));
      const preset = await member("pre", "invited", daysAgo(4));
      const presetAt = daysAgo(1);
      const mine = [withToken, otherTenantToken, noToken, active, removed, preset].map((u) => u.id);
      await exec`UPDATE tenant_memberships SET invitation_issued_at = NULL WHERE user_id = ANY (${mine}::uuid[]) AND tenant_id = ${tenantId}::uuid`;
      await exec`UPDATE tenant_memberships SET invitation_issued_at = ${presetAt} WHERE user_id = ${preset.id}::uuid AND tenant_id = ${tenantId}::uuid`;
      await exec`UPDATE tenant_memberships SET updated_at = ${daysAgo(30)} WHERE user_id = ANY (${mine}::uuid[]) AND tenant_id = ${tenantId}::uuid`;
      const read = async () => {
        const rows = await tx.tenantMembership.findMany({
          where: { tenantId, userId: { in: mine } },
        });
        return Object.fromEntries(
          rows.map((r) => [
            r.userId,
            [r.invitationIssuedAt?.getTime() ?? null, r.updatedAt.getTime()],
          ]),
        );
      };
      const t = async (u) =>
        (
          await tx.tenantMembership.findFirst({ where: { tenantId, userId: u.id } })
        ).createdAt.getTime();
      const pendingLatest = (
        await tx.credentialSetupToken.findMany({
          where: { tenantId, userId: withToken.id, status: "pending" },
          orderBy: { createdAt: "desc" },
        })
      )[0].createdAt.getTime();
      const run = async () => applyMigration(tx, MIGRATION_1);
      const pre = await read();
      await run();
      const once = await read();
      same(
        p,
        "an invited member with pending tokens: the latest pending token's created_at",
        once[withToken.id][0],
        pendingLatest,
      );
      same(
        p,
        "an invited member without a token (another tenant's token ignored): the membership's created_at",
        once[otherTenantToken.id][0],
        await t(otherTenantToken),
      );
      same(
        p,
        "an invited member without any token: the membership's created_at",
        once[noToken.id][0],
        await t(noToken),
      );
      same(p, "an active member keeps NULL", once[active.id][0], null);
      same(p, "a removed member keeps NULL", once[removed.id][0], null);
      same(p, "an existing issuance is never overwritten", once[preset.id][0], presetAt.getTime());
      same(
        p,
        "updated_at is untouched for every row",
        mine.map((id) => once[id][1]),
        mine.map((id) => pre[id][1]),
      );
      ok(
        p,
        mine.every((id) => Math.abs(once[id][1] - (Date.now() - 30 * 24 * HOUR)) < 3600_000),
        "(the thirty-day-old updated_at values survive the backfill)",
      );
      await run();
      same(p, "a further pass changes nothing", await read(), once);
      const column =
        await tx.$queryRaw`SELECT format_type(a.atttypid, a.atttypmod) AS type FROM pg_attribute a WHERE a.attrelid = 'tenant_memberships'::regclass AND a.attname = 'invitation_issued_at' AND NOT a.attisdropped`;
      same(
        p,
        "the column is a nullable timestamptz",
        column.map((r) => r.type),
        ["timestamp(6) with time zone"],
      );
    });
    return p;
  },
};

const IAAZ_04 = {
  id: "IAAZ-04",
  name: "Window isolation and the tenant without a policy (AS_BUILT_P4C.md fix 1): one person invited to two tenants has an independent issuance in each (a resend, a re-invite or the ageing of one never moves the other, and the same person is refused in the tenant whose window has passed and accepted in the other), a tenant with no stored access policy behaves exactly as before (an invitation issued 400 days ago still accepts, a resend works, nothing is audited as denied), and a 'no limit' policy value does the same",
  async run(c) {
    const p = [];
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const b = await scenario(c, { admins: 1, tenant: "B" });
    const actor = actorOf(s, "adm1");
    const actorB = actorOf(b, "adm1");
    const creds = credentialService(c);
    const identity = identityService(c);
    const person = await c.db.user.create({
      data: { email: `iso-${s.sfx}@corp.example.com`, name: `Iso ${s.sfx}` },
    });
    const invite = (tenantId, hoursAgo) =>
      c.db.tenantMembership.create({
        data: {
          tenantId,
          userId: person.id,
          status: "invited",
          invitationIssuedAt: new Date(Date.now() - hoursAgo * HOUR),
        },
      });
    const issued = async (tenantId) =>
      (
        await c.db.tenantMembership.findFirst({ where: { tenantId, userId: person.id } })
      ).invitationIssuedAt?.getTime();
    try {
      await resetAccessPolicy(c.db, s.tenantId);
      await resetAccessPolicy(c.db, b.tenantId);
      await invite(s.tenantId, 24 * 5);
      await invite(b.tenantId, 24 * 6);
      const bBefore = await issued(b.tenantId);
      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: { invitationAcceptWithinDays: 3 },
      });
      const attempt = async (tenantId) => {
        const error = await caught(() =>
          identity.acceptInvitation({
            userId: person.id,
            tenantId,
            requestId: "z4",
            ip: "127.0.0.1",
          }),
        );
        return error === null ? "accepted" : error instanceof NotFoundError ? 404 : String(error);
      };
      same(
        p,
        "tenant S has a 3-day window and issued 5 days ago: refused",
        await attempt(s.tenantId),
        404,
      );
      same(
        p,
        "the same person is accepted in tenant B (no policy, issued 6 days ago)",
        await attempt(b.tenantId),
        "accepted",
      );
      // resend in S: re-arms S only
      const sBefore = await issued(s.tenantId);
      await creds.issue(actor, person.id);
      ok(p, (await issued(s.tenantId)) > sBefore, "a resend in S moves S's issuance");
      same(p, "and leaves tenant B's issuance as it was", await issued(b.tenantId), bBefore);
      same(p, "after the resend S accepts too", await attempt(s.tenantId), "accepted");

      // a tenant with no stored policy: an invitation issued 400 days ago still accepts
      const old = await c.db.user.create({
        data: { email: `old-${s.sfx}@corp.example.com`, name: `Old ${s.sfx}` },
      });
      await c.db.tenantMembership.create({
        data: {
          tenantId: s.tenantId,
          userId: old.id,
          status: "invited",
          invitationIssuedAt: new Date(Date.now() - 400 * 24 * HOUR),
        },
      });
      await writeRawAccessPolicy(c.db, { tenantId: s.tenantId, userId: s.id("adm1"), values: {} });
      const deniedBefore = (await auditRows(c, s.tenantId, "user.invitation_accept_denied")).length;
      const oldAccept = await caught(() =>
        identity.acceptInvitation({
          userId: old.id,
          tenantId: s.tenantId,
          requestId: "z4b",
          ip: "127.0.0.1",
        }),
      );
      same(p, "no limit: a 400-day-old invitation accepts", oldAccept, null);
      same(
        p,
        "and nothing was audited as denied",
        (await auditRows(c, s.tenantId, "user.invitation_accept_denied")).length,
        deniedBefore,
      );
      // the tenant-B actor can not resend for tenant S's invitee (tenant scope of the resend)
      const crossed = await caught(() => creds.issue(actorB, old.id));
      ok(
        p,
        crossed instanceof NotFoundError,
        "a resend by another tenant's administrator is a 404",
      );
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
    }
    return p;
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------------------
// Fix 2: the workspace-creation exemption verifies itself
// ---------------------------------------------------------------------------------------------------------------------------------------------

const IAAZ_05 = {
  id: "IAAZ-05",
  name: "The 'created in this transaction' proof and the migration 20261205110000_iaa_workspace_owner_exemption (AS_BUILT_P4C.md fix 2): applied a second and third time (rolled back) it errors nowhere and leaves each object exactly once; workspaces.created_xact is a 64-bit xid8 (immune to xid wraparound, unlike xmin) set by the database to the current top-level transaction on every INSERT whatever the INSERT supplied, immutable afterwards (an UPDATE is refused); qm_workspace_created_in_current_transaction is TRUE for a workspace inserted by this transaction (also inside a released savepoint) and FALSE for any workspace of an earlier transaction and for an unknown id; the two helper functions are STABLE, SECURITY DEFINER with a fixed search_path",
  async run(c) {
    const p = [];
    const tenantId = c.B.tenant.id;
    const adminUserId = c.B.user.id;
    const sfx = hex(4);
    const oldWorkspaceId = c.B.ws[0].id;
    await inRolledBack(c.db, async (tx) => {
      const exec = (strings, ...values) => tx.$executeRaw(strings, ...values);
      await tx.tenantMembership.upsert({
        where: { tenantId_userId: { tenantId, userId: adminUserId } },
        create: { tenantId, userId: adminUserId, status: "active", joinedAt: new Date() },
        update: { status: "active" },
      });
      for (let pass = 0; pass < 2; pass += 1) {
        await applyMigration(tx, MIGRATION_1);
        await applyMigration(tx, MIGRATION_2);
      }
      const names = [
        "workspaces_created_xact_insert",
        "workspaces_created_xact_immutable",
        "user_role_assignments_privileged_expiry",
        "group_role_assignments_privileged_expiry",
      ];
      same(
        p,
        "each trigger exists exactly once after three passes",
        (
          await tx.$queryRaw`SELECT tgname, count(*)::int AS n FROM pg_trigger WHERE tgname = ANY (${names}::text[]) AND NOT tgisinternal GROUP BY tgname ORDER BY tgname`
        ).map((r) => [r.tgname, r.n]),
        names
          .slice()
          .sort()
          .map((n) => [n, 1]),
      );
      same(
        p,
        "created_xact is an xid8",
        (
          await tx.$queryRaw`SELECT format_type(a.atttypid, a.atttypmod) AS type FROM pg_attribute a WHERE a.attrelid = 'workspaces'::regclass AND a.attname = 'created_xact' AND NOT a.attisdropped`
        ).map((r) => r.type),
        ["xid8"],
      );
      same(
        p,
        "the helpers are STABLE and SECURITY DEFINER with a fixed search_path",
        (
          await tx.$queryRaw`SELECT proname, prosecdef, provolatile::text AS vol, array_to_string(proconfig, ',') AS config FROM pg_proc WHERE proname IN ('qm_workspace_created_in_current_transaction', 'qm_workspace_owner_assignment_shape') ORDER BY proname`
        ).map((r) => [r.proname, r.prosecdef, r.vol, r.config]),
        [
          ["qm_workspace_created_in_current_transaction", true, "s", "search_path=public, pg_temp"],
          ["qm_workspace_owner_assignment_shape", true, "s", "search_path=public, pg_temp"],
        ],
      );
      const created = await tx.workspace.create({
        data: { tenantId, name: `z5-${sfx}`, ownerUserId: adminUserId },
      });
      const probe = async (id) =>
        (
          await tx.$queryRaw`SELECT qm_workspace_created_in_current_transaction(${id}::uuid) AS here`
        )[0].here;
      same(p, "a workspace inserted by this transaction", await probe(created.id), true);
      same(
        p,
        "its created_xact equals the current transaction id",
        (
          await tx.$queryRaw`SELECT (created_xact = pg_current_xact_id()) AS same FROM workspaces WHERE id = ${created.id}::uuid`
        )[0].same,
        true,
      );
      same(p, "a workspace of an earlier transaction", await probe(oldWorkspaceId), false);
      same(p, "an unknown id", await probe(randomUUID()), false);
      // an INSERT cannot choose the value
      const forced = randomUUID();
      await exec`INSERT INTO workspaces (id, tenant_id, name, created_xact, updated_at) VALUES (${forced}::uuid, ${tenantId}::uuid, ${`z5f-${sfx}`}, '1'::xid8, now())`;
      same(
        p,
        "an INSERT that supplies another created_xact is overwritten with the current one",
        (
          await tx.$queryRaw`SELECT (created_xact = pg_current_xact_id()) AS same FROM workspaces WHERE id = ${forced}::uuid`
        )[0].same,
        true,
      );
      const rewrite = await trial(
        tx,
        () =>
          exec`UPDATE workspaces SET created_xact = '1'::xid8 WHERE id = ${oldWorkspaceId}::uuid`,
      );
      ok(
        p,
        !rewrite.ok && rewrite.message.includes("immutable"),
        "an UPDATE of created_xact is refused",
      );
      const same2 = await trial(
        tx,
        () =>
          exec`UPDATE workspaces SET created_xact = created_xact WHERE id = ${created.id}::uuid`,
      );
      same(p, "(writing the same value back is not a change)", same2.ok, true);
      // inside a released savepoint (the top-level id is what counts)
      await tx.$executeRawUnsafe("SAVEPOINT z5_sub");
      const sub = randomUUID();
      await exec`INSERT INTO workspaces (id, tenant_id, name, updated_at) VALUES (${sub}::uuid, ${tenantId}::uuid, ${`z5s-${sfx}`}, now())`;
      await tx.$executeRawUnsafe("RELEASE SAVEPOINT z5_sub");
      same(p, "a workspace inserted inside a released savepoint", await probe(sub), true);
      // a rolled back savepoint leaves nothing to match
      await tx.$executeRawUnsafe("SAVEPOINT z5_gone");
      const gone = randomUUID();
      await exec`INSERT INTO workspaces (id, tenant_id, name, updated_at) VALUES (${gone}::uuid, ${tenantId}::uuid, ${`z5g-${sfx}`}, now())`;
      await tx.$executeRawUnsafe("ROLLBACK TO SAVEPOINT z5_gone");
      same(p, "a workspace of a rolled-back savepoint", await probe(gone), false);
    });
    return p;
  },
};

/** Builds the world of the exemption matrix inside the rolled-back transaction `tx` (tenant B, Access policy privilegedAssignmentMaxDays 30). */
async function exemptionWorld(c, tx) {
  const tenantId = c.B.tenant.id;
  const adminUserId = c.B.user.id;
  const sfx = hex(4);
  const exec = (strings, ...values) => tx.$executeRaw(strings, ...values);
  await tx.tenantMembership.upsert({
    where: { tenantId_userId: { tenantId, userId: adminUserId } },
    create: { tenantId, userId: adminUserId, status: "active", joinedAt: new Date() },
    update: { status: "active" },
  });
  const other = await tx.user.create({
    data: { email: `z-other-${sfx}@example.test`, name: `Other ${sfx}` },
  });
  await tx.tenantMembership.create({
    data: { tenantId, userId: other.id, status: "active", joinedAt: new Date() },
  });
  const adminRole = await tx.role.findFirst({ where: { ownerKey: "built-in", key: "admin" } });
  const custom = (key, name, keys) =>
    tx.role.create({
      data: {
        tenantId,
        ownerKey: tenantId,
        key,
        name,
        kind: "custom",
        permissions: { create: keys.map((permissionKey) => ({ permissionKey, tenantId })) },
      },
    });
  const privilegedRole = await custom(`zpriv-${sfx}`, `ZPriv ${sfx}`, ["access_policy.manage"]);
  const lookAlike = await custom("admin", "Admin", ["access_policy.manage", "integration.view"]);
  const group = await tx.group.create({ data: { tenantId, name: `zgroup ${sfx}` } });
  const json = JSON.stringify({ privilegedAssignmentMaxDays: 30 });
  const n =
    await exec`UPDATE tenant_policies SET "values" = ${json}::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid AND domain = 'access'`;
  if (n === 0)
    await exec`INSERT INTO tenant_policies (tenant_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, 'access', ${json}::jsonb, ${adminUserId}::uuid)`;
  const workspace = (label) =>
    tx.workspace.create({
      data: { tenantId, name: `z-${label}-${sfx}`, ownerUserId: adminUserId },
    });
  const marker = (value) => exec`SELECT set_config('qm.assignment_exempt', ${value}, true)`;
  /** A raw INSERT of a user (or group) assignment; `expiryHours` null = no expiry. */
  const insert = (
    table,
    subject,
    roleId,
    {
      scope = "workspace",
      workspaceId = null,
      expiryHours = null,
      status = "active",
      tenant = tenantId,
    } = {},
  ) => {
    const column = table === "user" ? "user_id" : "group_id";
    const expiry =
      expiryHours === null ? "NULL" : `now() + ${Number(expiryHours)} * interval '1 hour'`;
    return tx.$executeRawUnsafe(
      `INSERT INTO ${table}_role_assignments (id, tenant_id, ${column}, role_id, scope_type, workspace_id, scope_key, status, expires_at, created_by_user_id, created_at, updated_at)
       VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, $4::assignment_scope, $5::uuid, $6, $7::assignment_status, ${expiry}, $8::uuid, now(), now())`,
      tenant,
      subject,
      roleId,
      scope,
      scope === "tenant" ? null : workspaceId,
      scope === "tenant" ? "tenant" : workspaceId,
      status,
      adminUserId,
    );
  };
  const exempted = async (workspaceId = null) =>
    await tx.$queryRaw`SELECT id, actor_user_id, metadata, target_type, target_id, workspace_id FROM audit_logs WHERE tenant_id = ${tenantId}::uuid AND action = ${EXEMPTED} AND (${workspaceId}::uuid IS NULL OR workspace_id = ${workspaceId}::uuid)`;
  return {
    tenantId,
    adminUserId,
    other,
    adminRole,
    privilegedRole,
    lookAlike,
    group,
    workspace,
    marker,
    insert,
    exempted,
    exec,
    sfx,
  };
}

const IAAZ_06 = {
  id: "IAAZ-06",
  name: "The workspace-creation exemption is VERIFIED by the trigger (AS_BUILT_P4C.md fix 2): with privilegedAssignmentMaxDays set and the marker qm.assignment_exempt = 'workspace_owner', ONLY the owner's built-in admin role at workspace scope, status active, INSERT into user_role_assignments, no expiry, on a workspace created in this transaction, is exempt, and writes exactly one workspace.owner_assignment_exempted audit row in the same transaction (workspace id, owner user id, role key, the limit that would have applied; actor = created_by; no email or name); every other shape is judged like any assignment and refused with policy_privileged_expiry: a GROUP assignment, TENANT scope, a custom privileged role (even one with the key 'admin' and the name 'Admin': the identity is the built-in owner and key, never a name), another user than the owner, a workspace that existed before this transaction (even with the owner set), an UPDATE that activates a suspended owner row, an expiry beyond the limit (one within it is judged normally and audits NOTHING), and the marker set to another value, to a different case, with a trailing space, to empty or not set at all; after the owner insert a second insert with another role or for another user is refused",
  async run(c) {
    const p = [];
    await inRolledBack(c.db, async (tx) => {
      const w = await exemptionWorld(c, tx);
      const shape = { scope: "workspace" };
      const fresh = await w.workspace("matrix");
      await w.marker("workspace_owner");
      const t = (fn) => trial(tx, fn);
      const mine = (extra = {}) => ({ ...shape, workspaceId: fresh.id, ...extra });

      // the non-system shapes, each refused while the marker is set
      same(
        p,
        "group table",
        refused(await t(() => w.insert("group", w.group.id, w.adminRole.id, mine()))),
        true,
      );
      same(
        p,
        "tenant scope",
        refused(
          await t(() => w.insert("user", w.adminUserId, w.adminRole.id, { scope: "tenant" })),
        ),
        true,
      );
      same(
        p,
        "a custom privileged role",
        refused(await t(() => w.insert("user", w.adminUserId, w.privilegedRole.id, mine()))),
        true,
      );
      same(
        p,
        "a custom role with the key 'admin' and the name 'Admin'",
        refused(await t(() => w.insert("user", w.adminUserId, w.lookAlike.id, mine()))),
        true,
      );
      same(
        p,
        "another user than the owner",
        refused(await t(() => w.insert("user", w.other.id, w.adminRole.id, mine()))),
        true,
      );
      same(
        p,
        "an expiry beyond the limit",
        refused(
          await t(() =>
            w.insert("user", w.adminUserId, w.adminRole.id, mine({ expiryHours: 24 * 90 })),
          ),
        ),
        true,
      );
      const withinLimit = { value: null };
      same(
        p,
        "an expiry within the limit is judged normally and passes",
        (
          await t(async () => {
            await w.insert("user", w.adminUserId, w.adminRole.id, mine({ expiryHours: 24 * 10 }));
            withinLimit.value = (await w.exempted(fresh.id)).length;
          })
        ).ok,
        true,
      );
      same(p, "...and wrote no exemption audit", withinLimit.value, 0);
      // a workspace that existed before this transaction, even with the owner set to the user
      const old = c.B.ws[0].id;
      await w.exec`UPDATE workspaces SET owner_user_id = ${w.adminUserId}::uuid WHERE id = ${old}::uuid`;
      same(
        p,
        "a workspace of an earlier transaction (owner set)",
        refused(
          await t(() =>
            w.insert("user", w.adminUserId, w.adminRole.id, {
              scope: "workspace",
              workspaceId: old,
            }),
          ),
        ),
        true,
      );
      // the UPDATE path: a suspended owner row (never judged) cannot be activated under the marker
      const upd = await w.workspace("update");
      await w.insert("user", w.adminUserId, w.adminRole.id, {
        scope: "workspace",
        workspaceId: upd.id,
        status: "suspended",
      });
      same(
        p,
        "an UPDATE that activates the owner row",
        refused(
          await t(
            () =>
              w.exec`UPDATE user_role_assignments SET status = 'active'::assignment_status WHERE workspace_id = ${upd.id}::uuid AND user_id = ${w.adminUserId}::uuid`,
          ),
        ),
        true,
      );
      // the marker value
      for (const [label, value] of [
        ["another value", "tenant"],
        ["a different case", "Workspace_Owner"],
        ["a trailing space", "workspace_owner "],
        ["empty", ""],
      ]) {
        await w.marker(value);
        same(
          p,
          `the marker set to ${label}`,
          refused(await t(() => w.insert("user", w.adminUserId, w.adminRole.id, mine()))),
          true,
        );
      }
      await w.exec`RESET qm.assignment_exempt`;
      same(
        p,
        "the marker not set at all",
        refused(await t(() => w.insert("user", w.adminUserId, w.adminRole.id, mine()))),
        true,
      );
      same(p, "so far no exemption audit", (await w.exempted()).length, 0);

      // the real thing
      await w.marker("workspace_owner");
      same(
        p,
        "the owner's admin assignment of a workspace created in this transaction is exempt",
        (await t(() => w.insert("user", w.adminUserId, w.adminRole.id, mine()))).ok,
        true,
      );
      await w.insert("user", w.adminUserId, w.adminRole.id, mine());
      const rows = await w.exempted();
      same(p, "exactly one audit row, in this transaction", rows.length, 1);
      same(
        p,
        "its content: ids, the role key and the limit only",
        [
          rows[0].actor_user_id,
          rows[0].target_type,
          rows[0].target_id,
          rows[0].workspace_id,
          sorted(rows[0].metadata),
        ],
        [
          w.adminUserId,
          "workspace",
          fresh.id,
          fresh.id,
          sorted({
            workspaceId: fresh.id,
            ownerUserId: w.adminUserId,
            roleKey: "admin",
            policyMaxDays: 30,
          }),
        ],
      );
      // after the owner insert (marker left set on purpose): nothing else is exempt
      same(
        p,
        "after the owner insert: another role",
        refused(await t(() => w.insert("user", w.adminUserId, w.privilegedRole.id, mine()))),
        true,
      );
      same(
        p,
        "after the owner insert: another user",
        refused(await t(() => w.insert("user", w.other.id, w.adminRole.id, mine()))),
        true,
      );
      same(
        p,
        "after the owner insert: a group",
        refused(await t(() => w.insert("group", w.group.id, w.adminRole.id, mine()))),
        true,
      );
      same(p, "still exactly one audit row", (await w.exempted()).length, 1);
    });
    return p;
  },
};

const IAAZ_07 = {
  id: "IAAZ-07",
  name: "The repository sets the marker for ONE statement and clears it (AS_BUILT_P4C.md fix 2): through the REAL workspaces repository inside a transaction, ensureWorkspaceAssignment of a workspace created in that transaction succeeds under a 30-day limit with no expiry and leaves qm.assignment_exempt EMPTY afterwards; a second privileged insert in the same transaction after the owner insert is refused by the trigger (another user, another role, tenant scope, a group); calling ensureWorkspaceAssignment AGAIN for a user who is not the owner is refused too (the trigger does not trust its caller) and the marker is not left behind; the built-in role the service picks by capability is the role the trigger accepts (key 'admin')",
  async run(c) {
    const p = [];
    await inRolledBack(c.db, async (tx) => {
      const w = await exemptionWorld(c, tx);
      const repository = createWorkspaceRepository({ db: c.db });
      const { findBuiltInRoleWithCapability } = repository;
      const picked = await findBuiltInRoleWithCapability(WORKSPACE_ADMINISTRATOR_KEYS, tx);
      same(p, "the capability pick is the built-in admin role", picked?.id, w.adminRole.id);
      const ws = await w.workspace("repo");
      await repository.ensureWorkspaceAssignment(
        {
          tenantId: w.tenantId,
          workspaceId: ws.id,
          userId: w.adminUserId,
          roleId: w.adminRole.id,
          createdByUserId: w.adminUserId,
        },
        tx,
      );
      const left = async () =>
        (await tx.$queryRaw`SELECT current_setting('qm.assignment_exempt', true) AS v`)[0].v;
      same(
        p,
        "the owner assignment exists without an expiry",
        (
          await tx.userRoleAssignment.findFirst({
            where: { workspaceId: ws.id, userId: w.adminUserId },
          })
        )?.expiresAt,
        null,
      );
      same(p, "the marker is empty right after the insert", await left(), "");
      same(p, "one audit row", (await w.exempted(ws.id)).length, 1);
      const t = (fn) => trial(tx, fn);
      same(
        p,
        "a second insert: another user",
        refused(
          await t(() =>
            w.insert("user", w.other.id, w.adminRole.id, {
              scope: "workspace",
              workspaceId: ws.id,
            }),
          ),
        ),
        true,
      );
      same(
        p,
        "a second insert: another role",
        refused(
          await t(() =>
            w.insert("user", w.adminUserId, w.privilegedRole.id, {
              scope: "workspace",
              workspaceId: ws.id,
            }),
          ),
        ),
        true,
      );
      same(
        p,
        "a second insert: tenant scope",
        refused(
          await t(() => w.insert("user", w.adminUserId, w.adminRole.id, { scope: "tenant" })),
        ),
        true,
      );
      same(
        p,
        "a second insert: a group",
        refused(
          await t(() =>
            w.insert("group", w.group.id, w.adminRole.id, {
              scope: "workspace",
              workspaceId: ws.id,
            }),
          ),
        ),
        true,
      );
      const again = await t(() =>
        repository.ensureWorkspaceAssignment(
          {
            tenantId: w.tenantId,
            workspaceId: ws.id,
            userId: w.other.id,
            roleId: w.adminRole.id,
            createdByUserId: w.adminUserId,
          },
          tx,
        ),
      );
      same(
        p,
        "the repository called for a non-owner is refused by the trigger",
        refused(again),
        true,
      );
      same(
        p,
        "the marker is not left set after the refusal either (the savepoint rolled it back)",
        await left(),
        "",
      );
      same(p, "still one audit row", (await w.exempted(ws.id)).length, 1);
    });
    return p;
  },
};

const IAAZ_08 = {
  id: "IAAZ-08",
  name: "The REAL workspace creation under a limit is audited exactly once per use (AS_BUILT_P4C.md fix 2): with privilegedAssignmentMaxDays 30 the real workspaces service creates a workspace (committed) whose owner gets the built-in admin assignment at workspace scope with no expiry, in one transaction with one workspace.created row and ONE workspace.owner_assignment_exempted row (actor, workspace, owner, role key 'admin', policyMaxDays 30; no email or name); a second workspace for another owner adds exactly one more; with no stored policy, an empty policy and a policy without the limit the creation still works and writes NO exemption row; the exemption does not exist in another tenant's audit log; the created workspace's created_xact is set",
  async run(c) {
    const p = [];
    const s = await freshTenant(c);
    await s.person("own2");
    const actor = { ...actorOf(s, "adm1"), requestId: randomUUID() };
    const service = createWorkspaceService({
      repository: createWorkspaceRepository({ db: c.db }),
      audit: createAuditService({ db: c.db, logger: silent }),
      entitlements: { assertWithinLimit: async () => {} },
      outbox: createOutbox({ repository: createOutboxRepository({ db: c.db }) }),
    });
    const policy = (values) =>
      writeRawAccessPolicy(c.db, { tenantId: s.tenantId, userId: s.id("adm1"), values });
    const exemptedFor = async (workspaceId) =>
      (await auditRows(c, s.tenantId, EXEMPTED)).filter((r) => r.workspaceId === workspaceId);
    const assignmentOf = (workspaceId, userId) =>
      c.db.userRoleAssignment.findFirst({ where: { tenantId: s.tenantId, workspaceId, userId } });
    try {
      await policy({ privilegedAssignmentMaxDays: 30 });
      const w1 = await service.create(actor, { name: `z8a ${s.sfx}` });
      const a1 = await assignmentOf(w1.id, s.id("adm1"));
      same(
        p,
        "creation succeeds; the owner holds the built-in admin role at workspace scope, active, with no expiry",
        [a1?.status, a1?.expiresAt, a1?.scopeType, a1?.roleId === s.adminRole.id],
        ["active", null, "workspace", true],
      );
      const e1 = await exemptedFor(w1.id);
      same(p, "exactly one exemption audit row", e1.length, 1);
      same(
        p,
        "its content",
        [e1[0].actorUserId, e1[0].targetType, e1[0].targetId, sorted(e1[0].metadata)],
        [
          s.id("adm1"),
          "workspace",
          w1.id,
          sorted({
            workspaceId: w1.id,
            ownerUserId: s.id("adm1"),
            roleKey: "admin",
            policyMaxDays: 30,
          }),
        ],
      );
      same(
        p,
        "one workspace.created row of the same workspace",
        (await auditRows(c, s.tenantId, "workspace.created")).filter((r) => r.workspaceId === w1.id)
          .length,
        1,
      );
      ok(
        p,
        !JSON.stringify(e1[0]).includes("@") && !JSON.stringify(e1[0]).includes(s.sfx),
        "no email address or name in the exemption row",
      );
      same(
        p,
        "created_xact is set by the database",
        (
          await c.db
            .$queryRaw`SELECT created_xact IS NOT NULL AS set FROM workspaces WHERE id = ${w1.id}::uuid`
        )[0].set,
        true,
      );
      const w2 = await service.create(actor, { name: `z8b ${s.sfx}`, ownerUserId: s.id("own2") });
      same(
        p,
        "a second workspace for another owner: one more row, that owner",
        [
          (await exemptedFor(w2.id)).length,
          (await exemptedFor(w2.id))[0]?.metadata?.ownerUserId,
          (await assignmentOf(w2.id, s.id("own2")))?.expiresAt,
        ],
        [1, s.id("own2"), null],
      );
      same(p, "the first workspace still has exactly one", (await exemptedFor(w1.id)).length, 1);
      // no limit: nothing audited, creation unchanged
      for (const [label, values] of [
        ["an empty policy", {}],
        ["a policy without the limit", { sessionMaxHours: 4 }],
      ]) {
        await policy(values);
        const w = await service.create(actor, { name: `z8 ${label} ${s.sfx}` });
        same(
          p,
          `${label}: the owner assignment exists and no exemption row is written`,
          [(await assignmentOf(w.id, s.id("adm1")))?.status, (await exemptedFor(w.id)).length],
          ["active", 0],
        );
      }
      // the audit rows are tenant-scoped
      same(
        p,
        "another tenant's audit log has none of these rows",
        (await auditRows(c, c.A.tenant.id, EXEMPTED)).filter((r) => r.workspaceId === w1.id).length,
        0,
      );
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
    }
    return p;
  },
};

const IAAZ_09 = {
  id: "IAAZ-09",
  name: "The exemption cannot be reached from the API and has ONE writer (AS_BUILT_P4C.md fix 2): a source scan finds the marker qm.assignment_exempt in exactly the workspaces repository (plus the two migrations that read it), no other file under apps, packages or scripts sets or reads it, and the repository sets it with a literal value, immediately before the single owner upsert, and clears it immediately after, with no function that takes the marker from an argument; the create-workspace body schema is strict (an extra marker, expiry, role or scope field is a validation error, never read), the workspace routes use it; the REAL role-assignment route for the exact shape the exemption covers (the built-in admin role for a workspace's owner, no expiry) is refused 409 POLICY_VIOLATION under the limit, creates no row and writes no exemption audit; the same route with an expiry inside the limit still goes through the normal admin-change filing",
  async run(c) {
    const p = [];
    same(
      p,
      "the files that mention the marker (sources, not tests)",
      filesContaining("qm.assignment_exempt"),
      ["apps/api/src/modules/workspaces/repositories/index.js"],
    );
    const migrations = readdirSync(path.join(ROOT, "packages/db/prisma/migrations"))
      .filter((d) => /^\d+_/.test(d))
      .filter((d) =>
        readFileSync(
          path.join(ROOT, "packages/db/prisma/migrations", d, "migration.sql"),
          "utf8",
        ).includes("qm.assignment_exempt"),
      )
      .sort();
    same(p, "the migrations that mention it", migrations, [
      "20261204100000_iaa_policy_access",
      "20261205110000_iaa_workspace_owner_exemption",
    ]);
    const repo = readFileSync(
      path.join(ROOT, "apps/api/src/modules/workspaces/repositories/index.js"),
      "utf8",
    );
    const sets = [...repo.matchAll(/set_config\('qm\.assignment_exempt', ('[^']*'), true\)/g)].map(
      (m) => m[1],
    );
    same(p, "the repository writes the marker twice, with literals: set, then clear", sets, [
      "'workspace_owner'",
      "''",
    ]);
    const at = (needle) => repo.indexOf(needle);
    ok(
      p,
      at("'workspace_owner'") < at("userRoleAssignment.upsert") &&
        at("userRoleAssignment.upsert") < at("set_config('qm.assignment_exempt', ''"),
      "the marker is set before the single upsert and cleared after it",
    );
    ok(
      p,
      (repo.match(/userRoleAssignment\./g) ?? []).length === 1,
      "one assignment statement in the repository",
    );
    ok(p, !/set_config\([^)]*\$\{/.test(repo), "no interpolated marker value");
    // the body schema
    const base = { name: `z9 ${hex(3)}` };
    ok(p, createWorkspaceBodySchema.safeParse(base).success, "a plain body parses");
    for (const extra of [
      { qmAssignmentExempt: "workspace_owner" },
      { expiresAt: null },
      { roleId: randomUUID(), scopeType: "workspace" },
      { exempt: true },
    ])
      ok(
        p,
        !createWorkspaceBodySchema.safeParse({ ...base, ...extra }).success,
        `an extra field is refused: ${Object.keys(extra)}`,
      );
    ok(
      p,
      readFileSync(
        path.join(ROOT, "apps/api/src/modules/workspaces/routes/index.js"),
        "utf8",
      ).includes("body: createWorkspaceBodySchema"),
      "the create route validates the body with it",
    );
    // the role-assignment route for the exemption's own shape
    const apis = await accessApis(c);
    const api = apis.on;
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    await s.person("own");
    const ws = await c.db.workspace.create({
      data: { tenantId: s.tenantId, name: `z9 ${s.sfx}`, ownerUserId: s.id("own") },
    });
    const route = `/workspaces/${ws.id}/role-assignments`;
    const body = (extra = {}) => ({
      subjectType: "user",
      subjectId: s.id("own"),
      roleId: s.adminRole.id,
      ...extra,
    });
    const count = () =>
      c.db.userRoleAssignment.count({ where: { tenantId: s.tenantId, workspaceId: ws.id } });
    try {
      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: { privilegedAssignmentMaxDays: 30 },
      });
      for (const extra of [{}, { expiresAt: null }]) {
        const r = await api.call(s.who("adm1"), "POST", route, body(extra));
        same(
          p,
          `owner + admin role + ${"expiresAt" in extra ? "null expiry" : "no expiry"}: refused`,
          [r.status, r.json?.error?.code, r.json?.error?.details?.reason],
          [409, "POLICY_VIOLATION", "privileged_assignment_expiry_required"],
        );
      }
      same(
        p,
        "no assignment row and no exemption audit",
        [
          await count(),
          (await auditRows(c, s.tenantId, EXEMPTED)).filter((r) => r.workspaceId === ws.id).length,
        ],
        [0, 0],
      );
      const inside = await api.call(
        s.who("adm1"),
        "POST",
        route,
        body({ expiresAt: new Date(Date.now() + 10 * 86_400_000).toISOString() }),
      );
      same(
        p,
        "with an expiry inside the limit the normal path creates it (no exemption involved)",
        [
          inside.status,
          await count(),
          (await auditRows(c, s.tenantId, EXEMPTED)).filter((r) => r.workspaceId === ws.id).length,
        ],
        [201, 1, 0],
      );
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
    }
    return p;
  },
};

export const IAAZ_CHECKS = [
  IAAZ_01,
  IAAZ_02,
  IAAZ_03,
  IAAZ_04,
  IAAZ_05,
  IAAZ_06,
  IAAZ_07,
  IAAZ_08,
  IAAZ_09,
];
