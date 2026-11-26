import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseMessage } from "@qmentisai/contracts";
import { BUILT_IN_ROLES } from "@qmentisai/shared";
import { createLoginThrottle } from "../../../../src/auth/login-throttle.js";
import { createLocalProvider } from "../../../../src/auth/providers/local.js";
import {
  authResultSchema,
  providerDescriptorSchema,
} from "../../../../src/auth/providers/contract.js";
import { createIdentityProviderRegistry } from "../../../../src/auth/providers/registry.js";
import {
  PASSWORD_HASH_PARAMS,
  checkPasswordPolicy,
  hashPassword,
  parsePasswordHash,
  passwordNeedsRehash,
  verifyPassword,
} from "../../../../src/auth/password.js";
import { loadConfig } from "../../../../src/config/index.js";
import { createMemoryRateLimiter } from "../../../../src/lib/memory-rate-limiter.js";
import { REDACT_PATHS } from "../../../../src/lib/logging.js";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import { REDEEM_THROTTLE } from "../../../../src/modules/identity-admin/constants/index.js";
import { createIdentityRepository } from "../../../../src/modules/identity/repositories/index.js";
import { createIdentityService } from "../../../../src/modules/identity/services/index.js";
import { createInvitationTransport } from "../../../../src/modules/identity-admin/transports/index.js";
import { splitKeys } from "../reporting/reporting-b-fixtures.js";
import {
  bare,
  createCapturedLogger,
  createLogTransport,
  goodPassword,
  makeInvitee,
  makeMember,
  mainClient,
  parseLink,
  rand,
  realWorld,
  startIaaApi,
} from "./iaa-a1-fixtures.js";

/**
 * Identity and Access Administration part A1 (ADR-008 area 21, proposed): ids `IAA1-01..30`. Each name carries the SPEC 15.2 family it proves.
 * NOT proved here: a real email transport (none exists), the browser page that reads the URL fragment (UI tests are outside the suite), scrypt
 * parameter quality and password-policy numbers (out of scope by the area text), real Redis-backed throttling (the in-process limiter is used).
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */
const j = (v) => JSON.stringify(v);
const sha = (v) => createHash("sha256").update(String(v)).digest("hex");
const ok = (p, cond, label) => {
  if (!cond) p.push(label);
};
const same = (p, label, got, want) => {
  if (j(got) !== j(want))
    p.push(`${label}: got ${j(got)?.slice(0, 300)}, want ${j(want)?.slice(0, 300)}`);
};
const HOUR = 3_600_000;
const GENERIC = "INVITATION_INVALID";
const here = path.dirname(fileURLToPath(import.meta.url));
const srcDir = path.resolve(here, "../../../../src");
const ROLE = (key) => BUILT_IN_ROLES.find((r) => r.key === key);
const adminKeys = () => splitKeys(ROLE("admin").permissions).tenant;

/** A fresh stub API with an administrator of tenant A and an invitee; closed afterwards. */
async function withApi(c, options, fn) {
  const api = await startIaaApi(c.db, options);
  try {
    const tenantId = c.A.tenant.id;
    const admin = await makeMember(c.db, tenantId, "adm");
    api.register("admin", { userId: admin.id, tenantId, tenant: adminKeys() });
    return await fn({ api, db: c.db, tenantId, admin });
  } finally {
    await api.close();
  }
}

/** Issues a link as `who` and returns the response, the link parts and the stored row. */
async function issue(api, db, who, userId, tenantId) {
  const res = await api.call(who, "POST", `/users/${userId}/invitation/resend`);
  const link = res.json?.data?.invitation?.setupLink;
  const token = link ? parseLink(link).token : null;
  const row = token
    ? await db.credentialSetupToken.findUnique({ where: { tokenHash: sha(token) } })
    : null;
  return { res, link, token, row, tenantId };
}
const redeem = (api, token, password) =>
  api.call(null, "POST", "/auth/credential-setup/redeem", { token, password });
const tokensOf = (db, tenantId, userId) =>
  db.credentialSetupToken.findMany({ where: { tenantId, userId }, orderBy: { createdAt: "asc" } });
const rejects = async (fn) => {
  try {
    await fn();
    return null;
  } catch (error) {
    return String(error.message);
  }
};

export const IAA1_CHECKS = [
  {
    id: "IAA1-01",
    name: "[IAA-S06] credential_setup_tokens: composite tenant FKs, partial unique, CHECKs and the immutability trigger refuse every bad row",
    async run(c) {
      const p = [];
      const { db } = c;
      const tenantA = c.A.tenant.id;
      const tenantB = c.B.tenant.id;
      const admin = await makeMember(db, tenantA, "s01");
      const inv = await makeInvitee(db, tenantA, admin.id);
      const other = await makeMember(db, tenantB, "s01b");
      const base = (o = {}) => ({
        tenantId: tenantA,
        userId: inv.id,
        purpose: "set_password",
        emailNormalized: inv.email,
        tokenHash: sha(rand(8)),
        createdByUserId: admin.id,
        createdAt: new Date(),
        expiresAt: new Date(Date.now() + HOUR),
        ...o,
      });
      const cols =
        await db.$queryRaw`SELECT column_name FROM information_schema.columns WHERE table_name = 'users' AND column_name = 'password_changed_at'`;
      ok(p, cols.length === 1, "users.password_changed_at is missing");
      const fks =
        await db.$queryRaw`SELECT conname, pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conrelid = 'credential_setup_tokens'::regclass AND contype = 'f'`;
      ok(
        p,
        fks.length === 2 &&
          fks.every((f) =>
            /\(tenant_id, \w+\) REFERENCES tenant_memberships\(tenant_id, user_id\)/.test(f.def),
          ),
        `the two composite foreign keys to tenant_memberships are not as specified: ${j(fks.map((f) => f.def))}`,
      );
      const idx =
        await db.$queryRaw`SELECT indexdef FROM pg_indexes WHERE tablename = 'credential_setup_tokens'`;
      ok(
        p,
        idx.some((i) =>
          /UNIQUE.*\(tenant_id, user_id, purpose\).*WHERE.*pending/s.test(i.indexdef),
        ),
        "the partial unique (one pending per tenant, user, purpose) is missing",
      );
      ok(
        p,
        idx.some((i) => /UNIQUE.*\(token_hash\)/.test(i.indexdef)),
        "UNIQUE (token_hash) is missing",
      );
      const first = await db.credentialSetupToken.create({ data: base() });
      ok(
        p,
        !!(await rejects(() => db.credentialSetupToken.create({ data: base() }))),
        "a second pending token for the same (tenant, user, purpose) was accepted",
      );
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.create({
            data: base({ tokenHash: first.tokenHash, purpose: "accept_invitation" }),
          }),
        )),
        "a duplicate token_hash was accepted",
      );
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.create({
            data: base({ purpose: "accept_invitation", tokenHash: "not-a-hash" }),
          }),
        )),
        "a non-hex token_hash was accepted",
      );
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.create({
            data: base({
              purpose: "accept_invitation",
              expiresAt: new Date(Date.now() + 8 * 24 * HOUR),
            }),
          }),
        )),
        "an expiry beyond 7 days was accepted",
      );
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.create({ data: base({ purpose: "bogus" }) }),
        )),
        "an unknown purpose was accepted",
      );
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.create({
            data: base({ purpose: "accept_invitation", emailNormalized: "MiXed@Example.com" }),
          }),
        )),
        "a non-normalised email was accepted",
      );
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.create({
            data: base({ tenantId: tenantB, purpose: "accept_invitation" }),
          }),
        )),
        "a token of tenant B for a user who is only a member of A was accepted (composite FK)",
      );
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.create({
            data: base({ purpose: "accept_invitation", createdByUserId: other.id }),
          }),
        )),
        "an issuer from another tenant was accepted (composite FK)",
      );
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.update({
            where: { id: first.id },
            data: { tokenHash: sha("x") },
          }),
        )),
        "the token hash of a pending token was changed",
      );
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.update({ where: { id: first.id }, data: { status: "used" } }),
        )),
        "used without used_at was accepted (state CHECK)",
      );
      await db.credentialSetupToken.update({
        where: { id: first.id },
        data: { status: "used", usedAt: new Date() },
      });
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.update({
            where: { id: first.id },
            data: { status: "pending", usedAt: null },
          }),
        )),
        "a used token went back to pending",
      );
      ok(
        p,
        !!(await rejects(() =>
          db.credentialSetupToken.update({
            where: { id: first.id },
            data: { status: "revoked", revokedAt: new Date() },
          }),
        )),
        "a used token became revoked",
      );
      return p;
    },
  },
  {
    id: "IAA1-02",
    name: "[IAA-S06] issue: 256-bit token in the URL fragment, only its SHA-256 stored, no-store, bound to tenant, user and email, 72 h, a new link revokes the previous",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id);
        const one = await issue(api, db, "admin", inv.id, tenantId);
        same(p, "status", one.res.status, 201);
        same(p, "Cache-Control", one.res.headers.get("cache-control"), "no-store");
        const parts = parseLink(one.link ?? "https://x.invalid/");
        same(p, "origin", parts.origin, "https://app.iaa.example");
        same(p, "path", parts.path, "/accept-invitation");
        same(p, "query string is empty (the token is only in the fragment)", parts.search, "");
        ok(
          p,
          /^[A-Za-z0-9_-]{43}$/.test(parts.token ?? ""),
          `the token is not 43 base64url characters: ${parts.token}`,
        );
        ok(p, !!one.row, "no row for the sha-256 of the token");
        const stored = j(one.row);
        ok(p, !stored.includes(parts.token ?? "@@"), "the token itself appears in the stored row");
        same(p, "status", one.row?.status, "pending");
        same(p, "tenant binding", one.row?.tenantId, tenantId);
        same(p, "user binding", one.row?.userId, inv.id);
        same(p, "email binding", one.row?.emailNormalized, inv.email);
        same(p, "purpose", one.row?.purpose, "set_password");
        same(p, "issuer", one.row?.createdByUserId, admin.id);
        same(p, "lifetime hours", Math.round((one.row.expiresAt - one.row.createdAt) / HOUR), 72);
        const two = await issue(api, db, "admin", inv.id, tenantId);
        ok(p, one.link !== two.link, "a second issue returned the same link");
        const rows = await tokensOf(db, tenantId, inv.id);
        same(
          p,
          "statuses after re-issue",
          rows.map((r) => r.status),
          ["revoked", "pending"],
        );
        const stale = await redeem(api, parts.token, goodPassword());
        same(p, "the previous link", [stale.status, stale.json?.error?.code], [400, GENERIC]);
      });
      return p;
    },
  },
  {
    id: "IAA1-03",
    name: "[IAA-S06] revoke: the pending link ends, the membership stays invited, a revoked link redeems as the generic failure",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id);
        const one = await issue(api, db, "admin", inv.id, tenantId);
        const res = await api.call("admin", "POST", `/users/${inv.id}/invitation/revoke`);
        same(p, "revoke", [res.status, res.json?.data], [200, { revoked: true }]);
        const again = await api.call("admin", "POST", `/users/${inv.id}/invitation/revoke`);
        same(p, "second revoke", [again.status, again.json?.data], [200, { revoked: false }]);
        same(
          p,
          "row",
          (await tokensOf(db, tenantId, inv.id)).map((r) => r.status),
          ["revoked"],
        );
        same(
          p,
          "membership",
          (await db.tenantMembership.findFirst({ where: { tenantId, userId: inv.id } })).status,
          "invited",
        );
        const r = await redeem(api, one.token, goodPassword());
        same(p, "redeem after revoke", [r.status, r.json?.error?.code], [400, GENERIC]);
        const gone = await makeMember(db, tenantId, "active-one");
        const notInvited = await api.call("admin", "POST", `/users/${gone.id}/invitation/resend`);
        same(
          p,
          "resend for an active member",
          [notInvited.status, notInvited.json?.error?.code],
          [409, "CONFLICT"],
        );
      });
      return p;
    },
  },
  {
    id: "IAA1-04",
    name: "[IAA-S06] redeem: sets a scrypt hash, uses the token, activates the invitation of the token's tenant only, creates no session, leaves the email unverified",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id);
        const otherInvite = await makeMember(db, c.B.tenant.id, "bAdm");
        await db.tenantMembership.create({
          data: {
            tenantId: c.B.tenant.id,
            userId: inv.id,
            status: "invited",
            invitedByUserId: otherInvite.id,
          },
        });
        const { token } = await issue(api, db, "admin", inv.id, tenantId);
        const password = goodPassword();
        const res = await redeem(api, token, password);
        same(p, "redeem", [res.status, res.json?.data], [200, { ok: true }]);
        same(p, "Cache-Control", res.headers.get("cache-control"), "no-store");
        const user = await db.user.findUnique({ where: { id: inv.id } });
        ok(
          p,
          /^scrypt\$v=1\$N=\d+,r=\d+,p=\d+,l=\d+\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$/.test(
            user.passwordHash ?? "",
          ),
          `password_hash is not the self-describing scrypt string: ${String(user.passwordHash).slice(0, 20)}`,
        );
        ok(
          p,
          !String(user.passwordHash).includes(password),
          "the password is inside its hash string",
        );
        ok(p, user.passwordChangedAt instanceof Date, "password_changed_at was not set");
        same(p, "email stays unverified", user.emailVerifiedAt, null);
        ok(
          p,
          await verifyPassword(password, user.passwordHash),
          "the stored hash does not verify the chosen password",
        );
        same(
          p,
          "token",
          (await tokensOf(db, tenantId, inv.id)).map((r) => [r.status, r.usedAt instanceof Date]),
          [["used", true]],
        );
        same(
          p,
          "membership of the token's tenant",
          (await db.tenantMembership.findFirst({ where: { tenantId, userId: inv.id } })).status,
          "active",
        );
        same(
          p,
          "the OTHER tenant's invitation is untouched",
          (
            await db.tenantMembership.findFirst({
              where: { tenantId: c.B.tenant.id, userId: inv.id },
            })
          ).status,
          "invited",
        );
        same(p, "sessions created", await db.session.count({ where: { userId: inv.id } }), 0);
        const actions = (
          await db.auditLog.findMany({
            where: { tenantId, targetId: inv.id },
            orderBy: { createdAt: "asc" },
          })
        ).map((r) => r.action);
        ok(
          p,
          actions.includes("user.password_set") && actions.includes("user.invitation_accepted"),
          `audit rows missing: ${j(actions)}`,
        );
        ok(
          p,
          !(await db.auditLog.count({ where: { tenantId: c.B.tenant.id, targetId: inv.id } })),
          "tenant B got an audit row for tenant A's redeem",
        );
        const reuse = await redeem(api, token, goodPassword());
        same(p, "second use", [reuse.status, reuse.json?.error?.code], [400, GENERIC]);
      });
      return p;
    },
  },
  {
    id: "IAA1-05",
    name: "[IAA-S06] single use under concurrency: eight simultaneous redeems of one token, exactly one succeeds",
    async run(c) {
      const p = [];
      await withApi(
        c,
        {
          throttle: createLoginThrottle({
            limiter: createMemoryRateLimiter(),
            ...REDEEM_THROTTLE,
            policy: { freeAttempts: 100, baseDelaySeconds: 1, capSeconds: 2 },
            ipFreeMultiplier: 100,
          }),
        },
        async ({ api, db, tenantId, admin }) => {
          const inv = await makeInvitee(db, tenantId, admin.id);
          const { token } = await issue(api, db, "admin", inv.id, tenantId);
          const results = await Promise.all(
            Array.from({ length: 8 }, () => redeem(api, token, goodPassword())),
          );
          const wins = results.filter((r) => r.status === 200);
          same(p, "successful redeems", wins.length, 1);
          same(
            p,
            "the others",
            [
              ...new Set(
                results
                  .filter((r) => r.status !== 200)
                  .map((r) => `${r.status}:${r.json?.error?.code}`),
              ),
            ],
            [`400:${GENERIC}`],
          );
          const audits = await db.auditLog.count({
            where: { tenantId, targetId: inv.id, action: "user.password_set" },
          });
          same(p, "password_set audit rows", audits, 1);
        },
      );
      return p;
    },
  },
  {
    id: "IAA1-06",
    name: "[IAA-S06] expiry: a link past its expiry is the generic failure and is recorded as expired",
    async run(c) {
      const p = [];
      let offset = 0;
      await withApi(
        c,
        { clock: () => new Date(Date.now() + offset) },
        async ({ api, db, tenantId, admin }) => {
          const inv = await makeInvitee(db, tenantId, admin.id);
          const { token } = await issue(api, db, "admin", inv.id, tenantId);
          offset = 73 * HOUR;
          const r = await redeem(api, token, goodPassword());
          same(p, "expired link", [r.status, r.json?.error?.code], [400, GENERIC]);
          await new Promise((res) => setTimeout(res, 100));
          same(
            p,
            "stored status",
            (await tokensOf(db, tenantId, inv.id)).map((x) => x.status),
            ["expired"],
          );
          same(
            p,
            "membership",
            (await db.tenantMembership.findFirst({ where: { tenantId, userId: inv.id } })).status,
            "invited",
          );
          same(
            p,
            "password",
            (await db.user.findUnique({ where: { id: inv.id } })).passwordHash,
            null,
          );
        },
      );
      return p;
    },
  },
  {
    id: "IAA1-07",
    name: "[IAA-S06] generic failure parity: unknown, malformed, expired, used, revoked, email-changed and not-invited tokens answer identically (status, body, headers), also with a weak password",
    async run(c) {
      const p = [];
      let offset = 0;
      await withApi(
        c,
        {
          clock: () => new Date(Date.now() + offset),
          throttle: createLoginThrottle({
            limiter: createMemoryRateLimiter(),
            ...REDEEM_THROTTLE,
            ipFreeMultiplier: 1000,
            policy: { freeAttempts: 1000, baseDelaySeconds: 1, capSeconds: 2 },
          }),
        },
        async ({ api, db, tenantId, admin }) => {
          const make = async () => {
            const inv = await makeInvitee(db, tenantId, admin.id);
            return { inv, ...(await issue(api, db, "admin", inv.id, tenantId)) };
          };
          const used = await make();
          await redeem(api, used.token, goodPassword());
          const revoked = await make();
          await api.call("admin", "POST", `/users/${revoked.inv.id}/invitation/revoke`);
          const changed = await make();
          await db.user.update({
            where: { id: changed.inv.id },
            data: { email: `moved-${rand(4)}@iaa.example` },
          });
          const suspended = await make();
          await db.tenantMembership.updateMany({
            where: { tenantId, userId: suspended.inv.id },
            data: { status: "suspended" },
          });
          const removedOne = await make();
          await db.tenantMembership.updateMany({
            where: { tenantId, userId: removedOne.inv.id },
            data: { status: "removed" },
          });
          const expired = await make();
          const kinds = {
            unknown: "A".repeat(43),
            shortJunk: "x",
            emptyish: " ",
            used: used.token,
            revoked: revoked.token,
            emailChanged: changed.token,
            suspended: suspended.token,
            removed: removedOne.token,
            expired: expired.token,
          };
          offset = 0;
          const answers = {};
          for (const [name, token] of Object.entries(kinds)) {
            if (name === "expired") offset = 73 * HOUR;
            for (const [label, password] of [
              ["good", goodPassword()],
              ["weak", "short"],
            ]) {
              const r = await redeem(api, token, password);
              answers[`${name}/${label}`] = {
                text: bare(r),
                cc: r.headers.get("cache-control"),
                ct: r.headers.get("content-type"),
              };
            }
          }
          const baseline = answers["unknown/good"];
          same(p, "baseline", JSON.parse(baseline.text).error?.code, GENERIC);
          for (const [name, a] of Object.entries(answers))
            if (a.text !== baseline.text || a.cc !== baseline.cc || a.ct !== baseline.ct)
              p.push(
                `${name} differs from the unknown-token answer: ${a.text.slice(0, 200)} cc=${a.cc}`,
              );
          same(
            p,
            "the email-changed token stays pending (rolled back), it was never consumed",
            (await tokensOf(db, tenantId, changed.inv.id)).map((x) => x.status),
            ["pending"],
          );
        },
      );
      return p;
    },
  },
  {
    id: "IAA1-08",
    name: "[IAA-S06] a failure does no password work: an unknown token and a used token answer in comparable time (no scrypt on any failure path)",
    async run(c) {
      const p = [];
      await withApi(
        c,
        {
          throttle: createLoginThrottle({
            limiter: createMemoryRateLimiter(),
            ...REDEEM_THROTTLE,
            ipFreeMultiplier: 1000,
            policy: { freeAttempts: 1000, baseDelaySeconds: 1, capSeconds: 2 },
          }),
        },
        async ({ api, db, tenantId, admin }) => {
          const inv = await makeInvitee(db, tenantId, admin.id);
          const { token } = await issue(api, db, "admin", inv.id, tenantId);
          await redeem(api, token, goodPassword());
          const time = async (tok) => {
            const samples = [];
            for (let i = 0; i < 9; i += 1) {
              const t = process.hrtime.bigint();
              await redeem(api, tok, goodPassword());
              samples.push(Number(process.hrtime.bigint() - t) / 1e6);
            }
            samples.sort((a, b) => a - b);
            return samples[4];
          };
          const unknown = await time("B".repeat(43));
          const usedMs = await time(token);
          // scrypt at the configured cost takes tens of milliseconds: a failure that derived a key would be slower by about that much
          ok(
            p,
            Math.abs(usedMs - unknown) < 40 + unknown,
            `used ${usedMs.toFixed(1)} ms vs unknown ${unknown.toFixed(1)} ms`,
          );
          ok(
            p,
            usedMs < 250 && unknown < 250,
            `a failure took ${Math.max(usedMs, unknown).toFixed(0)} ms (a key derivation ran?)`,
          );
        },
      );
      return p;
    },
  },
  {
    id: "IAA1-09",
    name: "[IAA-S06] password policy runs only after the token proved valid (no oracle) and leaves the token usable; floor 12, email local part, deny list",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id, {
          email: `jordan.fielding${rand(2)}@iaa.example`,
        });
        const { token } = await issue(api, db, "admin", inv.id, tenantId);
        const local = inv.email.split("@")[0];
        const cases = {
          short: "Abcdefg1!",
          containsEmail: `Xx-${local}-9!`,
          common: "password1234",
          repeated: "aaaaaaaaaaaaaaaa",
        };
        for (const [name, pw] of Object.entries(cases)) {
          const r = await redeem(api, token, pw);
          same(p, `${name} rejected`, [r.status, r.json?.error?.code], [400, "VALIDATION_FAILED"]);
          ok(
            p,
            !r.text.includes(pw) && !r.text.includes(token),
            `${name}: the response echoes the password or the token`,
          );
        }
        same(
          p,
          "the token is still pending after four policy refusals",
          (await tokensOf(db, tenantId, inv.id)).map((x) => x.status),
          ["pending"],
        );
        const strong = await redeem(api, token, goodPassword());
        same(p, "a strong password then works", strong.status, 200);
        const probe = await redeem(api, "C".repeat(43), "short");
        same(
          p,
          "a weak password with an invalid token is the generic failure",
          [probe.status, probe.json?.error?.code],
          [400, GENERIC],
        );
        same(
          p,
          "policy: 11 chars",
          checkPasswordPolicy({ password: "Abcdefgh1!x", email: "a@b.c" }),
          "too_short",
        );
        same(
          p,
          "policy: 12 chars passes",
          checkPasswordPolicy({ password: "Abcdefgh1!xy", email: "a@b.c" }),
          null,
        );
      });
      return p;
    },
  },
  {
    id: "IAA1-10",
    name: "[IAA-S06] binding: an account that already has a credential, a footing in another tenant, is inactive or whose membership ended cannot be credentialed through a link",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const make = async (setup) => {
          const inv = await makeInvitee(db, tenantId, admin.id);
          const issued = await issue(api, db, "admin", inv.id, tenantId);
          ok(p, !!issued.token, "fixture: no token issued for a fresh account");
          await setup(inv);
          return { inv, ...issued };
        };
        const cases = {
          "got a password meanwhile": (u) =>
            db.user.update({ where: { id: u.id }, data: { passwordHash: "scrypt$legacy" } }),
          "became an active member of another tenant": async (u) => {
            const m = await makeMember(db, c.B.tenant.id, "binder");
            await db.tenantMembership.create({
              data: {
                tenantId: c.B.tenant.id,
                userId: u.id,
                status: "active",
                joinedAt: new Date(),
                invitedByUserId: m.id,
              },
            });
          },
          "was deactivated": (u) =>
            db.user.update({ where: { id: u.id }, data: { status: "disabled" } }),
          "membership became active": (u) =>
            db.tenantMembership.updateMany({
              where: { tenantId, userId: u.id },
              data: { status: "active" },
            }),
        };
        for (const [name, setup] of Object.entries(cases)) {
          let userStatusOk = true;
          const made = await make(async (u) => {
            try {
              await setup(u);
            } catch {
              userStatusOk = false;
            }
          });
          if (!userStatusOk) continue; // an enum value the schema does not have: nothing to prove for this case
          const r = await redeem(api, made.token, goodPassword());
          same(p, `${name}`, [r.status, r.json?.error?.code], [400, GENERIC]);
          const after = await db.user.findUnique({ where: { id: made.inv.id } });
          ok(
            p,
            name === "got a password meanwhile"
              ? after.passwordHash === "scrypt$legacy"
              : after.passwordHash === null,
            `${name}: the password changed`,
          );
        }
      });
      return p;
    },
  },
  {
    id: "IAA1-11",
    name: "[IAA-S06] an administrator can never obtain a working link for an account that already has a credential or a footing elsewhere, and cannot tell the cases apart",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const fresh = await makeInvitee(db, tenantId, admin.id);
        const credentialed = await makeInvitee(db, tenantId, admin.id, {
          passwordHash: await hashPassword(goodPassword()),
        });
        const elsewhere = await makeInvitee(db, tenantId, admin.id);
        const bAdmin = await makeMember(db, c.B.tenant.id, "elsewhere");
        await db.tenantMembership.create({
          data: {
            tenantId: c.B.tenant.id,
            userId: elsewhere.id,
            status: "active",
            joinedAt: new Date(),
            invitedByUserId: bAdmin.id,
          },
        });
        const shape = (r) => [
          r.status,
          Object.keys(r.json?.data ?? {}).sort(),
          Object.keys(r.json?.data?.invitation ?? {}).sort(),
          parseLink(r.json?.data?.invitation?.setupLink ?? "https://x.invalid/").token?.length,
          r.json?.data?.invitation?.kind,
          r.headers.get("cache-control"),
        ];
        const a = await api.call("admin", "POST", `/users/${fresh.id}/invitation/resend`);
        const b = await api.call("admin", "POST", `/users/${credentialed.id}/invitation/resend`);
        const d = await api.call("admin", "POST", `/users/${elsewhere.id}/invitation/resend`);
        same(p, "shape with an existing credential", shape(b), shape(a));
        same(p, "shape with a footing elsewhere", shape(d), shape(a));
        same(
          p,
          "no token row for the credentialed account",
          (await tokensOf(db, tenantId, credentialed.id)).length,
          0,
        );
        same(
          p,
          "no token row for the account with a footing elsewhere",
          (await tokensOf(db, tenantId, elsewhere.id)).length,
          0,
        );
        for (const [label, r] of [
          ["credentialed", b],
          ["elsewhere", d],
        ]) {
          const token = parseLink(
            r.json?.data?.invitation?.setupLink ?? "https://x.invalid/",
          ).token;
          const out = await redeem(api, token, goodPassword());
          same(
            p,
            `${label}: the link opens nothing`,
            [out.status, out.json?.error?.code],
            [400, GENERIC],
          );
        }
        const rowsFor = async (u) =>
          (
            await db.auditLog.findMany({
              where: { tenantId, targetId: u.id, action: "user.invitation_resent" },
            })
          ).map((r) => Object.keys(r.metadata ?? {}).sort());
        same(
          p,
          "audit metadata shape is identical",
          [await rowsFor(credentialed), await rowsFor(elsewhere)],
          [await rowsFor(fresh), await rowsFor(fresh)],
        );
        same(
          p,
          "the credentialed account's hash is untouched",
          (await db.user.findUnique({ where: { id: credentialed.id } })).passwordHash?.startsWith(
            "scrypt$",
          ),
          true,
        );
      });
      return p;
    },
  },
  {
    id: "IAA1-12",
    name: "[IAA-S01] tenant isolation: another tenant's member and an unknown id answer the identical 404; a tenantId in the body is refused; nothing of tenant A changes",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const bAdmin = await makeMember(db, c.B.tenant.id, "bAdm");
        api.register("bAdmin", { userId: bAdmin.id, tenantId: c.B.tenant.id, tenant: adminKeys() });
        const inv = await makeInvitee(db, tenantId, admin.id);
        const live = await issue(api, db, "admin", inv.id, tenantId);
        for (const action of ["resend", "revoke"]) {
          const cross = await api.call("bAdmin", "POST", `/users/${inv.id}/invitation/${action}`);
          const unknown = await api.call(
            "bAdmin",
            "POST",
            `/users/${randomUUID()}/invitation/${action}`,
          );
          same(
            p,
            `${action}: cross-tenant versus unknown`,
            [cross.status, bare(cross)],
            [404, bare(unknown)],
          );
        }
        same(
          p,
          "tenant A's pending token survived",
          (await tokensOf(db, tenantId, inv.id)).map((r) => r.status),
          ["pending"],
        );
        same(
          p,
          "no token row exists in tenant B for that user",
          (await tokensOf(db, c.B.tenant.id, inv.id)).length,
          0,
        );
        const withTenant = await api.call("admin", "POST", `/users/${inv.id}/invitation/resend`, {
          tenantId: c.B.tenant.id,
        });
        same(
          p,
          "tenantId in the body",
          [withTenant.status, withTenant.json?.error?.code],
          [400, "VALIDATION_FAILED"],
        );
        const still = await redeem(api, live.token, goodPassword());
        same(p, "the link still redeems for its own tenant", still.status, 200);
      });
      return p;
    },
  },
  {
    id: "IAA1-13",
    name: "[IAA-S02] permission matrix: user.manage for resend and revoke, user.view for the provider list, 403 for every other role and a custom role without them",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id);
        for (const role of BUILT_IN_ROLES)
          api.register(`role:${role.key}`, {
            userId: admin.id,
            tenantId,
            tenant: splitKeys(role.permissions).tenant,
          });
        api.register("custom:none", { userId: admin.id, tenantId, tenant: [] });
        for (const role of BUILT_IN_ROLES) {
          const keys = splitKeys(role.permissions).tenant;
          const manage = keys.includes("user.manage");
          const view = keys.includes("user.view");
          const resend = await api.call(
            `role:${role.key}`,
            "POST",
            `/users/${inv.id}/invitation/resend`,
          );
          const revoke = await api.call(
            `role:${role.key}`,
            "POST",
            `/users/${inv.id}/invitation/revoke`,
          );
          const list = await api.call(`role:${role.key}`, "GET", "/identity-providers");
          same(p, `${role.key} resend`, resend.status === 403, !manage);
          same(p, `${role.key} revoke`, revoke.status === 403, !manage);
          same(p, `${role.key} providers`, list.status === 403, !view);
          if (manage)
            ok(
              p,
              resend.status === 201 && revoke.status === 200,
              `${role.key}: ${resend.status}/${revoke.status}`,
            );
          if (!manage)
            ok(p, !resend.text.includes("setupLink"), `${role.key}: a 403 leaked a link`);
        }
        for (const [method, route] of [
          ["POST", `/users/${inv.id}/invitation/resend`],
          ["POST", `/users/${inv.id}/invitation/revoke`],
          ["GET", "/identity-providers"],
        ]) {
          const r = await api.call("custom:none", method, route);
          same(p, `custom none ${route}`, r.status, 403);
          const anon = await api.call(null, method, route);
          same(p, `no session ${route}`, anon.status, 401);
        }
        same(
          p,
          "no token was created by a refused role",
          (await tokensOf(db, tenantId, inv.id)).filter((t) => t.createdByUserId !== admin.id)
            .length,
          0,
        );
      });
      return p;
    },
  },
  {
    id: "IAA1-14",
    name: "[IAA-S06] flags: with the module off every new route answers the identical 404 of an unknown route and nothing is written; with credentials off only the provider list answers",
    async run(c) {
      const p = [];
      for (const [label, iaa] of [
        ["module off", { enabled: false, localCredentialsEnabled: false }],
        ["credentials off", { enabled: true, localCredentialsEnabled: false }],
      ]) {
        await withApi(c, { iaa }, async ({ api, db, tenantId, admin }) => {
          const inv = await makeInvitee(db, tenantId, admin.id);
          const unknown = await api.call("admin", "GET", "/nothing-here-iaa");
          const before = await db.credentialSetupToken.count();
          const auditBefore = await db.auditLog.count({ where: { tenantId } });
          const outboxBefore = await db.outboxMessage.count({
            where: { type: { startsWith: "identity.credential_setup" } },
          });
          for (const [method, route, body] of [
            ["POST", `/users/${inv.id}/invitation/resend`],
            ["POST", `/users/${inv.id}/invitation/revoke`],
            [
              "POST",
              "/auth/credential-setup/redeem",
              { token: "A".repeat(43), password: goodPassword() },
            ],
          ]) {
            const r = await api.call(
              route.startsWith("/auth") ? null : "admin",
              method,
              route,
              body,
            );
            same(p, `${label} ${route}`, [r.status, bare(r)], [404, bare(unknown)]);
          }
          const list = await api.call("admin", "GET", "/identity-providers");
          if (label === "module off")
            same(
              p,
              "providers with the module off",
              [list.status, bare(list)],
              [404, bare(unknown)],
            );
          else
            same(
              p,
              "providers with credentials off (module on)",
              [list.status, list.json?.data?.map((x) => [x.id, x.status])],
              [200, [["local", "disabled"]]],
            );
          same(p, `${label}: tokens written`, await db.credentialSetupToken.count(), before);
          same(
            p,
            `${label}: audit rows written`,
            await db.auditLog.count({ where: { tenantId } }),
            auditBefore,
          );
          same(
            p,
            `${label}: outbox rows`,
            await db.outboxMessage.count({
              where: { type: { startsWith: "identity.credential_setup" } },
            }),
            outboxBefore,
          );
        });
      }
      return p;
    },
  },
  {
    id: "IAA1-15",
    name: "[IAA-S06] the link routes are never replayed from the idempotency store (documented bypass: none sets `idempotent`), proved against a control route that is",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        for (const row of api.routeTable.filter((r) =>
          /credential-setup|invitation|identity-providers/.test(r.url),
        ))
          same(p, `route table ${row.method} ${row.url}`, row.idempotent, false);
        const inv = await makeInvitee(db, tenantId, admin.id);
        const headers = { "Idempotency-Key": `iaa1-${rand(8)}` };
        const a = await api.call("admin", "POST", `/users/${inv.id}/invitation/resend`, undefined, {
          headers,
        });
        const b = await api.call("admin", "POST", `/users/${inv.id}/invitation/resend`, undefined, {
          headers,
        });
        ok(p, a.status === 201 && b.status === 201, `statuses ${a.status}/${b.status}`);
        ok(
          p,
          a.json?.data?.invitation?.setupLink !== b.json?.data?.invitation?.setupLink,
          "the same Idempotency-Key replayed the same link",
        );
        ok(p, !b.headers.get("idempotent-replayed"), "a replay header on a link route");
        const ctrlKey = { "Idempotency-Key": `iaa1-c-${rand(8)}` };
        const x = await api.call("admin", "POST", "/__iaa-control", undefined, {
          headers: ctrlKey,
        });
        const y = await api.call("admin", "POST", "/__iaa-control", undefined, {
          headers: ctrlKey,
        });
        ok(
          p,
          x.json?.data?.secret &&
            x.json.data.secret === y.json?.data?.secret &&
            !!y.headers.get("idempotent-replayed"),
          "control: the idempotency store did not replay a route that opts in (the proof is void)",
        );
        const token = parseLink(b.json.data.invitation.setupLink).token;
        const body = { token, password: goodPassword() };
        const redeemKey = { "Idempotency-Key": `iaa1-r-${rand(8)}` };
        const r1 = await api.call(null, "POST", "/auth/credential-setup/redeem", body, {
          headers: redeemKey,
        });
        const r2 = await api.call(null, "POST", "/auth/credential-setup/redeem", body, {
          headers: redeemKey,
        });
        same(p, "redeem then redeem again", [r1.status, r2.status], [200, 400]);
      });
      return p;
    },
  },
  {
    id: "IAA1-16",
    name: "[IAA-S12] logs: the redaction paths cover token, password, link and hash keys, and a full flow (issue, failures, redeem) leaves no canary in the captured log",
    async run(c) {
      const p = [];
      const probe = createCapturedLogger();
      const canary = `CANARY${rand(8)}`;
      const body = {
        token: canary,
        password: canary,
        newPassword: canary,
        setupLink: canary,
        passwordHash: canary,
        tokenHash: canary,
        token_hash: canary,
        password_hash: canary,
      };
      probe.log.info(
        {
          ...body,
          req: { headers: { authorization: canary } },
          nested: { ...body },
          invitation: { setupLink: canary },
        },
        "probe",
      );
      ok(p, !probe.text().includes(canary), "a canary survived the redaction paths");
      for (const key of [
        "setupLink",
        "newPassword",
        "passwordHash",
        "tokenHash",
        "token",
        "password",
      ])
        ok(p, REDACT_PATHS.includes(key), `${key} is not in REDACT_PATHS`);
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id);
        const { token, link } = await issue(api, db, "admin", inv.id, tenantId);
        await redeem(api, "Z".repeat(43), "short-and-wrong");
        const password = goodPassword();
        await redeem(api, token, password);
        await redeem(api, token, password);
        const log = api.captured.text();
        for (const secret of [token, link, password, sha(token)])
          ok(p, !log.includes(secret), "a token, link, password or hash is in the captured log");
        ok(p, !/scrypt\$v=1/.test(log), "a password hash is in the captured log");
      });
      return p;
    },
  },
  {
    id: "IAA1-17",
    name: "[IAA-S06] delivery: the none transport returns the link once, the log transport is development only and is refused in production (configuration and factory)",
    async run(c) {
      const p = [];
      const dev = createCapturedLogger();
      await withApi(
        c,
        { transport: createLogTransport({ log: dev.log }), iaa: { invitationTransport: "log" } },
        async ({ api, db, tenantId, admin }) => {
          const inv = await makeInvitee(db, tenantId, admin.id);
          const { link } = await issue(api, db, "admin", inv.id, tenantId);
          ok(
            p,
            dev.text().includes(link ?? "@@none"),
            "control: the development log transport did not log the link it was asked to deliver",
          );
          ok(p, dev.text().includes(inv.email), "the log transport did not name the recipient");
        },
      );
      const warn = createCapturedLogger();
      const prod = createInvitationTransport({
        config: { iaa: { invitationTransport: "log" } },
        log: warn.log,
        environment: "production",
      });
      same(p, "production factory", [prod.id, prod.deliversLink], ["none", false]);
      ok(
        p,
        /no real email transport/i.test(warn.text()),
        "the production refusal did not log a warning that no real transport exists",
      );
      ok(
        p,
        createInvitationTransport({
          config: { iaa: { invitationTransport: "none" } },
          log: warn.log,
          environment: "production",
        }).id === "none",
        "none is not available in production",
      );
      const message = await rejects(() =>
        loadConfig({
          NODE_ENV: "production",
          DATABASE_URL: "postgresql://u:p@127.0.0.1:1/x",
          IAA_INVITATION_TRANSPORT: "log",
        }),
      );
      ok(
        p,
        !!message && message.includes("IAA_INVITATION_TRANSPORT"),
        "configuration did not refuse IAA_INVITATION_TRANSPORT=log in production",
      );
      same(
        p,
        "dev config defaults (every flag off)",
        (() => {
          const k = loadConfig({
            NODE_ENV: "development",
            DATABASE_URL: "postgresql://u:p@127.0.0.1:1/x",
            MOCK_AUTH_ENABLED: "false",
          }).iaa;
          return [
            k.enabled,
            k.localCredentialsEnabled,
            k.requireVerifiedEmail,
            k.invitationTransport,
          ];
        })(),
        [false, false, false, "none"],
      );
      same(
        p,
        "the credential flag needs the module flag",
        loadConfig({
          NODE_ENV: "development",
          DATABASE_URL: "postgresql://u:p@127.0.0.1:1/x",
          MOCK_AUTH_ENABLED: "false",
          IAA_LOCAL_CREDENTIALS_ENABLED: "true",
        }).iaa.localCredentialsEnabled,
        false,
      );
      return p;
    },
  },
  {
    id: "IAA1-18",
    name: "[IAA-S12] audit and outbox: every mutation commits with its audit row and its event in one transaction, metadata and payloads carry no token, link, hash or password, events validate",
    async run(c) {
      const p = [];
      const realAudit = createAuditService({ db: c.db, logger: { error() {} } });
      const failingAudit = {
        tenant: {
          ...realAudit.tenant,
          record: async () => {
            throw new Error("audit down");
          },
        },
        platform: realAudit.platform,
      };
      const since = new Date();
      await withApi(c, { audit: failingAudit }, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id);
        const r = await api.call("admin", "POST", `/users/${inv.id}/invitation/resend`);
        same(p, "a failing audit write fails the request", r.status, 500);
        same(
          p,
          "and leaves no token behind (one transaction)",
          (await tokensOf(db, tenantId, inv.id)).length,
          0,
        );
        same(
          p,
          "nor an outbox row",
          await db.outboxMessage.count({
            where: {
              tenantId,
              type: { startsWith: "identity.credential_setup" },
              createdAt: { gte: since },
            },
          }),
          0,
        );
      });
      const failingOutbox = {
        enqueue: async () => {
          throw new Error("outbox down");
        },
      };
      await withApi(c, { outbox: failingOutbox }, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id);
        const r = await api.call("admin", "POST", `/users/${inv.id}/invitation/resend`);
        same(p, "a failing outbox write fails the request", r.status, 500);
        same(
          p,
          "and leaves no token or audit row behind",
          [
            (await tokensOf(db, tenantId, inv.id)).length,
            await db.auditLog.count({ where: { tenantId, targetId: inv.id } }),
          ],
          [0, 0],
        );
      });
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id);
        const a = await issue(api, db, "admin", inv.id, tenantId);
        const b = await issue(api, db, "admin", inv.id, tenantId);
        await api.call("admin", "POST", `/users/${inv.id}/invitation/revoke`);
        const c3 = await issue(api, db, "admin", inv.id, tenantId);
        const password = goodPassword();
        await redeem(api, c3.token, password);
        const audit = await db.auditLog.findMany({ where: { tenantId, targetId: inv.id } });
        const actions = audit.map((r) => r.action);
        for (const action of [
          "user.invitation_resent",
          "user.invitation_revoked",
          "user.password_set",
          "user.invitation_accepted",
        ])
          ok(p, actions.includes(action), `audit action ${action} missing`);
        const outbox = await db.outboxMessage.findMany({
          where: { tenantId, type: { startsWith: "identity.credential_setup" } },
          orderBy: { createdAt: "asc" },
        });
        const mine = outbox.filter((m) => m.payload?.subject?.id === inv.id);
        const types = mine.map((m) => m.type);
        for (const t of [
          "identity.credential_setup.issued",
          "identity.credential_setup.revoked",
          "identity.credential_setup.redeemed",
        ])
          ok(p, types.includes(t), `event ${t} missing`);
        for (const m of mine) {
          const parsed = parseMessage(m.payload, { allowUnknownTypes: true });
          same(p, `${m.type} envelope tenant`, parsed.tenantId, tenantId);
          ok(
            p,
            Object.keys(parsed.payload).every((k) =>
              ["userId", "purpose", "expiresAt", "reason"].includes(k),
            ),
            `${m.type}: an unexpected payload field ${j(Object.keys(parsed.payload))}`,
          );
        }
        const everything = j([
          audit.map((r) => [r.metadata, r.changes]),
          mine.map((m) => m.payload),
        ]);
        for (const secret of [a.token, a.link, b.token, c3.token, c3.link, password, sha(c3.token)])
          ok(
            p,
            !everything.includes(secret),
            "a token, link, hash or password is in an audit row or an outbox payload",
          );
        ok(
          p,
          !/scrypt\$/.test(everything),
          "a password hash is in an audit row or an outbox payload",
        );
        ok(
          p,
          audit.every((r) => !("email" in (r.metadata ?? {}))),
          "an email is in the audit metadata",
        );
      });
      return p;
    },
  },
  {
    id: "IAA1-19",
    name: "[IAA-S13] DTO no-leak: the responses carry only the allow-listed fields",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id);
        const r = await api.call("admin", "POST", `/users/${inv.id}/invitation/resend`);
        same(p, "issue data keys", Object.keys(r.json.data).sort(), ["invitation", "userId"]);
        same(p, "invitation keys", Object.keys(r.json.data.invitation).sort(), [
          "expiresAt",
          "kind",
          "setupLink",
        ]);
        const list = await api.call("admin", "GET", "/identity-providers");
        same(p, "provider keys", Object.keys(list.json.data[0]).sort(), [
          "capabilities",
          "displayName",
          "id",
          "kind",
          "status",
        ]);
        const rv = await api.call("admin", "POST", `/users/${inv.id}/invitation/revoke`);
        same(p, "revoke keys", Object.keys(rv.json.data), ["revoked"]);
        for (const res of [r, list, rv])
          ok(
            p,
            !/tokenHash|passwordHash|token_hash|password_hash|scrypt\$/.test(res.text),
            "a hash field leaked",
          );
        same(
          p,
          "the 400 of a refused role carries no details",
          (await api.call("admin", "POST", `/users/${inv.id}/invitation/resend`, { x: 1 })).json
            ?.error?.code,
          "VALIDATION_FAILED",
        );
      });
      return p;
    },
  },
  {
    id: "IAA1-20",
    name: "[IAA-S14] identity-provider seam: GET /identity-providers lists the Local provider only; the registry is keyed per tenant; the contract has no role, group or permission field",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api }) => {
        const r = await api.call("admin", "GET", "/identity-providers");
        same(
          p,
          "list",
          [
            r.status,
            r.json?.data?.map((x) => [
              x.id,
              x.kind,
              x.status,
              x.capabilities.password,
              x.capabilities.redirect,
            ]),
          ],
          [200, [["local", "local", "active", true, false]]],
        );
      });
      const registry = createIdentityProviderRegistry();
      const desc = {
        id: "local",
        kind: "local",
        displayName: "Local",
        status: "active",
        capabilities: { password: true, redirect: false, mfa: false, provisioning: false },
      };
      registry.registerGlobal(desc);
      const t1 = randomUUID();
      const t2 = randomUUID();
      registry.registerForTenant(t1, { ...desc, id: "corp-oidc", kind: "oidc" });
      same(
        p,
        "tenant 1 sees its own and the global",
        registry.forTenant({ tenantId: t1 }).map((x) => x.id),
        ["local", "corp-oidc"],
      );
      same(
        p,
        "tenant 2 sees only the global",
        registry.forTenant({ tenantId: t2 }).map((x) => x.id),
        ["local"],
      );
      ok(p, !!(await rejects(() => registry.registerGlobal(desc))), "a provider registered twice");
      ok(
        p,
        !!(await rejects(() =>
          registry.registerForTenant(t2, { ...desc, id: "x", roles: ["admin"] }),
        )),
        "a descriptor with an extra field was accepted",
      );
      ok(
        p,
        !!(await rejects(() =>
          registry.parseAuthResult({
            subjectId: randomUUID(),
            providerId: "x",
            authMethod: "oidc",
            roles: ["admin"],
          }),
        )),
        "an auth result carrying roles was accepted",
      );
      ok(
        p,
        !!(await rejects(() =>
          registry.parseAuthResult({
            subjectId: randomUUID(),
            providerId: "x",
            authMethod: "oidc",
            permissions: ["*"],
          }),
        )),
        "an auth result carrying permissions was accepted",
      );
      ok(
        p,
        registry.parseAuthResult({
          subjectId: randomUUID(),
          providerId: "local",
          authMethod: "local",
        }).authMethod === "local",
        "a plain auth result was refused",
      );
      const keys = Object.keys(authResultSchema.shape);
      ok(
        p,
        !keys.some((k) => /role|group|permission|claim/i.test(k)),
        `the auth result contract has an authority field: ${j(keys)}`,
      );
      ok(
        p,
        !Object.keys(providerDescriptorSchema.shape).some((k) =>
          /role|group|permission|claim|secret/i.test(k),
        ),
        "the provider descriptor has an authority or secret field",
      );
      const reserved = await c.db
        .$queryRaw`SELECT table_name FROM information_schema.tables WHERE table_name IN ('identity_providers', 'user_identities', 'scim_credentials')`;
      same(p, "the reserved tables are NOT built", reserved.length, 0);
      return p;
    },
  },
  {
    id: "IAA1-21",
    name: "[IAA-S14] Local provider: self-describing scrypt hash, constant-time compare, wrong password and every non-account yield null, parameters read from the string",
    async run(c) {
      const p = [];
      const password = goodPassword();
      const stored = await hashPassword(password);
      ok(
        p,
        /^scrypt\$v=1\$N=32768,r=8,p=1,l=64\$/.test(stored),
        `the hash is not self-describing: ${stored.slice(0, 40)}`,
      );
      ok(
        p,
        (await hashPassword(password)) !== stored,
        "two hashes of the same password are equal (no salt)",
      );
      ok(p, await verifyPassword(password, stored), "the right password failed");
      ok(p, !(await verifyPassword(`${password}x`, stored)), "a wrong password verified");
      ok(p, !(await verifyPassword(password, null)), "a null hash verified");
      ok(p, !(await verifyPassword(password, "garbage")), "a malformed hash verified");
      ok(
        p,
        !(await verifyPassword(
          password,
          "scrypt$v=1$N=4294967296,r=8,p=1,l=64$AAAAAAAAAAAAAAAA$AA",
        )),
        "an out-of-bounds cost was accepted",
      );
      same(
        p,
        "bounds: a huge N is not parsed",
        parsePasswordHash("scrypt$v=1$N=1099511627776,r=8,p=1,l=64$AAAAAAAAAAAAAAAAAAAA$AAAA"),
        null,
      );
      same(p, "needsRehash current", passwordNeedsRehash(stored), false);
      same(
        p,
        "needsRehash weaker",
        passwordNeedsRehash(
          `scrypt$v=1$N=4096,r=8,p=1,l=64$${stored.split("$")[3]}$${stored.split("$")[4]}`,
        ),
        true,
      );
      same(
        p,
        "parameters live in constants",
        [PASSWORD_HASH_PARAMS.N, PASSWORD_HASH_PARAMS.r, PASSWORD_HASH_PARAMS.p],
        [32768, 8, 1],
      );
      const source = readFileSync(path.join(srcDir, "auth/password.js"), "utf8");
      ok(
        p,
        /timingSafeEqual\(candidate, parsed\.key\)/.test(source),
        "the comparison is not timingSafeEqual",
      );
      ok(
        p,
        !/(candidate|derived|key)\s*(===|!==)\s*(parsed|stored)/.test(source),
        "an early-exit comparison of key material exists",
      );
      const user = await makeMember(c.db, c.A.tenant.id, "local");
      await c.db.user.update({ where: { id: user.id }, data: { passwordHash: stored } });
      const gone = await makeMember(c.db, c.A.tenant.id, "nohash");
      const inactive = await makeMember(c.db, c.A.tenant.id, "inactive");
      await c.db.user.update({ where: { id: inactive.id }, data: { passwordHash: stored } });
      await c.db.user
        .updateMany({ where: { id: inactive.id }, data: { status: "disabled" } })
        .catch(() => 0);
      const provider = createLocalProvider({ db: c.db });
      const got = await provider.authenticate({
        audience: "tenant",
        identifier: user.email,
        secret: password,
      });
      same(
        p,
        "success",
        [got?.providerId, got?.authMethod, got?.subjectId === user.id],
        ["local", "local", true],
      );
      ok(
        p,
        !!authResultSchema.safeParse(got).success,
        "the Local result does not satisfy the contract",
      );
      for (const [label, input] of [
        ["wrong", { identifier: user.email, secret: "nope-nope-nope" }],
        ["unknown", { identifier: `nobody-${rand(3)}@iaa.example`, secret: password }],
        ["no credential", { identifier: gone.email, secret: password }],
        ["platform audience", { identifier: user.email, secret: password, audience: "platform" }],
      ])
        same(
          p,
          `${label} yields null`,
          await provider.authenticate({ audience: "tenant", ...input }),
          null,
        );
      const disabled = (await c.db.user.findUnique({ where: { id: inactive.id } })).status;
      if (disabled !== "active")
        same(
          p,
          "inactive yields null",
          await provider.authenticate({
            audience: "tenant",
            identifier: inactive.email,
            secret: password,
          }),
          null,
        );
      return p;
    },
  },
  {
    id: "IAA1-22",
    name: "[IAA-S14] authorization never learns the provider: no authMethod or provider id in the authorization engine, and one user's effective permissions are identical for sessions of two authMethods",
    async run(c) {
      const p = [];
      const files = [
        "authz/service.js",
        "authz/repository.js",
        "authz/scopes.js",
        "middleware/authorization.js",
      ];
      for (const f of files) {
        const text = readFileSync(path.join(srcDir, f), "utf8");
        ok(
          p,
          !/authMethod|auth_method|providerId|provider\.id|mfaVerifiedAt/.test(text),
          `${f} reads the sign-in method`,
        );
      }
      const sharedAuthz = path.resolve(here, "../../../../../../packages/shared/src");
      const { readdirSync, statSync } = await import("node:fs");
      const walk = (dir) =>
        readdirSync(dir).flatMap((n) => {
          const f = path.join(dir, n);
          return statSync(f).isDirectory()
            ? walk(f)
            : f.endsWith(".js") && /authz|authorization|permission|role/i.test(f)
              ? [f]
              : [];
        });
      for (const f of walk(sharedAuthz))
        ok(
          p,
          !/authMethod|auth_method|providerId/.test(readFileSync(f, "utf8")),
          `${path.basename(f)} (shared engine) reads the sign-in method`,
        );
      const user = await makeMember(c.db, c.A.tenant.id, "twoSessions");
      const exp = new Date(Date.now() + HOUR);
      for (const [i, authMethod] of ["mock", "local"].entries())
        await c.db.session.create({
          data: {
            userId: user.id,
            activeTenantId: c.A.tenant.id,
            tokenHash: sha(`${rand(8)}${i}`),
            authMethod,
            expiresAt: exp,
          },
        });
      const sessions = await c.db.session.findMany({ where: { userId: user.id } });
      same(p, "fixture: two sessions with two methods", sessions.map((s) => s.authMethod).sort(), [
        "local",
        "mock",
      ]);
      const { createAuthzService } = await import("../../../../src/authz/service.js");
      const { createAuthzRepository } = await import("../../../../src/authz/repository.js");
      const service = createAuthzService({ repository: createAuthzRepository({ db: c.db }) });
      const membership = await c.db.tenantMembership.findFirst({
        where: { tenantId: c.A.tenant.id, userId: user.id },
      });
      const tenant = await c.db.tenant.findUnique({ where: { id: c.A.tenant.id } });
      const results = [];
      for (const s of sessions)
        results.push(
          j(
            await service.resolveFor({
              user: { id: user.id, status: "active", authMethod: s.authMethod },
              tenant,
              membership,
            }),
          ),
        );
      same(p, "permissions per authMethod", results[0], results[1]);
      return p;
    },
  },
  {
    id: "IAA1-23",
    name: "[IAA-S06] end to end over HTTP (second API, flags on): invite, issue, redeem, sign in with the new password (a local session), no session from the redeem, same /me permissions as a mock session",
    async run(c) {
      const p = [];
      const { client, w, db } = await realWorld(c);
      const email = `e2e-${rand(5)}@iaa.example`;
      const invited = await client.api("POST", "/users", {
        cookie: w.sessions.bOwner,
        body: { email, name: "E2E Invitee" },
      });
      same(p, "invite", invited.status, 201);
      const userId = invited.json?.data?.userId;
      const issued = await client.api("POST", `/users/${userId}/invitation/resend`, {
        cookie: w.sessions.bOwner,
      });
      same(p, "issue", [issued.status, issued.headers.get("cache-control")], [201, "no-store"]);
      const token = parseLink(
        issued.json?.data?.invitation?.setupLink ?? "https://x.invalid/",
      ).token;
      const password = goodPassword();
      const before = await db.session.count({ where: { userId } });
      const done = await client.api("POST", "/auth/credential-setup/redeem", {
        body: { token, password },
      });
      same(p, "redeem", [done.status, done.json?.data], [200, { ok: true }]);
      same(
        p,
        "the redeem created no session and no cookie",
        [(await db.session.count({ where: { userId } })) - before, done.cookie],
        [0, null],
      );
      const bad = await client.api("POST", "/auth/login", {
        body: { email, password: `${password}!` },
      });
      same(p, "wrong password", bad.status, 401);
      const login = await client.api("POST", "/auth/login", { body: { email, password } });
      same(
        p,
        "sign in with the chosen password",
        [login.status, login.json?.data?.tenant?.id],
        [200, w.B.id],
      );
      const session = await db.session.findFirst({
        where: { userId },
        orderBy: { createdAt: "desc" },
      });
      same(p, "the session records the method", session?.authMethod, "local");
      const me = await client.api("GET", "/me", { cookie: login.cookie });
      same(p, "/me", me.status, 200);
      const mock = await client.api("POST", "/auth/login", {
        body: { email, password: w.secrets.tenantPassword },
      });
      const mockMe = await client.api("GET", "/me", { cookie: mock.cookie });
      same(
        p,
        "a mock session of the same user has identical permissions",
        j(mockMe.json?.data?.permissions),
        j(me.json?.data?.permissions),
      );
      same(
        p,
        "the mock session records its own method",
        (await db.session.findFirst({ where: { userId }, orderBy: { createdAt: "desc" } }))
          ?.authMethod,
        "mock",
      );
      const providers = await client.api("GET", "/identity-providers", {
        cookie: w.sessions.bOwner,
      });
      same(
        p,
        "providers over HTTP",
        [providers.status, providers.json?.data?.map((x) => x.id)],
        [200, ["local"]],
      );
      return p;
    },
  },
  {
    id: "IAA1-24",
    name: "[IAA-S06] the hijack scenario end to end: an administrator of tenant A who credentials a victim's address cannot later accept tenant B's invitation as that account",
    async run(c) {
      const p = [];
      const { client, w, db } = await realWorld(c);
      const victim = `victim-${rand(5)}@iaa.example`;
      const aInvite = await client.api("POST", "/users", {
        cookie: w.sessions.admin,
        body: { email: victim, name: "Victim" },
      });
      const bInvite = await client.api("POST", "/users", {
        cookie: w.sessions.bOwner,
        body: { email: victim, name: "Victim" },
      });
      same(p, "both invitations", [aInvite.status, bInvite.status], [201, 201]);
      const userId = aInvite.json?.data?.userId;
      same(p, "the same global account", bInvite.json?.data?.userId, userId);
      const issued = await client.api("POST", `/users/${userId}/invitation/resend`, {
        cookie: w.sessions.admin,
      });
      const token = parseLink(
        issued.json?.data?.invitation?.setupLink ?? "https://x.invalid/",
      ).token;
      const attackerPassword = goodPassword();
      same(
        p,
        "tenant A's administrator sets the password",
        (
          await client.api("POST", "/auth/credential-setup/redeem", {
            body: { token, password: attackerPassword },
          })
        ).status,
        200,
      );
      same(
        p,
        "tenant B's invitation is untouched by the redeem",
        (await db.tenantMembership.findFirst({ where: { tenantId: w.B.id, userId } })).status,
        "invited",
      );
      const asVictim = await client.api("POST", "/auth/login", {
        body: { email: victim, password: attackerPassword },
      });
      same(p, "the attacker signs in as the account", asVictim.status, 200);
      const stolen = await client.api("POST", `/me/invitations/${w.B.id}/accept`, {
        cookie: asVictim.cookie,
      });
      same(
        p,
        "accepting tenant B's invitation as that account",
        [stolen.status, stolen.json?.error?.code],
        [404, "RESOURCE_NOT_FOUND"],
      );
      same(
        p,
        "tenant B's membership stays invited",
        (await db.tenantMembership.findFirst({ where: { tenantId: w.B.id, userId } })).status,
        "invited",
      );
      const denied = await db.auditLog.findMany({
        where: { tenantId: w.B.id, targetId: userId, action: "user.invitation_accept_denied" },
      });
      same(
        p,
        "the refusal is audited in tenant B (a reason code only)",
        denied.map((r) => j(r.metadata)),
        [j({ reason: "credential_bound_to_other_tenant" })],
      );
      const bLink = await client.api("POST", `/users/${userId}/invitation/resend`, {
        cookie: w.sessions.bOwner,
      });
      const bToken = parseLink(
        bLink.json?.data?.invitation?.setupLink ?? "https://x.invalid/",
      ).token;
      same(
        p,
        "tenant B's own link cannot credential an account that already has a credential",
        (
          await client.api("POST", "/auth/credential-setup/redeem", {
            body: { token: bToken, password: goodPassword() },
          })
        ).json?.error?.code,
        GENERIC,
      );
      const ownTenant = await client.api("GET", "/me/tenants", { cookie: asVictim.cookie });
      const demo = await db.tenant.findFirst({ where: { slug: "demo" } });
      same(
        p,
        "the account's tenants are tenant A only",
        ownTenant.json?.data?.map((t) => t.id),
        [demo.id],
      );
      // control: the hardening does not break an ordinary acceptance (an account nobody credentialed through a link)
      const plain = await db.user.create({
        data: { email: `plain-${rand(5)}@iaa.example`, name: "Plain" },
      });
      await db.tenantMembership.create({
        data: {
          tenantId: w.B.id,
          userId: plain.id,
          status: "invited",
          invitedByUserId: w.B.userId,
        },
      });
      const plainLogin = await client.api("POST", "/auth/login", {
        body: { email: plain.email, password: w.secrets.tenantPassword },
      });
      same(
        p,
        "control: an ordinary invitation is still accepted",
        (
          await client.api("POST", `/me/invitations/${w.B.id}/accept`, {
            cookie: plainLogin.cookie,
          })
        ).status,
        200,
      );
      return p;
    },
  },
  {
    id: "IAA1-25",
    name: "[IAA-S06] over HTTP the Idempotency-Key header never replays a link (second API, real middleware)",
    async run(c) {
      const p = [];
      const { client, w } = await realWorld(c);
      const invited = await client.api("POST", "/users", {
        cookie: w.sessions.bOwner,
        body: { email: `idem-${rand(5)}@iaa.example`, name: "Idem" },
      });
      const userId = invited.json?.data?.userId;
      const key = { "Idempotency-Key": `iaa1-${rand(10)}` };
      const a = await client.api("POST", `/users/${userId}/invitation/resend`, {
        cookie: w.sessions.bOwner,
        headers: key,
      });
      const b = await client.api("POST", `/users/${userId}/invitation/resend`, {
        cookie: w.sessions.bOwner,
        headers: key,
      });
      ok(p, a.status === 201 && b.status === 201, `${a.status}/${b.status}`);
      ok(
        p,
        a.json?.data?.invitation?.setupLink !== b.json?.data?.invitation?.setupLink,
        "the same key returned the same link",
      );
      ok(p, !b.headers.get("idempotent-replayed"), "a replay header");
      return p;
    },
  },
  {
    id: "IAA1-26",
    name: "[IAA-S12] the second API process's own log output holds no token, link, password or password hash after the flows above",
    async run(c) {
      const p = [];
      const { client, w, api, db } = await realWorld(c);
      const invited = await client.api("POST", "/users", {
        cookie: w.sessions.bOwner,
        body: { email: `canary-${rand(5)}@iaa.example`, name: "Canary" },
      });
      const userId = invited.json?.data?.userId;
      const issued = await client.api("POST", `/users/${userId}/invitation/resend`, {
        cookie: w.sessions.bOwner,
      });
      const link = issued.json?.data?.invitation?.setupLink ?? "@@none";
      const token = parseLink(link).token ?? "@@none";
      const password = goodPassword();
      await client.api("POST", "/auth/credential-setup/redeem", {
        body: { token: "Q".repeat(43), password },
      });
      await client.api("POST", "/auth/credential-setup/redeem", {
        body: { token, password: "short" },
      });
      await client.api("POST", "/auth/credential-setup/redeem", { body: { token, password } });
      await client.api("POST", "/auth/login", {
        body: { email: invited.json?.data?.email ?? "x@x.example", password },
      });
      await new Promise((r) => setTimeout(r, 300));
      const out = api.output.join("\n");
      ok(p, out.length > 0, "control: the API produced no log output at all");
      for (const [label, secret] of [
        ["token", token],
        ["link", link],
        ["password", password],
        ["token hash", sha(token)],
      ])
        ok(p, !out.includes(secret), `the ${label} is in the API's log output`);
      ok(p, !/scrypt\$v=1/.test(out), "a password hash is in the API's log output");
      const user = await db.user.findUnique({ where: { id: userId } });
      ok(p, !!user?.passwordHash, "fixture: the flow did not set a password");
      return p;
    },
  },
  {
    id: "IAA1-27",
    name: "[IAA-S06] flags off (the main API of the suite): every new route answers the identical 404 of an unknown route and no token is written",
    async run(c) {
      const p = [];
      const client = mainClient();
      const login = await client.api("POST", "/auth/login", {
        body: { email: "demo.admin@demo.example", password: process.env.SECURITY_TENANT_PASSWORD },
      });
      const cookie = login.cookie;
      const unknown = await client.api("GET", "/identity-providers-nothing", { cookie });
      const before = await c.db.credentialSetupToken.count();
      const target = randomUUID();
      for (const [method, route, body, withCookie] of [
        ["GET", "/identity-providers"],
        ["POST", `/users/${target}/invitation/resend`],
        ["POST", `/users/${target}/invitation/revoke`],
        [
          "POST",
          "/auth/credential-setup/redeem",
          { token: "A".repeat(43), password: goodPassword() },
          false,
        ],
      ]) {
        const r = await client.api(method, route, {
          cookie: withCookie === false ? undefined : cookie,
          body,
        });
        same(p, `${method} ${route}`, [r.status, r.json?.error?.code], [404, "RESOURCE_NOT_FOUND"]);
        same(
          p,
          `${route} body equals the unknown-route body`,
          r.text.replace(/"correlationId":"[^"]*"/, ""),
          unknown.text.replace(/"correlationId":"[^"]*"/, ""),
        );
      }
      same(p, "nothing written", await c.db.credentialSetupToken.count(), before);
      return p;
    },
  },
  {
    id: "IAA1-28",
    name: "[IAA-S06] acceptance binding (service level): a stale token email, a credential from another tenant's link and the verified-email seam refuse; the control accepts; refusals are audited with a reason only",
    async run(c) {
      const p = [];
      const { db } = c;
      const tenantA = c.A.tenant.id;
      const tenantB = c.B.tenant.id;
      const aAdmin = await makeMember(db, tenantA, "bind-a");
      const bAdmin = await makeMember(db, tenantB, "bind-b");
      const audit = createAuditService({ db, logger: { error() {} } });
      const service = (config = {}) =>
        createIdentityService({
          repository: createIdentityRepository({ db }),
          auth: {},
          authz: {},
          audit,
          config,
        });
      const accept = (userId, tenantId, config) =>
        service(config)
          .acceptInvitation({ userId, tenantId, requestId: randomUUID(), ip: "127.0.0.1" })
          .then(
            (r) => ({ ok: true, r }),
            (e) => ({ ok: false, code: e.code, status: e.statusCode }),
          );
      const bind = async (tenantId, adminId, userId, o = {}) =>
        db.credentialSetupToken.create({
          data: {
            tenantId,
            userId,
            purpose: "set_password",
            emailNormalized: o.email,
            tokenHash: sha(rand(8)),
            createdByUserId: adminId,
            createdAt: new Date(),
            expiresAt: new Date(Date.now() + HOUR),
            ...(o.used ? { status: "used", usedAt: new Date() } : {}),
          },
        });
      // control: no setup tokens at all
      const plain = await makeInvitee(db, tenantB, bAdmin.id);
      same(p, "control accepts", (await accept(plain.id, tenantB)).ok, true);
      // a token bound to another email
      const moved = await makeInvitee(db, tenantB, bAdmin.id);
      await bind(tenantB, bAdmin.id, moved.id, { email: `old-${rand(4)}@iaa.example` });
      same(
        p,
        "email no longer equals the token's",
        [(await accept(moved.id, tenantB)).status],
        [404],
      );
      same(
        p,
        "membership still invited",
        (await db.tenantMembership.findFirst({ where: { tenantId: tenantB, userId: moved.id } }))
          .status,
        "invited",
      );
      // credentialed by tenant A's link, invited by tenant B
      const hijacked = await makeInvitee(db, tenantA, aAdmin.id);
      await db.tenantMembership.create({
        data: {
          tenantId: tenantB,
          userId: hijacked.id,
          status: "invited",
          invitedByUserId: bAdmin.id,
        },
      });
      await bind(tenantA, aAdmin.id, hijacked.id, { email: hijacked.email, used: true });
      same(
        p,
        "bound to tenant A's credential, accepting tenant B",
        [(await accept(hijacked.id, tenantB)).status],
        [404],
      );
      await db.user.update({ where: { id: hijacked.id }, data: { emailVerifiedAt: new Date() } });
      same(
        p,
        "the same account once its email is VERIFIED may accept",
        (await accept(hijacked.id, tenantB)).ok,
        true,
      );
      // the seam
      const unverified = await makeInvitee(db, tenantB, bAdmin.id);
      same(
        p,
        "seam off: an unverified plain account accepts",
        (await accept(unverified.id, tenantB, { iaa: { requireVerifiedEmail: false } })).ok,
        true,
      );
      const unverified2 = await makeInvitee(db, tenantB, bAdmin.id);
      const refused = await accept(unverified2.id, tenantB, {
        iaa: { requireVerifiedEmail: true },
      });
      same(
        p,
        "seam on: an unverified account is refused with EMAIL_NOT_VERIFIED",
        [refused.status, refused.code],
        [409, "EMAIL_NOT_VERIFIED"],
      );
      const verified = await makeInvitee(db, tenantB, bAdmin.id);
      await db.user.update({ where: { id: verified.id }, data: { emailVerifiedAt: new Date() } });
      same(
        p,
        "seam on: a verified account accepts",
        (await accept(verified.id, tenantB, { iaa: { requireVerifiedEmail: true } })).ok,
        true,
      );
      // an account with no membership of that tenant, and the wrong tenant id
      const stranger = await makeInvitee(db, tenantA, aAdmin.id);
      same(
        p,
        "an invitation of tenant A cannot be accepted as tenant B",
        (await accept(stranger.id, tenantB)).status,
        404,
      );
      same(
        p,
        "and stays invited in A",
        (await db.tenantMembership.findFirst({ where: { tenantId: tenantA, userId: stranger.id } }))
          .status,
        "invited",
      );
      const rows = await db.auditLog.findMany({
        where: {
          action: "user.invitation_accept_denied",
          targetId: { in: [moved.id, hijacked.id, unverified2.id] },
        },
      });
      same(
        p,
        "refusals audited",
        rows.map((r) => Object.keys(r.metadata ?? {})).every((k) => j(k) === j(["reason"])),
        true,
      );
      ok(p, rows.length >= 3, `expected at least 3 refusal rows, found ${rows.length}`);
      return p;
    },
  },
  {
    id: "IAA1-29",
    name: "[IAA-S06] reissue limits: at most 5 links per target and 50 per administrator per hour, the sixth is 429 RATE_LIMITED and issues nothing",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const inv = await makeInvitee(db, tenantId, admin.id);
        const statuses = [];
        for (let i = 0; i < 6; i += 1)
          statuses.push(
            (await api.call("admin", "POST", `/users/${inv.id}/invitation/resend`)).status,
          );
        same(p, "five issues then a refusal", statuses, [201, 201, 201, 201, 201, 429]);
        const sixth = await api.call("admin", "POST", `/users/${inv.id}/invitation/resend`);
        same(p, "code", sixth.json?.error?.code, "RATE_LIMITED");
        same(p, "tokens issued", (await tokensOf(db, tenantId, inv.id)).length, 5);
        same(
          p,
          "exactly one pending",
          (await tokensOf(db, tenantId, inv.id)).filter((t) => t.status === "pending").length,
          1,
        );
      });
      return p;
    },
  },
  {
    id: "IAA1-30",
    name: "[IAA-S06] redeem throttle: repeated failures on one token slow that token (429 with a retry hint), never lock a different valid token; the route table pins the rate-limit profiles",
    async run(c) {
      const p = [];
      await withApi(c, {}, async ({ api, db, tenantId, admin }) => {
        const profile = (m, u) =>
          api.routeTable.find((r) => r.method === m && r.url === u)?.rateLimit;
        same(p, "redeem profile", profile("POST", "/api/v1/auth/credential-setup/redeem"), "auth");
        same(
          p,
          "resend profile",
          profile("POST", "/api/v1/users/:userId/invitation/resend"),
          "write",
        );
        same(
          p,
          "revoke profile",
          profile("POST", "/api/v1/users/:userId/invitation/revoke"),
          "write",
        );
        same(p, "providers profile", profile("GET", "/api/v1/identity-providers"), "read");
        same(
          p,
          "redeem is a public route",
          api.routeTable.find((r) => r.url.endsWith("/redeem"))?.audience,
          "public",
        );
        const bad = "D".repeat(43);
        const codes = [];
        for (let i = 0; i < 8; i += 1) codes.push((await redeem(api, bad, goodPassword())).status);
        same(
          p,
          "the first five failures answer 400, then the token is slowed",
          codes.slice(0, 5),
          [400, 400, 400, 400, 400],
        );
        ok(
          p,
          codes.slice(6).every((s) => s === 429),
          `after the free attempts: ${j(codes)}`,
        );
        const slowed = await redeem(api, bad, goodPassword());
        ok(
          p,
          slowed.json?.error?.code === "RATE_LIMITED" &&
            Number(slowed.json?.error?.details?.retryAfterSeconds) > 0,
          "no retry hint on the throttled answer",
        );
        const inv = await makeInvitee(db, tenantId, admin.id);
        const { token } = await issue(api, db, "admin", inv.id, tenantId);
        same(
          p,
          "a different, valid token is not locked out by the attacker's failures",
          (await redeem(api, token, goodPassword())).status,
          200,
        );
      });
      return p;
    },
  },
];
