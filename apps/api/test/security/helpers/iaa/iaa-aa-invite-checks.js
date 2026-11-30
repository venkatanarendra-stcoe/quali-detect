import { AppError, NotFoundError } from "../../../../src/errors/app-error.js";
import {
  actorOf,
  auditRows,
  credentialService,
  hex,
  identityService,
  j,
  ok,
  resetAccessPolicy,
  same,
  scenario,
  usersService,
  writeRawAccessPolicy,
} from "./iaa-aa-world.js";

/**
 * Invitation checks of the Access policy (part IAAA, Phase 4): the invite and the resend, the link lifetime, the accept window, the tightened allow
 * list at acceptance and the accept path of an invited person. The REAL services run over the suite's database (their HTTP routes need sessions
 * and the entitlement service the stub chain lacks). Everything is done on the shared and B tenants of the IAA scenarios, with the policy
 * neutralised again at the end.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const FIRST_PASSWORD = () => `Zq-${hex(6)}-Ok-${hex(4)}`;

/** Runs `fn(thrown)`: the AppError (or other error) thrown by `call`, or null. */
async function thrown(call) {
  try {
    await call();
    return null;
  } catch (error) {
    return error;
  }
}
const codeOf = (e) =>
  e instanceof AppError ? [e.statusCode ?? null, e.code] : String(e?.message ?? e);

/** An invited member with no password (what the invite creates), made directly so the policy of the moment does not matter. */
async function invitedMember(c, s, label, domain) {
  const user = await c.db.user.create({
    data: { email: `${label}-${s.sfx}@${domain}`, name: `${label} ${s.sfx}` },
  });
  await c.db.tenantMembership.create({
    data: {
      tenantId: s.tenantId,
      userId: user.id,
      status: "invited",
      invitedByUserId: s.id("adm1"),
    },
  });
  return user;
}

const IAAA_05 = {
  id: "IAAA-05",
  name: "The invitation allow list in the SERVICE (owner requirement; the database trigger is only the backstop): with inviteAllowedEmailDomains set, POST /users (the user service) refuses an invitation to any other domain with 409 EMAIL_DOMAIN_NOT_ALLOWED and details { reason: domain_not_allowed } whose message never carries the domain or the list, BEFORE anything is created (no user row, no membership, no invited audit), audits user.invite_refused with reason policy_email_domain and the DOMAIN only (never the address); an allowed domain works; the match is EXACT (a subdomain, a suffix trick and a different top level are refused); an EXISTING account of another tenant invited into a second tenant is checked too (refused, then allowed once its domain is on the list, with the other tenant's membership untouched); the RESEND of the link is checked (a pending invitation of a domain removed from the list gets no new token, audited user.invite_refused via resend, the same refusal in the response; an allowed one gets its link); an empty list means any domain; a tenant with no row is unchanged",
  async run(c) {
    const p = [];
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const b = await scenario(c, { admins: 1, tenant: "B" });
    const users = usersService(c);
    const creds = credentialService(c);
    const actor = actorOf(s, "adm1");
    const mail = (label, domain) => `${label}-${s.sfx}@${domain}`;
    try {
      // no policy row yet (or neutral): any domain works
      await resetAccessPolicy(c.db, s.tenantId);
      await users.invite(actor, { email: mail("free", "anywhere.example.net"), name: "Free" });
      same(
        p,
        "no policy: any domain is invited",
        (
          await c.db.tenantMembership.findFirst({
            where: { tenantId: s.tenantId, user: { email: mail("free", "anywhere.example.net") } },
          })
        )?.status,
        "invited",
      );

      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: { inviteAllowedEmailDomains: ["corp.example.com", "iaa2.example"] },
      });
      const refusedEmail = mail("refused", "elsewhere.example.net");
      const refused = await thrown(() =>
        users.invite(actor, { email: refusedEmail, name: "Nope" }),
      );
      same(p, "another domain: code", codeOf(refused), [409, "EMAIL_DOMAIN_NOT_ALLOWED"]);
      same(p, "another domain: details", refused?.details, { reason: "domain_not_allowed" });
      ok(
        p,
        !/elsewhere|corp\.example|iaa2/i.test(`${refused?.message} ${j(refused?.details)}`),
        "the refusal carries a domain or the allow list",
      );
      same(
        p,
        "nothing was created: no user",
        await c.db.user.count({ where: { email: refusedEmail } }),
        0,
      );
      same(
        p,
        "nothing was created: no membership of this tenant for that address",
        await c.db.tenantMembership.count({
          where: { tenantId: s.tenantId, user: { email: refusedEmail } },
        }),
        0,
      );
      const audits = (await auditRows(c, s.tenantId, "user.invite_refused")).filter(
        (r) => r.metadata?.domain === "elsewhere.example.net",
      );
      same(p, "one refusal audit", audits.length, 1);
      same(p, "the refusal audit reason", audits[0]?.metadata?.reason, "policy_email_domain");
      ok(
        p,
        !JSON.stringify(audits[0]).includes(refusedEmail),
        "the refusal audit stores the full address",
      );
      same(
        p,
        "no invited audit for the refused address",
        (await auditRows(c, s.tenantId, "user.invited")).filter(
          (r) => r.metadata?.email === refusedEmail,
        ).length,
        0,
      );

      for (const [label, domain] of [
        ["a subdomain", "mail.corp.example.com"],
        ["a suffix trick", "corp.example.com.evil.io"],
        ["a prefix trick", "xcorp.example.com"],
        ["another top level", "corp.example.org"],
      ]) {
        const e = await thrown(() => users.invite(actor, { email: mail("x", domain), name: "X" }));
        same(p, `${label} is refused`, codeOf(e), [409, "EMAIL_DOMAIN_NOT_ALLOWED"]);
      }
      const allowedEmail = mail("allowed", "corp.example.com");
      await users.invite(actor, { email: allowedEmail, name: "Allowed" });
      const created = await c.db.tenantMembership.findFirst({
        where: { tenantId: s.tenantId, user: { email: allowedEmail } },
      });
      same(p, "an allowed domain is invited", created?.status, "invited");
      const secondList = mail("second", "iaa2.example");
      await users.invite(actor, { email: secondList, name: "Second" });
      same(
        p,
        "the second listed domain is invited",
        await c.db.tenantMembership.count({
          where: { tenantId: s.tenantId, user: { email: secondList } },
        }),
        1,
      );

      // an EXISTING account of another tenant invited into this one is checked too
      const existing = b.people.get("adm1");
      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: { inviteAllowedEmailDomains: ["corp.example.com"] },
      });
      const second = await thrown(() =>
        users.invite(actor, { email: existing.email, name: existing.name }),
      );
      same(p, "an existing account of another tenant, domain not allowed", codeOf(second), [
        409,
        "EMAIL_DOMAIN_NOT_ALLOWED",
      ]);
      same(
        p,
        "no membership was created for it here",
        await c.db.tenantMembership.count({ where: { tenantId: s.tenantId, userId: existing.id } }),
        0,
      );
      same(
        p,
        "its membership of the other tenant is untouched",
        (
          await c.db.tenantMembership.findFirst({
            where: { tenantId: b.tenantId, userId: existing.id },
          })
        )?.status,
        "active",
      );
      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: { inviteAllowedEmailDomains: ["iaa2.example"] },
      });
      await users.invite(actor, { email: existing.email, name: existing.name });
      same(
        p,
        "once its domain is on the list it is invited",
        (
          await c.db.tenantMembership.findFirst({
            where: { tenantId: s.tenantId, userId: existing.id },
          })
        )?.status,
        "invited",
      );
      await c.db.tenantMembership.deleteMany({
        where: { tenantId: s.tenantId, userId: existing.id },
      });

      // the RESEND: a pending invitation made while any domain was allowed, then the list is set
      await resetAccessPolicy(c.db, s.tenantId);
      const pendingOld = await invitedMember(c, s, "pend-old", "old.example.net");
      const pendingOk = await invitedMember(c, s, "pend-ok", "corp.example.com");
      await writeRawAccessPolicy(c.db, {
        tenantId: s.tenantId,
        userId: s.id("adm1"),
        values: { inviteAllowedEmailDomains: ["corp.example.com"] },
      });
      const before = await c.db.credentialSetupToken.count({
        where: { tenantId: s.tenantId, userId: pendingOld.id },
      });
      const resent = await thrown(() => creds.issue(actor, pendingOld.id));
      same(p, "resend to a removed domain", codeOf(resent), [409, "EMAIL_DOMAIN_NOT_ALLOWED"]);
      same(p, "resend: details", resent?.details, { reason: "domain_not_allowed" });
      same(
        p,
        "resend: no token was created",
        await c.db.credentialSetupToken.count({
          where: { tenantId: s.tenantId, userId: pendingOld.id },
        }),
        before,
      );
      const viaResend = (await auditRows(c, s.tenantId, "user.invite_refused")).filter(
        (r) => r.targetId === pendingOld.id,
      );
      same(
        p,
        "resend: refusal audit",
        [viaResend.length, viaResend[0]?.metadata?.reason, viaResend[0]?.metadata?.via],
        [1, "policy_email_domain", "resend"],
      );
      const good = await creds.issue(actor, pendingOk.id);
      ok(
        p,
        typeof good.invitation?.setupLink === "string" && good.invitation.setupLink.length > 40,
        "an allowed address gets its link",
      );

      // an empty list means any domain again
      await writeRawAccessPolicy(c.db, { tenantId: s.tenantId, userId: s.id("adm1"), values: {} });
      const any = await creds.issue(actor, pendingOld.id);
      ok(p, typeof any.invitation?.setupLink === "string", "an empty list allows any domain again");
      await users.invite(actor, { email: mail("again", "wherever.example.net"), name: "Again" });
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
    }
    return p;
  },
};

const IAAA_06 = {
  id: "IAAA-06",
  name: "Link lifetime and acceptance (owner requirement): a NEW setup link lives credentialLinkTtlHours (24 hours under a 24-hour policy, the 72-hour default without one, 72 for a stored value above the floor which is clamped), an already issued link keeps its expiry after a tightening; the accept window is re-checked lazily at acceptance, with no job: an invited membership older than N days (counted from its last invite) cannot redeem its link, answers the SAME generic 400 INVITATION_INVALID as any bad link, leaves the token pending and the person without a password, audited user.invitation_accept_denied with reason policy_accept_window, while a younger one redeems; a tightened allow list refuses a pending invitation of a now-disallowed domain generically (reason policy_email_domain) on BOTH acceptance paths (the redeem and POST /me/invitations/{tenantId}/accept, which answers its own generic 404) and the accept window applies on the second path too, while an ACTIVE member of a disallowed domain is untouched (can be suspended and reactivated)",
  async run(c) {
    const p = [];
    const s = await scenario(c, { admins: 2, tenant: "shared" });
    const actor = actorOf(s, "adm1");
    const creds = credentialService(c);
    const identity = identityService(c);
    const users = usersService(c);
    const HOUR = 3_600_000;
    const hoursOf = async (userId) => {
      const row = await c.db.credentialSetupToken.findFirst({
        where: { tenantId: s.tenantId, userId, status: "pending" },
      });
      return row ? (row.expiresAt - row.createdAt) / HOUR : null;
    };
    const tokenOf = async (userId) =>
      c.db.credentialSetupToken.findFirst({
        where: { tenantId: s.tenantId, userId },
        orderBy: { createdAt: "desc" },
      });
    // since AS_BUILT_P4C.md the window counts from the ISSUANCE: the membership's invitation_issued_at (the accept route) and, for the setup link,
    // the redeemed token's own created_at (immutable by a database trigger: the link is issued by a service whose clock is in the past instead)
    const age = (userId, days) =>
      c.db
        .$executeRaw`UPDATE tenant_memberships SET invitation_issued_at = now() - (${days} * interval '1 day') WHERE tenant_id = ${s.tenantId}::uuid AND user_id = ${userId}::uuid`;
    const credsAgo = (hours) =>
      credentialService(c, () => new Date(Date.now() - hours * 3_600_000));
    const linkToken = (issued) => new URL(issued.invitation.setupLink).hash.split("=")[1];
    const policy = (values) =>
      writeRawAccessPolicy(c.db, { tenantId: s.tenantId, userId: s.id("adm1"), values });
    try {
      // ---- the link lifetime ----
      await resetAccessPolicy(c.db, s.tenantId);
      const u1 = await invitedMember(c, s, "ttl1", "corp.example.com");
      await creds.issue(actor, u1.id);
      same(p, "the default lifetime", await hoursOf(u1.id), 72);
      await policy({ credentialLinkTtlHours: 24 });
      await creds.issue(actor, u1.id); // the previous link is revoked, the new one is short
      same(p, "a 24-hour policy: the NEW link lives 24 hours", await hoursOf(u1.id), 24);
      await policy({ credentialLinkTtlHours: 100 });
      await creds.issue(actor, u1.id);
      same(p, "a stored value above the floor is clamped to 72", await hoursOf(u1.id), 72);
      await policy({});
      await creds.issue(actor, u1.id);
      const issuedAt72 = await tokenOf(u1.id);
      await policy({ credentialLinkTtlHours: 12 });
      same(
        p,
        "an issued link keeps its expiry after a tightening",
        [(await tokenOf(u1.id)).expiresAt.getTime(), (await tokenOf(u1.id)).status],
        [issuedAt72.expiresAt.getTime(), "pending"],
      );
      await creds.issue(actor, u1.id);
      same(p, "the next link follows the tightened lifetime", await hoursOf(u1.id), 12);

      // ---- the accept window at the redeem ----
      await policy({ invitationAcceptWithinDays: 2 });
      const stale = await invitedMember(c, s, "stale", "corp.example.com");
      // a link issued 60 hours ago (valid for 72): inside its own expiry, outside a 2-day window
      const link = await credsAgo(60).issue(actor, stale.id);
      const password = FIRST_PASSWORD();
      const denied = await thrown(() =>
        creds.redeem({ token: linkToken(link), password, ip: "127.0.0.1" }),
      );
      same(p, "an invitation older than the window: the generic failure", codeOf(denied), [
        400,
        "INVITATION_INVALID",
      ]);
      same(p, "the token is still pending", (await tokenOf(stale.id)).status, "pending");
      same(
        p,
        "the person has no password",
        (await c.db.user.findUnique({ where: { id: stale.id } })).passwordHash,
        null,
      );
      same(
        p,
        "the membership is still invited",
        (
          await c.db.tenantMembership.findFirst({
            where: { tenantId: s.tenantId, userId: stale.id },
          })
        ).status,
        "invited",
      );
      const windowAudit = (await auditRows(c, s.tenantId, "user.invitation_accept_denied")).filter(
        (r) => r.targetId === stale.id,
      );
      same(
        p,
        "audited with the window reason",
        windowAudit.map((r) => r.metadata?.reason),
        ["policy_accept_window"],
      );
      // the generic failure is the same text as for a plain bad link (no enumeration)
      const bad = await thrown(() =>
        creds.redeem({ token: "A".repeat(43), password, ip: "127.0.0.1" }),
      );
      same(p, "the same message as an unknown link", denied?.message, bad?.message);
      // a resend is an issuance: it re-arms the window and the NEW link redeems
      const link2 = await creds.issue(actor, stale.id);
      same(
        p,
        "a resent link (a younger issuance) redeems",
        await creds.redeem({ token: linkToken(link2), password, ip: "127.0.0.1" }),
        { ok: true },
      );
      same(
        p,
        "and becomes active",
        (
          await c.db.tenantMembership.findFirst({
            where: { tenantId: s.tenantId, userId: stale.id },
          })
        ).status,
        "active",
      );
      // no window: never expires
      await policy({});
      const old = await invitedMember(c, s, "old", "corp.example.com");
      const oldLink = await creds.issue(actor, old.id);
      await age(old.id, 400);
      same(
        p,
        "with no window an old invitation still redeems",
        await creds.redeem({
          token: linkToken(oldLink),
          password: FIRST_PASSWORD(),
          ip: "127.0.0.1",
        }),
        { ok: true },
      );

      // ---- a tightened allow list at the redeem ----
      await policy({});
      const late = await invitedMember(c, s, "late", "legacy.example.net");
      const second = await invitedMember(c, s, "second", "legacy.example.net");
      const lateLink = await creds.issue(actor, late.id);
      await policy({ inviteAllowedEmailDomains: ["corp.example.com"] });
      const lateDenied = await thrown(() =>
        creds.redeem({ token: linkToken(lateLink), password: FIRST_PASSWORD(), ip: "127.0.0.1" }),
      );
      same(
        p,
        "a pending invitation of a now-disallowed domain cannot be redeemed",
        codeOf(lateDenied),
        [400, "INVITATION_INVALID"],
      );
      same(
        p,
        "its refusal reason",
        (await auditRows(c, s.tenantId, "user.invitation_accept_denied"))
          .filter((r) => r.targetId === late.id)
          .map((r) => [r.metadata?.reason, r.metadata?.via]),
        [["policy_email_domain", "setup_link"]],
      );
      same(p, "the token is untouched", (await tokenOf(late.id)).status, "pending");

      // ---- the second acceptance path: POST /me/invitations/{tenantId}/accept ----

      const e1 = await thrown(() =>
        identity.acceptInvitation({
          userId: second.id,
          tenantId: s.tenantId,
          requestId: "r1",
          ip: "127.0.0.1",
        }),
      );
      same(
        p,
        "accept path: a disallowed domain answers the generic 404",
        e1 instanceof NotFoundError ? [404, e1.code] : codeOf(e1),
        [404, "RESOURCE_NOT_FOUND"],
      );
      same(
        p,
        "accept path: still invited",
        (
          await c.db.tenantMembership.findFirst({
            where: { tenantId: s.tenantId, userId: second.id },
          })
        ).status,
        "invited",
      );
      same(
        p,
        "accept path: audited",
        (await auditRows(c, s.tenantId, "user.invitation_accept_denied"))
          .filter((r) => r.targetId === second.id)
          .map((r) => r.metadata?.reason),
        ["policy_email_domain"],
      );
      const okPerson = await invitedMember(c, s, "okp", "corp.example.com");
      await identity.acceptInvitation({
        userId: okPerson.id,
        tenantId: s.tenantId,
        requestId: "r2",
        ip: "127.0.0.1",
      });
      same(
        p,
        "accept path: an allowed domain is accepted",
        (
          await c.db.tenantMembership.findFirst({
            where: { tenantId: s.tenantId, userId: okPerson.id },
          })
        ).status,
        "active",
      );
      await policy({ invitationAcceptWithinDays: 7 });
      const aged = await invitedMember(c, s, "aged", "corp.example.com");
      await age(aged.id, 9);
      const e2 = await thrown(() =>
        identity.acceptInvitation({
          userId: aged.id,
          tenantId: s.tenantId,
          requestId: "r3",
          ip: "127.0.0.1",
        }),
      );
      same(
        p,
        "accept path: the window",
        e2 instanceof NotFoundError ? [404, e2.code] : codeOf(e2),
        [404, "RESOURCE_NOT_FOUND"],
      );
      same(
        p,
        "accept path: window audit",
        (await auditRows(c, s.tenantId, "user.invitation_accept_denied"))
          .filter((r) => r.targetId === aged.id)
          .map((r) => r.metadata?.reason),
        ["policy_accept_window"],
      );
      await age(aged.id, 3);
      await identity.acceptInvitation({
        userId: aged.id,
        tenantId: s.tenantId,
        requestId: "r4",
        ip: "127.0.0.1",
      });
      same(
        p,
        "accept path: inside the window",
        (
          await c.db.tenantMembership.findFirst({
            where: { tenantId: s.tenantId, userId: aged.id },
          })
        ).status,
        "active",
      );

      // ---- ACTIVE members are never touched ----
      await policy({
        inviteAllowedEmailDomains: ["corp.example.com"],
        invitationAcceptWithinDays: 1,
      });
      const active = await c.db.user.create({
        data: { email: `active-${s.sfx}@legacy.example.net`, name: `Active ${s.sfx}` },
      });
      await c.db.tenantMembership.create({
        data: {
          tenantId: s.tenantId,
          userId: active.id,
          status: "active",
          joinedAt: new Date(Date.now() - 400 * 86_400_000),
        },
      });
      await age(active.id, 400);
      await users.setStatus(actor, active.id, "suspended");
      await users.setStatus(actor, active.id, "active");
      same(
        p,
        "an active member of a disallowed domain and an old invitation date is untouched",
        (
          await c.db.tenantMembership.findFirst({
            where: { tenantId: s.tenantId, userId: active.id },
          })
        ).status,
        "active",
      );
    } finally {
      await resetAccessPolicy(c.db, s.tenantId);
    }
    return p;
  },
};

export const IAAA_INVITE_CHECKS = [IAAA_05, IAAA_06];
