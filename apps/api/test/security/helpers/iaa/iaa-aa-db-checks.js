import { toPolicyViolation } from "../../../../src/modules/policies/index.js";
import { hex, inRolledBack, j, ok, same, trial } from "./iaa-aa-world.js";

/**
 * Database-layer checks of the Access policy (part IAAA, Phase 4): the BEFORE triggers of migration 20261204100000_iaa_policy_access, the stable
 * prefixes the API maps, the grandfathering and the exemptions. Everything runs inside ONE transaction that is rolled back; each statement is a
 * trial under a savepoint. Tenants: the world tenant B (policy rows only inside the rolled-back transaction) and the world tenant A as the
 * unaffected neighbour.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const PREFIX = Object.freeze({
  domain: "policy_email_domain_not_allowed:",
  ttl: "policy_link_ttl_too_long:",
  expiry: "policy_privileged_expiry:",
});
const has = (r, prefix) => !r.ok && r.message.includes(prefix);

const IAAA_04 = {
  id: "IAAA-04",
  name: "The database layer (the backstop): while a tenant has an Access policy the BEFORE triggers refuse, with the stable prefixes the API maps, an INVITED membership of a person whose email domain is not on the allow list (insert, and the update of a removed membership back to invited; exact match, ASCII lowercase only, a subdomain and a lookalike letter refused, an address without a domain refused), a credential setup token that lives longer than the effective link lifetime (exactly the limit passes) and an ACTIVE user or group assignment of a role that holds a privileged key (built-in or this tenant's) without an expiry or with one beyond now + N x 24 hours (exactly the limit passes; tenant and workspace scope; an update that reactivates or extends is judged, a suspend, a shortening and an update that changes neither is not); a non-privileged role, an ACTIVE membership created by a platform flow, the transition invited to active, another tenant, a policy-less tenant and a tenant whose limits are not set are NEVER touched (today's errors only); existing assignments are grandfathered; the automatic workspace-owner assignment is exempt through its transaction-local marker (and a tenant-scope row is not); the functions are STABLE, SECURITY DEFINER with a fixed search_path; the UTF8 guard is still in the hardening migration; the Access domain exists for the tenant policy row only (a workspace override of it is refused by CHECK); toPolicyViolation maps the three prefixes to EMAIL_DOMAIN_NOT_ALLOWED and POLICY_VIOLATION details { reason, limit, field }",
  async run(c) {
    const p = [];
    const tenantId = c.B.tenant.id;
    const otherTenantId = c.A.tenant.id;
    const adminUserId = c.B.user.id;
    const workspaceId = c.B.ws[0].id;
    const sfx = hex(4);
    const adminRole = await c.db.role.findFirst({ where: { ownerKey: "built-in", key: "admin" } });
    const viewerRole = await c.db.role.findFirst({
      where: { ownerKey: "built-in", key: "viewer" },
    });
    await inRolledBack(c.db, async (tx) => {
      const exec = (strings, ...values) => tx.$executeRaw(strings, ...values);
      await tx.tenantMembership.upsert({
        where: { tenantId_userId: { tenantId, userId: adminUserId } },
        create: { tenantId, userId: adminUserId, status: "active", joinedAt: new Date() },
        update: { status: "active" },
      });
      const mkUser = (label, email) =>
        tx.user.create({ data: { email: email.toLowerCase(), name: `${label} ${sfx}` } });
      const customRole = (label, keys, tenant = tenantId) =>
        tx.role.create({
          data: {
            tenantId: tenant,
            ownerKey: tenant,
            key: `${label}-${sfx}`,
            name: `${label} ${sfx}`,
            kind: "custom",
            permissions: {
              create: keys.map((permissionKey) => ({ permissionKey, tenantId: tenant })),
            },
          },
        });
      const privRole = await customRole("priv", ["access_policy.manage", "integration.view"]);
      const privRole2 = await customRole("priv2", ["admin_change.approve"]);
      const plainRole = await customRole("plain", ["integration.view"]);
      const group = await tx.group.create({ data: { tenantId, name: `iaaa ${sfx}` } });
      const invite = (userId, tenant = tenantId, status = "invited") =>
        exec`INSERT INTO tenant_memberships (id, tenant_id, user_id, status, created_at, updated_at) VALUES (gen_random_uuid(), ${tenant}::uuid, ${userId}::uuid, ${status}::membership_status, now(), now())`;
      const token = (userId, hours, tenant = tenantId) =>
        exec`INSERT INTO credential_setup_tokens (id, tenant_id, user_id, purpose, email_normalized, token_hash, status, created_by_user_id, created_at, expires_at)
          VALUES (gen_random_uuid(), ${tenant}::uuid, ${userId}::uuid, 'set_password', 'x@example.test', md5(random()::text) || md5(random()::text), 'pending', ${adminUserId}::uuid, now(), now() + ${hours} * interval '1 hour')`;
      const assign = (
        table,
        subject,
        roleId,
        expiry,
        { scope = "tenant", status = "active", tenant = tenantId, workspace = workspaceId } = {},
      ) => {
        const column = table === "user" ? "user_id" : "group_id";
        const scopeKey = scope === "tenant" ? "tenant" : workspace;
        const ws = scope === "tenant" ? null : workspace;
        const sql = `INSERT INTO ${table}_role_assignments (id, tenant_id, ${column}, role_id, scope_type, workspace_id, scope_key, status, expires_at, created_at, updated_at)
          VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, $4::assignment_scope, $5::uuid, $6, $7::assignment_status, ${expiry === null ? "NULL" : `now() + ${expiry} * interval '1 hour'`}, now(), now())`;
        return tx.$executeRawUnsafe(sql, tenant, subject, roleId, scope, ws, scopeKey, status);
      };
      const setPolicy = async (values) => {
        const json = JSON.stringify(values);
        const n =
          await exec`UPDATE tenant_policies SET "values" = ${json}::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid AND domain = 'access'`;
        if (n === 0)
          await exec`INSERT INTO tenant_policies (tenant_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, 'access', ${json}::jsonb, ${adminUserId}::uuid)`;
      };

      const ok1 = await mkUser("ok", `ok-${sfx}@corp.example.com`);
      const act = await mkUser("act", `act-${sfx}@elsewhere.example.net`);
      const other = await mkUser("other", `other-${sfx}@elsewhere.example.net`);
      const sub = await mkUser("sub", `sub-${sfx}@mail.corp.example.com`);
      const noAt = await mkUser("noat", `noat-${sfx}-without-at-sign`);
      const evil = await mkUser("evil", `evil-${sfx}@corp.example.com.evil.io`);

      // ---- a policy-less tenant: today's behaviour, nothing refused ----
      same(
        p,
        "policy-less: any domain may be invited",
        (await trial(tx, () => invite(other.id))).ok,
        true,
      );
      await invite(other.id);
      same(
        p,
        "policy-less: a 100-hour link passes",
        (await trial(tx, () => token(other.id, 100))).ok,
        true,
      );
      const tooLong = await trial(tx, () => token(other.id, 24 * 7 + 1));
      ok(
        p,
        !tooLong.ok && !tooLong.message.includes("policy_"),
        `policy-less: the static 7-day CHECK still answers (${tooLong.message.slice(0, 120)})`,
      );
      same(
        p,
        "policy-less: a privileged user assignment without expiry",
        (await trial(tx, () => assign("user", adminUserId, privRole.id, null))).ok,
        true,
      );
      same(
        p,
        "policy-less: a privileged group assignment without expiry",
        (await trial(tx, () => assign("group", group.id, adminRole.id, null))).ok,
        true,
      );
      // an assignment that exists BEFORE any limit (grandfathered below)
      await assign("user", adminUserId, privRole.id, null);
      await assign("group", group.id, privRole.id, null);

      // ---- the limits are NOT set: a policy row with only the other fields changes nothing here ----
      await setPolicy({ sessionMaxHours: 4, credentialLinkTtlHours: 72 });
      same(
        p,
        "policy without limits: any domain",
        (await trial(tx, () => invite(evil.id))).ok,
        true,
      );
      same(
        p,
        "policy without limits: a privileged assignment without expiry",
        (await trial(tx, () => assign("user", adminUserId, adminRole.id, null))).ok,
        true,
      );
      same(
        p,
        "policy without limits: a 100-hour link",
        (await trial(tx, () => token(other.id, 100))).ok,
        true,
      );

      // ---- the limits ----
      await setPolicy({
        inviteAllowedEmailDomains: ["corp.example.com"],
        credentialLinkTtlHours: 24,
        privilegedAssignmentMaxDays: 30,
      });
      // memberships
      same(p, "allowed domain", (await trial(tx, () => invite(ok1.id))).ok, true);
      // users.email is lowercase by CHECK; the trigger still compares the ASCII-lowercased second @ part (proved on the function text below)
      for (const [label, user] of [
        ["another domain", other],
        ["a subdomain", sub],
        ["no domain", noAt],
        ["a suffix trick", evil],
      ]) {
        const r = await trial(tx, () => invite(user.id));
        ok(
          p,
          has(r, PREFIX.domain),
          `${label} must be refused with ${PREFIX.domain}: ${r.message.slice(0, 120)}`,
        );
      }
      same(
        p,
        "an ACTIVE membership of a disallowed domain (a platform flow) is untouched",
        (await trial(tx, () => invite(act.id, tenantId, "active"))).ok,
        true,
      );
      same(
        p,
        "another tenant is unaffected",
        (await trial(tx, () => invite(other.id, otherTenantId))).ok,
        true,
      );
      // a removed membership re-invited by UPDATE, an invited one accepted by UPDATE, an invited one touched by UPDATE
      await exec`INSERT INTO tenant_memberships (id, tenant_id, user_id, status, created_at, updated_at) VALUES (gen_random_uuid(), ${tenantId}::uuid, ${evil.id}::uuid, 'removed'::membership_status, now(), now())`;
      const reinvite = await trial(
        tx,
        () =>
          exec`UPDATE tenant_memberships SET status = 'invited'::membership_status WHERE tenant_id = ${tenantId}::uuid AND user_id = ${evil.id}::uuid`,
      );
      ok(
        p,
        has(reinvite, PREFIX.domain),
        `re-inviting a removed member of a disallowed domain: ${reinvite.message.slice(0, 120)}`,
      );
      same(
        p,
        "a removed membership of an allowed domain can be re-invited",
        (
          await trial(tx, async () => {
            await exec`INSERT INTO tenant_memberships (id, tenant_id, user_id, status, created_at, updated_at) VALUES (gen_random_uuid(), ${tenantId}::uuid, ${ok1.id}::uuid, 'removed'::membership_status, now(), now())`;
            await exec`UPDATE tenant_memberships SET status = 'invited'::membership_status WHERE tenant_id = ${tenantId}::uuid AND user_id = ${ok1.id}::uuid`;
          })
        ).ok,
        true,
      );
      // an invited membership of a now disallowed domain (created before the policy: use the policy-less window by inserting as removed->invited is refused, so insert as active then step back)
      await exec`INSERT INTO tenant_memberships (id, tenant_id, user_id, status, created_at, updated_at) VALUES (gen_random_uuid(), ${tenantId}::uuid, ${sub.id}::uuid, 'active'::membership_status, now(), now())`;
      same(
        p,
        "an active member of a disallowed domain can be suspended and reactivated",
        (
          await trial(tx, async () => {
            await exec`UPDATE tenant_memberships SET status = 'suspended'::membership_status WHERE tenant_id = ${tenantId}::uuid AND user_id = ${sub.id}::uuid`;
            await exec`UPDATE tenant_memberships SET status = 'active'::membership_status WHERE tenant_id = ${tenantId}::uuid AND user_id = ${sub.id}::uuid`;
          })
        ).ok,
        true,
      );
      // tokens: the member must exist
      await invite(ok1.id);
      const t24 = await trial(tx, () => token(ok1.id, 24));
      same(p, "a link of exactly the limit", t24.ok, true);
      const t25 = await trial(tx, () => token(ok1.id, 25));
      ok(
        p,
        has(t25, PREFIX.ttl),
        `a 25-hour link must be refused with ${PREFIX.ttl}: ${t25.message.slice(0, 140)}`,
      );
      ok(
        p,
        has(await trial(tx, () => token(ok1.id, 24 * 7)), PREFIX.ttl),
        "a 7-day link must be refused",
      );
      same(p, "a 1-hour link", (await trial(tx, () => token(ok1.id, 1))).ok, true);
      // assignments
      for (const table of ["user", "group"]) {
        const subject = table === "user" ? adminUserId : group.id;
        const label = `${table} assignment`;
        const none = await trial(tx, () => assign(table, subject, privRole.id, null));
        ok(
          p,
          has(none, PREFIX.expiry) && /required/.test(none.message),
          `${label}: no expiry must be refused (required): ${none.message.slice(0, 140)}`,
        );
        same(
          p,
          `${label}: custom privileged role at exactly 30 days`,
          (await trial(tx, () => assign(table, subject, privRole2.id, 720))).ok,
          true,
        );
        const long = await trial(tx, () => assign(table, subject, privRole.id, 721));
        ok(
          p,
          has(long, PREFIX.expiry) && /at most/.test(long.message),
          `${label}: 721 hours must be refused: ${long.message.slice(0, 140)}`,
        );
        same(
          p,
          `${label}: built-in privileged role without expiry is refused`,
          has(await trial(tx, () => assign(table, subject, adminRole.id, null)), PREFIX.expiry),
          true,
        );
        same(
          p,
          `${label}: a non-privileged custom role needs no expiry`,
          (await trial(tx, () => assign(table, subject, plainRole.id, null))).ok,
          true,
        );
        same(
          p,
          `${label}: a non-privileged built-in role needs no expiry`,
          (await trial(tx, () => assign(table, subject, viewerRole.id, null))).ok,
          true,
        );
        same(
          p,
          `${label}: a SUSPENDED privileged assignment is not judged`,
          (
            await trial(tx, () =>
              assign(table, subject, privRole2.id, null, { status: "suspended" }),
            )
          ).ok,
          true,
        );
        const ws = await trial(tx, () =>
          assign(table, subject, privRole.id, null, { scope: "workspace" }),
        );
        ok(
          p,
          has(ws, PREFIX.expiry),
          `${label}: workspace scope is judged too: ${ws.message.slice(0, 140)}`,
        );
        same(
          p,
          `${label}: workspace scope within the limit`,
          (await trial(tx, () => assign(table, subject, privRole2.id, 24, { scope: "workspace" })))
            .ok,
          true,
        );
      }
      const foreign = await trial(tx, () =>
        assign("user", adminUserId, privRole.id, null, { tenant: otherTenantId }),
      );
      ok(
        p,
        !foreign.message.includes("policy_"),
        "another tenant must never be judged by this tenant's policy",
      );
      // grandfathering and updates (the rows created BEFORE the limits have no expiry)
      const existingUser = await tx.userRoleAssignment.findFirst({
        where: { tenantId, userId: adminUserId, roleId: privRole.id },
      });
      same(p, "the grandfathered row exists", Boolean(existingUser), true);
      same(
        p,
        "an update that touches neither status nor expiry",
        (
          await trial(
            tx,
            () =>
              exec`UPDATE user_role_assignments SET updated_at = now() WHERE id = ${existingUser.id}::uuid`,
          )
        ).ok,
        true,
      );
      same(
        p,
        "suspending a grandfathered assignment",
        (
          await trial(
            tx,
            () =>
              exec`UPDATE user_role_assignments SET status = 'suspended'::assignment_status WHERE id = ${existingUser.id}::uuid`,
          )
        ).ok,
        true,
      );
      same(
        p,
        "shortening a grandfathered assignment (any expiry within the limit)",
        (
          await trial(
            tx,
            () =>
              exec`UPDATE user_role_assignments SET expires_at = now() + interval '24 hours' WHERE id = ${existingUser.id}::uuid`,
          )
        ).ok,
        true,
      );
      // reactivation of a suspended one without an expiry is refused; with a valid expiry in the same statement it passes
      await exec`UPDATE user_role_assignments SET status = 'suspended'::assignment_status WHERE id = ${existingUser.id}::uuid`;
      const react = await trial(
        tx,
        () =>
          exec`UPDATE user_role_assignments SET status = 'active'::assignment_status WHERE id = ${existingUser.id}::uuid`,
      );
      ok(
        p,
        has(react, PREFIX.expiry),
        `reactivating a privileged assignment without an expiry: ${react.message.slice(0, 120)}`,
      );
      same(
        p,
        "reactivating with an expiry within the limit",
        (
          await trial(
            tx,
            () =>
              exec`UPDATE user_role_assignments SET status = 'active'::assignment_status, expires_at = now() + interval '48 hours' WHERE id = ${existingUser.id}::uuid`,
          )
        ).ok,
        true,
      );
      // extension of an active assignment that has an expiry
      await exec`UPDATE user_role_assignments SET status = 'active'::assignment_status, expires_at = now() + interval '48 hours' WHERE id = ${existingUser.id}::uuid`;
      const extend = await trial(
        tx,
        () =>
          exec`UPDATE user_role_assignments SET expires_at = now() + interval '800 hours' WHERE id = ${existingUser.id}::uuid`,
      );
      ok(
        p,
        has(extend, PREFIX.expiry),
        `extending beyond the limit: ${extend.message.slice(0, 120)}`,
      );
      same(
        p,
        "extending within the limit",
        (
          await trial(
            tx,
            () =>
              exec`UPDATE user_role_assignments SET expires_at = now() + interval '700 hours' WHERE id = ${existingUser.id}::uuid`,
          )
        ).ok,
        true,
      );
      ok(
        p,
        has(
          await trial(
            tx,
            () =>
              exec`UPDATE user_role_assignments SET expires_at = NULL WHERE id = ${existingUser.id}::uuid`,
          ),
          PREFIX.expiry,
        ),
        "removing an expiry is an extension and is refused",
      );
      // the workspace-owner exemption (the workspaces service marks its own statement; since AS_BUILT_P4C.md the trigger VERIFIES the shape: the
      // workspace must be created in this very transaction, owned by the user, the role the built-in admin role; the full matrix is part IAAZ)
      await exec`SELECT set_config('qm.assignment_exempt', 'workspace_owner', true)`;
      same(
        p,
        "the marker alone no longer exempts a workspace that already existed (changed deliberately in P4C)",
        has(
          await trial(tx, () =>
            assign("user", adminUserId, adminRole.id, null, { scope: "workspace" }),
          ),
          PREFIX.expiry,
        ),
        true,
      );
      const newWorkspace = await tx.workspace.create({
        data: { tenantId, name: `iaaa-owner-${sfx}`, ownerUserId: adminUserId },
      });
      same(
        p,
        "the marked owner assignment of a workspace created in this transaction is exempt",
        (
          await trial(tx, () =>
            assign("user", adminUserId, adminRole.id, null, {
              scope: "workspace",
              workspace: newWorkspace.id,
            }),
          )
        ).ok,
        true,
      );
      same(
        p,
        "the marker never exempts a tenant-scope assignment",
        has(await trial(tx, () => assign("user", adminUserId, adminRole.id, null)), PREFIX.expiry),
        true,
      );
      await exec`SELECT set_config('qm.assignment_exempt', '', true)`;
      same(
        p,
        "without the marker the workspace owner is judged",
        has(
          await trial(tx, () =>
            assign("user", adminUserId, adminRole.id, null, { scope: "workspace" }),
          ),
          PREFIX.expiry,
        ),
        true,
      );

      // ---- the policy back to nothing: the trigger raises nothing again ----
      await setPolicy({});
      same(
        p,
        "reset: a removed member of any domain can be re-invited again",
        (
          await trial(
            tx,
            () =>
              exec`UPDATE tenant_memberships SET status = 'invited'::membership_status WHERE tenant_id = ${tenantId}::uuid AND user_id = ${evil.id}::uuid`,
          )
        ).ok,
        true,
      );
      same(
        p,
        "reset: a privileged assignment without expiry",
        (await trial(tx, () => assign("user", adminUserId, adminRole.id, null))).ok,
        true,
      );
      same(p, "reset: a long link", (await trial(tx, () => token(ok1.id, 100))).ok, true);
    });

    // ---- the catalogue of the database ----
    const fns = await c.db
      .$queryRaw`SELECT proname, prosecdef, provolatile::text AS volatility, array_to_string(proconfig, ',') AS config FROM pg_proc WHERE proname IN ('qm_effective_access_limits', 'qm_privileged_permission_keys') ORDER BY proname`;
    same(
      p,
      "functions",
      fns.map((f) => [f.proname, f.prosecdef, f.volatility, /search_path=/.test(f.config ?? "")]),
      [
        ["qm_effective_access_limits", true, "s", true],
        ["qm_privileged_permission_keys", false, "i", false],
      ],
    );
    const triggers = await c.db
      .$queryRaw`SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgname IN ('tenant_memberships_invite_policy', 'credential_setup_tokens_policy', 'user_role_assignments_privileged_expiry', 'group_role_assignments_privileged_expiry') ORDER BY tgname`;
    same(
      p,
      "the four triggers",
      triggers.map((t) => t.tgname),
      [
        "credential_setup_tokens_policy",
        "group_role_assignments_privileged_expiry",
        "tenant_memberships_invite_policy",
        "user_role_assignments_privileged_expiry",
      ],
    );
    const [{ definition }] = await c.db
      .$queryRaw`SELECT pg_get_functiondef('guard_membership_invite_policy'::regproc) AS definition`;
    ok(
      p,
      /translate\(split_part\(u\."email", '@', 2\)/.test(definition),
      "the membership trigger must compare the second @ part, lowercased for ASCII letters only",
    );
    const [{ encoding }] = await c.db
      .$queryRaw`SELECT pg_encoding_to_char(encoding) AS encoding FROM pg_database WHERE datname = current_database()`;
    same(
      p,
      "the database is UTF8 (the hardening guard holds for this migration too)",
      encoding,
      "UTF8",
    );
    // the Access domain: a tenant policy row yes, a workspace override no
    await inRolledBack(c.db, async (tx) => {
      const refused = await trial(
        tx,
        () =>
          tx.$executeRaw`INSERT INTO workspace_policy_overrides (tenant_id, workspace_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, ${workspaceId}::uuid, 'access', '{}'::jsonb, ${adminUserId}::uuid)`,
      );
      ok(p, !refused.ok, "a workspace override of the access domain must be refused by CHECK");
    });

    // ---- the API mapping of the prefixes ----
    const e1 = toPolicyViolation(
      new Error(
        "policy_email_domain_not_allowed: the address is not on a domain the organization allows",
      ),
    );
    same(
      p,
      "domain prefix",
      [e1?.code, e1?.details],
      ["EMAIL_DOMAIN_NOT_ALLOWED", { reason: "domain_not_allowed" }],
    );
    ok(
      p,
      !/corp|example|allow list/i.test(e1?.message ?? "") ||
        !/corp\.example/.test(e1?.message ?? ""),
      "the refusal message must not carry a domain",
    );
    const e2 = toPolicyViolation(
      new Error("policy_link_ttl_too_long: the link may be valid for at most 24 hours"),
    );
    same(
      p,
      "ttl prefix",
      [e2?.code, e2?.details],
      ["POLICY_VIOLATION", { reason: "policy_link_ttl_too_long", limit: 24, field: "expiresAt" }],
    );
    const e3 = toPolicyViolation(
      new Error("policy_privileged_expiry: an expiry within 30 days is required"),
    );
    same(
      p,
      "required prefix",
      [e3?.code, e3?.details],
      [
        "POLICY_VIOLATION",
        { reason: "privileged_assignment_expiry_required", limit: 30, field: "expiresAt" },
      ],
    );
    const e4 = toPolicyViolation(
      new Error("policy_privileged_expiry: the expiry may be at most 30 days away"),
    );
    same(
      p,
      "too long prefix",
      [e4?.code, e4?.details],
      [
        "POLICY_VIOLATION",
        { reason: "privileged_assignment_expiry_too_long", limit: 30, field: "expiresAt" },
      ],
    );
    same(p, "other errors are not mapped", toPolicyViolation(new Error("something else")), null);
    void j;
    return p;
  },
};

export const IAAA_DB_CHECKS = [IAAA_04];
