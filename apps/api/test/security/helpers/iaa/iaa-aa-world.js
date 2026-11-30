import { createOutboxRepository } from "@qmentisai/db";
import { createOutbox } from "@qmentisai/infra";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import { createAuthorization } from "../../../../src/middleware/authorization.js";
import { createCredentialSetupService } from "../../../../src/modules/identity-admin/services/credential-setup.js";
import { createIdentityAdminRepository } from "../../../../src/modules/identity-admin/repositories/index.js";
import { createNoneTransport } from "../../../../src/modules/identity-admin/transports/index.js";
import { createIdentityRepository } from "../../../../src/modules/identity/repositories/index.js";
import { createIdentityService } from "../../../../src/modules/identity/services/index.js";
import { createAccessLimitsFromApp } from "../../../../src/modules/policies/index.js";
import { createUserRepository } from "../../../../src/modules/users/repositories/index.js";
import { createUserService } from "../../../../src/modules/users/services/index.js";
import { adminChangesModule } from "../../../../src/modules/admin-changes/index.js";
import { groupsModule } from "../../../../src/modules/groups/index.js";
import { policiesModule } from "../../../../src/modules/policies/index.js";
import { roleAssignmentsModule } from "../../../../src/modules/role-assignments/index.js";
import { rolesModule } from "../../../../src/modules/roles/index.js";
import { hex, j, ok, same, scenario, silent, startApi } from "./iaa-a2-world.js";

export { hex, j, ok, same, scenario, silent };

/**
 * The world of the Access policy checks (part IAAA, Phase 4; docs/modules/identity-access-admin/AS_BUILT_P4A.md). It adds NO tenant of its own
 * except ONE fresh tenant (`freshTenant`, the single-administrator waiver); everything else runs on the shared and B tenants of the IAA scenarios.
 * The HTTP checks use the REAL policies, admin-change, roles, groups and role-assignment modules behind the stub authentication chain of
 * `iaa-a2-world.js`; the invite, resend, redeem and accept checks call the REAL services built over the suite's database (their HTTP routes need
 * sessions and the entitlement service the stub chain does not have; the services hold every rule under test).
 * A check that sets an Access policy on a shared tenant ALWAYS neutralises it again (`resetAccessPolicy`) so no other check meets it.
 */

const MODULES = [
  roleAssignmentsModule,
  groupsModule,
  rolesModule,
  adminChangesModule,
  policiesModule,
];

export const ALL_ON = Object.freeze({
  enabled: true,
  rolesEnabled: true,
  adminChangeApprovalEnabled: true,
  policyApprovalEnabled: true,
  workspaceOverridesEnabled: true,
  policyAccessEnabled: true,
});

/** The API instances: `on`, `accessOff` (the Access flag off: the release gate), `approvalOff` (no second administrator mechanism), `moduleOff`. @param {any} c */
export function accessApis(c) {
  c.__iaaAccessApis ??= (async () => ({
    on: await startApi(c.db, ALL_ON, MODULES),
    accessOff: await startApi(c.db, { ...ALL_ON, policyAccessEnabled: false }, MODULES),
    approvalOff: await startApi(c.db, { ...ALL_ON, adminChangeApprovalEnabled: false }, MODULES),
    moduleOff: await startApi(
      c.db,
      {
        enabled: false,
        rolesEnabled: false,
        adminChangeApprovalEnabled: false,
        policyApprovalEnabled: false,
        workspaceOverridesEnabled: false,
        policyAccessEnabled: false,
      },
      MODULES,
    ),
  }))();
  return c.__iaaAccessApis;
}

/** THE one fresh tenant of this part (one administrator at first). @param {any} c */
export const freshTenant = (c) => (c.__iaaAFresh ??= scenario(c, { admins: 1, tenant: "fresh" }));

/**
 * Makes the stored Access policy row of a tenant neutral (`{}`: floor defaults) the way an operator could: a direct SQL update that moves the
 * version up by one (the database guard allows nothing else). A tenant with no row is left alone.
 * @param {any} db @param {string} tenantId
 */
export async function resetAccessPolicy(db, tenantId) {
  await db.$executeRaw`UPDATE tenant_policies SET "values" = '{}'::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid AND domain = 'access'`;
}

/**
 * Hand-writes the Access policy row (the way a hand edit or an older release could): creates it at version 1 or moves it up by one.
 * @param {any} db @param {{ tenantId: string, userId: string, values: object }} input
 */
export async function writeRawAccessPolicy(db, { tenantId, userId, values }) {
  const json = JSON.stringify(values);
  const n =
    await db.$executeRaw`UPDATE tenant_policies SET "values" = ${json}::jsonb, version = version + 1 WHERE tenant_id = ${tenantId}::uuid AND domain = 'access'`;
  if (n === 0)
    await db.$executeRaw`INSERT INTO tenant_policies (tenant_id, domain, "values", updated_by_user_id) VALUES (${tenantId}::uuid, 'access', ${json}::jsonb, ${userId}::uuid)`;
}

/** The Access limits reader the way the API builds it (a real reader over the suite's database). @param {any} db */
export const limitsReader = (db, iaa = { enabled: true, policyAccessEnabled: true }) =>
  createAccessLimitsFromApp({
    infra: { db },
    audit: createAuditService({ db, logger: silent }),
    config: { iaa },
    log: silent,
  });

/** The actor of a service call: a person of a scenario. @param {any} s @param {string} label */
export const actorOf = (s, label) => ({
  tenantId: s.tenantId,
  userId: s.id(label),
  requestId: undefined,
  ip: "127.0.0.1",
});

/** The REAL user service over the suite's database (seat limits stubbed: the entitlement service needs the full app). @param {any} c */
export function usersService(c) {
  return createUserService({
    repository: createUserRepository({ db: c.db }),
    authz: createAuthorization({ db: c.db }).service,
    audit: createAuditService({ db: c.db, logger: silent }),
    entitlements: { assertWithinLimit: async () => {} },
    accessLimits: limitsReader(c.db),
  });
}

/** The REAL credential-setup service with an injected clock; the throttle is a no-op. @param {any} c @param {() => Date} [clock] */
export function credentialService(c, clock) {
  return createCredentialSetupService({
    repository: createIdentityAdminRepository({ db: c.db }),
    audit: createAuditService({ db: c.db, logger: silent }),
    outbox: createOutbox({ repository: createOutboxRepository({ db: c.db }) }),
    throttle: {
      check: async () => {},
      recordFailure: async () => {},
      recordSuccess: async () => {},
    },
    transport: createNoneTransport(),
    config: { iaa: { setupLinkOrigin: "https://app.iaa.example" } },
    log: silent,
    clock,
    accessLimits: limitsReader(c.db),
  });
}

/** The REAL identity service (only the invitation acceptance is used). @param {any} c */
export function identityService(c) {
  return createIdentityService({
    repository: createIdentityRepository({ db: c.db }),
    auth: {},
    authz: createAuthorization({ db: c.db }).service,
    audit: createAuditService({ db: c.db, logger: silent }),
    config: { iaa: { requireVerifiedEmail: false } },
    accessLimits: limitsReader(c.db),
  });
}

/**
 * Runs `fn` inside a transaction that is ALWAYS rolled back and returns what `fn` returned.
 * @param {any} db @param {(tx: any) => Promise<any>} fn
 */
export async function inRolledBack(db, fn) {
  const stop = new Error("rolled-back");
  let value;
  try {
    await db.$transaction(
      async (tx) => {
        value = await fn(tx);
        throw stop;
      },
      { timeout: 600_000, maxWait: 60_000 },
    );
  } catch (error) {
    if (error !== stop) throw error;
  }
  return value;
}

/**
 * One statement as a trial: SAVEPOINT, run, ROLLBACK TO SAVEPOINT (a refused statement leaves the transaction usable). Returns
 * `{ ok: true }` or `{ ok: false, message }` (the database message, which carries the stable prefix).
 * @param {any} tx @param {() => Promise<any>} fn
 */
export async function trial(tx, fn) {
  await tx.$executeRawUnsafe("SAVEPOINT iaaa_trial");
  let out;
  try {
    await fn();
    out = { ok: true, message: "" };
  } catch (error) {
    out = { ok: false, message: `${error?.meta?.message ?? ""} ${error?.message ?? error}` };
  }
  await tx.$executeRawUnsafe("ROLLBACK TO SAVEPOINT iaaa_trial");
  return out;
}

export const data = (r) => r.json?.data;
export const codeOf = (r) => [r.status, r.json?.error?.code ?? null];
/** Object keys sorted at every level (jsonb stores keys in its own order). */
export const sorted = (v) =>
  Array.isArray(v)
    ? v.map(sorted)
    : v && typeof v === "object"
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map((k) => [k, sorted(v[k])]),
        )
      : v;
export const PATH = "/policies/access";
export const NOTE = "Changing the access policy for the security check";
export const putAccess = (api, who, values, expectedVersion, changeNote = NOTE) =>
  api.call(who, "PUT", PATH, { values, expectedVersion, changeNote });
export const resetAccess = (api, who, expectedVersion, changeNote = NOTE) =>
  api.call(who, "POST", `${PATH}/reset`, { expectedVersion, changeNote });
export const getAccess = async (api, who) => data(await api.call(who, "GET", PATH));
/** Approves a request as `who` (reads the operation hash first, like the screens do). */
export const approve = async (api, who, requestId) => {
  const request = await api.call(who, "GET", `/admin-change-requests/${requestId}`);
  return api.call(who, "POST", `/admin-change-requests/${requestId}/approve`, {
    operationHash: data(request)?.operationHash,
  });
};
/** The audit rows of `action` for a tenant, oldest first. @param {any} c @param {string} tenantId @param {string} action */
export const auditRows = (c, tenantId, action) =>
  c.db.auditLog.findMany({ where: { tenantId, action }, orderBy: { createdAt: "asc" } });
export const outboxOf = (c, tenantId, type = "policy.updated") =>
  c.db.outboxMessage.findMany({ where: { tenantId, type }, orderBy: { createdAt: "asc" } });
export const versionRows = (c, tenantId) =>
  c.db.policyVersion.findMany({
    where: { tenantId, scopeKey: "tenant", domain: "access" },
    orderBy: { version: "asc" },
  });
/** A DB-direct sanity helper: the stable one-line summary of a thrown error. @param {unknown} e */
export const brief = (e) => j(String(e?.message ?? e)).slice(0, 200);
