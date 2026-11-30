import { AppError, ConflictError, NotFoundError } from "../../../errors/app-error.js";
import { ERROR_CODES } from "@qmentisai/contracts";
import { FLOOR_ACCESS_LIMITS, emailDomainOf, isEmailDomainAllowed } from "@qmentisai/shared";
import { AUDIT_ACTIONS } from "../../../audit/actions.js";
import { toPage } from "../../../lib/http.js";
import { ENTITLEMENT_KEYS } from "@qmentisai/db";
import { noIdentityEvents } from "../../../authz/identity-events.js";
import { noRefusalAudit } from "../../../authz/refusal-audit.js";
import { IDENTITY_EVENT_TYPES } from "../../identity/events/index.js";
import { toUserDto } from "../mappers/index.js";
import { emailDomainNotAllowed, toPolicyViolation } from "../../policies/lib/db-errors.js";
import { userPolicy } from "../policies/index.js";

/**
 * User use cases (tenant view = membership). Invitations need the invitee's acceptance (`POST /me/invitations/{tenantId}/accept`)
 * before any access exists, which also keeps invitations from revealing whether an email already has an account.
 * Suspending or removing a member ends THAT PERSON'S sessions whose active tenant is this tenant (never their sessions elsewhere) and
 * their sockets joined to this tenant; `sessions` is the tenant session service (optional in tests).
 * ONE function ends a person's access in this tenant (`revokeTenantAccess`): their sessions of THIS tenant and, on suspend/remove, every
 * pending credential setup link of this tenant, inside the caller's transaction; the on-demand route `revokeSessions` uses it too.
 * `events` writes the identity.* outbox rows and `refusals` audits last-administrator refusals (both gated by IAA_ENABLED).
 * `accessLimits` reads the EFFECTIVE Access policy (invitation email domains): an invitation to an address on a domain the organization does not
 * allow is refused `409 EMAIL_DOMAIN_NOT_ALLOWED` BEFORE anything is created (the database trigger is the backstop); absent: the floor (any domain).
 * @param {{ repository: ReturnType<typeof import("../repositories/index.js").createUserRepository>, authz: any, audit: any, entitlements: any, sessions?: any, credentialTokens?: (tx: any, input: { tenantId: string, userId: string, actorUserId: string, requestId?: string }) => Promise<number>, events?: ReturnType<typeof import("../../../authz/identity-events.js").createIdentityEvents>, refusals?: ReturnType<typeof import("../../../authz/refusal-audit.js").createRefusalAudit>, accessLimits?: (input: { tenantId: string, client?: any }) => Promise<import("@qmentisai/shared").AccessLimits> }} deps
 */
export function createUserService({
  repository,
  authz,
  audit,
  entitlements,
  sessions,
  credentialTokens,
  events = noIdentityEvents,
  refusals = noRefusalAudit,
  accessLimits = async () => FLOOR_ACCESS_LIMITS,
}) {
  const entry = (actor, action, userId, extra = {}) => ({
    tenantId: actor.tenantId,
    actorUserId: actor.userId,
    action,
    targetType: "user",
    targetId: userId,
    correlationId: actor.requestId,
    ipAddress: actor.ip,
    ...extra,
  });
  /**
   * THE tenant-scoped revocation (SPEC IAA-008): ends the person's sessions whose active tenant is `actor.tenantId` (never the sessions
   * of another tenant) inside `tx` and, for a suspension or removal, every pending setup link of this tenant, then audits
   * `user.sessions_revoked` (count and reason only). The socket signal is sent by the caller AFTER the commit (`signalTenantRevoked`).
   * @param {any} tx @param {any} actor @param {string} userId @param {"admin_action" | "suspended" | "removed"} reason
   * @returns {Promise<number>} sessions ended
   */
  async function revokeTenantAccess(tx, actor, userId, reason) {
    const result = await sessions?.revokeByUserAndTenant(userId, actor.tenantId, { client: tx });
    const revoked = result?.count ?? 0;
    let links = 0;
    if (reason !== "admin_action" && credentialTokens)
      links = await credentialTokens(tx, {
        tenantId: actor.tenantId,
        userId,
        actorUserId: actor.userId,
        requestId: actor.requestId,
      });
    await audit.tenant.record(
      entry(actor, AUDIT_ACTIONS.USER_SESSIONS_REVOKED, userId, {
        metadata: { count: revoked, reason, ...(reason === "admin_action" ? {} : { links }) },
      }),
      { tx },
    );
    return revoked;
  }
  async function requireMembership(actor, userId, client) {
    const membership = await repository.findMembership(
      { tenantId: actor.tenantId, userId },
      client,
    );
    if (!membership || membership.status === "removed") throw new NotFoundError();
    return membership;
  }

  /** The invitation itself (the public `invite` maps and audits the refusals of the Access policy). */
  const inviteInner = async (actor, { email, name }) => {
    return toUserDto(
      await authz.transaction(async (tx) => {
        // THE Access policy: an invitation to a domain the organization does not allow creates nothing (checked before the person is touched)
        const limits = await accessLimits({ tenantId: actor.tenantId, client: tx });
        if (!isEmailDomainAllowed(email, limits.inviteAllowedEmailDomains))
          throw emailDomainNotAllowed();
        await repository.lockSeats(actor.tenantId, tx);
        const user = await repository.upsertUser({ email, name }, tx);
        const existing = await repository.findMembership(
          { tenantId: actor.tenantId, userId: user.id },
          tx,
        );
        if (existing && existing.status !== "removed") {
          throw new ConflictError("This person is already a member or has a pending invitation.");
        }
        await entitlements.assertWithinLimit({
          tenantId: actor.tenantId,
          key: ENTITLEMENT_KEYS.USERS_MAX,
          currentCount: await repository.countSeats({ tenantId: actor.tenantId }, tx),
        });
        const invited = await repository.invite(
          { tenantId: actor.tenantId, userId: user.id, invitedByUserId: actor.userId },
          tx,
        );
        await audit.tenant.record(
          entry(actor, AUDIT_ACTIONS.USER_INVITED, user.id, { metadata: { email } }),
          { tx },
        );
        await events.emit(tx, actor, {
          type: IDENTITY_EVENT_TYPES.USER_INVITED,
          subject: { type: "user", id: user.id },
          payload: { userId: user.id, invitationKind: "membership" },
        });
        return invited;
      }),
    );
  };

  return Object.freeze({
    async list(actor, query) {
      const page = await repository.list({ tenantId: actor.tenantId, ...query });
      return toPage({ items: page.items.map(toUserDto), totalItems: page.totalItems }, query);
    },
    async get(actor, userId) {
      return toUserDto(await requireMembership(actor, userId));
    },
    /** @param {any} actor @param {{ email: string, name: string }} input */
    async invite(actor, { email, name }) {
      try {
        return await inviteInner(actor, { email, name });
      } catch (error) {
        // the database backstop (a path that skipped the check) answers with the same typed error
        const refusal = toPolicyViolation(error) ?? error;
        if (refusal instanceof AppError && refusal.code === ERROR_CODES.EMAIL_DOMAIN_NOT_ALLOWED)
          // written AFTER the rollback: the DOMAIN of the refused address (never the address, never the allow list)
          await audit.tenant.recordSafe({
            tenantId: actor.tenantId,
            actorUserId: actor.userId,
            action: AUDIT_ACTIONS.USER_INVITE_REFUSED,
            targetType: "user",
            correlationId: actor.requestId,
            ipAddress: actor.ip,
            metadata: { reason: "policy_email_domain", domain: emailDomainOf(email).slice(0, 253) },
          });
        throw refusal;
      }
    },
    /** Suspend or reactivate an ACTIVE/SUSPENDED member. Invited members cannot be activated by the tenant. */
    async setStatus(actor, userId, status) {
      userPolicy.assertNotSelf(actor, userId);
      const base = {
        operation: status === "suspended" ? "user.suspend" : "user.activate",
        targetType: "user",
        targetId: userId,
      };
      const updated = await refusals.guard(actor, base, () =>
        authz.transactionKeepingAdministrator(actor.tenantId, async (tx) => {
          const current = await requireMembership(actor, userId, tx);
          const from = status === "suspended" ? ["active"] : ["suspended"];
          if (!from.includes(current.status)) {
            throw new ConflictError(`A ${current.status} member cannot become ${status}.`, {
              details: { from: current.status, to: status },
            });
          }
          await repository.transition({ tenantId: actor.tenantId, userId, from, to: status }, tx);
          await audit.tenant.record(
            entry(
              actor,
              status === "suspended" ? AUDIT_ACTIONS.USER_SUSPENDED : AUDIT_ACTIONS.USER_ACTIVATED,
              userId,
              { changes: { before: { status: current.status }, after: { status } } },
            ),
            { tx },
          );
          if (status === "suspended") await revokeTenantAccess(tx, actor, userId, "suspended");
          await events.emit(tx, actor, {
            type:
              status === "suspended"
                ? IDENTITY_EVENT_TYPES.USER_SUSPENDED
                : IDENTITY_EVENT_TYPES.USER_ACTIVATED,
            subject: { type: "user", id: userId },
            payload: { userId },
          });
          return repository.findMembership({ tenantId: actor.tenantId, userId }, tx);
        }),
      );
      if (status === "suspended") sessions?.signalTenantRevoked(userId, actor.tenantId);
      return toUserDto(updated);
    },
    /** Ends the membership (also cancels a pending invitation) and removes everything it granted. */
    async remove(actor, userId) {
      userPolicy.assertNotSelf(actor, userId);
      const base = { operation: "user.remove", targetType: "user", targetId: userId };
      const result = await refusals.guard(actor, base, () =>
        authz.transactionKeepingAdministrator(actor.tenantId, async (tx) => {
          const current = await requireMembership(actor, userId, tx);
          // End the sessions and pending setup links of THIS tenant first (the repository detaches whatever is left), then everything the membership granted.
          await revokeTenantAccess(tx, actor, userId, "removed");
          await repository.removeMembership({ tenantId: actor.tenantId, userId }, tx);
          await audit.tenant.record(
            entry(actor, AUDIT_ACTIONS.USER_REMOVED, userId, {
              changes: { before: { status: current.status } },
            }),
            { tx },
          );
          await events.emit(tx, actor, {
            type: IDENTITY_EVENT_TYPES.USER_REMOVED,
            subject: { type: "user", id: userId },
            payload: { userId },
          });
          return { removed: true };
        }),
      );
      sessions?.signalTenantRevoked(userId, actor.tenantId);
      return result;
    },
    /**
     * On-demand administrator action: ends the person's sessions whose active tenant is THIS tenant (404 for a non-member, also one of
     * another tenant). Allowed on oneself (tenant-scoped; the caller's own session of this tenant ends with the rest and the count says so).
     * Idempotent: a second call ends nothing. Pending setup links are NOT touched (this is not a membership change).
     * @param {any} actor @param {string} userId @returns {Promise<{ revoked: number }>}
     */
    async revokeSessions(actor, userId) {
      const revoked = await authz.transaction(async (tx) => {
        await requireMembership(actor, userId, tx);
        return revokeTenantAccess(tx, actor, userId, "admin_action");
      });
      sessions?.signalTenantRevoked(userId, actor.tenantId);
      return { revoked };
    },
    /** Explainable resolution (docs/AUTHORIZATION.md §8): effective permissions and the assignments behind them. */
    async explainPermissions(actor, tenant, userId, workspaceId) {
      const membership = await requireMembership(actor, userId);
      return authz.explainFor({ user: membership.user, tenant, membership }, workspaceId);
    },
  });
}
