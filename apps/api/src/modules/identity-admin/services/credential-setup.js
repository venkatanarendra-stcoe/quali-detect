import { createHash, randomBytes } from "node:crypto";
import { ERROR_CODES } from "@qmentisai/contracts";
import {
  FLOOR_ACCESS_LIMITS,
  USABLE_TENANT_STATUSES,
  invitationWindowElapsed,
  isEmailDomainAllowed,
} from "@qmentisai/shared";
import { AUDIT_ACTIONS } from "../../../audit/actions.js";
import { checkPasswordPolicy, hashPassword } from "../../../auth/password.js";
import {
  AppError,
  ConflictError,
  NotFoundError,
  ValidationError,
} from "../../../errors/app-error.js";
import {
  CREDENTIAL_PURPOSES,
  CREDENTIAL_TOKEN,
  INVITATION_INVALID_MESSAGE,
} from "../constants/index.js";
import { emailDomainNotAllowed } from "../../policies/lib/db-errors.js";
import { CREDENTIAL_EVENT_TYPES, enqueueCredentialEvent } from "../events/index.js";

const HOUR = 3_600_000;

/** SHA-256 hex of a presented or generated token: the only form in which a token is stored or looked up. @param {string} token */
export const hashCredentialToken = (token) =>
  createHash("sha256").update(String(token)).digest("hex");
/** 256 random bits, base64url (43 characters). */
export const generateCredentialToken = () =>
  randomBytes(CREDENTIAL_TOKEN.bytes).toString("base64url");

/** Thrown INSIDE the redeem transaction to roll it back; mapped to the one generic failure outside it. */
class InvalidLink extends Error {}

const invalidLink = () => new AppError(ERROR_CODES.INVITATION_INVALID, INVITATION_INVALID_MESSAGE);

/**
 * The hook that ends every PENDING setup link (invitation or set-password) of one member IN ONE TENANT inside the caller's transaction:
 * `status = revoked`, `revoked_at` set, and an `identity.credential_setup.revoked` event (reason `membership_ended`) when any row changed.
 * A token of another tenant for the same person is never touched (`WHERE tenant_id AND user_id`). Used by the credential service and by
 * the users module (suspend and remove), so there is exactly one implementation.
 * @param {{ repository: { revokePending: Function }, outbox: any, clock?: () => Date }} deps
 */
export function createMembershipEndRevoker({ repository, outbox, clock = () => new Date() }) {
  return async function revokeForMembershipEnd(tx, { tenantId, userId, actorUserId, requestId }) {
    const count = await repository.revokePending({ tenantId, userId, at: clock() }, tx);
    if (count > 0)
      await enqueueCredentialEvent({
        outbox,
        tx,
        type: CREDENTIAL_EVENT_TYPES.REVOKED,
        tenantId,
        actorUserId,
        userId,
        correlationId: requestId,
        payload: { reason: "membership_ended" },
      });
    return count;
  };
}

/**
 * Credential setup (docs/modules/identity-access-admin/SPEC.md 7.1, D6): issuing (resend), revoking and redeeming the one-time link
 * with which an invited person sets their first password. HTTP-free.
 *
 * Rules enforced here (each has a security check, ids `IAA1-*`):
 * - the token is 256 random bits, only its SHA-256 is stored, single use (an atomic `pending -> used` update), expiry, bound to tenant +
 *   user + the normalised email at issue time; every redeem failure is the SAME `400 INVITATION_INVALID`;
 * - the administrator never learns whether the person already has an account: for an account that already has a credential (or a footing
 *   in another tenant) NO token is created and the response has the same shape with a link that opens nothing (a decoy of the same
 *   length). An administrator can therefore NEVER obtain a working link for an account that already has a credential;
 * - the link is shown once (the response) and cannot be read again; a new link revokes the previous one;
 * - a redeem sets the password, marks the token used, activates the invitation of the token's tenant ONLY, in one transaction, and mints
 *   NO session.
 * @param {{
 *   repository: ReturnType<typeof import("../repositories/index.js").createIdentityAdminRepository>,
 *   audit: any, outbox: any, throttle: any, transport: import("../transports/index.js").InvitationTransport,
 *   config: { iaa: { setupLinkOrigin: string } }, log: any, clock?: () => Date,
 *   accessLimits?: (input: { tenantId: string, client?: any }) => Promise<import("@qmentisai/shared").AccessLimits>,
 * }} deps
 * `accessLimits` reads the EFFECTIVE Access policy (AS_BUILT_P4A.md): a new link lives `credentialLinkTtlHours` (default 72, the database CHECK keeps 7 days as the
 * floor), the invitee's email domain must be on the allow list when the link is (re)sent and again when it is redeemed, and a pending invitation older than
 * `invitationAcceptWithinDays` can no longer be redeemed (the generic failure, audited `user.invitation_accept_denied`). Absent: the floor (today's behaviour).
 */
export function createCredentialSetupService({
  repository,
  audit,
  outbox,
  throttle,
  transport,
  config,
  log,
  clock = () => new Date(),
  accessLimits = async () => FLOOR_ACCESS_LIMITS,
}) {
  const linkFor = (token) =>
    `${config.iaa.setupLinkOrigin}${CREDENTIAL_TOKEN.pagePath}#${CREDENTIAL_TOKEN.fragmentKey}=${token}`;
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

  async function enforceReissueLimits(actor, userId, at) {
    const since = new Date(at.getTime() - HOUR);
    const [perTarget, perActor] = await Promise.all([
      repository.countIssuedForTarget({ tenantId: actor.tenantId, userId, since }),
      repository.countIssuedByActor({ tenantId: actor.tenantId, actorUserId: actor.userId, since }),
    ]);
    if (
      perTarget >= CREDENTIAL_TOKEN.maxIssuedPerTargetPerHour ||
      perActor >= CREDENTIAL_TOKEN.maxIssuedPerActorPerHour
    )
      throw new AppError(
        ERROR_CODES.RATE_LIMITED,
        "Too many invitation links were issued. Try again later.",
        {
          details: {
            scope: perTarget >= CREDENTIAL_TOKEN.maxIssuedPerTargetPerHour ? "target" : "actor",
          },
        },
      );
  }

  const revokeForMembershipEnd = createMembershipEndRevoker({ repository, outbox, clock });

  return Object.freeze({
    /**
     * Issues a NEW setup link for a member whose invitation is pending (the first link and every resend are the same operation: the
     * previous pending link is revoked). Always answers the same shape. THE Access policy applies (see `issueInner`): a refusal is audited
     * `user.invite_refused` (reason `policy_email_domain`) after the rollback.
     * @param {{ tenantId: string, userId: string, requestId?: string, ip?: string }} actor
     * @param {string} targetUserId
     */
    async issue(actor, targetUserId) {
      try {
        return await issueInner(actor, targetUserId);
      } catch (error) {
        if (error instanceof AppError && error.code === ERROR_CODES.EMAIL_DOMAIN_NOT_ALLOWED)
          await audit.tenant.recordSafe(
            entry(actor, AUDIT_ACTIONS.USER_INVITE_REFUSED, targetUserId, {
              metadata: { reason: "policy_email_domain", via: "resend" },
            }),
          );
        throw error;
      }
    },

    /**
     * Ends the pending link of a member (the membership stays as it is).
     * @param {{ tenantId: string, userId: string, requestId?: string, ip?: string }} actor
     * @param {string} targetUserId
     */
    async revoke(actor, targetUserId) {
      const at = clock();
      return repository.transaction(async (tx) => {
        await repository.lockUser(targetUserId, tx);
        const membership = await repository.findMembership(
          { tenantId: actor.tenantId, userId: targetUserId },
          tx,
        );
        if (!membership || membership.status === "removed") throw new NotFoundError();
        const count = await repository.revokePending(
          { tenantId: actor.tenantId, userId: targetUserId, at },
          tx,
        );
        await audit.tenant.record(
          entry(actor, AUDIT_ACTIONS.USER_INVITATION_REVOKED, targetUserId, {
            metadata: { revoked: count },
          }),
          { tx },
        );
        if (count > 0)
          await enqueueCredentialEvent({
            outbox,
            tx,
            type: CREDENTIAL_EVENT_TYPES.REVOKED,
            tenantId: actor.tenantId,
            actorUserId: actor.userId,
            userId: targetUserId,
            correlationId: actor.requestId,
            payload: { reason: "revoked" },
          });
        return { revoked: count > 0 };
      });
    },

    /**
     * Revokes the pending links of a member whose membership ends or is suspended, INSIDE the caller's transaction (the hook the users
     * service calls from `remove` and `setStatus`; the same function, see `createMembershipEndRevoker`).
     * @param {any} tx @param {{ tenantId: string, userId: string, actorUserId: string, requestId?: string }} input
     */
    revokeForMembershipEnd,

    /**
     * Public: redeems a link and sets the first password. UNAUTHENTICATED by session, authorised by the token alone.
     * Every failure to establish that the token is valid, unused, unexpired, unrevoked and bound to a fresh account of its own tenant is the ONE
     * `400 INVITATION_INVALID`. A weak password is reported only AFTER the token proved valid (and leaves it usable).
     * @param {{ token: string, password: string, ip: string, requestId?: string }} input
     * @returns {Promise<{ ok: true }>}
     */
    async redeem({ token, password, ip, requestId }) {
      const tokenHash = hashCredentialToken(token);
      await throttle.check({ ip, identifier: tokenHash });
      const at = clock();
      /** The Access policy refusal of a link that is otherwise valid (audited after the rollback; the caller sees the generic failure). */
      let policyRefusal = null;
      let refusedTenantId = null;
      let refusedUserId = null;
      try {
        await repository.transaction(async (tx) => {
          if ((await repository.claimToken({ tokenHash, at }, tx)) !== 1) {
            await repository.expireByHash({ tokenHash, at }).catch(() => 0);
            throw new InvalidLink();
          }
          const row = await repository.findTokenByHash(tokenHash, tx);
          if (!row || row.purpose !== CREDENTIAL_PURPOSES.SET_PASSWORD) throw new InvalidLink();
          // From here the token is the tenant's: only ITS tenant and ITS user are touched, never anything the request names.
          await repository.lockUser(row.userId, tx);
          const [tenant, membership, user] = await Promise.all([
            repository.findTenant({ tenantId: row.tenantId }, tx),
            repository.findMembership({ tenantId: row.tenantId, userId: row.userId }, tx),
            repository.findUser(row.userId, tx),
          ]);
          if (
            !tenant ||
            !USABLE_TENANT_STATUSES.includes(tenant.status) ||
            membership?.status !== "invited" ||
            !user ||
            user.status !== "active" ||
            user.passwordHash !== null ||
            user.email.trim().toLowerCase() !== row.emailNormalized ||
            (await repository.countStandingElsewhere(
              { userId: row.userId, exceptTenantId: row.tenantId },
              tx,
            )) > 0
          )
            throw new InvalidLink();
          // THE Access policy, re-checked at acceptance (an invitation sent before a tightening, or one that waited too long, is not accepted;
          // an ACTIVE member is never touched here): the address must still be on an allowed domain and the invitation inside its window
          const limits = await accessLimits({ tenantId: row.tenantId, client: tx });
          if (
            !isEmailDomainAllowed(user.email.trim().toLowerCase(), limits.inviteAllowedEmailDomains)
          )
            policyRefusal = "policy_email_domain";
          else if (
            invitationWindowElapsed({
              // the issuance of the link being redeemed (exact), the same definition as the accept route's membership anchor
              invitedAt: row.createdAt,
              now: at,
              withinDays: limits.invitationAcceptWithinDays,
            })
          )
            policyRefusal = "policy_accept_window";
          if (policyRefusal) {
            refusedTenantId = row.tenantId;
            refusedUserId = row.userId;
            throw new InvalidLink();
          }
          const reason = checkPasswordPolicy({ password, email: user.email });
          if (reason)
            throw new ValidationError(
              [
                {
                  path: "password",
                  code: "custom",
                  message: "The password does not meet the policy.",
                  reason,
                },
              ],
              { source: "body" },
            );
          const passwordHash = await hashPassword(password);
          if (
            (await repository.setFirstPassword({ userId: row.userId, passwordHash, at }, tx)) !== 1
          )
            throw new InvalidLink();
          if (
            (await repository.activateMembership(
              { tenantId: row.tenantId, userId: row.userId, at },
              tx,
            )) !== 1
          )
            throw new InvalidLink();
          await repository.revokePending({ tenantId: row.tenantId, userId: row.userId, at }, tx);
          const base = {
            tenantId: row.tenantId,
            actorUserId: row.userId,
            targetType: "user",
            targetId: row.userId,
            correlationId: requestId,
            ipAddress: ip,
          };
          await audit.tenant.record(
            { ...base, action: AUDIT_ACTIONS.USER_PASSWORD_SET, metadata: { provider: "local" } },
            { tx },
          );
          await audit.tenant.record({ ...base, action: AUDIT_ACTIONS.INVITATION_ACCEPTED }, { tx });
          await enqueueCredentialEvent({
            outbox,
            tx,
            type: CREDENTIAL_EVENT_TYPES.REDEEMED,
            tenantId: row.tenantId,
            actorUserId: row.userId,
            userId: row.userId,
            correlationId: requestId,
            payload: { purpose: CREDENTIAL_PURPOSES.SET_PASSWORD },
          });
        });
      } catch (error) {
        if (error instanceof InvalidLink) {
          await throttle.recordFailure({ ip, identifier: tokenHash });
          if (policyRefusal)
            await audit.tenant.recordSafe({
              tenantId: refusedTenantId,
              actorUserId: refusedUserId,
              action: AUDIT_ACTIONS.USER_INVITATION_ACCEPT_DENIED,
              targetType: "user",
              targetId: refusedUserId,
              correlationId: requestId,
              ipAddress: ip,
              metadata: { reason: policyRefusal, via: "setup_link" },
            });
          throw invalidLink();
        }
        throw error;
      }
      await throttle.recordSuccess({ identifier: tokenHash });
      return { ok: true };
    },
  });

  async function issueInner(actor, targetUserId) {
    const at = clock();
    let expiresAt = new Date(at.getTime() + CREDENTIAL_TOKEN.ttlHours * HOUR);
    let token = null;
    let email = null;
    await repository.transaction(async (tx) => {
      await repository.lockUser(targetUserId, tx);
      const membership = await repository.findMembership(
        { tenantId: actor.tenantId, userId: targetUserId },
        tx,
      );
      if (!membership || membership.status === "removed") throw new NotFoundError();
      if (membership.status !== "invited")
        throw new ConflictError("Only a pending invitation can be sent a setup link.", {
          details: { reason: "not_invited" },
        });
      await enforceReissueLimits(actor, targetUserId, at);
      const user = await repository.findUser(targetUserId, tx);
      const tenant = await repository.findTenant({ tenantId: actor.tenantId }, tx);
      if (!user || !tenant || !USABLE_TENANT_STATUSES.includes(tenant.status))
        throw new NotFoundError();
      // THE Access policy: the address must be on an allowed domain (a link is never sent to a domain the organization no longer allows),
      // and a new link lives the effective lifetime (default 72 hours; the database CHECK keeps 7 days as the floor)
      const limits = await accessLimits({ tenantId: actor.tenantId, client: tx });
      if (!isEmailDomainAllowed(user.email.trim().toLowerCase(), limits.inviteAllowedEmailDomains))
        throw emailDomainNotAllowed();
      expiresAt = new Date(at.getTime() + limits.credentialLinkTtlHours * HOUR);
      // a resend is an ISSUANCE: it re-arms the accept window (same transaction as the token; the decoy case too, the answer never differs)
      await repository.markInvitationIssued(
        { tenantId: actor.tenantId, userId: targetUserId, at },
        tx,
      );
      const revoked = await repository.revokePending(
        { tenantId: actor.tenantId, userId: targetUserId, at },
        tx,
      );
      // A working token exists ONLY for a fresh account: no credential, active, no footing in another tenant.
      const eligible =
        user.passwordHash === null &&
        user.status === "active" &&
        (await repository.countStandingElsewhere(
          { userId: targetUserId, exceptTenantId: actor.tenantId },
          tx,
        )) === 0;
      if (eligible) {
        token = generateCredentialToken();
        email = user.email.trim().toLowerCase();
        await repository.createToken(
          {
            tenantId: actor.tenantId,
            userId: targetUserId,
            purpose: CREDENTIAL_PURPOSES.SET_PASSWORD,
            emailNormalized: email,
            tokenHash: hashCredentialToken(token),
            createdByUserId: actor.userId,
            createdAt: at,
            expiresAt,
          },
          tx,
        );
      } else {
        log.info(
          { tenantId: actor.tenantId, reason: "no_setup_token_for_account" },
          "credential setup: no token issued for an account that already has a credential or a footing elsewhere",
        );
      }
      // The audit row is IDENTICAL in both cases (an administrator who can read the audit log learns nothing either).
      await audit.tenant.record(
        entry(actor, AUDIT_ACTIONS.USER_INVITATION_RESENT, targetUserId, {
          metadata: { expiresAt: expiresAt.toISOString() },
        }),
        { tx },
      );
      if (revoked > 0)
        await enqueueCredentialEvent({
          outbox,
          tx,
          type: CREDENTIAL_EVENT_TYPES.REVOKED,
          tenantId: actor.tenantId,
          actorUserId: actor.userId,
          userId: targetUserId,
          correlationId: actor.requestId,
          payload: { reason: "reissued" },
        });
      if (token)
        await enqueueCredentialEvent({
          outbox,
          tx,
          type: CREDENTIAL_EVENT_TYPES.ISSUED,
          tenantId: actor.tenantId,
          actorUserId: actor.userId,
          userId: targetUserId,
          correlationId: actor.requestId,
          payload: {
            purpose: CREDENTIAL_PURPOSES.SET_PASSWORD,
            expiresAt: expiresAt.toISOString(),
          },
        });
    });
    const link = linkFor(token ?? generateCredentialToken());
    if (token && email)
      await transport
        .send({ to: email, link, expiresAt, tenantId: actor.tenantId })
        .catch((error) => log.error({ err: error }, "invitation transport failed"));
    return {
      userId: targetUserId,
      invitation: {
        // shown ONCE: the server keeps only the hash. A transport that delivers the link itself removes it from the response.
        ...(transport.deliversLink ? {} : { setupLink: link }),
        expiresAt: expiresAt.toISOString(),
        kind: "invitation",
      },
    };
  }
}
