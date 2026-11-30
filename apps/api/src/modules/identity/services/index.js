import { ERROR_CODES } from "@qmentisai/contracts";
import {
  FLOOR_ACCESS_LIMITS,
  invitationWindowElapsed,
  isEmailDomainAllowed,
} from "@qmentisai/shared";
import { USABLE_TENANT_STATUSES } from "../../../auth/context.js";
import { AppError, NotFoundError } from "../../../errors/app-error.js";
import { LOGIN_PROVIDER_IDS } from "../constants/index.js";
import { toMembershipDto, toSessionDto, toTenantDto, toUserDto } from "../mappers/index.js";
import { identityPolicy } from "../policies/index.js";

const INVALID_CREDENTIALS = "The email or password is incorrect.";

/**
 * Identity use cases: sign in/out, profile, tenant selection. HTTP-free (no request/reply objects).
 * @param {{
 *   repository: ReturnType<typeof import("../repositories/index.js").createIdentityRepository>,
 *   auth: any,
 *   authz: ReturnType<typeof import("../../../authz/service.js").createAuthzService>,
 *   audit: ReturnType<typeof import("../../../audit/audit-service.js").createAuditService>,
 *   config?: { iaa?: { requireVerifiedEmail?: boolean } },
 *   clock?: () => Date,
 *   accessLimits?: (input: { tenantId: string, client?: any }) => Promise<import("@qmentisai/shared").AccessLimits>,
 * }} deps
 * `accessLimits` reads the EFFECTIVE Access policy: accepting an invitation re-checks the allowed email domains and the accept window (a refusal is
 * the same 404 as any invalid invitation, audited `user.invitation_accept_denied`); absent: the floor (today's behaviour).
 */
export function createIdentityService({
  repository,
  auth,
  authz,
  audit,
  config,
  clock = () => new Date(),
  accessLimits = async () => FLOOR_ACCESS_LIMITS,
}) {
  const usable = (tenant) => USABLE_TENANT_STATUSES.includes(tenant.status);
  return Object.freeze({
    /**
     * Authenticates and starts a session. Every failure (unknown user, wrong password, inactive account) returns the same
     * 401. A previous session presented by the browser is revoked and a NEW token is issued (no session fixation).
     * The initial active tenant is the user's only usable tenant, or none when there are several (the user picks one).
     * @param {{ email: string, password: string, ip: string, userAgent?: string, requestId: string, previousSessionId?: string }} input
     */
    async login({ email, password, ip, userAgent, requestId, previousSessionId }) {
      const providers = identityPolicy.loginProviders(auth.providers, LOGIN_PROVIDER_IDS);
      await auth.throttles.tenant.check({ ip, identifier: email });
      // Providers are tried in order; the first success wins. Whatever provider answered, the session below is minted the same way and
      // the authorization engine never learns which one it was.
      let result = null;
      for (const provider of providers) {
        result = await provider.authenticate({
          audience: "tenant",
          identifier: email,
          secret: password,
        });
        if (result) break;
      }
      if (!result) {
        await auth.throttles.tenant.recordFailure({ ip, identifier: email });
        throw new AppError(ERROR_CODES.UNAUTHENTICATED, INVALID_CREDENTIALS);
      }
      await auth.throttles.tenant.recordSuccess({ identifier: email });

      if (previousSessionId) await auth.sessions.tenant.revoke(previousSessionId);
      const tenants = (await repository.listActiveTenants({ userId: result.subjectId })).filter(
        usable,
      );
      const tenant = tenants.length === 1 ? tenants[0] : null;
      const { token, session } = await auth.sessions.tenant.issue({
        subjectId: result.subjectId,
        activeTenantId: tenant?.id ?? null,
        userAgent,
        authMethod: result.authMethod,
        mfaVerifiedAt: result.mfaVerifiedAt,
      });
      await repository.touchLastLogin({ userId: result.subjectId, at: clock() });
      const user = await repository.findUser({ userId: result.subjectId });
      if (tenant)
        await auth.audit.tenant({
          tenantId: tenant.id,
          actorUserId: user.id,
          action: "auth.login",
          metadata: { authMethod: result.authMethod },
          correlationId: requestId,
          ipAddress: ip,
        });
      return {
        token,
        session,
        user: toUserDto(user),
        tenant: tenant ? toTenantDto(tenant) : null,
        tenants: tenants.map(toTenantDto),
        requiresTenantSelection: tenants.length > 1,
      };
    },

    /** Revokes the session (idempotent). @param {{ session: any | null, requestId: string, ip: string }} input */
    async logout({ session, requestId, ip }) {
      if (!session) return;
      await auth.sessions.tenant.revoke(session.id);
      if (session.activeTenantId)
        await auth.audit.tenant({
          tenantId: session.activeTenantId,
          actorUserId: session.userId,
          action: "auth.logout",
          correlationId: requestId,
          ipAddress: ip,
        });
    },

    /**
     * The signed-in user, the active tenant (when the session has one) and effective permissions per scope.
     * @param {{ principal: { user: any, session: any, tenant?: any, membership?: any } }} input
     */
    async getMe({ principal }) {
      const { user, session, tenant, membership } = principal;
      const permissions = tenant
        ? await authz.resolveFor({ user, tenant, membership })
        : { tenant: [], allWorkspaces: [], workspaces: [] };
      return {
        user: toUserDto(user),
        tenant: tenant ? toTenantDto(tenant) : null,
        membership: membership ? toMembershipDto(membership) : null,
        permissions,
        session: toSessionDto(session),
      };
    },

    /**
     * Effective permissions in the session's tenant, optionally for one workspace. Advisory for the UI; the backend
     * enforces every request independently.
     * @param {{ principal: { user: any, tenant: any, membership: any }, workspaceId?: string }} input
     */
    async getMyPermissions({ principal: { user, tenant, membership }, workspaceId }) {
      return authz.resolveFor({ user, tenant, membership }, workspaceId);
    },

    /** Pending invitations of the signed-in user. @param {{ userId: string }} input */
    async listInvitations({ userId }) {
      return (await repository.listInvitedTenants({ userId })).map(toTenantDto);
    },

    /**
     * The invitee accepts: the membership becomes active (only then do assignments and group membership matter).
     * Invitations of unusable tenants cannot be accepted; anything that is not a pending invitation of this user is a 404.
     * @param {{ userId: string, tenantId: string, requestId: string, ip: string }} input
     */
    async acceptInvitation({ userId, tenantId, requestId, ip }) {
      const tenant = await repository.findInvitedTenant({ userId, tenantId });
      if (!tenant) throw new NotFoundError();
      if (!usable(tenant)) {
        throw new AppError(ERROR_CODES.TENANT_SUSPENDED, "This tenant is not active.", {
          details: { reason: tenant.status },
        });
      }
      let refusal = null;
      try {
        await repository.transaction(async (tx) => {
          // BINDING (Identity and Access Administration, owner must-fix 2; UNCONDITIONAL, not behind any flag): an invitation of tenant
          // T attaches THIS account only when the membership belongs to (T, this user), the email still equals the one the setup token
          // was bound to, and the account was not credentialed by ANOTHER tenant's setup link while its email is unverified. Otherwise
          // an administrator of tenant A could create the account of a victim's address, set its password through their own link and
          // later accept tenant B's invitation as that account. Every refusal is the same 404 as "no such invitation".
          const binding = await repository.loadAcceptanceBinding({ userId, tenantId }, tx);
          const email = binding.user?.email?.trim().toLowerCase();
          const verified = Boolean(binding.user?.emailVerifiedAt);
          const own = binding.credentialedTenantIds.includes(tenantId);
          if (!binding.user || binding.liveTokenEmails.some((bound) => bound !== email))
            refusal = { reason: "email_changed" };
          else if (!verified && binding.credentialedTenantIds.length > 0 && !own)
            refusal = { reason: "credential_bound_to_other_tenant" };
          // SEAM (default OFF, a PRE-GA GATE, docs/modules/identity-access-admin/AS_BUILT_P1A1.md): while the flag is true an account whose
          // email is not verified accepts no invitation except of the tenant whose setup link credentialed it.
          else if (config?.iaa?.requireVerifiedEmail === true && !verified && !own)
            refusal = { reason: "email_not_verified" };
          // THE Access policy, re-checked at acceptance (an invitation sent before a tightening, or one that waited too long, is not accepted;
          // an ACTIVE member is never touched here, and the failure is the same 404 as any invalid invitation)
          if (!refusal) {
            const limits = await accessLimits({ tenantId, client: tx });
            if (
              !isEmailDomainAllowed(
                binding.user?.email?.trim().toLowerCase() ?? "",
                limits.inviteAllowedEmailDomains,
              )
            )
              refusal = { reason: "policy_email_domain" };
            else if (
              invitationWindowElapsed({
                invitedAt: binding.invitedAt ?? clock(),
                now: clock(),
                withinDays: limits.invitationAcceptWithinDays,
              })
            )
              refusal = { reason: "policy_accept_window" };
          }
          if (refusal) throw new NotFoundError();
          if ((await repository.acceptInvitation({ userId, tenantId, at: clock() }, tx)) === 0)
            throw new NotFoundError();
          await audit.tenant.record(
            {
              tenantId,
              actorUserId: userId,
              action: "user.invitation_accepted",
              targetType: "user",
              targetId: userId,
              correlationId: requestId,
              ipAddress: ip,
            },
            { tx },
          );
        });
      } catch (error) {
        if (!refusal) throw error;
        // the refusal row is written OUTSIDE the rolled-back transaction; it carries a reason code only (never another tenant's id)
        await audit.tenant.recordSafe({
          tenantId,
          actorUserId: userId,
          action: "user.invitation_accept_denied",
          targetType: "user",
          targetId: userId,
          metadata: { reason: refusal.reason },
          correlationId: requestId,
          ipAddress: ip,
        });
        if (refusal.reason === "email_not_verified")
          throw new AppError(
            ERROR_CODES.EMAIL_NOT_VERIFIED,
            "Verify your email address before accepting this invitation.",
          );
        throw error;
      }
      return { tenant: toTenantDto(tenant) };
    },

    /** Tenants the user can switch to (active memberships; suspended ones are listed with their status). @param {{ userId: string }} input */
    async listTenants({ userId }) {
      return (await repository.listActiveTenants({ userId })).map(toTenantDto);
    },

    /**
     * Switches the session's active tenant. Requires an ACTIVE membership in the target (otherwise 404, indistinguishable from a
     * missing tenant) and a usable tenant. Permissions are re-resolved from the new tenant on the next request.
     * @param {{ session: any, userId: string, tenantId: string, requestId: string, ip: string }} input
     */
    async switchTenant({ session, userId, tenantId, requestId, ip }) {
      const membership = await repository.findActiveMembership({ tenantId, userId });
      const tenant = membership ? await repository.findTenant({ tenantId }) : null;
      if (!tenant) throw new NotFoundError();
      if (!usable(tenant))
        throw new AppError(ERROR_CODES.TENANT_SUSPENDED, "This tenant is not active.", {
          details: { reason: tenant.status },
        });
      await auth.sessions.tenant.setActiveTenant(session.id, tenant.id);
      await auth.audit.tenant({
        tenantId: tenant.id,
        actorUserId: userId,
        action: "auth.tenant_switched",
        metadata: { from: session.activeTenantId },
        correlationId: requestId,
        ipAddress: ip,
      });
      return { tenant: toTenantDto(tenant) };
    },
  });
}
