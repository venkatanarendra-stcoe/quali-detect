export const MODULE_NAME = "identity-admin";
export const API_PREFIX = "/api/v1";
export const OPENAPI_TAG = "Identity administration";

/** Credential setup tokens (docs/modules/identity-access-admin/SPEC.md D6, 8.1). */
export const CREDENTIAL_TOKEN = Object.freeze({
  /** 256 random bits. */
  bytes: 32,
  /** The base64url length of 32 bytes: anything else cannot be a token and fails with the one generic failure. */
  encodedLength: 43,
  /** Default lifetime of a link: 72 hours (SPEC D6). */
  ttlHours: 72,
  /** The database CHECK refuses a lifetime above 7 days (the ceiling of SPEC D6). */
  maxTtlDays: 7,
  /** Reissue limits (SPEC 9.1): per target and per administrator, per hour, counted from the token table. */
  maxIssuedPerTargetPerHour: 5,
  maxIssuedPerActorPerHour: 50,
  /** The static path of the Tenant App page; the token follows in the URL FRAGMENT (`#t=`), which no server ever receives. */
  pagePath: "/accept-invitation",
  fragmentKey: "t",
});

export const CREDENTIAL_PURPOSES = Object.freeze({
  SET_PASSWORD: "set_password",
  ACCEPT_INVITATION: "accept_invitation",
});

export const CREDENTIAL_STATUSES = Object.freeze({
  PENDING: "pending",
  USED: "used",
  REVOKED: "revoked",
  EXPIRED: "expired",
});

/** The progressive throttle of the (public) redeem route: per token hash and per client IP (ADR-010 curve, stricter than sign-in). */
export const REDEEM_THROTTLE = Object.freeze({
  audience: "credential-setup",
  policy: Object.freeze({ freeAttempts: 5, baseDelaySeconds: 30, capSeconds: 900 }),
  ipFreeMultiplier: 4,
});

/** What a redeem failure says, for every reason. */
export const INVITATION_INVALID_MESSAGE = "This invitation link is invalid or has expired.";
