/**
 * The ONE definition of an exception expiry window (IAA Phase 3D fix 3, AS_BUILT_P3D.md).
 *
 * An expiry ceiling of `n` days means `n * 24` hours of ABSOLUTE time after `createdAt`, in every time zone: `n * 86_400_000` ms here and
 * `created_at + (n * interval '24 hours')` in SQL (the policy trigger `guard_finding_exception_policy` and the floor CHECK
 * `finding_exceptions_values_check`, migration 20261203100000_iaa_policy_hardening). A "calendar day" of the database session time zone
 * (`make_interval(days => n)`, `interval '180 days'`) is NOT used anywhere: it is 23 or 25 hours across a daylight-saving change.
 */

/** Milliseconds in one expiry "day": exactly 24 hours. */
export const EXPIRY_DAY_MS = 86_400_000;

/**
 * The length of an `n`-day expiry window in milliseconds.
 * @param {number} days
 */
export const expiryWindowMs = (days) => days * EXPIRY_DAY_MS;

/**
 * The latest instant an expiry of `days` days may have when the request was created at `createdAtMs`.
 * @param {number} createdAtMs epoch milliseconds
 * @param {number} days
 */
export const latestExpiryMs = (createdAtMs, days) => createdAtMs + expiryWindowMs(days);

/**
 * Whether `expiresAtMs` is beyond the window of `days` days after `createdAtMs` (equality is allowed; one millisecond more is beyond).
 * @param {number} createdAtMs
 * @param {number} expiresAtMs
 * @param {number} days
 */
export const beyondExpiryWindow = (createdAtMs, expiresAtMs, days) =>
  expiresAtMs > latestExpiryMs(createdAtMs, days);
