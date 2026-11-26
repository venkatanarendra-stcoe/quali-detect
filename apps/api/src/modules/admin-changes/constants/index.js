export const MODULE_NAME = "admin-changes";
export const API_PREFIX = "/api/v1";
export const OPENAPI_TAG = "Admin changes";
export const SORTABLE_FIELDS = Object.freeze(["createdAt", "expiresAt"]);
/** Outbox event types of this module (ADR-011); published only while the approval flag is on. */
export const EVENT_TYPES = Object.freeze({
  REQUESTED: "identity.admin_change.requested",
  DECIDED: "identity.admin_change.decided",
});
/** Longest `decisionNote` and `reason`. */
export const NOTE_MAX = 500;
