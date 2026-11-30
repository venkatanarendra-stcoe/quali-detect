export const MODULE_NAME = "policies";
export const API_PREFIX = "/api/v1";
export const OPENAPI_TAG = "Policies";
/** The policy domain built in Phase 3 wave 1. */
export const APPROVAL_DOMAIN = "approval";
/** The Access policy domain (Phase 4; tenant scope only, no workspace override). */
export const ACCESS_DOMAIN = "access";
/** `scope_key` of the tenant-wide row in `policy_versions`. */
export const TENANT_SCOPE_KEY = "tenant";
/** Outbox event type of a policy write (SPEC 10; the payload is the domain, the scope key and the version: never a value). */
export const EVENT_TYPES = Object.freeze({ UPDATED: "policy.updated" });
/** Longest page of the version history. */
export const MAX_VERSIONS_PAGE_SIZE = 100;
/** Stable prefixes the database triggers put in front of their message (migration 20261202100000_iaa_policy_approval). */
export const DB_POLICY_PREFIXES = Object.freeze([
  "policy_expiry_too_long",
  "policy_text_too_short",
  "policy_comment_required",
  // Access policy (migration 20261204100000_iaa_policy_access)
  "policy_email_domain_not_allowed",
  "policy_link_ttl_too_long",
  "policy_privileged_expiry",
]);
