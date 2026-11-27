export const MODULE_NAME = "roles";
export const API_PREFIX = "/api/v1";
export const OPENAPI_TAG = "Roles";
export const SORTABLE_FIELDS = Object.freeze(["name", "kind", "createdAt"]);
/** Impact previews are refused (422 PREVIEW_TOO_LARGE) beyond this many assignment rows of the role (SPEC 9.2). */
export const MAX_PREVIEW_ASSIGNMENTS = 10_000;
/** Reassign-and-delete moves at most this many assignments in one transaction (422 PREVIEW_TOO_LARGE beyond: revoke some first). */
export const MAX_REASSIGN_ASSIGNMENTS = 500;
/** The reassign-and-delete preview names at most this many people (`total` and `truncated` say the rest). */
export const MAX_PREVIEW_MEMBERS = 200;
