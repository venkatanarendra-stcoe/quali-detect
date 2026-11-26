export const MODULE_NAME = "identity";
export const API_PREFIX = "/api/v1";
export const OPENAPI_TAG = "Identity";
export const PROVIDER_ID = "mock";
/** Providers a tenant sign-in tries, in order (`local` exists only while IAA_LOCAL_CREDENTIALS_ENABLED; `mock` only in development). */
export const LOGIN_PROVIDER_IDS = Object.freeze(["local", "mock"]);
