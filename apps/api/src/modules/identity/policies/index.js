import { AppError } from "../../../errors/app-error.js";
import { ERROR_CODES } from "@qmentisai/contracts";

/**
 * Policies of the identity module. Login is the only unauthenticated operation; it is allowed only through an enabled provider.
 */
export const identityPolicy = Object.freeze({
  /**
   * The providers a tenant sign-in tries, in order: the Local provider (only registered while the Identity and Access Administration
   * credential flag is on) and the development mock provider. Throws 503 when none is available.
   * @param {ReadonlyMap<string, any>} providers
   * @param {readonly string[]} ids
   */
  loginProviders(providers, ids) {
    const available = ids.filter((id) => providers.has(id)).map((id) => providers.get(id));
    if (available.length === 0)
      throw new AppError(ERROR_CODES.SERVICE_UNAVAILABLE, "No sign-in method is available.");
    return available;
  },
  /** @param {ReadonlyMap<string, unknown>} providers @param {string} providerId */
  assertProviderAvailable(providers, providerId) {
    if (!providers.has(providerId)) {
      throw new AppError(ERROR_CODES.SERVICE_UNAVAILABLE, "No sign-in method is available.");
    }
  },
});
