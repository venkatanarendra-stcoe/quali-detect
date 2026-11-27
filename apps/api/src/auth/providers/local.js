import { passwordNeedsRehash, hashPassword, verifyPassword } from "../password.js";

/** Descriptor of the Local provider: implicit and global (it belongs to no tenant). */
export const LOCAL_PROVIDER_DESCRIPTOR = Object.freeze({
  id: "local",
  kind: "local",
  displayName: "Email and password",
  capabilities: Object.freeze({
    password: true,
    redirect: false,
    mfa: false,
    provisioning: false,
  }),
});

/**
 * The LOCAL authentication provider: email and password against `users.password_hash` (scrypt, `../password.js`).
 *
 * - `authenticate` returns null for ANY failure (unknown email, no credential, wrong password, inactive account). The scrypt derivation
 *   runs in every case (a missing or malformed hash is verified against a dummy hash), so the time taken does not tell the cases apart.
 * - It is tenant-audience only; the platform audience has its own provider and is never served by Local.
 * - A successful sign-in with a hash made under weaker parameters re-hashes the password with the current ones (best effort).
 * - The result is a plain `AuthResult` (`authMethod: "local"`): the session is minted by the shared session service and the
 *   authorization engine never learns the provider.
 * @param {{ db: any }} deps
 * @returns {import("./index.js").AuthProvider & { kind: "local", capabilities: object }}
 */
export function createLocalProvider({ db }) {
  return {
    ...LOCAL_PROVIDER_DESCRIPTOR,
    async authenticate({ audience, identifier, secret }) {
      if (audience !== "tenant") return null;
      const user = await db.user.findUnique({
        where: { email: String(identifier).trim().toLowerCase() },
        select: { id: true, status: true, passwordHash: true },
      });
      const ok = await verifyPassword(String(secret ?? ""), user?.passwordHash ?? null);
      if (!user || user.status !== "active" || !ok) return null;
      if (passwordNeedsRehash(user.passwordHash)) {
        try {
          await db.user.updateMany({
            where: { id: user.id, passwordHash: user.passwordHash },
            data: { passwordHash: await hashPassword(String(secret)) },
          });
        } catch {
          // a failed upgrade never fails the sign-in
        }
      }
      return { subjectId: user.id, providerId: "local", authMethod: "local" };
    },
  };
}
