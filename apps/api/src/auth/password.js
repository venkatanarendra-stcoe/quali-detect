import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);

/**
 * Local-provider password hashing (docs/modules/identity-access-admin/SPEC.md D7, O-6: scrypt from `node:crypto`, no new dependency).
 *
 * Stored in `users.password_hash` as ONE self-describing string, so parameters can change later without a column or a migration:
 *   `scrypt$v=1$N=32768,r=8,p=1,l=64$<salt base64url>$<derived key base64url>`
 * A verification reads the parameters from the string (bounded by `PASSWORD_HASH_LIMITS`, so a crafted value cannot ask for unbounded
 * memory) and `passwordNeedsRehash` tells a caller when the stored parameters are weaker than the current ones. The comparison is
 * constant time (`timingSafeEqual` on equal-length buffers) and a malformed or unknown-scheme value still performs one derivation, so
 * "no such hash" and "wrong password" take comparable time.
 */
export const PASSWORD_HASH_PARAMS = Object.freeze({
  scheme: "scrypt",
  version: 1,
  /** CPU/memory cost (a power of two): 128 * N * r bytes of memory = 32 MiB. */
  N: 32768,
  r: 8,
  p: 1,
  keyLength: 64,
  saltBytes: 16,
});

/** Accepted ranges when READING a stored hash (never trust the stored parameters beyond these). */
export const PASSWORD_HASH_LIMITS = Object.freeze({
  maxN: 1 << 17,
  minN: 1 << 12,
  maxR: 16,
  maxP: 4,
  minKeyLength: 32,
  maxKeyLength: 128,
});

/** Passwords are derived from at most this many UTF-8 bytes (the policy caps the characters; this is the hard stop against a huge input). */
export const PASSWORD_MAX_BYTES = 1024;

const maxmemFor = (N, r) => 128 * N * r * 2 + 1024 * 1024;
const PARAM_PATTERN = /^N=(\d+),r=(\d+),p=(\d+),l=(\d+)$/;

const derive = (password, salt, { N, r, p, keyLength }) =>
  scryptAsync(
    Buffer.from(String(password).normalize("NFKC"), "utf8").subarray(0, PASSWORD_MAX_BYTES),
    salt,
    keyLength,
    {
      N,
      r,
      p,
      maxmem: maxmemFor(N, r),
    },
  );

/**
 * Hashes a password with a fresh random salt and the CURRENT parameters.
 * @param {string} password
 * @returns {Promise<string>} the self-describing hash string
 */
export async function hashPassword(password) {
  const params = PASSWORD_HASH_PARAMS;
  const salt = randomBytes(params.saltBytes);
  const key = await derive(password, salt, params);
  return [
    params.scheme,
    `v=${params.version}`,
    `N=${params.N},r=${params.r},p=${params.p},l=${params.keyLength}`,
    salt.toString("base64url"),
    key.toString("base64url"),
  ].join("$");
}

/** @param {unknown} stored @returns {{ N: number, r: number, p: number, keyLength: number, salt: Buffer, key: Buffer } | null} */
export function parsePasswordHash(stored) {
  if (typeof stored !== "string" || stored.length > 512) return null;
  const parts = stored.split("$");
  if (parts.length !== 5 || parts[0] !== PASSWORD_HASH_PARAMS.scheme || parts[1] !== "v=1")
    return null;
  const match = PARAM_PATTERN.exec(parts[2]);
  if (!match) return null;
  const [N, r, p, keyLength] = match.slice(1).map(Number);
  const L = PASSWORD_HASH_LIMITS;
  if (
    !Number.isInteger(Math.log2(N)) ||
    N < L.minN ||
    N > L.maxN ||
    r < 1 ||
    r > L.maxR ||
    p < 1 ||
    p > L.maxP ||
    keyLength < L.minKeyLength ||
    keyLength > L.maxKeyLength
  )
    return null;
  const salt = Buffer.from(parts[3], "base64url");
  const key = Buffer.from(parts[4], "base64url");
  if (salt.length < 8 || key.length !== keyLength) return null;
  return { N, r, p, keyLength, salt, key };
}

let dummyHashPromise;
/** A valid hash of a random password, derived once per process: the work a "no such account" login performs. */
const dummyHash = () => (dummyHashPromise ??= hashPassword(randomBytes(16).toString("hex")));

/**
 * Constant-time verification. Returns false for a wrong password, a missing hash (`null`: the account has no credential) and a
 * malformed one; in every false case one derivation has run, so the caller learns nothing from the time taken.
 * @param {string} password
 * @param {string | null | undefined} stored
 * @returns {Promise<boolean>}
 */
export async function verifyPassword(password, stored) {
  const real = parsePasswordHash(stored);
  const parsed = real ?? parsePasswordHash(await dummyHash());
  const candidate = await derive(password, parsed.salt, parsed);
  const equal = timingSafeEqual(candidate, parsed.key);
  return real !== null && equal;
}

/** Whether the stored hash was made with weaker parameters than the current ones (rehash on the next successful sign-in). @param {string} stored */
export function passwordNeedsRehash(stored) {
  const parsed = parsePasswordHash(stored);
  const current = PASSWORD_HASH_PARAMS;
  return (
    !parsed ||
    parsed.N < current.N ||
    parsed.r < current.r ||
    parsed.p < current.p ||
    parsed.keyLength < current.keyLength
  );
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Password policy (SPEC O-6 Recommended and CONFIRMED by the owner ruling of 2026-11-26: a floor of 12 characters, a small deny-list).
// ---------------------------------------------------------------------------------------------------------------------------------

export const PASSWORD_POLICY = Object.freeze({
  minLength: 12,
  maxLength: 256,
  /** An email local part this long or longer may not appear inside the password; a shorter one may not BE the password. */
  localPartContainsFrom: 4,
});

/** A small deny-list of the most common passwords of 12 characters or more and their usual variants (compared lower-cased, digits and symbols at the end stripped). */
export const PASSWORD_DENY_LIST = Object.freeze([
  "password1234",
  "passw0rd1234",
  "password12345",
  "123456789012",
  "1234567890123",
  "qwertyuiop12",
  "qwertyuiopas",
  "qwerty123456",
  "qwertyuiopasdf",
  "iloveyou1234",
  "welcome12345",
  "letmein12345",
  "administrator",
  "admin1234567",
  "changeme1234",
  "changemenow",
  "trustno1trustno1",
  "abcdefghijkl",
  "abcd12345678",
  "111111111111",
  "000000000000",
  "aaaaaaaaaaaa",
  "monkey123456",
  "dragon123456",
  "football1234",
  "baseball1234",
  "mustang12345",
  "sunshine1234",
  "princess1234",
  "master123456",
  "superman1234",
  "qazwsxedcrfv",
  "1q2w3e4r5t6y",
  "zaq12wsxcde3",
  "passwordpassword",
  "qmentisai1234",
  "qmentis123456",
]);

/**
 * Checks a new password against the policy. Returns the FIRST failed rule as a stable machine reason, or null when it is acceptable.
 * Never logs or returns the password. Reasons: `too_short`, `too_long`, `contains_email`, `common_password`, `repeated_characters`.
 * @param {{ password: string, email: string }} input
 * @returns {"too_short" | "too_long" | "contains_email" | "common_password" | "repeated_characters" | null}
 */
export function checkPasswordPolicy({ password, email }) {
  const chars = [...String(password)];
  if (chars.length < PASSWORD_POLICY.minLength) return "too_short";
  if (chars.length > PASSWORD_POLICY.maxLength) return "too_long";
  const folded = String(password).normalize("NFKC").toLowerCase();
  const local = String(email).split("@")[0].normalize("NFKC").toLowerCase();
  if (local) {
    if (
      local.length >= PASSWORD_POLICY.localPartContainsFrom
        ? folded.includes(local)
        : folded === local
    )
      return "contains_email";
  }
  const core = folded.replace(/[\d\W_]+$/u, "");
  if (PASSWORD_DENY_LIST.includes(folded) || PASSWORD_DENY_LIST.includes(core))
    return "common_password";
  if (new Set(folded).size <= 2) return "repeated_characters";
  return null;
}
