/**
 * The database encoding guard (IAA Phase 3D fix 2, docs/modules/identity-access-admin/AS_BUILT_P3D.md).
 *
 * The Approval-policy triggers count characters with `char_length`, and the service counts Unicode code points. The two agree only on a UTF8
 * database; on SQL_ASCII (bytes) or a single-byte encoding they would not, so a limit could be enforced differently by the two layers. The
 * migration `20261203100000_iaa_policy_hardening` refuses to run on another encoding; this check makes the API refuse to START on one in
 * production (and warn in development and test, where a developer may run an older throwaway database).
 */

/** The only encoding the platform supports. */
export const REQUIRED_DB_ENCODING = "UTF8";

/**
 * Reads `SHOW server_encoding`.
 * @param {{ $queryRawUnsafe: (sql: string) => Promise<Array<Record<string, unknown>>> }} db the Prisma client
 * @returns {Promise<string>}
 */
export async function readServerEncoding(db) {
  const rows = await db.$queryRawUnsafe("SHOW server_encoding");
  return String(rows?.[0]?.server_encoding ?? "");
}

/**
 * Checks the database encoding: in production a non-UTF8 database throws (the process must not start); elsewhere it logs a warning.
 * @param {{ db: any, production: boolean, log: { warn: Function, info?: Function } }} input
 * @returns {Promise<{ encoding: string, ok: boolean }>}
 */
export async function assertDatabaseEncoding({ db, production, log }) {
  const encoding = await readServerEncoding(db);
  const ok = encoding.toUpperCase() === REQUIRED_DB_ENCODING;
  if (ok) return { encoding, ok };
  const message = `The database encoding is ${encoding || "unknown"}, but ${REQUIRED_DB_ENCODING} is required: the Approval policy triggers count characters as Unicode code points, which only a UTF8 database does. Recreate the database with ENCODING 'UTF8'.`;
  if (production) throw new Error(message);
  log.warn({ encoding }, message);
  return { encoding, ok };
}
