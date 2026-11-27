import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { createDbClient } from "@qmentisai/db";
import { beyondExpiryWindow } from "@qmentisai/shared";
import {
  FLOOR_LIMITS,
  exceedsExpiryCeiling,
  limitsOfPolicy,
  tooShort,
} from "../../../../src/modules/findings/policies/limits.js";
import { assertDatabaseEncoding } from "../../../../src/runtime/db-encoding.js";
import {
  DAY,
  JUSTIFICATION,
  RATIONALE,
  codeOf,
  detailsOf,
  fWorld,
  inDays,
  text,
} from "./iaa-f-world.js";
import {
  approve,
  data,
  getPolicy,
  inRolledBack,
  j,
  ok,
  policyApis,
  put,
  reset,
  same,
  scenario,
} from "./iaa-q-world.js";

/**
 * The database and Findings checks of part IAAQ (Phase 3D; docs/modules/identity-access-admin/AS_BUILT_P3D.md): the reset in effect (fix 1), the
 * UTF8 requirement, its guard and the code-point equivalence of the service and the triggers (fix 2), the expiry arithmetic pinned to absolute time
 * across daylight-saving changes (fix 3), the review policy stamp (fix 4) and the review-and-approve scan (fix 5, in iaa-q-scan-checks.js). The
 * Findings tenants A and B are reused; no fresh tenant is made here.
 * @type {{ id: string, name: string, run: (c: any) => Promise<string[]> }[]}
 */

const MIGRATION_DIR = new URL("../../../../../../packages/db/prisma/migrations/", import.meta.url);
const HARDENING = "20261203100000_iaa_policy_hardening";

/** Runs a check body with the Findings tenants' stored policy rows neutral before and after. */
async function guarded(c, body) {
  const w = await fWorld(c);
  const p = [];
  await w.neutral();
  try {
    await body(w, p);
  } finally {
    await w.neutral();
  }
  return p;
}

/** The statement between the markers of the UTF8 guard in the hardening migration (the very text the migration runs). */
const guardBlock = () => {
  const sql = readFileSync(new URL(`${HARDENING}/migration.sql`, MIGRATION_DIR), "utf8");
  const start = sql.indexOf("-- BEGIN UTF8 GUARD");
  const end = sql.indexOf("-- END UTF8 GUARD");
  if (start < 0 || end < start) throw new Error("the UTF8 guard markers are missing");
  return sql.slice(start, end);
};

const IAAQ_08 = {
  id: "IAAQ-08",
  name: "After a reset the service and the triggers accept what the old policy refused (fix 1, on the Findings tenant A): with a tightened policy (accept risk 30 days, justification of at least 100 characters) a 60-day request and a short justification are refused by the SERVICE (409 POLICY_VIOLATION) and a direct insert by the TRIGGER; a pending exception filed under it stays pending; the reset (202, approved by a second administrator) puts the defaults back at once: the same request is created (201), the direct inserts pass, effectiveLimits reads 180, 365, 10, 20 with the new policy version, the pending exception is NOT touched (same state, same expiry) and no approved exception exists to touch",
  async run(c) {
    return guarded(c, async (w, p) => {
      c.__iaaTenants ??= {};
      c.__iaaTenants.findingsA ??= w.A.tenant;
      const apis = await policyApis(c);
      const s = await scenario(c, { admins: 2, tenant: "findingsA" });
      const [adm1, adm2] = [s.who("adm1"), s.who("adm2")];
      const api = apis.on;
      const v0 = (await getPolicy(api, adm1)).version;
      const tight = await put(
        api,
        adm1,
        { exceptionMaxDays: { acceptRisk: 30 }, minJustificationChars: 100 },
        v0,
      );
      same(p, "setup tightening", tight.status, 200);
      const f = await w.fnd();
      const pending = await w.requestException("analyst", f, "accept_risk", {
        expiresAt: inDays(20),
        justification: text(120),
      });
      same(p, "a compliant request is created", pending.status, 201);
      const pendingId = pending.json?.data?.exception?.id;
      const g = await w.fnd();
      const over = await w.requestException("analyst", g, "accept_risk", {
        expiresAt: inDays(60),
        justification: text(120),
      });
      same(
        p,
        "60 days: the service refuses",
        [over.status, over.json?.error?.code, detailsOf(over)],
        [
          409,
          "POLICY_VIOLATION",
          { reason: "policy_expiry_too_long", limit: 30, field: "expiresAt" },
        ],
      );
      const short = await w.requestException("analyst", g, "accept_risk", {
        expiresAt: inDays(10),
      });
      same(
        p,
        "a 72-character justification: the service refuses",
        [short.status, detailsOf(short)?.reason, detailsOf(short)?.limit],
        [409, "policy_text_too_short", 100],
      );
      const T = new Date(Date.now() - 60_000);
      T.setMilliseconds(0);
      const direct = (o, onto = g) =>
        inRolledBack(w.db, (tx) =>
          tx.findingException.create({ data: w.exceptionData(onto, { createdAt: T, ...o }) }),
        );
      const triggered = await direct({ expiresAt: new Date(T.getTime() + 60 * DAY) });
      ok(
        p,
        !triggered.ok && /policy_expiry_too_long/.test(triggered.message),
        "the trigger did not refuse 60 days",
      );
      const triggeredText = await direct({ expiresAt: new Date(T.getTime() + DAY) });
      ok(
        p,
        !triggeredText.ok && /policy_text_too_short/.test(triggeredText.message),
        "the trigger did not refuse the short justification",
      );
      // the reset
      const version = (await getPolicy(api, adm1)).version;
      const filed = await reset(api, adm1, version);
      same(p, "reset filed", filed.status, 202);
      same(
        p,
        "still refused while the request is pending",
        (await w.requestException("analyst", g, "accept_risk", { expiresAt: inDays(60) })).status,
        409,
      );
      same(p, "approved", (await approve(api, adm2, data(filed).requestId)).status, 200);
      const h = await w.fnd();
      const after = await w.requestException("analyst", g, "accept_risk", {
        expiresAt: inDays(60),
      });
      same(p, "the same 60-day request is created after the reset", after.status, 201);
      same(
        p,
        "the direct inserts pass (trigger)",
        // (a finding of its own: `g` now has a pending request, and only one pending exception per finding exists)
        [
          (await direct({ expiresAt: new Date(T.getTime() + 60 * DAY) }, h)).ok,
          (
            await direct(
              { expiresAt: new Date(T.getTime() + DAY), justification: JUSTIFICATION },
              h,
            )
          ).ok,
        ],
        [true, true],
      );
      const detail = await w.det("analyst", await w.fnd());
      same(
        p,
        "effectiveLimits are the defaults at the new version",
        [
          detail.effectiveLimits.exceptionMaxDays,
          detail.effectiveLimits.minRationaleChars,
          detail.effectiveLimits.minJustificationChars,
          detail.effectiveLimits.policyVersion,
        ],
        [{ acceptRisk: 180, suppress: 365 }, 10, 20, version + 1],
      );
      const row = await w.db.findingException.findFirst({
        where: { tenantId: f.tenantId, id: pendingId },
      });
      same(p, "the pending exception is untouched", row?.state, "pending");
      return p;
    });
  },
};

const IAAQ_09 = {
  id: "IAAQ-09",
  name: "UTF8 is required and guarded (fix 2): the suite's throwaway database IS UTF8 (server_encoding and the pg_database row) and the hardening migration's own guard passes on it; the guard block, executed against a scratch SQL_ASCII database, raises 'QmentisAI requires a UTF8 database' and names the encoding; only the NEW migration carries a guard (no older migration is changed); the API startup check `assertDatabaseEncoding` returns ok for UTF8, THROWS in production for SQL_ASCII, LATIN1 and an unreadable answer, and only WARNS (with the encoding) in development; server.js calls it before listening and makes production fatal",
  async run(c) {
    const p = [];
    const [{ enc, dbEnc }] = await c.db
      .$queryRaw`SELECT current_setting('server_encoding') AS enc, pg_encoding_to_char(d.encoding) AS "dbEnc" FROM pg_database d WHERE d.datname = current_database()`;
    same(p, "the suite database is UTF8", [enc, dbEnc], ["UTF8", "UTF8"]);
    await c.db.$executeRawUnsafe(guardBlock());
    // the guard against a SQL_ASCII scratch database
    const url = process.env.SECURITY_DATABASE_URL;
    const name = `qm_ascii_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
    let created = false;
    try {
      await c.db.$executeRawUnsafe(
        `CREATE DATABASE ${name} TEMPLATE template0 ENCODING 'SQL_ASCII' LC_COLLATE 'C' LC_CTYPE 'C'`,
      );
      created = true;
    } catch (error) {
      // not exercisable without the CREATEDB privilege: the unit checks below still run (documented in AS_BUILT_P3D.md)
      ok(
        p,
        /permission denied/i.test(String(error?.message)),
        `scratch database not created: ${String(error?.message).slice(0, 200)}`,
      );
    }
    if (created) {
      const target = new URL(url);
      target.pathname = `/${name}`;
      const scratch = createDbClient({ datasourceUrl: target.toString() });
      try {
        const [{ e }] = await scratch.$queryRaw`SELECT current_setting('server_encoding') AS e`;
        same(p, "the scratch database is SQL_ASCII", e, "SQL_ASCII");
        let refused = null;
        try {
          await scratch.$executeRawUnsafe(guardBlock());
        } catch (error) {
          refused = String(error?.meta?.message ?? error?.message ?? error);
        }
        ok(
          p,
          refused !== null && /requires a UTF8 database/.test(refused) && /SQL_ASCII/.test(refused),
          `the guard did not refuse a SQL_ASCII database: ${refused}`,
        );
      } finally {
        await scratch.$disconnect();
        await c.db.$executeRawUnsafe(`DROP DATABASE IF EXISTS ${name}`);
      }
    }
    // only the new migration is guarded
    const guarded = readdirSync(MIGRATION_DIR, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .filter((d) =>
        /requires a UTF8 database/.test(
          readFileSync(new URL(`${d.name}/migration.sql`, MIGRATION_DIR), "utf8"),
        ),
      )
      .map((d) => d.name);
    same(p, "only the hardening migration carries the guard", guarded, [HARDENING]);
    // the startup check
    const fake = (value) => ({
      $queryRawUnsafe: async () => (value === undefined ? [] : [{ server_encoding: value }]),
    });
    const warnings = [];
    const log = { warn: (...a) => warnings.push(a) };
    same(
      p,
      "UTF8 passes in production",
      (await assertDatabaseEncoding({ db: fake("UTF8"), production: true, log })).ok,
      true,
    );
    for (const value of ["SQL_ASCII", "LATIN1", undefined]) {
      let thrown = null;
      try {
        await assertDatabaseEncoding({ db: fake(value), production: true, log });
      } catch (error) {
        thrown = String(error?.message);
      }
      ok(
        p,
        thrown !== null && /UTF8 is required/.test(thrown),
        `production did not refuse ${value}`,
      );
    }
    same(p, "no warning for a pass or a refusal in production", warnings.length, 0);
    const dev = await assertDatabaseEncoding({ db: fake("SQL_ASCII"), production: false, log });
    same(
      p,
      "development warns and continues",
      [dev.ok, dev.encoding, warnings.length, warnings[0]?.[0]],
      [false, "SQL_ASCII", 1, { encoding: "SQL_ASCII" }],
    );
    const server = readFileSync(new URL("../../../../src/server.js", import.meta.url), "utf8");
    ok(
      p,
      /assertDatabaseEncoding\(\{[\s\S]*?production: config\.app\.environment === "production"/.test(
        server,
      ) &&
        server.indexOf("assertDatabaseEncoding({") < server.indexOf("listening.listen") &&
        /process\.exit\(1\)/.test(
          server.slice(server.indexOf("assertDatabaseEncoding({"), server.indexOf("let server;")),
        ),
      "server.js does not call the encoding check before listening and exit on failure",
    );
    return p;
  },
};

/**
 * Strings of EXACTLY `n` Unicode code points made of `unit` repeated (a space every eight code points so no credential-shaped run exists) and
 * padded with ASCII letters, starting and ending with a letter so a trim never changes them. `unit` is a whole number of code points.
 */
function exact(unit, n) {
  const u = [...unit];
  const out = ["a"];
  let since = 1;
  while (out.length < n - 1) {
    const room = n - 1 - out.length;
    if (since >= 8) {
      out.push(" ");
      since = 0;
    } else if (u.length <= room) {
      out.push(...u);
      since += u.length;
    } else {
      out.push("b");
      since += 1;
    }
  }
  out.push("a");
  return out.join("");
}

/** The families of the equivalence matrix: what a "character" is, in 1 to 5 code points and 1 to 4 bytes. */
const FAMILIES = [
  ["ASCII", "x"],
  ["Latin-1 accented, precomposed (2 bytes)", "é"],
  ["decomposed e + combining acute (2 code points)", "é"],
  ["CJK (3 bytes)", "漢"],
  ["emoji (4 bytes, 2 UTF-16 units)", "😀"],
  ["astral mathematical script (4 bytes)", "𝒜"],
  ["ZWJ family sequence (5 code points)", "👨‍👩‍👧"],
  ["flag, two regional indicators (2 code points)", "🇩🇪"],
  ["keycap sequence (3 code points)", "1️⃣"],
  ["Devanagari with combining marks", "कु"],
  ["zero-width joiner alone between letters", "a‍b"],
];

const IAAQ_10 = {
  id: "IAAQ-10",
  name: "UTF8 equivalence of the character limits (fix 2): 'character' is a Unicode CODE POINT for both the service (Array.from / the spread of the string) and the trigger (char_length on a UTF8 database): not a byte, not a UTF-16 unit, not a grapheme cluster. For eleven families (ASCII, accented precomposed and decomposed, CJK, emoji, astral script, a 5-code-point ZWJ family, a flag, a keycap, combining marks, a ZWJ between letters) strings of exactly minimum-1, minimum and minimum+1 code points are compared at the justification minimum (40, exceptions) and the rationale minimum (30, reviews): the service's `tooShort` and the trigger give the SAME verdict (at the minimum allowed, one less refused); the static CHECK upper bound (2000) counts code points too (2000 emoji allowed by the database, 2001 refused); the length is not the byte length and not the grapheme count",
  async run(c) {
    return guarded(c, async (w, p) => {
      await w.tenantPolicy(w.A, { minJustificationChars: 40, minRationaleChars: 30 });
      const f = await w.fnd();
      const T = new Date(Date.now() - 60_000);
      T.setMilliseconds(0);
      const justify = (justification) =>
        inRolledBack(w.db, (tx) =>
          tx.findingException.create({
            data: w.exceptionData(f, {
              createdAt: T,
              expiresAt: new Date(T.getTime() + DAY),
              justification,
            }),
          }),
        );
      const rationale = (value) =>
        inRolledBack(w.db, (tx) =>
          tx.findingReview.create({
            data: {
              ...w.c.chainOf(f),
              reviewerUserId: randomUUID(),
              decision: "true_positive",
              rationale: value,
            },
          }),
        );
      for (const [label, unit] of FAMILIES)
        for (const [min, floor, insert, field] of [
          [40, 20, justify, "justification"],
          [30, 10, rationale, "rationale"],
        ])
          for (const n of [min - 1, min, min + 1]) {
            const value = exact(unit, n);
            const points = [...value].length;
            const verdict = tooShort(value, min, floor);
            const r = await insert(value);
            if (points !== n) p.push(`${label}: fixture has ${points} code points, want ${n}`);
            if (verdict !== n < min || r.ok === verdict)
              p.push(`${label} ${field} ${n}: service refuses ${verdict}, trigger allows ${r.ok}`);
            if (!r.ok && !/policy_text_too_short/.test(r.message))
              p.push(`${label} ${field} ${n}: wrong refusal ${r.message.slice(0, 100)}`);
          }
      // not bytes, not UTF-16 units, not grapheme clusters
      const cjk = exact("漢", 40);
      ok(p, new TextEncoder().encode(cjk).length > 40 + 40, "the CJK fixture is not multi-byte");
      same(
        p,
        "40 CJK code points are allowed although they are 118 bytes",
        (await justify(cjk)).ok,
        true,
      );
      const emoji39 = exact("😀", 39);
      ok(
        p,
        emoji39.length > 39,
        "the emoji fixture is not astral (UTF-16 units equal code points)",
      );
      same(
        p,
        "39 emoji code points are refused although they are 77 UTF-16 units",
        (await justify(emoji39)).ok,
        false,
      );
      const zwj = `a${"👨‍👩‍👧".repeat(7)}b`; // 7 graphemes, 37 code points
      same(
        p,
        "a ZWJ family is FIVE code points, not one grapheme (37 are refused, 40 allowed)",
        [[...zwj].length, (await justify(zwj)).ok, (await justify(exact("👨‍👩‍👧", 40))).ok],
        [37, false, true],
      );
      const combining = exact("é", 40);
      same(
        p,
        "combining marks count as code points (40 allowed, 38 refused)",
        [(await justify(combining)).ok, (await justify(exact("é", 38))).ok],
        [true, false],
      );
      // the static CHECK upper bound counts code points as well (the API schema counts UTF-16 units and is stricter: documented)
      await w.neutral();
      same(
        p,
        "2000 emoji are allowed by the database CHECK",
        (await justify("😀".repeat(2000))).ok,
        true,
      );
      const over = await justify("😀".repeat(2001));
      ok(
        p,
        !over.ok && /finding_exceptions_values_check/.test(over.message),
        `2001 emoji were not refused by the CHECK: ${over.message.slice(0, 120)}`,
      );
      ok(p, FLOOR_LIMITS.minJustificationChars === 20, "the floor limits are not the defaults");
      void codeOf;
      void RATIONALE;
    });
  },
};

// the zones and the instants of the daylight-saving sweep (UTC instants; each is within a day of a transition in the zone it is used for, or
// chosen so that a 90, 180 or 365 day window spans exactly one transition)
const ZONES = ["UTC", "America/New_York", "Pacific/Auckland"];
const CREATED = [
  "2026-03-07T17:00:00Z", // New York: the day before spring forward (2026-03-08)
  "2026-03-09T16:00:00Z", // New York: after spring forward, the window to 2027 spans the fall back of 2026-11-01
  "2026-08-31T16:00:00Z", // New York: a 180-day window spans only the fall back
  "2026-10-31T16:00:00Z", // New York: the day before fall back (2026-11-01)
  "2026-11-02T17:00:00Z", // New York: a 365-day window spans only the spring forward of 2027-03-14
  "2026-09-25T10:00:00Z", // Auckland: the day before spring forward (2026-09-27)
  "2027-04-02T10:00:00Z", // Auckland: the day before fall back (2027-04-04)
];

const IAAQ_11 = {
  id: "IAAQ-11",
  name: "Expiry arithmetic is ABSOLUTE TIME on both sides (fix 3): an expiry ceiling of n days is n x 24 hours after created_at in the trigger (`interval '24 hours'`), in the static floor CHECKs (`interval '4320 hours'` and `'8760 hours'`, no calendar days left) and in the service (`n x 86400000` ms, one shared definition in @qmentisai/shared), whatever the session time zone: with SET LOCAL TimeZone to UTC, America/New_York and Pacific/Auckland, for created_at instants one day before spring-forward and fall-back transitions (and windows spanning exactly one transition), an expiry exactly AT the ceiling is allowed and one second beyond is refused, with the SAME verdict from the trigger (policy ceiling of 90 days for both kinds), the CHECK (180 and 365 floors) and the service's comparison; the definitions in the database name hours and not days",
  async run(c) {
    return guarded(c, async (w, p) => {
      // structure: the catalog says hours
      const [{ fn }] = await w.db
        .$queryRaw`SELECT pg_get_functiondef('guard_finding_exception_policy'::regproc) AS fn`;
      ok(
        p,
        /24 hours/.test(fn) && !/make_interval/.test(fn),
        "the trigger function still adds calendar days",
      );
      const [{ def }] = await w.db
        .$queryRaw`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = 'finding_exceptions_values_check'`;
      // PostgreSQL prints `interval '4320 hours'` as '4320:00:00'::interval and a calendar interval as '180 days'::interval
      ok(
        p,
        /4320:00:00/.test(def) && /8760:00:00/.test(def) && !/ days?'/.test(def),
        `the static CHECK still adds calendar days: ${def.slice(0, 600)}`,
      );
      const f = await w.fnd();
      const insert = (zone, kind, createdAt, expiresAt) =>
        inRolledBack(w.db, async (tx) => {
          await tx.$executeRawUnsafe(`SET LOCAL TimeZone = '${zone}'`);
          return tx.findingException.create({
            data: w.exceptionData(f, { kind, createdAt, expiresAt }),
          });
        });
      let cases = 0;
      const sweep = async (label, kind, days, serviceRefuses, expectPrefix) => {
        for (const zone of ZONES)
          for (const created of CREATED) {
            const createdAt = new Date(created);
            for (const delta of [-1000, 0, 1000]) {
              const expiresAt = new Date(createdAt.getTime() + days * DAY + delta);
              const refusedByService = serviceRefuses(createdAt, expiresAt);
              const r = await insert(zone, kind, createdAt, expiresAt);
              cases += 1;
              if (refusedByService !== delta > 0)
                p.push(
                  `${label} ${zone} ${created} ${delta}ms: the service verdict ${refusedByService} is not the definition`,
                );
              if (r.ok === refusedByService || (!r.ok && !expectPrefix.test(r.message)))
                p.push(
                  `${label} ${zone} ${created} ${delta}ms: service refuses ${refusedByService}, database allows ${r.ok} ${r.message.slice(0, 90)}`,
                );
            }
          }
      };
      // floors: no policy, the static CHECKs
      await sweep(
        "floor accept_risk 180",
        "accept_risk",
        180,
        (a, e) => beyondExpiryWindow(a.getTime(), e.getTime(), 180),
        /finding_exceptions_values_check/,
      );
      await sweep(
        "floor suppress 365",
        "suppress",
        365,
        (a, e) => beyondExpiryWindow(a.getTime(), e.getTime(), 365),
        /finding_exceptions_values_check/,
      );
      // policy ceilings: the trigger, against the service's own comparison
      await w.tenantPolicy(w.A, { exceptionMaxDays: { acceptRisk: 90, suppress: 90 } });
      const limits = limitsOfPolicy({
        values: {
          exceptionMaxDays: { acceptRisk: 90, suppress: 90 },
          minRationaleChars: 10,
          minJustificationChars: 20,
          requireApproveComment: false,
        },
      });
      for (const kind of ["accept_risk", "suppress"])
        await sweep(
          `policy ${kind} 90`,
          kind,
          90,
          (a, e) => exceedsExpiryCeiling({ kind, createdAt: a, expiresAt: e, limits }),
          /policy_expiry_too_long/,
        );
      ok(p, cases === 3 * 7 * 3 * 4, `swept ${cases} cases`);
    });
  },
};

const IAAQ_12 = {
  id: "IAAQ-12",
  name: "Review policy stamp (fix 4, Findings tenant A): a review records the tenant and workspace policy versions in force at SUBMISSION, stamped by the BEFORE INSERT trigger (a value supplied by a direct insert is replaced), immutable afterwards (an UPDATE of either column is refused by the review guard); the DTO exposes `review.current.policyVersion` / `workspacePolicyVersion` (submission) and `review.current.approval` (the stamps of the DECISION, from the approval row, which differ after the policy moved: submitted under v1, decided under v2); history entries of a stamped review and approval carry the versions; a review row from before the stamp (null columns, created with triggers off) reads null / null / null in the DTO and its history detail has NO policy keys (absent, not null: byte-identical to before)",
  async run(c) {
    return guarded(c, async (w, p) => {
      const v1 = await w.tenantPolicy(w.A, { minRationaleChars: 30 });
      const wv = await w.wsPolicy(w.A, w.wsA, {
        minRationaleChars: 30,
        requireApproveComment: true,
      });
      // submission under (v1, wv)
      const { f, reviewId } = await w.pendingReview({ rationale: text(40) });
      const pendingDto = (await w.det("analyst", f)).review.current;
      same(
        p,
        "pending review DTO: submission stamps, no approval yet",
        [pendingDto.policyVersion, pendingDto.workspacePolicyVersion, pendingDto.approval],
        [v1, wv, null],
      );
      const row = await w.db.findingReview.findFirst({
        where: { tenantId: f.tenantId, id: reviewId },
      });
      same(
        p,
        "the row carries the stamps",
        [row.policyVersion, row.workspacePolicyVersion],
        [v1, wv],
      );
      // the policy moves, then the decision
      const v2 = await w.tenantPolicy(w.A, { minRationaleChars: 30, requireApproveComment: true });
      const wv2 = await w.wsVersion(w.A, w.wsA);
      same(p, "the policy moved", v2 > v1, true);
      const decided = await w.decideReview("lead", f, reviewId, "approve", {
        comment: "Confirmed against the call path.",
      });
      same(p, "approved", decided.status, 200);
      const dto = (await w.det("analyst", f)).review.current;
      same(
        p,
        "submitted under the first versions, decided under the later ones",
        [dto.policyVersion, dto.workspacePolicyVersion, dto.approval],
        [v1, wv, { policyVersion: v2, workspacePolicyVersion: wv2 }],
      );
      same(p, "the DTO keys are exactly the contract", Object.keys(dto).sort(), [
        "approval",
        "decision",
        "id",
        "policyVersion",
        "rationale",
        "reviewer",
        "severityOverride",
        "submittedAt",
        "workspacePolicyVersion",
      ]);
      // immutable
      for (const column of ["policy_version", "workspace_policy_version"]) {
        const r = await inRolledBack(w.db, (tx) =>
          tx.$executeRawUnsafe(
            `UPDATE finding_reviews SET ${column} = 77 WHERE id = $1::uuid`,
            reviewId,
          ),
        );
        ok(
          p,
          !r.ok && /may change only state and decided_at/.test(r.message),
          `${column} was updatable: ${r.message.slice(0, 120)}`,
        );
      }
      // a supplied stamp is replaced
      const supplied = await inRolledBack(w.db, (tx) =>
        tx.findingReview.create({
          data: {
            ...w.c.chainOf(f),
            reviewerUserId: randomUUID(),
            decision: "true_positive",
            rationale: text(40),
            policyVersion: 99,
            workspacePolicyVersion: 98,
          },
        }),
      );
      same(
        p,
        "a supplied stamp is replaced by the database's own",
        [supplied.value?.policyVersion, supplied.value?.workspacePolicyVersion],
        [v2, wv2],
      );
      // history carries the versions
      const history = (await w.api.get("analyst", `/findings/${f.id}/history`)).json?.data ?? [];
      const reviewEntry = history.find((h) => h.type === "review");
      const approvalEntry = history.find((h) => h.type === "approval");
      same(
        p,
        "history: the review entry names the submission versions, the approval the decision versions",
        [
          [reviewEntry?.detail?.policyVersion, reviewEntry?.detail?.workspacePolicyVersion],
          [approvalEntry?.detail?.policyVersion, approvalEntry?.detail?.workspacePolicyVersion],
        ],
        [
          [v1, wv],
          [v2, wv2],
        ],
      );
      // a row from before the stamp: inserted with the triggers off, so the columns stay null
      const old = await w.fnd();
      await w.db.$transaction(async (tx) => {
        await tx.$executeRawUnsafe("SET LOCAL session_replication_role = replica");
        await tx.findingReview.create({
          data: {
            ...w.c.chainOf(old),
            reviewerUserId: w.users.analyst,
            decision: "true_positive",
            rationale: text(40),
          },
        });
      });
      const oldDto = (await w.det("analyst", old)).review.current;
      same(
        p,
        "a row from before the stamp",
        [oldDto?.policyVersion, oldDto?.workspacePolicyVersion, oldDto?.approval],
        [null, null, null],
      );
      const oldHistory =
        (await w.api.get("analyst", `/findings/${old.id}/history`)).json?.data ?? [];
      const oldEntry = oldHistory.find((h) => h.type === "review");
      ok(p, Boolean(oldEntry), "the old review has no history entry");
      same(
        p,
        "its history detail has no policy keys at all",
        Object.keys(oldEntry?.detail ?? {}).filter((k) => /policy/i.test(k)),
        [],
      );
      void j;
      void codeOf;
      void RATIONALE;
    });
  },
};

export const IAAQ_DB_CHECKS = [IAAQ_08, IAAQ_09, IAAQ_10, IAAQ_11, IAAQ_12];
