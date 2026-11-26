import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtemp } from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import pino from "pino";
import { createOutboxRepository } from "@qmentisai/db";
import { createOutbox } from "@qmentisai/infra";
import { createAuditService } from "../../../../src/audit/audit-service.js";
import { createLoginThrottle } from "../../../../src/auth/login-throttle.js";
import { createDefaultIdentityProviderRegistry } from "../../../../src/auth/providers/registry.js";
import { configureCursorSigning } from "../../../../src/lib/cursor-signing.js";
import { createMemoryRateLimiter } from "../../../../src/lib/memory-rate-limiter.js";
import { createRouteKit } from "../../../../src/lib/route-kit.js";
import { REDACT_PATHS } from "../../../../src/lib/logging.js";
import { createAuthorization } from "../../../../src/middleware/authorization.js";
import { correlation } from "../../../../src/middleware/correlation.js";
import { envelope } from "../../../../src/middleware/envelope.js";
import { errorHandler, notFoundHandler } from "../../../../src/middleware/error-handler.js";
import { createIdempotency } from "../../../../src/middleware/idempotency.js";
import { REDEEM_THROTTLE } from "../../../../src/modules/identity-admin/constants/index.js";
import { identityAdminRoutes } from "../../../../src/modules/identity-admin/routes/index.js";
import {
  createLogTransport,
  createNoneTransport,
} from "../../../../src/modules/identity-admin/transports/index.js";
import { createClient } from "../http.js";
import { buildWorld } from "../world.js";

/**
 * Fixtures of the Identity and Access Administration part A1 checks (ids `IAA1-NN`, ADR-008 area 21 proposed). Two layers:
 *  - the REAL identity-admin routes, services, repository, audit writer and transactional outbox on a minimal Express app behind a stub
 *    authentication chain (a principal is named by a request header), with an injected clock, a captured logger and a throttle each check can
 *    reset: fast, deterministic, covers token rules, parity, binding, permission matrix and isolation;
 *  - a SECOND real API process with IAA_ENABLED and IAA_LOCAL_CREDENTIALS_ENABLED (real sessions, the real Idempotency-Key middleware, real
 *    login, the real identity routes) for the end-to-end flow, the cross-tenant hijack scenario and the log canary. The first (main) API
 *    process of the suite runs with every IAA flag OFF and is used for the flag-off sweep.
 * Nothing talks to a real email transport, broker, Redis or GitHub.
 */

export const rand = (n = 4) => randomBytes(n).toString("hex");
const here = path.dirname(fileURLToPath(import.meta.url));
const apiDir = path.resolve(here, "../../../..");

/** A password that satisfies the policy and never equals the mock passwords. */
export const goodPassword = () => `Zq-${rand(6)}-Ok-${rand(4)}`;

/** The captured log: every line the API logger writes (JSON), after redaction. */
export function createCapturedLogger() {
  const lines = [];
  const stream = { write: (line) => lines.push(String(line)) };
  const log = pino(
    { level: "debug", redact: { paths: [...REDACT_PATHS], censor: "[REDACTED]" } },
    stream,
  );
  return { log, lines, text: () => lines.join("\n") };
}

const silentBase = {
  warn() {},
  info() {},
  error() {},
  debug() {},
  child() {
    return this;
  },
};

/**
 * The stub API: the real routes behind a stub authentication chain.
 * @param {any} db suite Prisma client
 * @param {{ iaa?: Record<string, any>, clock?: () => Date, transport?: any, log?: any, throttle?: any }} [options]
 */
export async function startIaaApi(db, options = {}) {
  configureCursorSigning([
    "iaa-a1-suite-cursor-secret-1-xxxxxxxxxx",
    "iaa-a1-suite-cursor-secret-2-xxxxxxxxxx",
  ]);
  const captured = createCapturedLogger();
  const log = options.log ?? captured.log;
  const principals = new Map();
  const pass = (_req, _res, next) => next();
  const authenticate = (req, res, next) => {
    const p = principals.get(String(req.headers["x-test-principal"] ?? ""));
    if (!p) return res.status(401).json({ success: false, error: { code: "UNAUTHENTICATED" } });
    req.principal = {
      user: { id: p.userId },
      tenant: { id: p.tenantId, status: "active" },
      membership: { status: "active" },
      permissions: p.permissions,
    };
    req.log = log;
    return next();
  };
  const config = {
    app: { environment: "test" },
    iaa: {
      enabled: true,
      localCredentialsEnabled: true,
      requireVerifiedEmail: false,
      invitationTransport: "none",
      setupLinkOrigin: "https://app.iaa.example",
      ...options.iaa,
    },
    http: { idempotencyTtlSeconds: 60 },
  };
  const kit = createRouteKit({
    chains: { public: [pass], user: [authenticate], tenant: [authenticate], platform: [pass] },
    limiters: { forRoute: () => pass },
    // the REAL Idempotency-Key middleware (in-process store): a route that opted in would replay a stored 2xx body
    idempotency: createIdempotency({ config, infra: { redis: null }, logger: silentBase }),
  });
  const authz = createAuthorization({ db });
  const throttle =
    options.throttle ??
    createLoginThrottle({ limiter: createMemoryRateLimiter(), ...REDEEM_THROTTLE });
  await identityAdminRoutes({
    db,
    config,
    authz,
    audit: options.audit ?? createAuditService({ db, logger: silentBase }),
    outbox: options.outbox ?? createOutbox({ repository: createOutboxRepository({ db }) }),
    log,
    throttle,
    transport: options.transport ?? createNoneTransport(),
    registry: createDefaultIdentityProviderRegistry({ config }),
    clock: options.clock,
  })(kit.registrar("/api/v1"));
  // a CONTROL route that opts into idempotent replay, to prove the store would have replayed a link-bearing body
  kit
    .registrar("/api/v1")
    .post("/__iaa-control", { config: { audience: "tenant" }, idempotent: true }, (_req, res) =>
      res.success({ secret: rand(12) }),
    );
  const app = express();
  app.set("query parser", "simple");
  app.set("trust proxy", false);
  app.use(correlation());
  app.use(envelope());
  app.use(express.json());
  app.use("/api/v1", kit.routers.tenant);
  app.use(notFoundHandler());
  app.use(errorHandler({ logger: silentBase }));
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  server.unref();
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    routeTable: kit.table,
    captured,
    config,
    register(name, { userId, tenantId, tenant = [] }) {
      principals.set(name, {
        userId,
        tenantId,
        permissions: { tenant: [...tenant], allWorkspaces: [], workspaces: [] },
      });
    },
    /** @param {string | null} name principal (null: the public routes) */
    async call(name, method, pathName, body, { headers } = {}) {
      const response = await fetch(`${base}/api/v1${pathName}`, {
        method,
        headers: {
          ...(name ? { "x-test-principal": name } : {}),
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...headers,
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const text = await response.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
      return { status: response.status, json, text, headers: response.headers };
    },
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

export { createLogTransport };

/** Splits `https://app.iaa.example/accept-invitation#t=<token>` into its parts. @param {string} link */
export function parseLink(link) {
  const url = new URL(link);
  return {
    origin: url.origin,
    path: url.pathname,
    search: url.search,
    token: new URLSearchParams(url.hash.slice(1)).get("t"),
  };
}

/** A user with an active membership (an administrator of the tenant, as far as the stub principal goes). */
export async function makeMember(db, tenantId, label, { status = "active" } = {}) {
  const user = await db.user.create({
    data: {
      email: `iaa1-${label}-${rand(4)}@iaa.example`.toLowerCase(),
      name: `${label} ${rand(2)}`,
    },
  });
  await db.tenantMembership.create({
    data: {
      tenantId,
      userId: user.id,
      status,
      joinedAt: status === "active" ? new Date() : null,
    },
  });
  return user;
}

/** A person invited by `inviterId`: a global user without a credential and an INVITED membership. */
export async function makeInvitee(db, tenantId, inviterId, { passwordHash = null, email } = {}) {
  const user = await db.user.create({
    data: {
      email: (email ?? `iaa1-inv-${rand(5)}@iaa.example`).toLowerCase(),
      name: `Invitee ${rand(2)}`,
      passwordHash,
    },
  });
  await db.tenantMembership.create({
    data: { tenantId, userId: user.id, status: "invited", invitedByUserId: inviterId },
  });
  return user;
}

export const bare = (r) =>
  JSON.stringify({
    status: r.status,
    ...r.json,
    meta: { ...r.json?.meta, correlationId: undefined },
  });

// ---- the second real API process ------------------------------------------------------------------------------------------------

const freePort = () =>
  new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });

export const need = (name) => {
  if (!process.env[name]) throw new Error(`${name} is not set (run through pnpm test:security)`);
  return process.env[name];
};

/** Starts `src/server.js` with the IAA flags ON against the suite's disposable database (the pattern of the Reporting E part). */
export async function startRealApi() {
  const keys = JSON.parse(need("SECURITY_CURSOR_KEYS"));
  const port = await freePort();
  const root = await mkdtemp(path.join(os.tmpdir(), "iaa1-http-"));
  const output = [];
  const child = spawn(process.execPath, ["src/server.js"], {
    cwd: apiDir,
    env: {
      PATH: process.env.PATH,
      NODE_ENV: "test",
      API_HOST: "127.0.0.1",
      API_PORT: String(port),
      LOG_LEVEL: "debug",
      DATABASE_URL: need("SECURITY_DATABASE_URL"),
      MOCK_AUTH_PASSWORD: need("SECURITY_TENANT_PASSWORD"),
      MOCK_PLATFORM_AUTH_PASSWORD: need("SECURITY_PLATFORM_PASSWORD"),
      MOCK_PLATFORM_MFA_CODE: need("SECURITY_MFA_CODE"),
      CURSOR_SIGNING_SECRET: `${keys.current},${keys.previous}`,
      RATE_LIMIT_MAX: "100000",
      RATE_LIMIT_AUTH_MAX: "500",
      RATE_LIMIT_AUTH_WINDOW_MS: "5000",
      RATE_LIMIT_WRITE_MAX: "100000",
      IAA_ENABLED: "true",
      IAA_LOCAL_CREDENTIALS_ENABLED: "true",
      IAA_SETUP_LINK_ORIGIN: "http://localhost:5173",
      ARTIFACT_STORE_ROOT: root,
      PGSSLMODE: process.env.PGSSLMODE ?? "",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const collect = (chunk) => output.push(...String(chunk).split("\n").filter(Boolean));
  child.stdout.on("data", collect);
  child.stderr.on("data", collect);
  child.stdout.unref();
  child.stderr.unref();
  child.unref();
  process.once("exit", () => child.kill("SIGTERM"));
  const baseUrl = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 120; i += 1) {
    if (child.exitCode !== null)
      throw new Error(`The IAA API exited (${output.slice(-5).join(" | ")})`);
    try {
      if ((await fetch(`${baseUrl}/health`)).ok) break;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  return { baseUrl, output };
}

/** The real-process world: tenants A (demo) and B (provisioned) of a SECOND buildWorld against the IAA-on API. */
export function realWorld(c) {
  c.__iaa1Real ??= (async () => {
    const api = await startRealApi();
    const client = createClient({ baseUrl: api.baseUrl, origin: need("SECURITY_ORIGIN") });
    const w = await buildWorld(client, {
      tenantPassword: need("SECURITY_TENANT_PASSWORD"),
      platformPassword: need("SECURITY_PLATFORM_PASSWORD"),
      mfaCode: need("SECURITY_MFA_CODE"),
    });
    return { api, client, w, db: c.db };
  })();
  return c.__iaa1Real;
}

/** The main (flags OFF) API of the suite. */
export const mainClient = () =>
  createClient({ baseUrl: need("SECURITY_API_URL"), origin: need("SECURITY_ORIGIN") });
