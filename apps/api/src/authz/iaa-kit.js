import { createIdentityEvents } from "./identity-events.js";
import { createRefusalAudit } from "./refusal-audit.js";

/**
 * The two IAA_ENABLED-gated helpers every grant-changing module gets from the module context: the `identity.*` outbox writer and the
 * refusal auditor. Both are inert while the flag is off.
 * @param {{ config: { iaa?: { enabled: boolean } }, outbox: any, audit: any }} app the module context
 */
export function createIaaKit(app) {
  const enabled = app.config?.iaa?.enabled === true;
  return {
    events: createIdentityEvents({ outbox: app.outbox, enabled }),
    refusals: createRefusalAudit({ audit: app.audit, enabled }),
  };
}
