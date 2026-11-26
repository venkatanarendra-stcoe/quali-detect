/**
 * Delivery of a credential setup link (docs/modules/identity-access-admin/SPEC.md D6, option C).
 *
 * @typedef {object} InvitationTransport
 * @property {"none" | "log" | string} id
 * @property {boolean} deliversLink true when the transport itself carries the link to the person: the response of the issuing route then
 *   NO LONGER carries `setupLink` (a real transport upgrades the flow without an API change). Both transports below are `false`.
 * @property {(message: { to: string, link: string, expiresAt: Date, tenantId: string }) => Promise<void>} send
 *
 * `none` (default): nothing is sent; the link is returned ONCE to the administrator, who passes it on out of band.
 * `log` (development only): ALSO logs the recipient and the link so a developer can follow the flow without copying it from the response.
 * It is REFUSED when `NODE_ENV=production` (configuration refuses to start; this factory also falls back to `none` with a warning), because
 * a log line holding a usable credential is exactly what the redaction rules exist to prevent. No real email transport exists yet: a real
 * one implements this interface, sets `deliversLink: true` and is selected here.
 */

/** @param {{ log: any }} deps @returns {InvitationTransport} */
export const createNoneTransport = () =>
  Object.freeze({ id: "none", deliversLink: false, async send() {} });

/** @param {{ log: any }} deps @returns {InvitationTransport} */
export const createLogTransport = ({ log }) =>
  Object.freeze({
    id: "log",
    deliversLink: false,
    async send({ to, link, expiresAt, tenantId }) {
      // Deliberate and the ONLY place a link is logged: development transport, never built in production. The field name `setupLink` is
      // in the logger redaction list, so it is redacted unless a developer removes it for a local run; the message itself carries the link.
      log.warn(
        { tenantId, to, expiresAt: expiresAt.toISOString() },
        `DEVELOPMENT invitation transport: send this link to the invitee: ${link}`,
      );
    },
  });

/**
 * Builds the configured transport; refuses the log transport in production.
 * @param {{ config: { app?: { environment?: string }, iaa: { invitationTransport: string } }, log: any, environment?: string }} deps
 * @returns {InvitationTransport}
 */
export function createInvitationTransport({ config, log, environment }) {
  const env = environment ?? config.app?.environment ?? process.env.NODE_ENV;
  if (config.iaa.invitationTransport === "log") {
    if (env === "production") {
      log.warn(
        "IAA_INVITATION_TRANSPORT=log is refused in production and no real email transport exists yet: the setup link is returned to the administrator only.",
      );
      return createNoneTransport();
    }
    return createLogTransport({ log });
  }
  return createNoneTransport();
}
