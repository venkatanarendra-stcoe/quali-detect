import { QUEUE_NAMES, createEventEnvelope, parseMessage } from "@qmentisai/contracts";
import { z } from "zod";

/**
 * Domain events of the credential setup flow (docs/technical/EVENT_CONTRACTS.md, ADR-011, SPEC 10). Written through the transactional
 * outbox in the SAME transaction as the change, only while the module flags are on. NO secret, token, hash, link or password is ever in a
 * payload (a strict schema: an unknown field is refused at the producer).
 */
export const CREDENTIAL_EVENT_TYPES = Object.freeze({
  ISSUED: "identity.credential_setup.issued",
  REVOKED: "identity.credential_setup.revoked",
  REDEEMED: "identity.credential_setup.redeemed",
});

const payloadBase = z.object({ userId: z.string().uuid() }).strict();
export const CREDENTIAL_EVENT_PAYLOADS = Object.freeze({
  [CREDENTIAL_EVENT_TYPES.ISSUED]: payloadBase
    .extend({
      purpose: z.enum(["set_password", "accept_invitation"]),
      expiresAt: z.string().datetime(),
    })
    .strict(),
  [CREDENTIAL_EVENT_TYPES.REVOKED]: payloadBase
    .extend({ reason: z.enum(["revoked", "reissued", "membership_ended"]) })
    .strict(),
  [CREDENTIAL_EVENT_TYPES.REDEEMED]: payloadBase
    .extend({ purpose: z.enum(["set_password"]) })
    .strict(),
});

/**
 * Validates and enqueues one credential event through the outbox, inside `tx`.
 * @param {{ outbox: { enqueue: Function }, tx: any, type: string, tenantId: string, actorUserId: string, userId: string, correlationId?: string, payload: Record<string, unknown> }} input
 */
export async function enqueueCredentialEvent({
  outbox,
  tx,
  type,
  tenantId,
  actorUserId,
  userId,
  correlationId,
  payload,
}) {
  const body = CREDENTIAL_EVENT_PAYLOADS[type].parse({ userId, ...payload });
  const message = parseMessage(
    createEventEnvelope({
      type,
      schemaVersion: 1,
      tenantId,
      ...(correlationId && /^[A-Za-z0-9._-]{1,128}$/.test(correlationId) ? { correlationId } : {}),
      initiator: { type: "user", id: actorUserId },
      subject: { type: "user", id: userId },
      payload: body,
    }),
    { allowUnknownTypes: true },
  );
  await outbox.enqueue(tx, { queue: QUEUE_NAMES.NOTIFICATION, message });
}
