import { createEventEnvelope, QUEUE_NAMES } from "@qmentisai/contracts";

/**
 * Writer of the `identity.*` administration events (docs/modules/identity-access-admin/SPEC.md 10, ADR-011). `emit(tx, ...)` validates the
 * envelope and the strict catalogued payload at the producer (`outbox.enqueue` parses it again) and writes the row THROUGH THE TRANSACTION
 * CLIENT of the mutation, so the event exists if and only if the change committed. Tenant-scoped, ids only, no secret. With `enabled`
 * false (IAA_ENABLED) nothing is written. The notification worker logs them; no other consumer exists yet.
 * @param {{ outbox: any, enabled?: boolean }} deps
 */
export function createIdentityEvents({ outbox, enabled = false }) {
  return Object.freeze({
    enabled,
    /**
     * @param {any} tx the transaction client of the mutation
     * @param {any} actor `{ tenantId, userId, requestId }`
     * @param {{ type: string, subject: { type: string, id: string }, payload: Record<string, unknown>, workspaceId?: string }} event
     */
    async emit(tx, actor, { type, subject, payload, workspaceId }) {
      if (!enabled) return;
      await outbox.enqueue(tx, {
        queue: QUEUE_NAMES.NOTIFICATION,
        message: createEventEnvelope({
          type,
          schemaVersion: 1,
          tenantId: actor.tenantId,
          ...(workspaceId ? { workspaceId } : {}),
          ...(actor.requestId ? { correlationId: actor.requestId } : {}),
          initiator: { type: "user", id: actor.userId },
          subject,
          payload,
        }),
      });
    },
  });
}

/** Used when a service is built without events: nothing is written. */
export const noIdentityEvents = createIdentityEvents({ outbox: null, enabled: false });
