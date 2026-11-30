# QmentisAI Event and Message Contracts

## Purpose

Define stable, versioned contracts for events exchanged between API modules, workers and integration adapters.

## Common envelope

Jobs and events share one envelope family (`@qmentisai/contracts`, see `docs/architecture/WORKER_ARCHITECTURE.md`). An event:

```json
{
  "envelopeVersion": 1,
  "kind": "event",
  "messageId": "unique-message-id",
  "type": "organization.workspace.created",
  "schemaVersion": 1,
  "occurredAt": "2026-01-01T00:00:00.000Z",
  "tenantId": "tenant-id",
  "workspaceId": "workspace-id",
  "correlationId": "correlation-id",
  "initiator": { "type": "user", "id": "user-id" },
  "subject": { "type": "workspace", "id": "workspace-id" },
  "payload": { "workspaceId": "workspace-id", "name": "Payments", "ownerUserId": "user-id" }
}
```

A job has `"kind": "job"`, no `subject`, and optional `taskId` and `idempotencyKey`. Optional context ids (`repositoryId`, `pipelineId`, `executionId`) may be omitted when they do not apply. Each `type` is registered in the message catalog (`message-types.js`) with its kind, current `schemaVersion` and payload schema.

## Event naming

Use domain-qualified names, for example:
- `repository.webhook.received`
- `pipeline.execution.requested`
- `pipeline.execution.started`
- `pipeline.execution.completed`
- `scan.task.requested`
- `scan.task.completed`
- `finding.created`
- `finding.status.changed`
- `security.review.requested`
- `security.approval.completed`
- `usage.recorded`

## Contract requirements

- Include schema version.
- Validate every message at producer and consumer boundaries.
- Make handlers idempotent.
- Preserve correlation IDs.
- Carry tenant/resource context.
- Do not include raw credentials or secret values.
- Define retryability and dead-letter behavior.
- Document compatibility when fields change.

## Reliability

Database state changes that must reliably result in a message use the transactional outbox (`outbox.enqueue(tx, ...)` in the same transaction; the relay publishes with publisher confirms; ADR-011). Delivery is at-least-once, so every consumer is idempotent (`processed_messages`). Do not assume a database write and a RabbitMQ publish are atomic.

## Identity administration events (`identity.*`)

Written through the transactional outbox, in the SAME transaction as the mutation, by the users, groups, roles and role-assignments services (`apps/api/src/authz/identity-events.js`), only while `IAA_ENABLED=true` (flag off: nothing is written). Queue `notification`, kind `event`, scope tenant, `schemaVersion` 1, `.strict()` payloads validated at the producer (`outbox.enqueue` parses against the catalogue). Payloads hold ids and enums only: never a name, an e-mail address, a token, a hash or a password. Consumers today: the notification worker acknowledges and logs ids (no delivery channel exists); the worker ownership verifier checks that the person of an `identity.user.*` event has a membership in the message's tenant. Nothing else consumes them yet (the realtime listener of SPEC identity-access-admin 10 is future work; the API signals the realtime layer directly for session revocation).

| Type | Payload |
|---|---|
| `identity.user.invited` | `{ userId, invitationKind: "membership" }` |
| `identity.user.activated`, `.suspended`, `.removed` | `{ userId }` |
| `identity.group.created`, `.updated`, `.deleted` | `{ groupId }` |
| `identity.group_member.added`, `.removed` | `{ groupId, userId }` |
| `identity.role.created`, `.updated`, `.deleted` | `{ roleId }` |
| `identity.role_assignment.created`, `.updated`, `.revoked` | `{ assignmentId, subjectType, subjectId, roleId, scopeType, workspaceId }` (the envelope also carries `workspaceId` for workspace scope) |

| `policy.updated` (Phase 3 wave 1, `AS_BUILT_P3A.md`) | `{ domain, scopeKey, version }`: `scopeKey` is `tenant` or the workspace id; never a value. Subject `{ type: "policy", id }` (the tenant id or the workspace id); the envelope carries `workspaceId` for an override. Written in the transaction of the policy write (a tightening, a repair, an approved relaxation) while `IAA_POLICY_APPROVAL_ENABLED` is on; queue `notification`; the worker logs it and its ownership check verifies the policy row (and the workspace) belongs to the tenant |
| `policy.updated` for domain `access` (Phase 4, `AS_BUILT_P4A.md`) | The same event and payload `{ domain: "access", scopeKey: "tenant", version }` (never a value: no domain name, no number); subject `{ type: "policy", id: <tenant id> }`; no `workspaceId` (the domain has no override). Written in the transaction of the write (a tightening, an approved relaxation, a reset) by `PUT` and `POST .../reset` of `/policies/access`; queue `notification` |

Phase 2 (custom roles, `AS_BUILT_P2.md`) adds no event type and changes no payload: a reassign-and-delete writes one `identity.role_assignment.updated` per moved assignment (with the replacement role id) and one `identity.role.deleted`, all in the transaction of the change; a role version never travels in a payload.
