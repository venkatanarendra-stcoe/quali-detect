-- Identity and Access Administration, Phase 4 fix (docs/modules/identity-access-admin/AS_BUILT_P4C.md, fix 1): the Access policy's accept window
-- (`invitationAcceptWithinDays`, SPEC IAA-104) is anchored to the ISSUANCE of the invitation, not to the membership's generic `updated_at`.
-- `invitation_issued_at` is written ONLY by the invite, the re-invite (a removed member invited again) and the resend (a new setup link), by the
-- application in the same transaction as the membership/token write; a status change, a profile edit, a role change or any other write of the row
-- never moves it. The setup-link redeem path anchors to the redeemed token's own `created_at` instead (exact); the accept route (no token) reads
-- coalesce(invitation_issued_at, created_at). There is no `invited_at` column (the users DTO `invitedAt` is `created_at` and keeps that meaning).
-- Additive and idempotent (safe to run twice). No trigger depends on the column; the status trigger of 20261204100000 fires only for UPDATE OF
-- "status", which the backfill below does not set.
ALTER TABLE "tenant_memberships" ADD COLUMN IF NOT EXISTS "invitation_issued_at" TIMESTAMPTZ(6);

-- Backfill of the rows that are INVITED now: the latest PENDING credential token of the membership if there is one (a resend issued it), else the
-- membership's creation. Rows in any other status keep NULL (the column is read only while a membership is invited); a second run changes nothing.
UPDATE "tenant_memberships" m
SET "invitation_issued_at" = COALESCE(
  (SELECT max(t."created_at") FROM "credential_setup_tokens" t WHERE t."tenant_id" = m."tenant_id" AND t."user_id" = m."user_id" AND t."status" = 'pending'),
  m."created_at"
)
WHERE m."status" = 'invited' AND m."invitation_issued_at" IS NULL;
