-- Identity and Access Administration, Phase 1 part A2 (docs/modules/identity-access-admin/SPEC.md 7.2, 8.1; AS_BUILT_P1A2.md):
-- the second-administrator approval of privileged grants. One additive table, `admin_change_requests`.
--   * tenant_id leads the primary key; the three user columns are COMPOSITE foreign keys to (tenant_id, user_id) of the tenant
--     membership, so a request can never name another tenant's person (ADR-003);
--   * CHECKs fix the shape of every status (who decided, when, with what code) and keep secrets out of the free text;
--   * three triggers are the database layer of the segregation of duties: the decider is neither the requester nor the grantee; only a
--     `pending` request can change and then only its decision columns; nothing is ever deleted or truncated.
-- The permission key `admin_change.approve` needs no migration: the catalogue is mirrored into `permissions` by the seed.

-- CreateTable
CREATE TABLE "admin_change_requests" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'pending',
    "requested_by_user_id" UUID NOT NULL,
    "subject_user_id" UUID,
    "operation" JSONB NOT NULL,
    "operation_hash" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ(6) NOT NULL,
    "decided_by_user_id" UUID,
    "decided_at" TIMESTAMPTZ(6),
    "decision_note" TEXT,
    "executed_at" TIMESTAMPTZ(6),
    "failure_code" TEXT,

    CONSTRAINT "admin_change_requests_pkey" PRIMARY KEY ("tenant_id","id")
);

-- CreateIndex
CREATE INDEX "admin_change_requests_status_idx" ON "admin_change_requests"("tenant_id", "status", "created_at" DESC);

-- CreateIndex
CREATE INDEX "admin_change_requests_requester_idx" ON "admin_change_requests"("tenant_id", "requested_by_user_id", "created_at" DESC);

-- AddForeignKey
ALTER TABLE "admin_change_requests" ADD CONSTRAINT "admin_change_requests_requester_fkey" FOREIGN KEY ("tenant_id", "requested_by_user_id") REFERENCES "tenant_memberships"("tenant_id", "user_id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "admin_change_requests" ADD CONSTRAINT "admin_change_requests_subject_fkey" FOREIGN KEY ("tenant_id", "subject_user_id") REFERENCES "tenant_memberships"("tenant_id", "user_id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "admin_change_requests" ADD CONSTRAINT "admin_change_requests_decider_fkey" FOREIGN KEY ("tenant_id", "decided_by_user_id") REFERENCES "tenant_memberships"("tenant_id", "user_id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- ---- values -----------------------------------------------------------------------------------------------------------------------
ALTER TABLE "admin_change_requests" ADD CONSTRAINT "admin_change_requests_values_check" CHECK (
  "kind" IN ('privileged_grant', 'policy_relaxation', 'retention_shortening')
  AND "status" IN ('pending', 'approved', 'rejected', 'expired', 'withdrawn', 'failed')
  AND "operation_hash" ~ '^[0-9a-f]{64}$'
  AND jsonb_typeof("operation") = 'object'
  AND octet_length("operation"::text) <= 8192
  AND char_length("reason") BETWEEN 5 AND 500
  AND ("decision_note" IS NULL OR char_length("decision_note") BETWEEN 1 AND 500)
  AND "expires_at" > "created_at"
  AND "expires_at" <= "created_at" + interval '168 hours'
);
-- free text never carries a credential shape (the Findings guard)
ALTER TABLE "admin_change_requests" ADD CONSTRAINT "admin_change_requests_no_credentials_check" CHECK (
  NOT qm_has_credential_shape("reason" || ' ' || COALESCE("decision_note", ''))
);
-- the shape of each status: who decided, when, and with which failure code
ALTER TABLE "admin_change_requests" ADD CONSTRAINT "admin_change_requests_status_shape_check" CHECK (
  ("status" = 'pending' AND "decided_by_user_id" IS NULL AND "decided_at" IS NULL AND "executed_at" IS NULL AND "failure_code" IS NULL AND "decision_note" IS NULL)
  OR ("status" = 'approved' AND "decided_by_user_id" IS NOT NULL AND "decided_at" IS NOT NULL AND "executed_at" IS NOT NULL AND "failure_code" IS NULL)
  OR ("status" = 'rejected' AND "decided_by_user_id" IS NOT NULL AND "decided_at" IS NOT NULL AND "executed_at" IS NULL AND "failure_code" IS NULL AND "decision_note" IS NOT NULL)
  OR ("status" IN ('expired', 'withdrawn') AND "decided_by_user_id" IS NULL AND "decided_at" IS NOT NULL AND "executed_at" IS NULL AND "failure_code" IS NULL)
  OR ("status" = 'failed' AND "decided_by_user_id" IS NOT NULL AND "decided_at" IS NOT NULL AND "executed_at" IS NULL AND "failure_code" IS NOT NULL)
);
-- the same operation by the same requester is pending at most once (a repeated request returns the open one)
CREATE UNIQUE INDEX "admin_change_requests_one_pending_key" ON "admin_change_requests"("tenant_id", "requested_by_user_id", "operation_hash") WHERE "status" = 'pending';

-- ---- triggers: the third layer of the segregation of duties --------------------------------------------------------------------------
-- A new request is always pending with no decision column set.
CREATE FUNCTION guard_admin_change_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."status" <> 'pending' OR NEW."decided_by_user_id" IS NOT NULL OR NEW."decided_at" IS NOT NULL
     OR NEW."executed_at" IS NOT NULL OR NEW."failure_code" IS NOT NULL OR NEW."decision_note" IS NOT NULL THEN
    RAISE EXCEPTION 'an admin change request is created pending and undecided' USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER "admin_change_requests_guard_insert" BEFORE INSERT ON "admin_change_requests" FOR EACH ROW EXECUTE FUNCTION guard_admin_change_insert();

-- Only a pending request changes, only its decision columns, only to another status; the person who decides is neither the person who
-- asked nor the person who would receive the privilege (user ids, never roles: Admin has no bypass).
CREATE FUNCTION guard_admin_change_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (to_jsonb(NEW) - ARRAY['status', 'decided_by_user_id', 'decided_at', 'decision_note', 'executed_at', 'failure_code'])
     IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['status', 'decided_by_user_id', 'decided_at', 'decision_note', 'executed_at', 'failure_code']) THEN
    RAISE EXCEPTION 'UPDATE on admin_change_requests may change only the decision columns' USING ERRCODE = 'restrict_violation';
  END IF;
  IF OLD."status" <> 'pending' OR NEW."status" = 'pending' THEN
    RAISE EXCEPTION 'admin change request status % to % is not allowed', OLD."status", NEW."status" USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW."decided_by_user_id" IS NOT NULL AND (NEW."decided_by_user_id" = NEW."requested_by_user_id" OR NEW."decided_by_user_id" = NEW."subject_user_id") THEN
    RAISE EXCEPTION 'separation_of_duties: the decider is the requester or the grantee' USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER "admin_change_requests_guard_update" BEFORE UPDATE ON "admin_change_requests" FOR EACH ROW EXECUTE FUNCTION guard_admin_change_update();

-- A governance record: kept for the tenant's life.
CREATE FUNCTION admin_change_forbid_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'admin_change_requests rows are never deleted' USING ERRCODE = 'restrict_violation';
END;
$$;
CREATE TRIGGER "admin_change_requests_no_delete" BEFORE DELETE ON "admin_change_requests" FOR EACH ROW EXECUTE FUNCTION admin_change_forbid_delete();
CREATE FUNCTION admin_change_forbid_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'admin_change_requests is never truncated' USING ERRCODE = 'restrict_violation';
END;
$$;
CREATE TRIGGER "admin_change_requests_no_truncate" BEFORE TRUNCATE ON "admin_change_requests" FOR EACH STATEMENT EXECUTE FUNCTION admin_change_forbid_truncate();
