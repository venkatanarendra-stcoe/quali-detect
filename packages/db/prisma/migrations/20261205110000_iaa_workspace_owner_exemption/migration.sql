-- Identity and Access Administration, Phase 4 fix (docs/modules/identity-access-admin/AS_BUILT_P4C.md, fix 2): the workspace-creation exemption of
-- the privileged-expiry trigger now VERIFIES itself. Until now the trigger of 20261204100000 skipped any workspace-scope row while the
-- transaction-local marker `qm.assignment_exempt = 'workspace_owner'` was set; the marker alone is a convention any SQL session can set. The trigger
-- now exempts a row ONLY IF ALL of these hold (otherwise the row is judged like any other, so a refusal is exactly today's `policy_privileged_expiry:`):
--   * the marker is exactly 'workspace_owner';
--   * the statement is an INSERT into user_role_assignments (never an UPDATE, never the group table);
--   * scope_type is 'workspace', the row has a workspace_id, status 'active' and NO expiry (expires_at IS NULL: anything else is judged);
--   * the workspace was CREATED IN THE CURRENT TRANSACTION (workspaces.created_xact = pg_current_xact_id_if_assigned(); see below),
--     belongs to the row's tenant, and its owner is the row's user;
--   * the role is the built-in role KEY 'admin' (owner_key 'built-in', tenant_id NULL): identity, never a name.
-- Every use that matters (a limit is set) writes an audit row `workspace.owner_assignment_exempted` IN THE SAME TRANSACTION, from the trigger itself,
-- so no code path can use the exemption silently. Existing rows are never touched. Idempotent (safe to run twice).
--
-- "Created in this transaction" without xid wraparound: `xmin` is a 32-bit id that wraps (a frozen old row could equal the current id modulo 2^32),
-- so it is NOT used. `workspaces.created_xact` is an xid8 (64-bit, epoch included, never repeats), set by a BEFORE INSERT trigger to
-- pg_current_xact_id() (the TOP-LEVEL transaction id, the same inside savepoints) and frozen against change by a BEFORE UPDATE trigger; existing
-- rows keep NULL and can never match. pg_current_xact_id_if_assigned() is compared (it never assigns an id, and is NULL when the transaction has none).
ALTER TABLE "workspaces" ADD COLUMN IF NOT EXISTS "created_xact" xid8;

CREATE OR REPLACE FUNCTION guard_workspace_created_xact() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW."created_xact" := pg_current_xact_id();
  ELSIF NEW."created_xact" IS DISTINCT FROM OLD."created_xact" THEN
    RAISE EXCEPTION 'workspaces.created_xact is immutable' USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS "workspaces_created_xact_insert" ON "workspaces";
CREATE TRIGGER "workspaces_created_xact_insert" BEFORE INSERT ON "workspaces" FOR EACH ROW EXECUTE FUNCTION guard_workspace_created_xact();
DROP TRIGGER IF EXISTS "workspaces_created_xact_immutable" ON "workspaces";
CREATE TRIGGER "workspaces_created_xact_immutable" BEFORE UPDATE OF "created_xact" ON "workspaces" FOR EACH ROW EXECUTE FUNCTION guard_workspace_created_xact();

-- True only for a workspace row inserted by the CURRENT top-level transaction.
CREATE OR REPLACE FUNCTION qm_workspace_created_in_current_transaction(p_workspace uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM "workspaces" w
    WHERE w."id" = p_workspace AND w."created_xact" IS NOT NULL AND w."created_xact" = pg_current_xact_id_if_assigned()
  )
$$;

-- The shape of the system owner assignment beyond what the trigger reads on the row itself (marker, statement, scope, status, expiry): the
-- workspace is new in this transaction, of this tenant, owned by this user, and the role is the built-in 'admin' role by identity.
CREATE OR REPLACE FUNCTION qm_workspace_owner_assignment_shape(p_tenant uuid, p_workspace uuid, p_user uuid, p_role uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT qm_workspace_created_in_current_transaction(p_workspace) AND EXISTS (
    SELECT 1 FROM "workspaces" w, "roles" r
    WHERE w."id" = p_workspace AND w."tenant_id" = p_tenant AND w."owner_user_id" = p_user
      AND r."id" = p_role AND r."owner_key" = 'built-in' AND r."tenant_id" IS NULL AND r."key" = 'admin'
  )
$$;

CREATE OR REPLACE FUNCTION guard_assignment_privileged_expiry() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  max_days integer; ref timestamptz;
BEGIN
  IF NEW."status" <> 'active' THEN RETURN NEW; END IF;
  -- THE workspace-creation exemption: the automatic Admin assignment of a NEW workspace's owner (workspaces repository, same transaction). It marks
  -- itself with a transaction-local setting, but the marker is only a request: every other fact is verified here (see the header of this migration).
  -- (nested on purpose: the group table has no user_id column, and plpgsql does not guarantee short-circuit evaluation of one AND chain)
  IF TG_OP = 'INSERT' AND TG_TABLE_NAME = 'user_role_assignments' AND current_setting('qm.assignment_exempt', true) = 'workspace_owner' THEN
    IF NEW."scope_type" = 'workspace' AND NEW."workspace_id" IS NOT NULL AND NEW."expires_at" IS NULL
       AND qm_workspace_owner_assignment_shape(NEW."tenant_id", NEW."workspace_id", NEW."user_id", NEW."role_id") THEN
      SELECT l.privileged_assignment_max_days INTO max_days FROM qm_effective_access_limits(NEW."tenant_id") l;
      IF max_days IS NOT NULL THEN
        -- audited in the same transaction, only when a limit would have applied (no row, no noise, when none is set); ids only, no personal data
        INSERT INTO "audit_logs" ("id", "tenant_id", "actor_type", "actor_user_id", "action", "target_type", "target_id", "workspace_id", "metadata", "created_at")
        VALUES (gen_random_uuid(), NEW."tenant_id",
          CASE WHEN NEW."created_by_user_id" IS NULL THEN 'system'::audit_actor_type ELSE 'user'::audit_actor_type END,
          NEW."created_by_user_id", 'workspace.owner_assignment_exempted', 'workspace', NEW."workspace_id", NEW."workspace_id",
          jsonb_build_object('workspaceId', NEW."workspace_id", 'ownerUserId', NEW."user_id", 'roleKey', 'admin', 'policyMaxDays', max_days),
          now());
      END IF;
      RETURN NEW;
    END IF;
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF NOT (
      OLD."status" <> 'active'
      OR (OLD."expires_at" IS NOT NULL AND (NEW."expires_at" IS NULL OR NEW."expires_at" > OLD."expires_at"))
    ) THEN RETURN NEW; END IF;
    ref := GREATEST(NEW."updated_at", now());
  ELSE
    ref := GREATEST(NEW."created_at", now());
  END IF;
  SELECT l.privileged_assignment_max_days INTO max_days FROM qm_effective_access_limits(NEW."tenant_id") l;
  IF max_days IS NULL THEN RETURN NEW; END IF;
  IF NOT EXISTS (
    SELECT 1 FROM "role_permissions" rp JOIN "roles" r ON r."id" = rp."role_id"
    WHERE rp."role_id" = NEW."role_id" AND rp."permission_key" = ANY (qm_privileged_permission_keys())
      AND (r."tenant_id" IS NULL OR r."tenant_id" = NEW."tenant_id")
  ) THEN RETURN NEW; END IF;
  IF NEW."expires_at" IS NULL THEN
    RAISE EXCEPTION 'policy_privileged_expiry: an expiry within % days is required', max_days USING ERRCODE = 'restrict_violation';
  ELSIF NEW."expires_at" > ref + max_days * interval '24 hours' THEN
    RAISE EXCEPTION 'policy_privileged_expiry: the expiry may be at most % days away', max_days USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END;
$$;
