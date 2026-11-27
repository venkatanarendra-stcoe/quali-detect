-- Identity and Access Administration, Phase 3 wave 1 (docs/modules/identity-access-admin/APPROVAL_SOD_DESIGN.md, SPEC 6, 8.1; AS_BUILT_P3A.md):
-- the Approval and segregation-of-duties policy store and its DATABASE enforcement.
--   * `tenant_policies`, `workspace_policy_overrides`, `policy_versions`: tenant-owned (tenant_id leads every key), composite foreign keys,
--     structural CHECKs only (a value below the floor can be written by hand: the readers CLAMP it, see below). No row means "floor defaults".
--   * `finding_approvals.policy_version` / `workspace_policy_version` and the same two columns on `finding_exceptions`: the policy versions
--     in force at the decision, stamped at INSERT by the triggers below and immutable afterwards (the approvals table is insert-only; the
--     exceptions guard compares every column except the state columns, so a new column is immutable by construction).
--   * `qm_effective_approval_limits(tenant, workspace)`: the SECOND implementation of `computeEffectivePolicy`
--     (packages/shared/src/policy/compute.js). The floors are hard-coded here as constants and MUST be kept equal to
--     packages/shared/src/policy/floors.js; the security suite (IAAP equivalence check) compares both on randomised inputs.
--   * BEFORE INSERT triggers on finding_exceptions, finding_reviews and finding_approvals refuse a row that breaks the EFFECTIVE limits, with
--     a stable message prefix (`policy_expiry_too_long:`, `policy_text_too_short:`, `policy_comment_required:`) that the service maps. The
--     static CHECKs of the Findings migration stay as the floors: a trigger raises ONLY when the effective limit is stricter than the floor,
--     so a tenant with no policy (or a policy that tightens nothing) gets exactly the errors it always got (the CHECK names). With no policy
--     rows the function returns the floor defaults, the triggers change nothing and the stamped versions are NULL.
-- The permission keys `tenant_policy.view` and `approval_policy.manage` need no migration: the catalogue is mirrored by the seed.
--
-- Owner change of 2026-11-27 (docs/AUTHORIZATION.md decision 39): the workspace key `policy.manage` is Admin only. Built-in bundles are global
-- rows re-synced by the seed; a database that is not re-seeded would keep the key on the Manager bundle, so this data statement removes it
-- (idempotent; custom roles are never touched, the precedent is 20261117100000_overview_admin_only). `policy.manage` is required by no route.
DELETE FROM "role_permissions"
WHERE "permission_key" = 'policy.manage'
  AND "role_id" IN (SELECT "id" FROM "roles" WHERE "kind" = 'built_in' AND "key" = 'manager');

-- ---- columns of the Findings tables (additive, nullable) ----------------------------------------------------------------------------
ALTER TABLE "finding_approvals" ADD COLUMN "policy_version" INTEGER;
ALTER TABLE "finding_approvals" ADD COLUMN "workspace_policy_version" INTEGER;
ALTER TABLE "finding_exceptions" ADD COLUMN "policy_version" INTEGER;
ALTER TABLE "finding_exceptions" ADD COLUMN "workspace_policy_version" INTEGER;
ALTER TABLE "finding_approvals" ADD CONSTRAINT "finding_approvals_policy_version_check" CHECK (
  ("policy_version" IS NULL OR "policy_version" >= 1) AND ("workspace_policy_version" IS NULL OR "workspace_policy_version" >= 1)
);
ALTER TABLE "finding_exceptions" ADD CONSTRAINT "finding_exceptions_policy_version_check" CHECK (
  ("policy_version" IS NULL OR "policy_version" >= 1) AND ("workspace_policy_version" IS NULL OR "workspace_policy_version" >= 1)
);

-- ---- tables ---------------------------------------------------------------------------------------------------------------------------
CREATE TABLE "tenant_policies" (
    "tenant_id" UUID NOT NULL,
    "domain" TEXT NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 1,
    "schema_version" INTEGER NOT NULL DEFAULT 1,
    "values" JSONB NOT NULL,
    "effective_from" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_by_user_id" UUID NOT NULL,
    "updated_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "tenant_policies_pkey" PRIMARY KEY ("tenant_id","domain")
);

CREATE TABLE "workspace_policy_overrides" (
    "tenant_id" UUID NOT NULL,
    "workspace_id" UUID NOT NULL,
    "domain" TEXT NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 1,
    "schema_version" INTEGER NOT NULL DEFAULT 1,
    "values" JSONB NOT NULL,
    "effective_from" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_by_user_id" UUID NOT NULL,
    "updated_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "workspace_policy_overrides_pkey" PRIMARY KEY ("tenant_id","workspace_id","domain")
);

-- `scope_key` is 'tenant' or the workspace id; no foreign key to the workspace so the history outlives it.
CREATE TABLE "policy_versions" (
    "tenant_id" UUID NOT NULL,
    "scope_key" TEXT NOT NULL,
    "domain" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "schema_version" INTEGER NOT NULL DEFAULT 1,
    "values" JSONB NOT NULL,
    "created_by_user_id" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "change_note" TEXT NOT NULL,
    "admin_change_request_id" UUID,

    CONSTRAINT "policy_versions_pkey" PRIMARY KEY ("tenant_id","scope_key","domain","version")
);

CREATE INDEX "policy_versions_created_idx" ON "policy_versions"("tenant_id", "scope_key", "domain", "created_at" DESC);

-- ---- foreign keys (composite, tenant first: a row can never name another tenant's person, workspace or request) -----------------------
ALTER TABLE "tenant_policies" ADD CONSTRAINT "tenant_policies_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "tenant_policies" ADD CONSTRAINT "tenant_policies_updated_by_fkey" FOREIGN KEY ("tenant_id", "updated_by_user_id") REFERENCES "tenant_memberships"("tenant_id", "user_id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "workspace_policy_overrides" ADD CONSTRAINT "workspace_policy_overrides_workspace_fkey" FOREIGN KEY ("tenant_id", "workspace_id") REFERENCES "workspaces"("tenant_id", "id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "workspace_policy_overrides" ADD CONSTRAINT "workspace_policy_overrides_updated_by_fkey" FOREIGN KEY ("tenant_id", "updated_by_user_id") REFERENCES "tenant_memberships"("tenant_id", "user_id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "policy_versions" ADD CONSTRAINT "policy_versions_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "policy_versions" ADD CONSTRAINT "policy_versions_created_by_fkey" FOREIGN KEY ("tenant_id", "created_by_user_id") REFERENCES "tenant_memberships"("tenant_id", "user_id") ON DELETE RESTRICT ON UPDATE CASCADE;
-- `admin_change_request_id` is a plain uuid with NO foreign key on purpose: a foreign key to `admin_change_requests` would make PostgreSQL refuse
-- its TRUNCATE before the guard trigger runs (IAA2-09 proves that trigger), and the history must outlive the request anyway (the role_revisions
-- precedent). The service writes it from the request row it is executing, in the same transaction.

-- ---- structural CHECKs (never the floors: a stored value below the floor is clamped by the readers, SPEC 6.4 point 6) -----------------
ALTER TABLE "tenant_policies" ADD CONSTRAINT "tenant_policies_values_check" CHECK (
  "domain" IN ('approval', 'access', 'scan', 'data')
  AND "version" >= 1 AND "schema_version" >= 1
  AND jsonb_typeof("values") = 'object'
  AND octet_length("values"::text) <= 16384
);
ALTER TABLE "workspace_policy_overrides" ADD CONSTRAINT "workspace_policy_overrides_values_check" CHECK (
  "domain" IN ('approval', 'scan')
  AND "version" >= 1 AND "schema_version" >= 1
  AND jsonb_typeof("values") = 'object'
  AND octet_length("values"::text) <= 16384
);
ALTER TABLE "policy_versions" ADD CONSTRAINT "policy_versions_values_check" CHECK (
  "domain" IN ('approval', 'access', 'scan', 'data')
  AND ("scope_key" = 'tenant' OR "scope_key" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
  AND "version" >= 1 AND "schema_version" >= 1
  AND jsonb_typeof("values") = 'object'
  AND octet_length("values"::text) <= 16384
  AND char_length("change_note") BETWEEN 5 AND 500
  AND NOT qm_has_credential_shape("change_note")
);

-- ---- guards on the policy tables -------------------------------------------------------------------------------------------------------
-- A policy row changes only by moving its version up by exactly one (optimistic concurrency is the service's `expectedVersion`; the
-- database keeps the number gap-free and the identity columns fixed). A tenant policy row is never deleted or truncated.
CREATE FUNCTION guard_policy_row_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (to_jsonb(NEW) - ARRAY['version', 'schema_version', 'values', 'effective_from', 'updated_by_user_id', 'updated_at'])
     IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['version', 'schema_version', 'values', 'effective_from', 'updated_by_user_id', 'updated_at']) THEN
    RAISE EXCEPTION 'UPDATE on % may not change the identity of a policy row', TG_TABLE_NAME USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW."version" <> OLD."version" + 1 THEN
    RAISE EXCEPTION 'a policy row moves from version % to %, never to %', OLD."version", OLD."version" + 1, NEW."version" USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER "tenant_policies_guard_update" BEFORE UPDATE ON "tenant_policies" FOR EACH ROW EXECUTE FUNCTION guard_policy_row_update();
CREATE TRIGGER "workspace_policy_overrides_guard_update" BEFORE UPDATE ON "workspace_policy_overrides" FOR EACH ROW EXECUTE FUNCTION guard_policy_row_update();

CREATE FUNCTION policy_forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% on % is not allowed', TG_OP, TG_TABLE_NAME USING ERRCODE = 'restrict_violation';
END;
$$;
CREATE TRIGGER "tenant_policies_no_delete" BEFORE DELETE ON "tenant_policies" FOR EACH ROW EXECUTE FUNCTION policy_forbid_change();
CREATE TRIGGER "tenant_policies_no_truncate" BEFORE TRUNCATE ON "tenant_policies" FOR EACH STATEMENT EXECUTE FUNCTION policy_forbid_change();
-- the version history is insert-only (UPDATE, DELETE and TRUNCATE refused), like audit_logs and role_revisions
CREATE TRIGGER "policy_versions_no_update" BEFORE UPDATE ON "policy_versions" FOR EACH ROW EXECUTE FUNCTION policy_forbid_change();
CREATE TRIGGER "policy_versions_no_delete" BEFORE DELETE ON "policy_versions" FOR EACH ROW EXECUTE FUNCTION policy_forbid_change();
CREATE TRIGGER "policy_versions_no_truncate" BEFORE TRUNCATE ON "policy_versions" FOR EACH STATEMENT EXECUTE FUNCTION policy_forbid_change();

-- ---- the effective approval limits (SQL twin of computeEffectivePolicy; floors hard-coded: keep equal to floors.js) ---------------------
-- Reading rules (identical to normalizeLayerValue): a stored JSON integer is honoured after clamping into [strictest, floor default] for a
-- ceiling and [floor default, strictest] for a minimum; null, absent, a non-integer or a wrong type is ignored; a boolean must be a JSON
-- boolean. Composition: ceilings LEAST, minimums GREATEST, flags OR.
CREATE FUNCTION qm_policy_int(v jsonb) RETURNS numeric LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE n numeric;
BEGIN
  IF v IS NULL OR jsonb_typeof(v) <> 'number' THEN RETURN NULL; END IF;
  n := (v #>> '{}')::numeric;
  IF n <> trunc(n) THEN RETURN NULL; END IF;
  RETURN n;
END;
$$;

CREATE FUNCTION qm_policy_bool(v jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
  IF v IS NULL OR jsonb_typeof(v) <> 'boolean' THEN RETURN NULL; END IF;
  RETURN (v #>> '{}')::boolean;
END;
$$;

-- clamp(x, lo, hi) = min(max(x, lo), hi); NULL stays NULL (GREATEST and LEAST ignore NULLs, so it must be explicit)
CREATE FUNCTION qm_policy_clamp(x numeric, lo numeric, hi numeric) RETURNS numeric LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN x IS NULL THEN NULL ELSE LEAST(GREATEST(x, lo), hi) END
$$;

-- a ceiling (lower is stricter): honourable range [strictest, floor]; effective = LEAST(floor, tenant, workspace)
CREATE FUNCTION qm_policy_ceiling(p_floor integer, p_strictest integer, p_t jsonb, p_w jsonb, p_path text[]) RETURNS integer LANGUAGE sql IMMUTABLE AS $$
  SELECT LEAST(
    p_floor::numeric,
    qm_policy_clamp(qm_policy_int(p_t #> p_path), p_strictest::numeric, p_floor::numeric),
    qm_policy_clamp(qm_policy_int(p_w #> p_path), p_strictest::numeric, p_floor::numeric)
  )::integer
$$;

-- a minimum (higher is stricter): honourable range [floor, strictest]; effective = GREATEST(floor, tenant, workspace)
CREATE FUNCTION qm_policy_minimum(p_floor integer, p_strictest integer, p_t jsonb, p_w jsonb, p_path text[]) RETURNS integer LANGUAGE sql IMMUTABLE AS $$
  SELECT GREATEST(
    p_floor::numeric,
    qm_policy_clamp(qm_policy_int(p_t #> p_path), p_floor::numeric, p_strictest::numeric),
    qm_policy_clamp(qm_policy_int(p_w #> p_path), p_floor::numeric, p_strictest::numeric)
  )::integer
$$;

CREATE FUNCTION qm_policy_flag(p_t jsonb, p_w jsonb, p_path text[]) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  SELECT COALESCE(qm_policy_bool(p_t #> p_path), false) OR COALESCE(qm_policy_bool(p_w #> p_path), false)
$$;

-- READ-ONLY on the two policy tables, SECURITY DEFINER with a fixed search_path. It reads exactly the rows of the tenant it is given (and
-- of the one workspace); the triggers pass the tenant and workspace of the row being inserted, never a value from the client.
CREATE FUNCTION qm_effective_approval_limits(p_tenant uuid, p_workspace uuid)
RETURNS TABLE (
  accept_risk_max_days integer,
  suppress_max_days integer,
  min_rationale_chars integer,
  min_justification_chars integer,
  require_approve_comment boolean,
  forbid_review_approve_role_combination boolean,
  admin_change_ttl_hours integer,
  tp_approvals_required integer,
  fp_approvals_required integer,
  accept_risk_approvals_required integer,
  suppress_approvals_required integer,
  tenant_policy_version integer,
  workspace_policy_version integer
) LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  t jsonb; w jsonb; tv integer; wv integer;
BEGIN
  SELECT p."values", p."version" INTO t, tv FROM "tenant_policies" p WHERE p."tenant_id" = p_tenant AND p."domain" = 'approval';
  IF p_workspace IS NOT NULL THEN
    SELECT o."values", o."version" INTO w, wv FROM "workspace_policy_overrides" o
      WHERE o."tenant_id" = p_tenant AND o."workspace_id" = p_workspace AND o."domain" = 'approval';
  END IF;
  accept_risk_max_days := qm_policy_ceiling(180, 1, t, w, '{exceptionMaxDays,acceptRisk}');
  suppress_max_days := qm_policy_ceiling(365, 1, t, w, '{exceptionMaxDays,suppress}');
  min_rationale_chars := qm_policy_minimum(10, 2000, t, w, '{minRationaleChars}');
  min_justification_chars := qm_policy_minimum(20, 2000, t, w, '{minJustificationChars}');
  require_approve_comment := qm_policy_flag(t, w, '{requireApproveComment}');
  forbid_review_approve_role_combination := qm_policy_flag(t, w, '{forbidReviewApproveRoleCombination}');
  admin_change_ttl_hours := qm_policy_ceiling(72, 1, t, w, '{adminChangeTtlHours}');
  -- SUPPORTED_MAX_APPROVALS = 1: a stored value above it is clamped to 1 (one approval is all the platform can honour)
  tp_approvals_required := qm_policy_minimum(1, 1, t, w, '{approvalsRequired,tpDecision}');
  fp_approvals_required := qm_policy_minimum(1, 1, t, w, '{approvalsRequired,fpDecision}');
  accept_risk_approvals_required := qm_policy_minimum(1, 1, t, w, '{approvalsRequired,acceptRisk}');
  suppress_approvals_required := qm_policy_minimum(1, 1, t, w, '{approvalsRequired,suppress}');
  tenant_policy_version := tv;
  workspace_policy_version := wv;
  RETURN NEXT;
END;
$$;

-- ---- the triggers on the Findings tables -------------------------------------------------------------------------------------------------
-- finding_exceptions: the expiry may not exceed created_at + the effective ceiling of the kind (a suppression with NO expiry is refused as
-- soon as its ceiling is below the 365-day floor); the justification may not be shorter than the effective minimum; the versions in force
-- are stamped (a value supplied by the caller is replaced: the stamp is the database's own truth).
CREATE FUNCTION guard_finding_exception_policy() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  lim record; max_days integer; floor_days integer;
BEGIN
  SELECT * INTO lim FROM qm_effective_approval_limits(NEW."tenant_id", NEW."workspace_id");
  IF NEW."kind" = 'accept_risk' THEN max_days := lim.accept_risk_max_days; floor_days := 180;
  ELSE max_days := lim.suppress_max_days; floor_days := 365; END IF;
  IF max_days < floor_days THEN
    IF NEW."expires_at" IS NULL THEN
      RAISE EXCEPTION 'policy_expiry_too_long: an expiry within % days is required', max_days USING ERRCODE = 'restrict_violation';
    ELSIF NEW."expires_at" > NEW."created_at" + make_interval(days => max_days) THEN
      RAISE EXCEPTION 'policy_expiry_too_long: the expiry may be at most % days away', max_days USING ERRCODE = 'restrict_violation';
    END IF;
  END IF;
  IF lim.min_justification_chars > 20 AND char_length(NEW."justification") < lim.min_justification_chars THEN
    RAISE EXCEPTION 'policy_text_too_short: the justification needs at least % characters', lim.min_justification_chars USING ERRCODE = 'restrict_violation';
  END IF;
  NEW."policy_version" := lim.tenant_policy_version;
  NEW."workspace_policy_version" := lim.workspace_policy_version;
  RETURN NEW;
END;
$$;
CREATE TRIGGER "finding_exceptions_policy" BEFORE INSERT ON "finding_exceptions" FOR EACH ROW EXECUTE FUNCTION guard_finding_exception_policy();

-- finding_reviews: the rationale may not be shorter than the effective minimum. (No version column: design note section 6 stamps the
-- decision rows only.)
CREATE FUNCTION guard_finding_review_policy() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  lim record;
BEGIN
  SELECT * INTO lim FROM qm_effective_approval_limits(NEW."tenant_id", NEW."workspace_id");
  IF lim.min_rationale_chars > 10 AND char_length(NEW."rationale") < lim.min_rationale_chars THEN
    RAISE EXCEPTION 'policy_text_too_short: the rationale needs at least % characters', lim.min_rationale_chars USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER "finding_reviews_policy" BEFORE INSERT ON "finding_reviews" FOR EACH ROW EXECUTE FUNCTION guard_finding_review_policy();

-- finding_approvals: a comment is required when the effective policy says so (a rejection already needs one, by CHECK); the versions in
-- force are stamped.
CREATE FUNCTION guard_finding_approval_policy() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  lim record;
BEGIN
  SELECT * INTO lim FROM qm_effective_approval_limits(NEW."tenant_id", NEW."workspace_id");
  IF lim.require_approve_comment AND (NEW."comment" IS NULL OR btrim(NEW."comment") = '') THEN
    RAISE EXCEPTION 'policy_comment_required: a comment is required with every decision' USING ERRCODE = 'restrict_violation';
  END IF;
  NEW."policy_version" := lim.tenant_policy_version;
  NEW."workspace_policy_version" := lim.workspace_policy_version;
  RETURN NEW;
END;
$$;
CREATE TRIGGER "finding_approvals_policy" BEFORE INSERT ON "finding_approvals" FOR EACH ROW EXECUTE FUNCTION guard_finding_approval_policy();
