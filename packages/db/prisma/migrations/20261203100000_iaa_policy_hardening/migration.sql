-- Identity and Access Administration, Phase 3D (docs/modules/identity-access-admin/AS_BUILT_P3D.md): hardening of the Approval policy enforcement.
--   1. UTF8 GUARD. The policy triggers count characters with `char_length`, which equals the service's code-point count only on a UTF8 database
--      (on SQL_ASCII or a single-byte encoding it counts bytes or code units). The migration refuses to run anywhere else, with a clear message.
--      Only THIS migration checks: the older migrations of an existing deployment are not re-run.
--   2. EXPIRY ARITHMETIC PINNED TO ABSOLUTE TIME. An expiry ceiling of n days is n * 24 hours of absolute time, never n calendar days of the
--      session time zone (23 or 25 hours across a daylight-saving change). The policy trigger and the static floor CHECK of finding_exceptions
--      use `interval '24 hours'` multiples; the service uses n * 86400000 ms (packages/shared/src/findings/expiry.js).
--   3. REVIEW POLICY STAMP. `finding_reviews.policy_version` / `workspace_policy_version`: the policy versions in force when the review was
--      SUBMITTED, stamped by the BEFORE INSERT trigger (a supplied value is replaced), immutable afterwards (the update guard compares every
--      column except state and decided_at, so a new column is immutable by construction). Existing rows keep NULL.

-- ---- 1. UTF8 guard (the block between the markers is executed by the security suite against a SQL_ASCII scratch database) ------------------
-- BEGIN UTF8 GUARD
DO $guard$
DECLARE enc text;
BEGIN
  SELECT pg_encoding_to_char(d.encoding) INTO enc FROM pg_database d WHERE d.datname = current_database();
  IF enc IS DISTINCT FROM 'UTF8' THEN
    RAISE EXCEPTION 'QmentisAI requires a UTF8 database: the Approval policy triggers count characters as Unicode code points, which only a UTF8 database does. This database "%" is encoded %. Recreate it with ENCODING ''UTF8'' (initdb -E UTF8) and run the migrations again.', current_database(), enc
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
END
$guard$;
-- END UTF8 GUARD

-- ---- 2a. dry check of the new floor form, then replace the static CHECK -----------------------------------------------------------------
-- The old form added calendar days of the migration session's time zone; the new form adds absolute hours. A row stored under a
-- daylight-saving change may sit 1 hour beyond the new form: the migration then stops with the offending ids, never silently.
DO $dry$
DECLARE bad integer; ids text;
BEGIN
  SELECT count(*), string_agg(x.id::text, ', ') INTO bad, ids FROM (
    SELECT e."id" FROM "finding_exceptions" e
    WHERE NOT (
      (e."kind" = 'accept_risk' AND e."expires_at" IS NOT NULL AND e."expires_at" > e."created_at" AND e."expires_at" <= e."created_at" + interval '4320 hours')
      OR (e."kind" = 'suppress' AND (e."expires_at" IS NULL OR (e."expires_at" > e."created_at" AND e."expires_at" <= e."created_at" + interval '8760 hours')))
    ) LIMIT 20
  ) x;
  IF bad > 0 THEN
    RAISE EXCEPTION 'iaa_policy_hardening: % finding_exceptions row(s) (first ids: %) violate the hour-based expiry floor (180 days = 4320 hours, 365 days = 8760 hours); fix or shorten their expiry by hand, then run the migration again.', bad, ids
      USING ERRCODE = 'check_violation';
  END IF;
END
$dry$;

ALTER TABLE "finding_exceptions" DROP CONSTRAINT "finding_exceptions_values_check";
ALTER TABLE "finding_exceptions" ADD CONSTRAINT "finding_exceptions_values_check" CHECK (
  "kind" IN ('accept_risk', 'suppress')
  AND "state" IN ('pending', 'approved', 'rejected', 'withdrawn', 'superseded', 'expired', 'revoked', 'invalidated')
  AND char_length("justification") BETWEEN 20 AND 2000
  AND ("compensating_controls" IS NULL OR ("kind" = 'accept_risk' AND char_length("compensating_controls") BETWEEN 1 AND 1000))
  AND (
    ("kind" = 'accept_risk' AND "expires_at" IS NOT NULL AND "expires_at" > "created_at" AND "expires_at" <= "created_at" + interval '4320 hours')
    OR ("kind" = 'suppress' AND ("expires_at" IS NULL OR ("expires_at" > "created_at" AND "expires_at" <= "created_at" + interval '8760 hours')))
  )
  AND (("state" IN ('pending', 'approved')) = ("ended_at" IS NULL))
  AND (("state" IN ('approved', 'rejected', 'expired', 'revoked', 'invalidated')) = ("decided_at" IS NOT NULL))
  AND ("state_reason" IS NULL OR "state_reason" ~ '^[a-z][a-z_:]{0,63}$')
);

-- ---- 2b. the policy trigger on finding_exceptions: the ceiling in absolute hours --------------------------------------------------------
CREATE OR REPLACE FUNCTION guard_finding_exception_policy() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  lim record; max_days integer; floor_days integer;
BEGIN
  SELECT * INTO lim FROM qm_effective_approval_limits(NEW."tenant_id", NEW."workspace_id");
  IF NEW."kind" = 'accept_risk' THEN max_days := lim.accept_risk_max_days; floor_days := 180;
  ELSE max_days := lim.suppress_max_days; floor_days := 365; END IF;
  IF max_days < floor_days THEN
    IF NEW."expires_at" IS NULL THEN
      RAISE EXCEPTION 'policy_expiry_too_long: an expiry within % days is required', max_days USING ERRCODE = 'restrict_violation';
    ELSIF NEW."expires_at" > NEW."created_at" + (max_days * interval '24 hours') THEN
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

-- ---- 3. the review policy stamp ---------------------------------------------------------------------------------------------------------
ALTER TABLE "finding_reviews" ADD COLUMN "policy_version" INTEGER;
ALTER TABLE "finding_reviews" ADD COLUMN "workspace_policy_version" INTEGER;
ALTER TABLE "finding_reviews" ADD CONSTRAINT "finding_reviews_policy_version_check" CHECK (
  ("policy_version" IS NULL OR "policy_version" >= 1) AND ("workspace_policy_version" IS NULL OR "workspace_policy_version" >= 1)
);

CREATE OR REPLACE FUNCTION guard_finding_review_policy() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  lim record;
BEGIN
  SELECT * INTO lim FROM qm_effective_approval_limits(NEW."tenant_id", NEW."workspace_id");
  IF lim.min_rationale_chars > 10 AND char_length(NEW."rationale") < lim.min_rationale_chars THEN
    RAISE EXCEPTION 'policy_text_too_short: the rationale needs at least % characters', lim.min_rationale_chars USING ERRCODE = 'restrict_violation';
  END IF;
  NEW."policy_version" := lim.tenant_policy_version;
  NEW."workspace_policy_version" := lim.workspace_policy_version;
  RETURN NEW;
END;
$$;
