-- Identity and Access Administration, Phase 2 (custom roles; docs/modules/identity-access-admin/SPEC.md 8.1, 8.2, D1; AS_BUILT_P2.md).
--   * roles.version: optimistic concurrency and revision numbering (not cache invalidation: there is no permission cache);
--   * roles.name_normalized: the name after NFKC, zero-width and control removal, whitespace collapse and case folding, UNIQUE per owner
--     (a tenant, or 'built-in'), replacing the case-sensitive exact-name uniqueness. The application always sets it (the same function as
--     `normalizeRoleName` of @qmentisai/shared); the trigger below only fills it when a row arrives without one (seed, scripts) and
--     keeps it in step when `name` changes without it;
--   * role_revisions: one immutable row per create, clone, update and delete of a custom role, written in the same transaction as the
--     change. `role_id` is a plain uuid (no foreign key) so the history outlives the role; insert-only by trigger.

-- ---- the normalisation function (mirrors normalizeRoleName in packages/shared/src/role-names.js) --------------------------------
CREATE FUNCTION qm_normalize_role_name(input text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
  IF getdatabaseencoding() <> 'UTF8' THEN
    -- a non-UTF8 database (the ephemeral test cluster is created in the C locale) has no NFKC and no Unicode ranges: ASCII only
    RETURN btrim(regexp_replace(regexp_replace(lower(upper(input)), '[\u0001-\u0008\u000e-\u001f\u007f]', '', 'g'), '[ \u0009-\u000d]+', ' ', 'g'), ' ');
  END IF;
  RETURN btrim(
    regexp_replace(
      regexp_replace(
        lower(upper(normalize(input, NFKC))),
        '[\u0001-\u0008\u000e-\u001f\u007f-\u0084\u0086-\u009f\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]',
        '', 'g'),
      '[ \u0009-\u000d\u0085\u2028\u2029]+', ' ', 'g'),
    ' ');
END;
$$;

-- ---- columns ------------------------------------------------------------------------------------------------------------------------
ALTER TABLE "roles" ADD COLUMN "version" INTEGER NOT NULL DEFAULT 1;
ALTER TABLE "roles" ADD COLUMN "name_normalized" TEXT NOT NULL DEFAULT '';
ALTER TABLE "roles" ADD CONSTRAINT "roles_version_check" CHECK ("version" >= 1);

-- backfill, then fail LOUDLY on a collision instead of renaming anything silently
UPDATE "roles" SET "name_normalized" = qm_normalize_role_name("name");
DO $$
DECLARE
  clash record;
BEGIN
  SELECT "owner_key", "name_normalized", count(*) AS n, string_agg("name", ' | ' ORDER BY "name") AS names INTO clash
    FROM "roles" GROUP BY "owner_key", "name_normalized" HAVING count(*) > 1 LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'iaa_custom_roles: % roles of owner % normalise to the same name (%): rename one of them by hand, then run the migration again',
      clash.n, clash.owner_key, clash.names;
  END IF;
  IF EXISTS (SELECT 1 FROM "roles" WHERE "name_normalized" = '') THEN
    RAISE EXCEPTION 'iaa_custom_roles: a role name normalises to an empty string: rename it by hand, then run the migration again';
  END IF;
END
$$;

DROP INDEX "roles_owner_key_name_key";
CREATE UNIQUE INDEX "roles_owner_key_name_normalized_key" ON "roles"("owner_key", "name_normalized");

CREATE FUNCTION roles_fill_name_normalized() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW."name_normalized" = '' THEN NEW."name_normalized" := qm_normalize_role_name(NEW."name"); END IF;
  ELSIF NEW."name" IS DISTINCT FROM OLD."name" AND NEW."name_normalized" = OLD."name_normalized" THEN
    NEW."name_normalized" := qm_normalize_role_name(NEW."name");
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER "roles_fill_name_normalized" BEFORE INSERT OR UPDATE OF "name" ON "roles" FOR EACH ROW EXECUTE FUNCTION roles_fill_name_normalized();

-- ---- role_revisions -----------------------------------------------------------------------------------------------------------------
CREATE TABLE "role_revisions" (
    "tenant_id" UUID NOT NULL,
    "role_id" UUID NOT NULL,
    "version" INTEGER NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "permission_keys" TEXT[] NOT NULL,
    "change_kind" TEXT NOT NULL,
    "cloned_from_role_id" UUID,
    "created_by_user_id" UUID,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "role_revisions_pkey" PRIMARY KEY ("tenant_id","role_id","version")
);

CREATE INDEX "role_revisions_created_idx" ON "role_revisions"("tenant_id", "role_id", "created_at" DESC);

ALTER TABLE "role_revisions" ADD CONSTRAINT "role_revisions_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "role_revisions" ADD CONSTRAINT "role_revisions_values_check" CHECK (
  "version" >= 1
  AND "change_kind" IN ('baseline', 'created', 'cloned', 'updated', 'deleted')
  AND char_length("name") BETWEEN 1 AND 200
  AND ("description" IS NULL OR char_length("description") <= 500)
  AND cardinality("permission_keys") <= 200
  AND ("cloned_from_role_id" IS NULL OR "change_kind" = 'cloned')
);

CREATE FUNCTION role_revisions_forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'role_revisions is insert-only (% refused)', TG_OP USING ERRCODE = 'restrict_violation';
END;
$$;
CREATE TRIGGER "role_revisions_no_update" BEFORE UPDATE ON "role_revisions" FOR EACH ROW EXECUTE FUNCTION role_revisions_forbid_change();
CREATE TRIGGER "role_revisions_no_delete" BEFORE DELETE ON "role_revisions" FOR EACH ROW EXECUTE FUNCTION role_revisions_forbid_change();
CREATE TRIGGER "role_revisions_no_truncate" BEFORE TRUNCATE ON "role_revisions" FOR EACH STATEMENT EXECUTE FUNCTION role_revisions_forbid_change();
