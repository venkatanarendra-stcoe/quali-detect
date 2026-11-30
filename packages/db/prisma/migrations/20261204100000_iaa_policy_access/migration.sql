-- Identity and Access Administration, Phase 4 (docs/modules/identity-access-admin/SPEC.md 6.2 Access, AS_BUILT_P4A.md): the ACCESS policy and
-- its DATABASE enforcement. The tables `tenant_policies` and `policy_versions` already accept domain 'access' (their CHECKs list it since
-- 20261202100000_iaa_policy_approval) and `workspace_policy_overrides` refuses it on purpose (identity and sessions are tenant-wide); nothing is
-- recreated here. The UTF8 guard of 20261203100000_iaa_policy_hardening stays in force (character counts and the domain comparison below
-- assume a UTF8 database; the migration of that name refuses any other).
--   * `qm_effective_access_limits(tenant)`: the SECOND implementation of `computeEffectivePolicy` for the Access domain
--     (packages/shared/src/policy/compute.js + access.js). The floors are hard-coded here and MUST equal packages/shared/src/policy/floors.js
--     and access.js; the security suite (IAAA equivalence check) compares both on randomised inputs, including hand-written bad rows.
--   * `qm_privileged_permission_keys()`: the privileged key list as a constant array; the suite asserts it EQUALS PRIVILEGED_PERMISSION_KEYS
--     (packages/shared/src/admin-change/constants.js), so adding a privileged key without updating this function fails the suite.
--   * BEFORE triggers (the BACKSTOP; the services check first and answer with the typed errors):
--       tenant_memberships        invited membership (INSERT as invited, or UPDATE of status INTO invited, e.g. a re-invite of a removed member):
--                                 the person's email domain must be on the effective allow list           -> `policy_email_domain_not_allowed:`
--       credential_setup_tokens   expires_at <= created_at + the effective link lifetime in hours          -> `policy_link_ttl_too_long:`
--       user_role_assignments, group_role_assignments (INSERT, and UPDATE that ACTIVATES or EXTENDS): an ACTIVE assignment of a role that holds a
--                                 privileged key needs expires_at not null and <= reference + N * 24 hours -> `policy_privileged_expiry:`
--     Each trigger raises ONLY when the effective limit is stricter than the floor default, so a tenant with no policy gets exactly the
--     behaviour and the errors it always got. Memberships created ACTIVE (platform flows such as tenant onboarding) are NOT invitations and
--     are not touched; neither is the transition invited -> active (accepting is not inviting; the service re-checks the allow list there).
-- The key `access_policy.manage` needs no migration: the catalogue is mirrored by the seed (Admin gets it through its bundle rule).
-- Existing rows are never validated: the triggers only judge NEW writes (grandfathering).

-- ---- the privileged key list (SQL twin of PRIVILEGED_PERMISSION_KEYS; the suite asserts equality) -----------------------------------------
CREATE FUNCTION qm_privileged_permission_keys() RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
  SELECT ARRAY[
    'role.manage',
    'role_assignment.manage_tenant',
    'user.manage',
    'group.manage',
    'admin_change.approve',
    'approval_policy.manage',
    'access_policy.manage'
  ]::text[]
$$;

-- ---- the effective access limits (SQL twin of computeEffectivePolicy for domain 'access'; floors hard-coded: keep equal to the JS) ---------
-- Reading rules, identical to normalizeLayerValue:
--   inviteAllowedEmailDomains (allowList): a stored JSON array; entries that are not JSON strings, not canonical domains (lowercase ASCII,
--     valid labels, at least one dot, at most 253 characters: the same pattern as CANONICAL_DOMAIN_PATTERN) are DROPPED; duplicates removed
--     (first occurrence wins); the list cut to its first 50; sorted with COLLATE "C"; empty = NULL (any domain). Anything that is not an array
--     is ignored. `clamped` when anything was dropped, or the value was ignored.
--   credentialLinkTtlHours, sessionMaxHours, sessionIdleMinutes (ceilings): clamped into [strictest, floor].
--   invitationAcceptWithinDays [1, 90] and privilegedAssignmentMaxDays [1, 365] (nullable ceilings): clamped into the range; NULL = no limit.
--   mfaRequired (reserved): never effective; a stored value other than false/null is reported as clamped.
CREATE FUNCTION qm_effective_access_limits(p_tenant uuid)
RETURNS TABLE (
  allowed_email_domains text[],
  credential_link_ttl_hours integer,
  invitation_accept_within_days integer,
  privileged_assignment_max_days integer,
  session_max_hours integer,
  session_idle_minutes integer,
  clamped_fields text[],
  tenant_policy_version integer
) LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  t jsonb; tv integer; raw jsonb; list text[]; v numeric; clamp_list text[] := ARRAY[]::text[];
BEGIN
  SELECT p."values", p."version" INTO t, tv FROM "tenant_policies" p WHERE p."tenant_id" = p_tenant AND p."domain" = 'access';

  -- inviteAllowedEmailDomains
  raw := t -> 'inviteAllowedEmailDomains';
  allowed_email_domains := NULL;
  IF raw IS NOT NULL AND jsonb_typeof(raw) <> 'null' THEN
    IF jsonb_typeof(raw) <> 'array' THEN
      clamp_list := array_append(clamp_list, 'inviteAllowedEmailDomains'::text);
    ELSE
      SELECT array_agg(f.d ORDER BY f.d COLLATE "C") INTO list FROM (
        SELECT v2.d FROM (
          SELECT e.v #>> '{}' AS d, min(e.ord) AS ord
          FROM jsonb_array_elements(raw) WITH ORDINALITY AS e(v, ord)
          WHERE jsonb_typeof(e.v) = 'string'
            AND char_length(e.v #>> '{}') <= 253
            AND (e.v #>> '{}') ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
          GROUP BY e.v #>> '{}'
        ) v2 ORDER BY v2.ord LIMIT 50
      ) f;
      IF list IS NOT NULL AND cardinality(list) > 0 THEN allowed_email_domains := list; END IF;
      IF jsonb_array_length(raw) <> COALESCE(cardinality(list), 0) THEN clamp_list := array_append(clamp_list, 'inviteAllowedEmailDomains'::text); END IF;
    END IF;
  END IF;

  -- credentialLinkTtlHours: ceiling, floor 72, strictest 1
  raw := t -> 'credentialLinkTtlHours';
  credential_link_ttl_hours := qm_policy_ceiling(72, 1, t, NULL, '{credentialLinkTtlHours}');
  IF raw IS NOT NULL AND jsonb_typeof(raw) <> 'null' THEN
    v := qm_policy_int(raw);
    IF v IS NULL OR qm_policy_clamp(v, 1, 72) <> v THEN clamp_list := array_append(clamp_list, 'credentialLinkTtlHours'::text); END IF;
  END IF;

  -- invitationAcceptWithinDays: nullable ceiling [1, 90], floor default NULL
  raw := t -> 'invitationAcceptWithinDays';
  invitation_accept_within_days := NULL;
  IF raw IS NOT NULL AND jsonb_typeof(raw) <> 'null' THEN
    v := qm_policy_int(raw);
    IF v IS NULL THEN clamp_list := array_append(clamp_list, 'invitationAcceptWithinDays'::text);
    ELSE
      invitation_accept_within_days := qm_policy_clamp(v, 1, 90)::integer;
      IF qm_policy_clamp(v, 1, 90) <> v THEN clamp_list := array_append(clamp_list, 'invitationAcceptWithinDays'::text); END IF;
    END IF;
  END IF;

  -- privilegedAssignmentMaxDays: nullable ceiling [1, 365], floor default NULL
  raw := t -> 'privilegedAssignmentMaxDays';
  privileged_assignment_max_days := NULL;
  IF raw IS NOT NULL AND jsonb_typeof(raw) <> 'null' THEN
    v := qm_policy_int(raw);
    IF v IS NULL THEN clamp_list := array_append(clamp_list, 'privilegedAssignmentMaxDays'::text);
    ELSE
      privileged_assignment_max_days := qm_policy_clamp(v, 1, 365)::integer;
      IF qm_policy_clamp(v, 1, 365) <> v THEN clamp_list := array_append(clamp_list, 'privilegedAssignmentMaxDays'::text); END IF;
    END IF;
  END IF;

  -- sessionMaxHours (floor 8, strictest 1) and sessionIdleMinutes (floor 60, strictest 5): stored, not enforced anywhere
  raw := t -> 'sessionMaxHours';
  session_max_hours := qm_policy_ceiling(8, 1, t, NULL, '{sessionMaxHours}');
  IF raw IS NOT NULL AND jsonb_typeof(raw) <> 'null' THEN
    v := qm_policy_int(raw);
    IF v IS NULL OR qm_policy_clamp(v, 1, 8) <> v THEN clamp_list := array_append(clamp_list, 'sessionMaxHours'::text); END IF;
  END IF;
  raw := t -> 'sessionIdleMinutes';
  session_idle_minutes := qm_policy_ceiling(60, 5, t, NULL, '{sessionIdleMinutes}');
  IF raw IS NOT NULL AND jsonb_typeof(raw) <> 'null' THEN
    v := qm_policy_int(raw);
    IF v IS NULL OR qm_policy_clamp(v, 5, 60) <> v THEN clamp_list := array_append(clamp_list, 'sessionIdleMinutes'::text); END IF;
  END IF;

  -- mfaRequired (reserved): never honoured; anything but false / null is reported
  raw := t -> 'mfaRequired';
  IF raw IS NOT NULL AND jsonb_typeof(raw) <> 'null' AND raw <> 'false'::jsonb THEN clamp_list := array_append(clamp_list, 'mfaRequired'::text); END IF;

  clamped_fields := clamp_list;
  tenant_policy_version := tv;
  RETURN NEXT;
END;
$$;

-- ---- invitation email domain (tenant_memberships) ------------------------------------------------------------------------------------------
-- The domain is the second `@` part of the person's stored email, lowercased for ASCII letters ONLY (a lookalike letter such as the Kelvin
-- sign never folds onto an allowed domain), compared EXACTLY to the allow list (a subdomain is a different domain).
CREATE FUNCTION guard_membership_invite_policy() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  allowed text[]; dom text;
BEGIN
  IF NEW."status" <> 'invited' THEN RETURN NEW; END IF;
  IF TG_OP = 'UPDATE' AND OLD."status" = 'invited' THEN RETURN NEW; END IF;
  SELECT l.allowed_email_domains INTO allowed FROM qm_effective_access_limits(NEW."tenant_id") l;
  IF allowed IS NULL THEN RETURN NEW; END IF;
  SELECT translate(split_part(u."email", '@', 2), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz') INTO dom FROM "users" u WHERE u."id" = NEW."user_id";
  IF dom IS NULL OR NOT (dom = ANY (allowed)) THEN
    RAISE EXCEPTION 'policy_email_domain_not_allowed: the address is not on a domain the organization allows' USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER "tenant_memberships_invite_policy" BEFORE INSERT OR UPDATE OF "status" ON "tenant_memberships" FOR EACH ROW EXECUTE FUNCTION guard_membership_invite_policy();

-- ---- credential link lifetime (credential_setup_tokens) ------------------------------------------------------------------------------------
-- The static CHECK (expires_at <= created_at + 7 days) stays the floor; the trigger raises only when the effective lifetime is below 72 hours.
CREATE FUNCTION guard_credential_token_policy() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  ttl integer;
BEGIN
  SELECT l.credential_link_ttl_hours INTO ttl FROM qm_effective_access_limits(NEW."tenant_id") l;
  IF ttl < 72 AND NEW."expires_at" > NEW."created_at" + ttl * interval '1 hour' THEN
    RAISE EXCEPTION 'policy_link_ttl_too_long: the link may be valid for at most % hours', ttl USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER "credential_setup_tokens_policy" BEFORE INSERT ON "credential_setup_tokens" FOR EACH ROW EXECUTE FUNCTION guard_credential_token_policy();

-- ---- privileged assignment expiry (user_role_assignments and group_role_assignments) --------------------------------------------------------
-- Applies to an ACTIVE assignment whose role (a built-in role, or a role of THIS tenant) holds a key of qm_privileged_permission_keys().
-- INSERT: judged against GREATEST(created_at, now()). UPDATE: only when it ACTIVATES (status becomes active) or EXTENDS (expiry later or
-- removed), against GREATEST(updated_at, now()); a suspend, a revoke path and a shortening are never refused. N days are N * 24 hours of
-- absolute time, as everywhere since Phase 3D. Existing rows are grandfathered (never re-judged).
CREATE FUNCTION guard_assignment_privileged_expiry() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  max_days integer; ref timestamptz;
BEGIN
  IF NEW."status" <> 'active' THEN RETURN NEW; END IF;
  -- The automatic owner assignment of a NEW workspace (workspaces service, same transaction) marks itself with a transaction-local setting and is
  -- exempt: every workspace keeps its administrator whatever the policy says. Nothing else sets it; it applies to workspace-scope rows only.
  IF NEW."scope_type" = 'workspace' AND current_setting('qm.assignment_exempt', true) = 'workspace_owner' THEN RETURN NEW; END IF;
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
CREATE TRIGGER "user_role_assignments_privileged_expiry" BEFORE INSERT OR UPDATE OF "status", "expires_at" ON "user_role_assignments" FOR EACH ROW EXECUTE FUNCTION guard_assignment_privileged_expiry();
CREATE TRIGGER "group_role_assignments_privileged_expiry" BEFORE INSERT OR UPDATE OF "status", "expires_at" ON "group_role_assignments" FOR EACH ROW EXECUTE FUNCTION guard_assignment_privileged_expiry();
