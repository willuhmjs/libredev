-- libredev baseline, part 1 of 2: core (identity, auth, templates, workspaces, provisioning, agents)
--
-- Conventions (spec 01 "Global conventions", as amended for v1):
--   * id uuid PRIMARY KEY DEFAULT uuidv7() everywhere a surrogate key exists.
--   * created_at / updated_at timestamptz NOT NULL DEFAULT now().
--   * Soft delete is a nullable deleted_at timestamptz, never a boolean flag.
--     Active-row uniqueness uses partial unique indexes with WHERE deleted_at IS NULL.
--   * No foreign keys in v1 (0001): referential integrity is enforced by the
--     control plane, which keeps hot write paths free of lock coupling and lets
--     audit-style rows survive hard deletes. A later 0003+ may add FKs once
--     query patterns settle. Column names still follow <singular>_id.
--   * No triggers in v1: updated_at DEFAULT now() covers inserts; the control
--     plane maintains updated_at in its UPDATE statements. set_updated_at()
--     triggers are a v1.x note.
--   * Enums are Postgres enums named <table>_<column>; TEXT + CHECK is used
--     where the spec calls for open vocabularies (method, stage, level, kind).
--   * Durations and TTLs are bigint milliseconds with an _ms suffix.
--   * Optional times are NULL; no zero-date sentinels.
--   * No organization-scoped row is created without organization_id NOT NULL.

-- ---------------------------------------------------------------------------
-- Portable uuidv7(): PG17-safe, no extension, no PG18 dependency.
-- 48-bit big-endian unix milliseconds, then 74 random bits with the version
-- nibble (7) and RFC 9562 variant bits stamped over the random material.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION uuidv7() RETURNS uuid
LANGUAGE plpgsql VOLATILE
AS $fn$
DECLARE
  v_time  bytea := decode(lpad(to_hex(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint), 12, '0'), 'hex');
  v_rand  bytea := substring(decode(replace(gen_random_uuid()::text, '-', ''), 'hex') FROM 1 FOR 10);
  v_bytes bytea := v_time || v_rand;
BEGIN
  v_bytes := set_byte(v_bytes, 6, (get_byte(v_bytes, 6) & 15) | 112); -- version 7
  v_bytes := set_byte(v_bytes, 8, (get_byte(v_bytes, 8) & 63) | 128); -- variant 10x
  RETURN encode(v_bytes, 'hex')::uuid;
END;
$fn$;

COMMENT ON FUNCTION uuidv7() IS
  'Time-ordered UUIDv7 generator. Postgres 17 portable; the server assigns all entity ids (spec 16).';

-- ===========================================================================
-- Domain: identity
-- ===========================================================================

CREATE TYPE user_status AS ENUM ('dormant', 'active', 'suspended');

CREATE TABLE users (
  id               uuid PRIMARY KEY DEFAULT uuidv7(),
  username         text NOT NULL,
  email            text NOT NULL DEFAULT '',
  name             text NOT NULL DEFAULT '',
  hashed_password  bytea,
  avatar_url       text NOT NULL DEFAULT '',
  status           user_status NOT NULL DEFAULT 'dormant',
  quiet_hours_cron text NOT NULL DEFAULT '',
  last_seen_at     timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  deleted_at       timestamptz,
  CONSTRAINT users_username_min_len CHECK (length(username) >= 1)
);

COMMENT ON COLUMN users.hashed_password IS
  'argon2id PHC encoding. NULL means the account authenticates via an external identity only.';
COMMENT ON COLUMN users.deleted_at IS
  'Soft delete. Hard deletes happen in a later scrub; active uniqueness is partial on deleted_at IS NULL.';

CREATE UNIQUE INDEX users_username_active ON users (lower(username)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX users_email_active    ON users (lower(email))    WHERE deleted_at IS NULL AND email <> '';

CREATE TABLE user_status_changes (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id    uuid NOT NULL,
  new_status user_status NOT NULL,
  changed_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE user_status_changes IS
  'Append-only trail of users.status transitions. No FKs in v1; user_id joins are app-enforced.';

CREATE INDEX user_status_changes_user_time ON user_status_changes (user_id, changed_at DESC);

CREATE TABLE organizations (
  id                   uuid PRIMARY KEY DEFAULT uuidv7(),
  name                 text NOT NULL,
  display_name         text NOT NULL DEFAULT '',
  description          text NOT NULL DEFAULT '',
  icon                 text NOT NULL DEFAULT '',
  is_default           boolean NOT NULL DEFAULT false,
  default_member_roles text[] NOT NULL DEFAULT '{}',
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  deleted_at           timestamptz
);

CREATE UNIQUE INDEX organizations_name_active    ON organizations (lower(name)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX organizations_single_default ON organizations (is_default)  WHERE is_default;

CREATE TABLE organization_members (
  user_id         uuid NOT NULL,
  organization_id uuid NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, organization_id)
);

CREATE INDEX organization_members_org ON organization_members (organization_id);

CREATE TYPE group_source AS ENUM ('user', 'oidc');

CREATE TABLE groups (
  id               uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id  uuid NOT NULL,
  name             text NOT NULL,
  display_name     text NOT NULL DEFAULT '',
  avatar_url       text NOT NULL DEFAULT '',
  source           group_source NOT NULL DEFAULT 'user',
  quota_allowance_ms bigint NOT NULL DEFAULT 0,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  deleted_at       timestamptz,
  CONSTRAINT groups_quota_allowance CHECK (quota_allowance_ms >= 0)
);

CREATE UNIQUE INDEX groups_name_active ON groups (organization_id, lower(name)) WHERE deleted_at IS NULL;

CREATE TABLE group_members (
  user_id  uuid NOT NULL,
  group_id uuid NOT NULL,
  PRIMARY KEY (user_id, group_id)
);

CREATE INDEX group_members_group ON group_members (group_id);

CREATE TABLE roles (
  id               uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id  uuid,
  name             text NOT NULL,
  display_name     text NOT NULL DEFAULT '',
  site_permissions jsonb NOT NULL DEFAULT '[]',
  org_permissions  jsonb NOT NULL DEFAULT '[]',
  user_permissions jsonb NOT NULL DEFAULT '[]',
  is_system        boolean NOT NULL DEFAULT false,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  deleted_at       timestamptz,
  CONSTRAINT roles_site_perms_object    CHECK (jsonb_typeof(site_permissions) = 'array'),
  CONSTRAINT roles_org_perms_object     CHECK (jsonb_typeof(org_permissions) = 'array'),
  CONSTRAINT roles_user_perms_object    CHECK (jsonb_typeof(user_permissions) = 'array')
);

COMMENT ON COLUMN roles.organization_id IS
  'NULL means a site-scope role. Custom roles merge with builtin roles as rows here (spec 03).';
COMMENT ON COLUMN roles.is_system IS
  'True for builtin roles the UI and API refuse to delete or edit.';

CREATE UNIQUE INDEX roles_scope_name_active
  ON roles (COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(name))
  WHERE deleted_at IS NULL;

CREATE TABLE role_assignments (
  role_id         uuid NOT NULL,
  user_id         uuid NOT NULL,
  organization_id uuid NOT NULL,
  PRIMARY KEY (role_id, user_id, organization_id)
);

COMMENT ON TABLE role_assignments IS
  'Replaces role name arrays on users and memberships. organization_id is the assignment scope.';

CREATE INDEX role_assignments_user ON role_assignments (user_id);
CREATE INDEX role_assignments_org  ON role_assignments (organization_id);

CREATE TABLE role_grants (
  role_id       uuid NOT NULL,
  level         text NOT NULL CHECK (level IN ('site', 'org', 'org_member', 'user')),
  effect        text NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow', 'deny')),
  resource_type text NOT NULL,
  action        text NOT NULL
);

COMMENT ON TABLE role_grants IS
  'Permission and assignment-ladder data for roles (spec 03, spec 26 DB4); permissions are rows, not enums.';

CREATE INDEX role_grants_role ON role_grants (role_id);

-- ===========================================================================
-- Domain: auth
-- ===========================================================================

CREATE TYPE api_key_kind AS ENUM ('session', 'personal', 'provisioner', 'oauth_app');

CREATE TABLE api_keys (
  token_id      text PRIMARY KEY,
  kind          api_key_kind NOT NULL,
  user_id       uuid NOT NULL,
  hashed_secret bytea NOT NULL CHECK (length(hashed_secret) > 0),
  name          text NOT NULL DEFAULT '',
  scopes        text[] NOT NULL DEFAULT '{}',
  expires_at    timestamptz NOT NULL,
  last_used_at  timestamptz NOT NULL DEFAULT now(),
  ip_address    inet NOT NULL DEFAULT '0.0.0.0',
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE api_keys IS
  'Single credential store for sessions, personal access tokens, provisioner keys and OAuth2 app tokens. '
  'Token layout ldv_<type>_<id12>_<secret32> with types at, pat, pr, oat (spec 22 section 3.8). '
  'Agent tokens are never rows here; they live on workspace_agents.auth_token_hash.';
COMMENT ON COLUMN api_keys.token_id IS
  'Opaque url-safe random id (the id12 segment); not a uuid and never derived from the secret.';
COMMENT ON COLUMN api_keys.hashed_secret IS
  'HMAC(k_tok, secret) over the 32-byte secret segment, constant-time compared (spec 10, spec 18). '
  'The raw secret is shown exactly once at creation.';

CREATE INDEX api_keys_user ON api_keys (user_id);
CREATE UNIQUE INDEX api_keys_user_name_active ON api_keys (user_id, name) WHERE kind = 'personal' AND name <> '';

CREATE TABLE one_time_keys (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  hashed_secret text NOT NULL,
  reason        text NOT NULL CHECK (reason IN ('password_reset', 'login_code')),
  ip_address    inet,
  expires_at    timestamptz NOT NULL,
  used_at       timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);

COMMENT ON COLUMN one_time_keys.hashed_secret IS
  'argon2id hash of a 6-digit numeric passcode or login code (low-entropy material, spec 10).';
COMMENT ON COLUMN one_time_keys.used_at IS
  'Single use: set on consumption; a code with used_at set never verifies again.';

CREATE INDEX one_time_keys_expiry ON one_time_keys (expires_at);

CREATE TABLE user_identities (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id             uuid NOT NULL,
  method              text NOT NULL,
  issuer              text NOT NULL DEFAULT '',
  external_id         text NOT NULL DEFAULT '',
  oauth_access_token  text NOT NULL DEFAULT '',
  oauth_refresh_token text NOT NULL DEFAULT '',
  oauth_expiry        timestamptz,
  claims              jsonb NOT NULL DEFAULT '{}',
  linked_at           timestamptz NOT NULL DEFAULT now(),
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE user_identities IS
  'External auth identities (OIDC and friends) linked to users. method is password, oidc, github and so on. '
  'Email-based auto-linking is refused by design; admins bind identities explicitly (spec 10).';
COMMENT ON COLUMN user_identities.external_id IS
  'Provider subject (OIDC sub). Unique per method and issuer while non-empty.';
COMMENT ON COLUMN user_identities.oauth_refresh_token IS
  'Envelope-encrypted at rest via the encryption_keys keyring (spec 18).';

CREATE UNIQUE INDEX user_identities_external
  ON user_identities (method, issuer, external_id) WHERE external_id <> '';
CREATE INDEX user_identities_user ON user_identities (user_id);

CREATE TABLE user_security (
  user_id        uuid PRIMARY KEY,
  totp_secret    text NOT NULL DEFAULT '',
  totp_enabled_at timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE user_security IS
  'Per-user second-factor state (spec 10 MFA surface, R-later handlers). One row per user that enrolled.';
COMMENT ON COLUMN user_security.totp_secret IS
  'Envelope-encrypted TOTP seed; empty string means not enrolled. Encryption via encryption_keys.';

CREATE TABLE user_recovery_codes (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id     uuid NOT NULL,
  hashed_code bytea NOT NULL,
  used_at     timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);

COMMENT ON COLUMN user_recovery_codes.hashed_code IS
  'argon2id hash of a single-use recovery code issued alongside TOTP enrollment (spec 10).';

CREATE INDEX user_recovery_codes_user ON user_recovery_codes (user_id) WHERE used_at IS NULL;

CREATE TABLE user_passkeys (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id       uuid NOT NULL,
  credential_id bytea NOT NULL,
  public_key    bytea NOT NULL,
  nickname      text NOT NULL,
  transports    jsonb NOT NULL DEFAULT '[]',
  discoverable  boolean NOT NULL DEFAULT true,
  sign_count    bigint NOT NULL DEFAULT 0,
  last_used_at  timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT user_passkeys_transports CHECK (jsonb_typeof(transports) = 'array')
);

COMMENT ON TABLE user_passkeys IS
  'WebAuthn credentials (spec 10). Discoverable keys are required so usernameless login works.';
COMMENT ON COLUMN user_passkeys.credential_id IS
  'Raw credential id bytes from the attestation; unique across the deployment.';

CREATE UNIQUE INDEX user_passkeys_credential ON user_passkeys (credential_id);
CREATE INDEX user_passkeys_user ON user_passkeys (user_id);

CREATE TABLE encryption_keys (
  feature    text NOT NULL,
  sequence   integer NOT NULL,
  secret     text,
  starts_at  timestamptz NOT NULL,
  deletes_at timestamptz,
  PRIMARY KEY (feature, sequence)
);

COMMENT ON TABLE encryption_keys IS
  'Envelope-encryption keyring (spec 18). Rows are versioned key material per feature; '
  'secret is itself wrapped by the deployment root key and NULL after rotation retires it.';
COMMENT ON COLUMN encryption_keys.feature IS
  'Keyring name, for example session_token, app_shared_secret, mesh_state, user_identity_oauth.';

-- ===========================================================================
-- Domain: templates
-- ===========================================================================

CREATE TYPE provisioner_type AS ENUM ('echo', 'terraform');

-- Defined here because templates.max_port_sharing needs it; the apps domain (0002) reuses it.
CREATE TYPE app_sharing_level AS ENUM ('owner', 'authenticated', 'organization', 'public');

CREATE TABLE templates (
  id                          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id             uuid NOT NULL,
  name                        text NOT NULL,
  display_name                text NOT NULL DEFAULT '',
  description                 text NOT NULL DEFAULT '',
  icon                        text NOT NULL DEFAULT '',
  provisioner                 provisioner_type NOT NULL,
  active_version_id           uuid,
  created_by                  uuid NOT NULL,
  default_ttl_ms              bigint NOT NULL DEFAULT 604800000,
  autostop_warn_ms            bigint NOT NULL DEFAULT 0,
  failure_ttl_ms              bigint NOT NULL DEFAULT 0,
  dormant_after_ms            bigint NOT NULL DEFAULT 0,
  auto_delete_when_dormant_ms bigint NOT NULL DEFAULT 0,
  activity_bump_ms            bigint NOT NULL DEFAULT 3600000,
  require_active_version      boolean NOT NULL DEFAULT false,
  allow_user_autostart        boolean NOT NULL DEFAULT true,
  allow_user_autostop         boolean NOT NULL DEFAULT true,
  allow_user_cancel_jobs      boolean NOT NULL DEFAULT true,
  allow_renames               boolean NOT NULL DEFAULT false,
  max_port_sharing            app_sharing_level NOT NULL DEFAULT 'owner',
  deprecated_reason           text NOT NULL DEFAULT '',
  user_acl                    jsonb NOT NULL DEFAULT '{}',
  group_acl                   jsonb NOT NULL DEFAULT '{}',
  created_at                  timestamptz NOT NULL DEFAULT now(),
  updated_at                  timestamptz NOT NULL DEFAULT now(),
  deleted_at                  timestamptz,
  CONSTRAINT templates_user_acl_object  CHECK (jsonb_typeof(user_acl) = 'object'),
  CONSTRAINT templates_group_acl_object CHECK (jsonb_typeof(group_acl) = 'object')
);

COMMENT ON COLUMN templates.active_version_id IS
  'Points at template_versions.id; left unresolved in v1 so this table can exist first. Set via app logic.';
COMMENT ON COLUMN templates.user_acl IS
  'Subject-id to level map interpreted by the control plane authz layer, not joined in SQL.';

CREATE UNIQUE INDEX templates_org_name_active ON templates (organization_id, lower(name)) WHERE deleted_at IS NULL;
CREATE INDEX templates_org ON templates (organization_id) WHERE deleted_at IS NULL;

CREATE TABLE template_versions (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  template_id     uuid,
  organization_id uuid NOT NULL,
  name            text NOT NULL,
  message         text NOT NULL DEFAULT '',
  readme          text NOT NULL DEFAULT '',
  created_by      uuid NOT NULL,
  import_job_id   uuid NOT NULL,
  archived        boolean NOT NULL DEFAULT false,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (template_id, name)
);

COMMENT ON COLUMN template_versions.import_job_id IS
  'provisioner_jobs.id that produced this version (job_type template_version_import).';

CREATE INDEX template_versions_template ON template_versions (template_id);

CREATE TABLE template_version_parameters (
  template_version_id uuid NOT NULL,
  name                text NOT NULL,
  description         text NOT NULL DEFAULT '',
  schema              jsonb NOT NULL,
  display_name        text NOT NULL DEFAULT '',
  display_order       integer NOT NULL DEFAULT 0,
  icon                text NOT NULL DEFAULT '',
  PRIMARY KEY (template_version_id, name),
  CONSTRAINT template_version_parameters_schema_object CHECK (jsonb_typeof(schema) = 'object')
);

COMMENT ON COLUMN template_version_parameters.schema IS
  'One JSON Schema per parameter with the x-libredev extension (spec 04): form, icon, required, '
  'mutable, ephemeral, sensitive, options, monotonic. Validated by the control plane with the jsonschema crate.';

CREATE TABLE template_version_plans (
  template_version_id uuid PRIMARY KEY,
  cached_plan         jsonb NOT NULL DEFAULT '{}',
  engine_version      text NOT NULL DEFAULT ''
);

COMMENT ON TABLE template_version_plans IS
  'Narrow cache of the provisioner plan for a template version (plan JSON plus engine version string).';

CREATE TABLE template_presets (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  template_version_id uuid NOT NULL,
  name                text NOT NULL,
  description         text NOT NULL DEFAULT '',
  icon                text NOT NULL DEFAULT '',
  is_default          boolean NOT NULL DEFAULT false,
  desired_instances   integer,
  invalidate_after_ms bigint NOT NULL DEFAULT 0,
  schedule_cron       text NOT NULL DEFAULT '',
  schedule_timezone   text NOT NULL DEFAULT '',
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (template_version_id, name),
  CONSTRAINT template_presets_invalidate CHECK (invalidate_after_ms >= 0)
);

COMMENT ON TABLE template_presets IS
  'Parameter bundles users pick at create time (decision F4). Final baseline DDL; matching logic lands in R4.';

CREATE UNIQUE INDEX presets_single_default ON template_presets (template_version_id) WHERE is_default;

CREATE TABLE template_preset_parameters (
  id        uuid PRIMARY KEY DEFAULT uuidv7(),
  preset_id uuid NOT NULL,
  name      text NOT NULL,
  value     text NOT NULL,
  UNIQUE (preset_id, name)
);

CREATE TABLE workspace_tags (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  name         text NOT NULL,
  display_name text NOT NULL DEFAULT '',
  icon         text NOT NULL DEFAULT '',
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE workspace_tags IS
  'Deployment-wide tag vocabulary (spec 22 section 3.6 keep-list); workspaces attach tags via app logic.';

CREATE UNIQUE INDEX workspace_tags_name ON workspace_tags (lower(name));

-- ===========================================================================
-- Domain: workspaces
-- ===========================================================================

CREATE TYPE workspace_transition AS ENUM ('start', 'stop', 'delete');
CREATE TYPE workspace_update_policy AS ENUM ('manual', 'automatic');
CREATE TYPE build_reason AS ENUM ('initiator', 'autostart', 'autostop', 'dormancy', 'failed_stop',
                                  'autodelete', 'dashboard', 'cli', 'ssh_connection', 'app_connection');
CREATE TYPE build_deadline_reason AS ENUM ('build', 'activity', 'user_changed', 'autostop_disabled',
                                           'template_schedule');

CREATE TABLE workspaces (
  id                 uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id    uuid NOT NULL,
  owner_id           uuid NOT NULL,
  template_id        uuid NOT NULL,
  name               text NOT NULL,
  autostart_cron     text,
  auto_stop_ttl_ms   bigint,
  update_policy      workspace_update_policy NOT NULL DEFAULT 'manual',
  last_used_at       timestamptz NOT NULL DEFAULT now(),
  next_start_at      timestamptz,
  dormant_at         timestamptz,
  deleting_at        timestamptz,
  favorite           boolean NOT NULL DEFAULT false,
  lock_autostart     boolean NOT NULL DEFAULT false,
  lock_autostop      boolean NOT NULL DEFAULT false,
  lock_updates       boolean NOT NULL DEFAULT false,
  preset_id          uuid,
  is_prebuild        boolean NOT NULL DEFAULT false,
  is_prebuild_claim  boolean NOT NULL DEFAULT false,
  prebuild_count     integer NOT NULL DEFAULT 0,
  user_acl           jsonb NOT NULL DEFAULT '{}',
  group_acl          jsonb NOT NULL DEFAULT '{}',
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  deleted_at         timestamptz,
  CONSTRAINT workspaces_user_acl_object  CHECK (jsonb_typeof(user_acl) = 'object'),
  CONSTRAINT workspaces_group_acl_object CHECK (jsonb_typeof(group_acl) = 'object'),
  CONSTRAINT workspaces_prebuild_count CHECK (prebuild_count >= 0)
);

COMMENT ON COLUMN workspaces.preset_id IS
  'template_presets.id the workspace was created from (decision F4); NULL when parameters were picked free-form.';
COMMENT ON COLUMN workspaces.is_prebuild IS
  'True for pre-started pool instances not yet owned by a user; flipped false with is_prebuild_claim on claim.';
COMMENT ON COLUMN workspaces.prebuild_count IS
  'Desired standing pool size set by the template author on a normal workspace; the pool scheduler reconciles toward it.';
COMMENT ON COLUMN workspaces.dormant_at IS
  'When the dormancy sweeper marked the workspace dormant; NULL means not dormant.';

CREATE UNIQUE INDEX workspaces_owner_name_active ON workspaces (owner_id, lower(name)) WHERE deleted_at IS NULL;
CREATE INDEX workspaces_template ON workspaces (template_id) WHERE deleted_at IS NULL;
CREATE INDEX workspaces_org      ON workspaces (organization_id) WHERE deleted_at IS NULL;

CREATE TABLE workspace_builds (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  workspace_id        uuid NOT NULL,
  template_version_id uuid NOT NULL,
  build_number        integer NOT NULL,
  transition          workspace_transition NOT NULL,
  initiator_id        uuid NOT NULL,
  preset_id           uuid,
  reason              build_reason NOT NULL DEFAULT 'initiator',
  job_id              uuid NOT NULL,
  provisioner_state   bytea,
  deadline_at         timestamptz,
  max_deadline_at     timestamptz,
  deadline_reason     build_deadline_reason,
  deadline_changed_at timestamptz,
  deadline_changed_by uuid,
  daily_cost_ms       integer NOT NULL DEFAULT 0,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, build_number),
  CONSTRAINT workspace_builds_number CHECK (build_number >= 1)
);

COMMENT ON COLUMN workspace_builds.provisioner_state IS
  'Provisioner state blob, encrypted at rest via the encryption_keys keyring.';
COMMENT ON COLUMN workspace_builds.job_id IS
  'provisioner_jobs.id driving this build.';

CREATE INDEX workspace_builds_job ON workspace_builds (job_id);

CREATE TABLE workspace_build_parameters (
  workspace_build_id uuid NOT NULL,
  name               text NOT NULL,
  value              text NOT NULL,
  PRIMARY KEY (workspace_build_id, name)
);

COMMENT ON COLUMN workspace_build_parameters.value IS
  'Sensitive parameter values are envelope-encrypted at rest and never returned by the API after the build (spec 04).';

CREATE TABLE workspace_schedule_locks (
  workspace_id uuid NOT NULL,
  weekday      smallint NOT NULL CHECK (weekday BETWEEN 0 AND 6),
  autostart    boolean NOT NULL DEFAULT false,
  autostop     boolean NOT NULL DEFAULT false,
  updates      boolean NOT NULL DEFAULT false,
  PRIMARY KEY (workspace_id, weekday)
);

COMMENT ON TABLE workspace_schedule_locks IS
  'Per-weekday schedule locks (spec 05); the booleans on workspaces cover the all-days coarse lock.';

CREATE TABLE workspace_shared_users (
  workspace_id uuid NOT NULL,
  user_id      uuid NOT NULL,
  PRIMARY KEY (workspace_id, user_id)
);

CREATE INDEX workspace_shared_users_user ON workspace_shared_users (user_id);

CREATE TABLE workspace_shared_groups (
  workspace_id uuid NOT NULL,
  group_id     uuid NOT NULL,
  PRIMARY KEY (workspace_id, group_id)
);

CREATE INDEX workspace_shared_groups_group ON workspace_shared_groups (group_id);

CREATE TYPE prebuild_instance_state AS ENUM ('building', 'ready', 'claimed', 'discarded');

CREATE TABLE prebuild_pools (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  template_id     uuid NOT NULL,
  preset_id       uuid NOT NULL,
  min_ready       integer NOT NULL DEFAULT 0 CHECK (min_ready >= 0),
  max_ready       integer NOT NULL DEFAULT 0 CHECK (max_ready >= min_ready),
  schedule_cron   text NOT NULL DEFAULT '',
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz
);

COMMENT ON TABLE prebuild_pools IS
  'Ready-instance sizing per template preset (decision F4). Final baseline DDL; scheduling implements in R4.';

CREATE UNIQUE INDEX prebuild_pools_template_preset_active
  ON prebuild_pools (template_id, preset_id) WHERE deleted_at IS NULL;

CREATE TABLE prebuild_instances (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  pool_id      uuid NOT NULL,
  workspace_id uuid NOT NULL,
  state        prebuild_instance_state NOT NULL DEFAULT 'building',
  claimed_by   uuid,
  claimed_at   timestamptz,
  expires_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

COMMENT ON COLUMN prebuild_instances.expires_at IS
  'Pool recycles stale ready instances past this time; claim flow clears it (R4).';

CREATE INDEX prebuild_instances_pool_ready ON prebuild_instances (pool_id, created_at) WHERE state = 'ready';

CREATE TABLE quota_policies (
  owner_id        uuid NOT NULL,
  organization_id uuid NOT NULL,
  allowance_ms    bigint NOT NULL DEFAULT 0,
  consumed_ms     bigint NOT NULL DEFAULT 0,
  fence_version   bigint NOT NULL DEFAULT 0,
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (owner_id, organization_id)
);

COMMENT ON TABLE quota_policies IS
  'Uptime-millisecond quota per owner and organization (decision F5). Build-time enforcement implements in R3.';
COMMENT ON COLUMN quota_policies.fence_version IS
  'Optimistic-concurrency token: build-time checks UPDATE ... WHERE fence_version = $n to serialize consumption.';

CREATE TABLE workspace_usage_pings (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  workspace_id uuid NOT NULL,
  agent_id     uuid,
  user_id      uuid,
  pinged_at    timestamptz NOT NULL DEFAULT now(),
  meta         jsonb NOT NULL DEFAULT '{}'
);

COMMENT ON TABLE workspace_usage_pings IS
  'Hot write path behind POST /workspaces/{id}/usage (decision F5). Deliberately keyless of joins: '
  'ids stay even after workspaces are hard-deleted, and the table is a range-partition candidate.';

CREATE INDEX workspace_usage_pings_ws_time ON workspace_usage_pings (workspace_id, pinged_at DESC);

CREATE TABLE usage_rollups (
  workspace_id    uuid NOT NULL,
  organization_id uuid NOT NULL,
  day             date NOT NULL,
  active_ms       bigint NOT NULL DEFAULT 0,
  ping_count      bigint NOT NULL DEFAULT 0,
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, day)
);

COMMENT ON TABLE usage_rollups IS
  'Daily quota consumption and insights input rolled up from workspace_usage_pings by the usage sweeper.';

CREATE INDEX usage_rollups_org_day ON usage_rollups (organization_id, day);

-- ===========================================================================
-- Domain: provisioning
-- ===========================================================================

CREATE TYPE provisioner_job_type AS ENUM ('template_version_import', 'workspace_build',
                                          'template_version_dry_run');
CREATE TYPE provisioner_job_status AS ENUM ('pending', 'running', 'succeeded', 'canceling', 'canceled',
                                            'failed', 'unknown');
CREATE TYPE log_level AS ENUM ('trace', 'debug', 'info', 'warn', 'error');

CREATE TABLE provisioner_jobs (
  id                uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id   uuid NOT NULL,
  initiator_id      uuid NOT NULL,
  job_type          provisioner_job_type NOT NULL,
  provisioner       provisioner_type NOT NULL,
  tags              jsonb NOT NULL DEFAULT '{}',
  input             jsonb NOT NULL,
  state_file_id     uuid,
  worker_id         uuid,
  lease_expires_at  timestamptz,
  lease_owner_token text NOT NULL DEFAULT '',
  started_at        timestamptz,
  canceled_at       timestamptz,
  completed_at      timestamptz,
  error             text NOT NULL DEFAULT '',
  error_code        text NOT NULL DEFAULT '',
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  status provisioner_job_status GENERATED ALWAYS AS (
    CASE
      WHEN completed_at IS NOT NULL THEN
        CASE WHEN canceled_at IS NOT NULL THEN 'canceled'::provisioner_job_status
             WHEN error <> '' THEN 'failed'::provisioner_job_status
             ELSE 'succeeded'::provisioner_job_status END
      WHEN canceled_at IS NOT NULL THEN 'canceling'::provisioner_job_status
      WHEN started_at IS NOT NULL THEN 'running'::provisioner_job_status
      ELSE 'pending'::provisioner_job_status END
  ) STORED
);

COMMENT ON COLUMN provisioner_jobs.status IS
  'STORED generated column over the timestamps (spec 26 P3): indexable and transactionally consistent. '
  'The DB never emits unknown; that value is a wire-side serde fallback only.';
COMMENT ON COLUMN provisioner_jobs.lease_expires_at IS
  'Claim lease from spec 06 (default 90s); renew happens on UpdateJob.';
COMMENT ON COLUMN provisioner_jobs.lease_owner_token IS
  'Unguessable token returned at claim time; only its holder may CompleteJob or FailJob.';
COMMENT ON COLUMN provisioner_jobs.state_file_id IS
  'blobs.id for plan and state payloads.';

CREATE INDEX provisioner_jobs_pending ON provisioner_jobs (job_type, organization_id)
  WHERE started_at IS NULL AND completed_at IS NULL;
CREATE INDEX provisioner_jobs_worker ON provisioner_jobs (worker_id, completed_at DESC);

CREATE TABLE provisioners (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  name            text NOT NULL,
  provisioners    provisioner_type[] NOT NULL,
  tags            jsonb NOT NULL DEFAULT '{}',
  version         text NOT NULL DEFAULT '',
  api_version     text NOT NULL DEFAULT '1.0',
  node_id         uuid,
  last_seen_at    timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE provisioners IS
  'Registered provisioner daemons (spec 22 section 3.6 renames the daemon table to provisioners). '
  'Status offline, idle, busy is computed from lease and job state, not stored.';

CREATE UNIQUE INDEX provisioners_org_name ON provisioners (organization_id, name);

CREATE TABLE provisioner_keys (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  name            text NOT NULL,
  hashed_secret   bytea NOT NULL,
  tags            jsonb NOT NULL DEFAULT '{}',
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX provisioner_keys_org_name_lower
  ON provisioner_keys (organization_id, lower(name));

COMMENT ON COLUMN provisioner_keys.hashed_secret IS
  'HMAC of the ldv_pr_ daemon token secret (decision F2: the sole provisioner prefix); 60s key-heartbeat revocation check.';

CREATE TABLE provisioner_job_logs (
  job_id     uuid NOT NULL,
  id         bigint GENERATED ALWAYS AS IDENTITY,
  created_at timestamptz NOT NULL DEFAULT now(),
  level      log_level NOT NULL DEFAULT 'info',
  output     text NOT NULL,
  PRIMARY KEY (job_id, id)
);

COMMENT ON TABLE provisioner_job_logs IS
  'User-visible provisioner output; append-only, monotonically ordered per job by the bigint identity.';

CREATE TABLE provisioner_job_timings (
  job_id     uuid NOT NULL,
  stage      text NOT NULL CHECK (stage IN ('init', 'plan', 'graph', 'apply')),
  source     text NOT NULL DEFAULT '',
  action     text NOT NULL DEFAULT '',
  resource   text NOT NULL DEFAULT '',
  started_at timestamptz NOT NULL,
  ended_at   timestamptz NOT NULL
);

CREATE INDEX provisioner_job_timings_job ON provisioner_job_timings (job_id);

CREATE TABLE blobs (
  hash       char(64) PRIMARY KEY,
  id         uuid NOT NULL DEFAULT uuidv7(),
  created_by uuid NOT NULL,
  mimetype   text NOT NULL,
  data       bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE blobs IS
  'Content-addressed byte store (template files, plan and state payloads); duplicate uploads dedupe on hash.';
COMMENT ON COLUMN blobs.hash IS
  'Lowercase sha256 hex of data; the natural key.';

CREATE TABLE workspace_resources (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  job_id        uuid NOT NULL,
  transition    workspace_transition NOT NULL,
  type          text NOT NULL,
  name          text NOT NULL,
  module_path   text NOT NULL DEFAULT '',
  instance_type text,
  daily_cost_ms integer NOT NULL DEFAULT 0,
  hidden        boolean NOT NULL DEFAULT false,
  icon          text NOT NULL DEFAULT '',
  created_at    timestamptz NOT NULL DEFAULT now()
);

COMMENT ON COLUMN workspace_resources.type IS
  'Provisioner resource type as recorded by the bridge (docker_container, aws_instance, ...); text by design.';

CREATE INDEX workspace_resources_job ON workspace_resources (job_id);

CREATE TABLE workspace_resource_metadata (
  id                    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  workspace_resource_id uuid NOT NULL,
  key                   text NOT NULL,
  value                 text,
  sensitive             boolean NOT NULL DEFAULT false
);

CREATE INDEX workspace_resource_metadata_resource ON workspace_resource_metadata (workspace_resource_id);

CREATE TABLE workspace_modules (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  job_id     uuid NOT NULL,
  transition workspace_transition NOT NULL,
  source     text NOT NULL,
  version    text NOT NULL,
  key        text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX workspace_modules_job ON workspace_modules (job_id);

-- ===========================================================================
-- Domain: agents (workspaces/provisioning perimeter per spec 01)
-- ===========================================================================

CREATE TYPE agent_lifecycle_state AS ENUM ('created', 'starting', 'start_timeout', 'start_error',
                                           'ready', 'shutting_down', 'shutdown_timeout',
                                           'shutdown_error', 'off');

CREATE TABLE workspace_agents (
  id                 uuid PRIMARY KEY DEFAULT uuidv7(),
  resource_id        uuid NOT NULL,
  name               text NOT NULL,
  auth_token_hash    bytea NOT NULL,
  architecture       text NOT NULL,
  operating_system   text NOT NULL,
  directory          text NOT NULL DEFAULT '',
  version            text NOT NULL DEFAULT '',
  api_version        text NOT NULL DEFAULT '',
  lifecycle_state    agent_lifecycle_state NOT NULL DEFAULT 'created',
  first_connected_at timestamptz,
  last_connected_at  timestamptz,
  disconnected_at    timestamptz,
  started_at         timestamptz,
  ready_at           timestamptz,
  connection_timeout_s integer NOT NULL DEFAULT 0,
  motd_file          text NOT NULL DEFAULT '',
  parent_id          uuid,
  display_order      integer NOT NULL DEFAULT 0,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  deleted_at         timestamptz
);

COMMENT ON COLUMN workspace_agents.auth_token_hash IS
  'HMAC of the ldv_ag_ build-scoped agent token secret (spec 26 T4/T7); agent tokens are never api_keys rows.';
COMMENT ON COLUMN workspace_agents.parent_id IS
  'Self-reference for devcontainer sub-agents; NULL for the top-level agent.';

CREATE INDEX workspace_agents_resource ON workspace_agents (resource_id) WHERE deleted_at IS NULL;

CREATE TABLE workspace_agent_log_sources (
  id                 uuid PRIMARY KEY DEFAULT uuidv7(),
  workspace_agent_id uuid NOT NULL,
  display_name       text NOT NULL DEFAULT '',
  icon               text NOT NULL DEFAULT '',
  created_at         timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX workspace_agent_log_sources_agent ON workspace_agent_log_sources (workspace_agent_id);

CREATE TABLE workspace_agent_scripts (
  id                 uuid PRIMARY KEY DEFAULT uuidv7(),
  workspace_agent_id uuid NOT NULL,
  log_source_id      uuid,
  script             text NOT NULL,
  run_on_start       boolean NOT NULL DEFAULT false,
  run_on_stop        boolean NOT NULL DEFAULT false,
  cron               text NOT NULL DEFAULT '',
  start_blocks_login boolean NOT NULL DEFAULT false,
  timeout_s          integer NOT NULL DEFAULT 0,
  display_name       text NOT NULL DEFAULT '',
  dependencies       jsonb NOT NULL DEFAULT '[]',
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT workspace_agent_scripts_dependencies CHECK (jsonb_typeof(dependencies) = 'array')
);

CREATE INDEX workspace_agent_scripts_agent ON workspace_agent_scripts (workspace_agent_id);

CREATE TABLE workspace_agent_script_timings (
  id                       uuid PRIMARY KEY DEFAULT uuidv7(),
  workspace_agent_script_id uuid NOT NULL,
  stage                    text NOT NULL CHECK (stage IN ('start', 'stop', 'cron')),
  started_at               timestamptz NOT NULL,
  ended_at                 timestamptz NOT NULL,
  status                   text NOT NULL CHECK (status IN ('ok', 'exit_failure', 'timed_out',
                                                           'pipes_left_open', 'skipped', 'canceled')),
  exit_code                integer
);

CREATE INDEX workspace_agent_script_timings_script ON workspace_agent_script_timings (workspace_agent_script_id);

CREATE TABLE workspace_agent_monitors (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  agent_id        uuid NOT NULL,
  kind            text NOT NULL CHECK (kind IN ('memory', 'volume')),
  path            text NOT NULL DEFAULT '',
  threshold       smallint NOT NULL,
  enabled         boolean NOT NULL DEFAULT true,
  state           text NOT NULL DEFAULT 'ok' CHECK (state IN ('ok', 'nok')),
  debounced_until timestamptz,
  UNIQUE (agent_id, kind, path)
);

CREATE UNLOGGED TABLE workspace_agent_logs (
  agent_id   uuid NOT NULL,
  id         bigint GENERATED ALWAYS AS IDENTITY,
  created_at timestamptz NOT NULL DEFAULT now(),
  level      log_level NOT NULL DEFAULT 'info',
  output     text NOT NULL,
  PRIMARY KEY (agent_id, id)
);

COMMENT ON TABLE workspace_agent_logs IS
  'Ephemeral agent stdout, UNLOGGED on purpose: rebuilt by agents respooling after a restart (spec 07).';

CREATE UNLOGGED TABLE workspace_agent_metadata (
  agent_id     uuid NOT NULL,
  key          text NOT NULL,
  value        text NOT NULL DEFAULT '',
  type         text NOT NULL DEFAULT '',
  sensitive    boolean NOT NULL DEFAULT false,
  collected_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (agent_id, key)
);

COMMENT ON TABLE workspace_agent_metadata IS
  'Latest reported agent metadata (UNLOGGED: agents re-push on connect).';

-- ===========================================================================
-- Connection log shell (fleshed out with indexes and retention in 0002)
-- ===========================================================================

CREATE TABLE connection_logs (
  id                uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id   uuid NOT NULL,
  workspace_id      uuid NOT NULL,
  agent_id          uuid,
  user_id           uuid NOT NULL,
  method            text NOT NULL CHECK (method IN ('ssh', 'reconnecting_pty', 'workspace_app',
                                                    'port_forwarding', 'tunnel')),
  ip                inet,
  user_agent        text,
  code              integer,
  connect_time      timestamptz NOT NULL,
  disconnect_time   timestamptz,
  disconnect_reason text,
  rx_bytes          bigint,
  tx_bytes          bigint,
  client_session_id text
);

COMMENT ON TABLE connection_logs IS
  'Every ssh, port-forward, app and tunnel connect plus disconnect. Keyless of joins by design: '
  'rows survive workspace hard deletes for audit (spec 01 OQ2 pattern).';

CREATE INDEX connection_logs_workspace_time ON connection_logs (workspace_id, connect_time DESC);

-- ===========================================================================
-- Platform: site settings KV and crypto key registry live here so identity,
-- auth and crypto bootstrap in one migration. settings is owned by 0001 even
-- though related platform tables land in 0002; 0002 must not recreate it.
-- ===========================================================================

CREATE TABLE settings (
  key        text PRIMARY KEY,
  value      text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE settings IS
  'Site and deployment settings key-value store: branding, default org id, flags and the like. '
  'Values are text; typed access and validation are control-plane concerns.';
