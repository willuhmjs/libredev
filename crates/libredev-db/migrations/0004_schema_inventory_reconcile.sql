-- 0004_schema_inventory_reconcile.sql
-- Pre-R2 full inventory reconcile against the canonical DDL spec (spec 01), spec 22 naming,
-- spec 16 wire vocabularies, and spec 31 decisions. The inventory and every decision
-- recorded below lives in libredev-specs/schema-inventory-36.md.
--
-- Forward-only. Structural rules carry over unchanged: no foreign keys (the control plane
-- owns referential integrity), no triggers (updated_at stays application-maintained),
-- soft delete via nullable deleted_at, uuidv7() surrogate keys, durations as bigint _ms.

-- ---------------------------------------------------------------------------
-- 1. Canonical-name repairs (inventory D3, D6, D9)
-- The spec table names edges (external edge/relay registry), audit_resources, and
-- inbox_notifications were occupied by earlier designs with zero query consumers.
-- The prior designs are renamed, not dropped; spec tables are created in section 3.
-- ---------------------------------------------------------------------------

ALTER TABLE edges RENAME TO mesh_node_edges;
ALTER INDEX edges_pkey RENAME TO mesh_node_edges_pkey;
ALTER INDEX edges_network_state_idx RENAME TO mesh_node_edges_network_state_idx;
COMMENT ON TABLE mesh_node_edges IS
  'Point-to-point wireguard negotiation records from the 0002 design; retained as extra pending the mesh HA decision (inventory 36, D3). The canonical edges table is the external edge/relay install registry.';

ALTER TABLE audit_resource_types RENAME TO audit_resources;
ALTER INDEX audit_resource_types_name_idx RENAME TO audit_resources_name_idx;
COMMENT ON TABLE audit_resources IS
  'Lookup table of auditable resource types (spec 01 audit_resources). Replaces a closed enum so new types require no migration; open vocabulary seeded with the spec 16 core-subset constants.';

ALTER TABLE notification_inbox RENAME TO inbox_notifications;
ALTER INDEX notification_inbox_user_unread_idx RENAME TO inbox_notifications_user_unread_idx;

-- ---------------------------------------------------------------------------
-- 2. Enum types required by the canonical DDL (mesh_status per spec 08,
-- workspace_secret_source per spec 01 workspaces domain).
-- ---------------------------------------------------------------------------

CREATE TYPE mesh_status AS ENUM ('ok', 'lost');
CREATE TYPE workspace_secret_source AS ENUM ('request', 'carry_forward');

-- ---------------------------------------------------------------------------
-- 3. Missing canonical tables (inventory D4, D12, D13)
-- ---------------------------------------------------------------------------

CREATE TABLE ssh_keys (
  user_id     uuid PRIMARY KEY,
  private_key text NOT NULL,
  public_key  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE ssh_keys IS
  'Per-user git SSH keypair (spec 01 auth domain). Envelope-encrypted private key material.';

CREATE TABLE oauth2_clients (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  name            text NOT NULL CHECK (length(name) <= 64),
  icon            text NOT NULL DEFAULT '',
  redirect_uris   text[] NOT NULL DEFAULT '{}',
  client_type     text NOT NULL DEFAULT 'confidential'
    CHECK (client_type IN ('confidential', 'public')),
  grant_types     text[] NOT NULL DEFAULT '{authorization_code,refresh_token}',
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz
);

COMMENT ON TABLE oauth2_clients IS
  'OAuth2 provider client registry (spec 01). api_keys rows of kind oauth_app carry the issued credentials.';

CREATE UNIQUE INDEX oauth2_clients_name_active
  ON oauth2_clients (lower(name)) WHERE deleted_at IS NULL;

CREATE TABLE oauth2_client_secrets (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  client_id     uuid NOT NULL,
  hashed_secret bytea NOT NULL CHECK (length(hashed_secret) > 0),
  secret_prefix bytea NOT NULL,
  display_secret text NOT NULL DEFAULT '',
  last_used_at  timestamptz,
  expires_at    timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);

COMMENT ON COLUMN oauth2_client_secrets.display_secret IS
  'Tail end of the original secret so secrets can be differentiated in listings.';
CREATE INDEX oauth2_client_secrets_client ON oauth2_client_secrets (client_id);

CREATE TABLE oauth2_authorization_codes (
  id                    uuid PRIMARY KEY DEFAULT uuidv7(),
  hashed_secret         bytea NOT NULL CHECK (length(hashed_secret) > 0),
  secret_prefix         bytea NOT NULL,
  user_id               uuid NOT NULL,
  client_id             uuid NOT NULL,
  resource_uri          text,
  code_challenge        text,
  code_challenge_method text,
  state_hash            text,
  redirect_uri          text,
  scope                 text NOT NULL CHECK (scope <> ''),
  expires_at            timestamptz NOT NULL,
  created_at            timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE oauth2_authorization_codes IS
  'Single-use authorization codes exchanged for tokens; PKCE columns per the canonical provider contract.';
CREATE INDEX oauth2_authorization_codes_client ON oauth2_authorization_codes (client_id);
CREATE INDEX oauth2_authorization_codes_expiry ON oauth2_authorization_codes (expires_at);

CREATE TABLE oauth2_tokens (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  client_id     uuid NOT NULL,
  user_id       uuid NOT NULL,
  app_secret_id uuid,
  api_key_id    text NOT NULL,
  audience      text,
  secret_prefix bytea NOT NULL,
  hashed_secret bytea NOT NULL CHECK (length(hashed_secret) > 0),
  refresh_prefix bytea,
  refresh_hash  bytea,
  scope         text NOT NULL CHECK (scope <> ''),
  expires_at    timestamptz NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);

COMMENT ON COLUMN oauth2_tokens.api_key_id IS
  'api_keys.token_id backing the access token; api_keys stays the single credential store.';
COMMENT ON COLUMN oauth2_tokens.app_secret_id IS
  'NULL for public clients; denormalized client_id and user_id keep revocation checks join-free.';
CREATE INDEX oauth2_tokens_client ON oauth2_tokens (client_id);
CREATE INDEX oauth2_tokens_api_key ON oauth2_tokens (api_key_id);
CREATE INDEX oauth2_tokens_expiry ON oauth2_tokens (expires_at);

CREATE TABLE workspace_secrets (
  id                 uuid PRIMARY KEY DEFAULT uuidv7(),
  workspace_id       uuid NOT NULL,
  workspace_build_id uuid NOT NULL,
  name               text NOT NULL,
  value              text,
  env_name           text NOT NULL DEFAULT '',
  file_path          text NOT NULL DEFAULT '',
  ephemeral          boolean NOT NULL DEFAULT false,
  source             workspace_secret_source NOT NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  cleared_at         timestamptz,
  CONSTRAINT workspace_secrets_target CHECK (env_name <> '' OR file_path <> ''),
  UNIQUE (workspace_build_id, name)
);

COMMENT ON TABLE workspace_secrets IS
  'Per-build injected secrets; value NULL once cleared at build end (spec 01 workspaces domain).';
CREATE INDEX workspace_secrets_workspace ON workspace_secrets (workspace_id);

CREATE UNLOGGED TABLE mesh_coordinators (
  coordinator_id uuid PRIMARY KEY DEFAULT uuidv7(),
  heartbeat_at   timestamptz NOT NULL,
  epoch          bigserial
);

COMMENT ON TABLE mesh_coordinators IS
  'Mesh coordination authorities (spec 08). Heartbeat-TTL''d; epoch bumps on restart so clients re-Hello. Multi-replica change fanout is store-issued pg_notify inside the transaction, matching the 0003 no-trigger rule.';

CREATE UNLOGGED TABLE mesh_peers (
  node_id        uuid NOT NULL,
  coordinator_id uuid NOT NULL,
  status         mesh_status NOT NULL DEFAULT 'ok',
  node           jsonb NOT NULL,
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (node_id, coordinator_id)
);

COMMENT ON COLUMN mesh_peers.node IS
  'Spec 08 Node message payload: wireguard key, mesh address, endpoints, relay prefs.';

CREATE UNLOGGED TABLE mesh_subscriptions (
  coordinator_id uuid NOT NULL,
  src_id         uuid NOT NULL,
  dst_id         uuid NOT NULL,
  authorized     boolean NOT NULL DEFAULT false,
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (coordinator_id, src_id, dst_id)
);

CREATE INDEX mesh_subscriptions_dst ON mesh_subscriptions USING hash (dst_id);
CREATE INDEX mesh_subscriptions_src ON mesh_subscriptions USING hash (src_id);

CREATE TABLE edges (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  name                text NOT NULL,
  display_name        text NOT NULL DEFAULT '',
  icon                text NOT NULL DEFAULT '',
  url                 text NOT NULL,
  wildcard_hostname   text NOT NULL DEFAULT '',
  region              text NOT NULL DEFAULT 'local',
  token_hashed_secret bytea NOT NULL,
  relay_enabled       boolean NOT NULL DEFAULT true,
  relay_only          boolean NOT NULL DEFAULT false,
  version             text NOT NULL DEFAULT '',
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  deleted_at          timestamptz
);

COMMENT ON TABLE edges IS
  'External edge/relay installs (spec 01 edges registry, spec 22 §3.6 rename of the proxy table); relay_enabled/relay_only carry the relay policy knobs.';

CREATE UNIQUE INDEX edges_name_active ON edges (lower(name)) WHERE deleted_at IS NULL;

CREATE TABLE workspace_app_statuses (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  agent_id     uuid NOT NULL,
  app_id       uuid NOT NULL,
  workspace_id uuid NOT NULL,
  state        text NOT NULL CHECK (state IN ('working', 'idle', 'complete', 'failure')),
  message      text NOT NULL,
  uri          text,
  created_at   timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE workspace_app_statuses IS
  'App launch/health status transitions; state vocabulary = spec 16 AppStatusState.';
CREATE INDEX workspace_app_statuses_agent ON workspace_app_statuses (agent_id, created_at DESC);

CREATE UNLOGGED TABLE workspace_app_sessions (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  agent_id     uuid NOT NULL,
  app_id       uuid NOT NULL,
  user_id      uuid NOT NULL,
  ip           text NOT NULL,
  user_agent   text NOT NULL,
  slug_or_port text NOT NULL,
  status_code  integer NOT NULL,
  started_at   timestamptz NOT NULL,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (agent_id, app_id, user_id, ip, user_agent, slug_or_port, status_code)
);

COMMENT ON TABLE workspace_app_sessions IS
  'Deduplicated live app sessions (UNLOGGED: rebuilt by reconnecting proxies).';

CREATE TABLE workspace_app_stats (
  id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id            uuid,
  workspace_id       uuid,
  agent_id           uuid,
  access_method      text,
  slug_or_port       text,
  session_id         uuid,
  session_started_at timestamptz,
  session_ended_at   timestamptz,
  requests           integer
);

CREATE INDEX workspace_app_stats_user_time
  ON workspace_app_stats (user_id, session_started_at DESC);

CREATE TABLE workspace_agent_port_shares (
  workspace_id uuid NOT NULL,
  agent_name   text NOT NULL,
  port         integer NOT NULL CHECK (port >= 0 AND port <= 65535),
  share_level  app_sharing_level NOT NULL,
  protocol     text NOT NULL DEFAULT 'http',
  PRIMARY KEY (workspace_id, agent_name, port)
);

COMMENT ON TABLE workspace_agent_port_shares IS
  'Standing port-share level per workspace agent port (spec 01 agents domain). The 0002 *_requests table models the request flow and stays as extra.';

CREATE TABLE agent_stats (
  id                   uuid NOT NULL DEFAULT uuidv7(),
  created_at           timestamptz NOT NULL DEFAULT now(),
  user_id              uuid NOT NULL,
  agent_id             uuid NOT NULL,
  workspace_id         uuid NOT NULL,
  template_id          uuid NOT NULL,
  connections          smallint NOT NULL DEFAULT 0,
  rx_bytes             bigint NOT NULL DEFAULT 0,
  tx_bytes             bigint NOT NULL DEFAULT 0,
  rx_packets           bigint NOT NULL DEFAULT 0,
  tx_packets           bigint NOT NULL DEFAULT 0,
  latency_ms           real,
  connections_by_proto jsonb NOT NULL DEFAULT '{}',
  CONSTRAINT agent_stats_proto_object CHECK (jsonb_typeof(connections_by_proto) = 'object')
);

COMMENT ON TABLE agent_stats IS
  'Connection and byte counters per user/agent/workspace/template (spec 01; range-partition candidate, retention policy stays open per OQ2). latency_ms median, -1 unknown.';
CREATE INDEX agent_stats_time ON agent_stats (created_at);
CREATE INDEX agent_stats_workspace_time ON agent_stats (workspace_id, created_at DESC);

CREATE TABLE push_subscriptions (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id    uuid NOT NULL,
  endpoint   text NOT NULL,
  p256dh     text NOT NULL,
  auth       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, endpoint)
);

-- ---------------------------------------------------------------------------
-- 4. Column bridges on shipped tables (inventory D5, D7, D9, D10, D13)
-- Additive only: shipped columns and comments stay; deviations kept are recorded
-- in the inventory doc, not silently rewritten.
-- ---------------------------------------------------------------------------

-- nodes must also carry the control-plane replica/cluster registry columns (spec 21).
ALTER TABLE nodes
  ADD COLUMN hostname text NOT NULL DEFAULT '',
  ADD COLUMN is_primary boolean NOT NULL DEFAULT true,
  ADD COLUMN relay_address text NOT NULL DEFAULT '',
  ADD COLUMN database_latency_ms integer NOT NULL DEFAULT 0,
  ADD COLUMN started_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN stopped_at timestamptz;

COMMENT ON COLUMN nodes.hostname IS
  'Control-plane replica identity (spec 01 nodes): hostname, primary flag, relay address and DB latency drive the HA view; the 0002 heartbeat columns stay for mesh endpoint nodes (inventory 36, D5).';

-- workspace_apps display/health columns from the canonical apps DDL. open_in uses the
-- spec 16 snake_case vocabulary (slim_window), not the kebab-case historical spelling.
ALTER TABLE workspace_apps
  ADD COLUMN tooltip text NOT NULL DEFAULT '',
  ADD COLUMN hidden boolean NOT NULL DEFAULT false,
  ADD COLUMN open_in text NOT NULL DEFAULT 'slim_window'
    CHECK (open_in IN ('tab', 'window', 'slim_window')),
  ADD COLUMN health text NOT NULL DEFAULT 'disabled'
    CHECK (health IN ('disabled', 'initializing', 'healthy', 'unhealthy')),
  ADD COLUMN display_order integer NOT NULL DEFAULT 0,
  ADD COLUMN display_group text;

-- audit_logs canonical columns. The server audit lane currently packs status_code into
-- an additional_values envelope; the real column lets it move back.
ALTER TABLE audit_logs
  ADD COLUMN occurred_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN status_code integer NOT NULL DEFAULT 0;

UPDATE audit_logs SET occurred_at = created_at;

COMMENT ON COLUMN audit_logs.occurred_at IS
  'When the audited event happened (spec 01); created_at remains the row insertion time.';

-- notification_messages: canonical wire status vocabulary first (spec 16: pending,
-- leased, sent, permanent_failure, temporary_failure, inhibited), then normalize the
-- 0002 dev-vocabulary rows forward instead of leaving them violating the new CHECK.
UPDATE notification_messages
   SET status = CASE status
     WHEN 'processing' THEN 'leased'
     WHEN 'delivered' THEN 'sent'
     WHEN 'failed' THEN 'permanent_failure'
   END
 WHERE status IN ('processing', 'delivered', 'failed');

ALTER TABLE notification_messages DROP CONSTRAINT notification_messages_status_check;
ALTER TABLE notification_messages
  ADD CONSTRAINT notification_messages_status_check
  CHECK (status IN ('pending', 'leased', 'sent', 'permanent_failure',
                    'temporary_failure', 'inhibited'));

ALTER TABLE notification_messages DROP CONSTRAINT notification_messages_method_check;
ALTER TABLE notification_messages
  ADD CONSTRAINT notification_messages_method_check
  CHECK (method IN ('smtp', 'webhook', 'inbox', 'slack'));

ALTER TABLE notification_messages
  ADD COLUMN status_reason text NOT NULL DEFAULT '',
  ADD COLUMN targets uuid[] NOT NULL DEFAULT '{}',
  ADD COLUMN leased_until timestamptz,
  ADD COLUMN next_retry_at timestamptz,
  ADD COLUMN dedupe_key text UNIQUE;

COMMENT ON COLUMN notification_messages.dedupe_key IS
  'App-computed per spec 14 (DB3); NULLs never collide, so UNIQUE is the partial-unique equivalent.';

ALTER TABLE notification_templates DROP CONSTRAINT notification_templates_method_check;
ALTER TABLE notification_templates
  ADD CONSTRAINT notification_templates_method_check
  CHECK (method IN ('smtp', 'webhook', 'inbox', 'slack', 'any'));

ALTER TABLE notification_preferences DROP CONSTRAINT notification_preferences_method_check;
ALTER TABLE notification_preferences
  ADD CONSTRAINT notification_preferences_method_check
  CHECK (method IN ('smtp', 'webhook', 'inbox', 'slack', 'any'));

ALTER TABLE notification_preferences
  ADD COLUMN disabled boolean NOT NULL DEFAULT false;

CREATE UNIQUE INDEX notification_preferences_user_template_active
  ON notification_preferences (user_id, template_id)
  WHERE template_id IS NOT NULL AND deleted_at IS NULL;

ALTER TABLE inbox_notifications
  ADD COLUMN actions jsonb NOT NULL DEFAULT '[]',
  ADD COLUMN targets uuid[] NOT NULL DEFAULT '{}',
  ADD CONSTRAINT inbox_notifications_actions_object
    CHECK (jsonb_typeof(actions) = 'array');

-- vault_secrets: the already-authored wire DTO (description/env_name/file_path/enabled,
-- user-owned) is the mounted contract; carry those columns and make names unique per
-- owner instead of deployment-wide per organization (inventory 36, D10).
ALTER TABLE vault_secrets
  ADD COLUMN description text NOT NULL DEFAULT '',
  ADD COLUMN env_name text NOT NULL DEFAULT '',
  ADD COLUMN file_path text NOT NULL DEFAULT '',
  ADD COLUMN enabled boolean NOT NULL DEFAULT true;

-- Rows that predate the reconcile have no injection target, so enabled is false for
-- them until an operator wires env_name/file_path through the API and re-enables.
UPDATE vault_secrets SET enabled = false;

ALTER TABLE vault_secrets
  ADD CONSTRAINT vault_secrets_enabled_target
  CHECK (NOT enabled OR env_name <> '' OR file_path <> '');

DROP INDEX vault_secrets_org_name_idx;
CREATE UNIQUE INDEX vault_secrets_owner_name_active
  ON vault_secrets (owner_id, lower(name))
  WHERE owner_id IS NOT NULL AND deleted_at IS NULL;
CREATE UNIQUE INDEX vault_secrets_org_name_active
  ON vault_secrets (organization_id, lower(name))
  WHERE owner_id IS NULL AND deleted_at IS NULL;

COMMENT ON COLUMN vault_secrets.owner_id IS
  'Owning user (canonical user-scoped vault); NULL marks an organization-level secret.';
COMMENT ON COLUMN vault_secrets.encrypted_value IS
  'Envelope-encrypted value bytes; the canonical name for the ciphertext slot is value.';

-- ---------------------------------------------------------------------------
-- 5. Lookup seeds: spec 16 canonical constants (open vocabularies, additive).
-- ---------------------------------------------------------------------------

INSERT INTO audit_actions (name) VALUES
    ('register'),
    ('request_password_reset'),
    ('write')
ON CONFLICT (name) WHERE deleted_at IS NULL DO NOTHING;

INSERT INTO audit_resources (name, display_name) VALUES
    ('custom_role', 'Custom role'),
    ('favorite_workspace', 'Favorite workspace'),
    ('git_ssh_key', 'Git SSH key'),
    ('oauth2_app', 'OAuth2 application'),
    ('oauth2_app_secret', 'OAuth2 application secret'),
    ('organization_member', 'Organization member'),
    ('provisioner_key', 'Provisioner key'),
    ('vault_secret', 'Vault secret'),
    ('workspace_build', 'Workspace build')
ON CONFLICT (name) WHERE deleted_at IS NULL DO NOTHING;

-- ---------------------------------------------------------------------------
-- 6. Comment corrections and canonical mappings (inventory D1, D15)
-- ---------------------------------------------------------------------------

COMMENT ON TABLE workspace_build_parameters IS
  'Rich parameter values per build: the canonical wire field rich_parameter_values[] maps one row per (name, value) here. Values are copied forward for mutable parameters and never pruned; legacy parameter shapes must be rejected or preserved at the API boundary, never silently dropped (spec 01 single parameter model; inventory 36 D1).';

COMMENT ON TABLE agent_firewall_rules IS
  'Per-agent firewall rules evaluated in priority order; first match wins. No enable flag exists on workspace_agents today; the spec 15 governed design moves policy to template/organization scope with versioned rules and a separate log table (inventory 36, D15).';
