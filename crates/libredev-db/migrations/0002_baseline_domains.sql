-- 0002_baseline_domains.sql
-- Baseline schema, part 2: agents, mesh/networking, workspace apps, port
-- forwarding, audit, notifications, vault, connection logs, agent firewall,
-- provisioner jobs, and files.
--
-- Conventions (shared with 0001):
--   * No foreign key constraints. All cross-table references are plain uuid
--     columns enforced by the application layer.
--   * Every table has id uuid PRIMARY KEY DEFAULT uuidv7(). The uuidv7()
--     function is defined in 0001 (core domains); it is NOT redefined here.
--   * Soft delete via a nullable deleted_at timestamptz on every table.
--   * Enums are CHECK'd text columns (spec 16 canonical variant lists).
--   * Hot ephemeral tables (agent instances, agent logs, provisioner job
--     logs) are UNLOGGED per spec 01.
--   * Audit resource_type and action use lookup tables instead of Postgres
--     enum types (spec 01).
--
-- Schema notes:
--   * Prebuild scheduling tables are NOT defined here: 0001's scope places
--     scheduling with templates/provisioners. Move here only if spec 01
--     is later confirmed to assign them to this domain.
--   * mesh_devices is intentionally absent.
--   * Peer connectivity uses edges, not relays.

-- ---------------------------------------------------------------------------
-- Agents
-- ---------------------------------------------------------------------------

-- Partial index for heartbeat liveness sweeps: only live agents matter.
CREATE UNLOGGED TABLE workspace_agent_instances (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    agent_id uuid NOT NULL,
    instance_id text NOT NULL,
    status text NOT NULL DEFAULT 'created' CHECK (status IN (
        'created', 'starting', 'start_failed', 'ready', 'connecting',
        'connect_timeout', 'connected', 'disconnected', 'shutting_down',
        'shutdown_failed', 'shutdown', 'unhealthy', 'version_mismatch'
    )),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE workspace_agent_instances IS 'Ephemeral compute instances backing agents. UNLOGGED: reconstructible from the provisioner and never worth replaying after a crash.';

CREATE UNIQUE INDEX workspace_agent_instances_agent_instance_idx
    ON workspace_agent_instances (agent_id, instance_id) WHERE deleted_at IS NULL;

CREATE TABLE workspace_agent_port_share_requests (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    agent_id uuid NOT NULL,
    owner_id uuid NOT NULL,
    port integer NOT NULL CHECK (port >= 0 AND port <= 65535),
    network text NOT NULL DEFAULT 'tcp' CHECK (network IN ('tcp', 'udp')),
    share_id uuid NOT NULL DEFAULT uuidv7(),
    token_hash text,
    display_name text NOT NULL DEFAULT '',
    icon text NOT NULL DEFAULT '',
    expires_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE workspace_agent_port_share_requests IS 'Port forwarding share requests: a request to expose one agent port, optionally time-limited and token-protected.';

CREATE UNIQUE INDEX workspace_agent_port_share_agent_port_idx
    ON workspace_agent_port_share_requests (agent_id, port, network) WHERE deleted_at IS NULL;
CREATE INDEX workspace_agent_port_share_expires_idx
    ON workspace_agent_port_share_requests (expires_at) WHERE expires_at IS NOT NULL AND deleted_at IS NULL;

-- ---------------------------------------------------------------------------
-- Agent firewall (spec 15)
-- ---------------------------------------------------------------------------

CREATE TABLE agent_firewall_rules (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    agent_id uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('allow', 'deny')),
    direction text NOT NULL DEFAULT 'outbound' CHECK (direction IN ('inbound', 'outbound')),
    protocol text NOT NULL DEFAULT 'any' CHECK (protocol IN ('tcp', 'udp', 'any')),
    network cidr,
    port_min integer CHECK (port_min >= 0 AND port_min <= 65535),
    port_max integer CHECK (port_max >= 0 AND port_max <= 65535),
    priority integer NOT NULL DEFAULT 100,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz,
    CHECK (port_min IS NULL OR port_max IS NULL OR port_min <= port_max)
);

COMMENT ON TABLE agent_firewall_rules IS 'Per-agent firewall rules evaluated in priority order; first match wins. Effective only when workspace_agents.firewall_enabled is true.';

CREATE INDEX agent_firewall_rules_agent_priority_idx
    ON agent_firewall_rules (agent_id, priority) WHERE deleted_at IS NULL;

-- ---------------------------------------------------------------------------
-- Mesh / networking
-- No mesh_devices table. Peer connectivity is modeled as edges between
-- nodes, not relays.
-- ---------------------------------------------------------------------------

CREATE TABLE nodes (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id uuid NOT NULL,
    name text NOT NULL,
    region text NOT NULL DEFAULT '',
    network_endpoint text NOT NULL DEFAULT '',
    version text NOT NULL DEFAULT '',
    is_foreign boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'registered' CHECK (status IN (
        'registered', 'ready', 'unhealthy', 'draining', 'drained'
    )),
    heartbeat_at timestamptz NOT NULL DEFAULT now(),
    heartbeat_interval interval NOT NULL DEFAULT '1m',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE nodes IS 'Networking nodes (coordinators and regional endpoints) with heartbeat columns; a node is unhealthy when now() exceeds heartbeat_at + heartbeat_interval.';

CREATE UNIQUE INDEX nodes_name_idx ON nodes (name) WHERE deleted_at IS NULL;
CREATE INDEX nodes_organization_idx ON nodes (organization_id) WHERE deleted_at IS NULL;

CREATE TABLE mesh_networks (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id uuid NOT NULL,
    name text NOT NULL,
    network_cidr text NOT NULL,
    allow_foreign_agents boolean NOT NULL DEFAULT true,
    is_discoverable boolean NOT NULL DEFAULT true,
    derp_region_id integer,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE mesh_networks IS 'Organization-scoped mesh networks: an isolated wireguard domain with its own CIDR and discovery policy.';

CREATE UNIQUE INDEX mesh_networks_org_name_idx
    ON mesh_networks (organization_id, name) WHERE deleted_at IS NULL;

CREATE TABLE mesh_wireguard_keys (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    mesh_network_id uuid NOT NULL,
    node_id uuid,
    agent_id uuid,
    wireguard_public_key text NOT NULL,
    host_id text NOT NULL DEFAULT '',
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE mesh_wireguard_keys IS 'Wireguard key registrations in a mesh network, bound to either a node or a workspace agent and periodically rotated.';

CREATE UNIQUE INDEX mesh_wireguard_keys_public_key_idx
    ON mesh_wireguard_keys (wireguard_public_key) WHERE deleted_at IS NULL;
CREATE INDEX mesh_wireguard_keys_expires_idx
    ON mesh_wireguard_keys (expires_at) WHERE expires_at IS NOT NULL AND deleted_at IS NULL;

CREATE TABLE edges (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    mesh_network_id uuid NOT NULL,
    left_node_id uuid NOT NULL,
    right_node_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN (
        'pending', 'establishing', 'established', 'failed', 'tearing_down', 'torn_down'
    )),
    last_error text NOT NULL DEFAULT '',
    established_at timestamptz,
    ended_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE edges IS 'Point-to-point WireGuard edges between mesh nodes, tracking negotiation state.';

CREATE INDEX edges_network_state_idx
    ON edges (mesh_network_id, state) WHERE deleted_at IS NULL;

-- ---------------------------------------------------------------------------
-- Workspace apps, app tokens, app shares
-- ---------------------------------------------------------------------------

CREATE TABLE workspace_apps (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    agent_id uuid NOT NULL,
    slug text NOT NULL,
    display_name text NOT NULL DEFAULT '',
    icon text NOT NULL DEFAULT '',
    command text NOT NULL DEFAULT '',
    url text NOT NULL DEFAULT '',
    external boolean NOT NULL DEFAULT false,
    subdomain boolean NOT NULL DEFAULT false,
    sharing_level text NOT NULL DEFAULT 'owner' CHECK (sharing_level IN (
        'owner', 'organization', 'authenticated', 'public'
    )),
    healthcheck_url text NOT NULL DEFAULT '',
    healthcheck_interval interval NOT NULL DEFAULT '1m',
    healthcheck_threshold integer NOT NULL DEFAULT 1,
    headers jsonb NOT NULL DEFAULT '{}'::jsonb,
    error text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE workspace_apps IS 'Applications exposed through a workspace agent: proxied (url) or launched (command), with health checks and sharing level.';

CREATE UNIQUE INDEX workspace_apps_agent_slug_idx
    ON workspace_apps (agent_id, slug) WHERE deleted_at IS NULL;

CREATE TABLE workspace_app_tokens (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    app_id uuid NOT NULL,
    user_id uuid NOT NULL,
    hashed_secret text NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE workspace_app_tokens IS 'Hashed auto-login tokens letting a user authenticate to a specific workspace app without re-authenticating to the deployment.';

CREATE UNIQUE INDEX workspace_app_tokens_hashed_secret_idx
    ON workspace_app_tokens (hashed_secret) WHERE deleted_at IS NULL;
CREATE INDEX workspace_app_tokens_expires_idx
    ON workspace_app_tokens (expires_at) WHERE deleted_at IS NULL;

CREATE TABLE workspace_app_shares (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    app_id uuid NOT NULL,
    owner_id uuid NOT NULL,
    user_id uuid,
    group_id uuid,
    share_level text NOT NULL DEFAULT 'authenticated' CHECK (share_level IN (
        'owner', 'organization', 'authenticated', 'public'
    )),
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE workspace_app_shares IS 'Explicit shares of a workspace app to another user, a group, or a share level, optionally expiring.';

CREATE INDEX workspace_app_shares_app_idx
    ON workspace_app_shares (app_id) WHERE deleted_at IS NULL;
CREATE INDEX workspace_app_shares_user_idx
    ON workspace_app_shares (user_id) WHERE user_id IS NOT NULL AND deleted_at IS NULL;

-- ---------------------------------------------------------------------------
-- Audit (lookup tables for resource_type and action instead of enums, spec 01)
-- ---------------------------------------------------------------------------

CREATE TABLE audit_resource_types (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL,
    display_name text NOT NULL DEFAULT '',
    icon text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE audit_resource_types IS 'Lookup table of auditable resource types. Replaces a Postgres enum so new types require no migration.';

CREATE UNIQUE INDEX audit_resource_types_name_idx
    ON audit_resource_types (name) WHERE deleted_at IS NULL;

INSERT INTO audit_resource_types (name, display_name) VALUES
    ('api_key', 'API key'),
    ('audit_resource_type', 'Audit resource type'),
    ('file', 'File'),
    ('git_auth_provider', 'Git auth provider'),
    ('group', 'Group'),
    ('group_member', 'Group member'),
    ('license', 'License'),
    ('notification_template', 'Notification template'),
    ('organization', 'Organization'),
    ('provisioner', 'Provisioner'),
    ('template', 'Template'),
    ('template_permission', 'Template permission'),
    ('template_version', 'Template version'),
    ('user', 'User'),
    ('workspace', 'Workspace'),
    ('workspace_agent', 'Workspace agent'),
    ('workspace_app', 'Workspace app'),
    ('workspace_proxy', 'Workspace proxy')
ON CONFLICT (name) WHERE deleted_at IS NULL DO NOTHING;

CREATE TABLE audit_actions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE audit_actions IS 'Lookup table of auditable verbs. Replaces a Postgres enum so new actions require no migration.';

CREATE UNIQUE INDEX audit_actions_name_idx
    ON audit_actions (name) WHERE deleted_at IS NULL;

INSERT INTO audit_actions (name) VALUES
    ('connect'),
    ('create'),
    ('delete'),
    ('disconnect'),
    ('login'),
    ('logout'),
    ('read'),
    ('start'),
    ('stop'),
    ('update')
ON CONFLICT (name) WHERE deleted_at IS NULL DO NOTHING;

CREATE TABLE audit_logs (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    ip inet NOT NULL,
    user_agent text NOT NULL DEFAULT '',
    request_id text NOT NULL DEFAULT '',
    resource_type text NOT NULL,
    resource_id text NOT NULL DEFAULT '',
    resource_link text NOT NULL DEFAULT '',
    resource_target text NOT NULL DEFAULT '',
    action text NOT NULL,
    diff jsonb NOT NULL DEFAULT '{}'::jsonb,
    previous_values jsonb,
    additional_values jsonb,
    is_agent boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'unknown' CHECK (status IN ('success', 'failed', 'unknown')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE audit_logs IS 'Immutable-by-convention audit trail. resource_type and action resolve through lookup tables rather than enums; diff holds before/after field values.';

CREATE INDEX audit_logs_created_at_brin_idx ON audit_logs USING brin (created_at);
CREATE INDEX audit_logs_user_idx ON audit_logs (user_id, created_at DESC);
CREATE INDEX audit_logs_organization_idx ON audit_logs (organization_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Notifications (spec 14)
-- ---------------------------------------------------------------------------

CREATE TABLE notification_templates (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    template_key text NOT NULL,
    method text NOT NULL DEFAULT 'any' CHECK (method IN ('smtp', 'slack', 'webhook', 'any')),
    group_name text NOT NULL DEFAULT '',
    title_template text NOT NULL,
    description_template text NOT NULL DEFAULT '',
    body text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE notification_templates IS 'Versioned notification content templates keyed by template_key and delivery method.';

CREATE UNIQUE INDEX notification_templates_key_method_idx
    ON notification_templates (template_key, method) WHERE deleted_at IS NULL;

CREATE TABLE notification_messages (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL,
    template_id uuid NOT NULL,
    method text NOT NULL CHECK (method IN ('smtp', 'slack', 'webhook')),
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    not_before timestamptz NOT NULL DEFAULT now(),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN (
        'pending', 'processing', 'sent', 'delivered', 'failed'
    )),
    attempts integer NOT NULL DEFAULT 0,
    error text NOT NULL DEFAULT '',
    sent_at timestamptz,
    delivered_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE notification_messages IS 'Notification dispatch queue: one row per user per method per event, retried until sent or failed.';

CREATE INDEX notification_messages_due_idx
    ON notification_messages (status, not_before) WHERE status = 'pending' AND deleted_at IS NULL;
CREATE INDEX notification_messages_user_idx
    ON notification_messages (user_id, created_at DESC);

CREATE TABLE notification_preferences (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL,
    template_id uuid,
    method text NOT NULL DEFAULT 'any' CHECK (method IN ('smtp', 'slack', 'webhook', 'any')),
    level text NOT NULL CHECK (level IN ('all', 'important', 'none')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE notification_preferences IS 'Per-user, per-template (or global when template_id is null) notification delivery preferences.';

CREATE INDEX notification_preferences_user_idx
    ON notification_preferences (user_id, template_id) WHERE deleted_at IS NULL;

CREATE TABLE notification_inbox (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL,
    message_id uuid,
    title text NOT NULL,
    body text NOT NULL DEFAULT '',
    icon text NOT NULL DEFAULT '',
    read_at timestamptz,
    archived_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE notification_inbox IS 'In-product inbox copy of notifications with per-user read and archive state.';

CREATE INDEX notification_inbox_user_unread_idx
    ON notification_inbox (user_id, created_at DESC) WHERE read_at IS NULL AND deleted_at IS NULL;

-- ---------------------------------------------------------------------------
-- Vault: user-managed secrets
-- ---------------------------------------------------------------------------

CREATE TABLE vault_secrets (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id uuid NOT NULL,
    owner_id uuid,
    workspace_id uuid,
    name text NOT NULL,
    scope text NOT NULL DEFAULT 'owner' CHECK (scope IN ('owner', 'workspace', 'organization')),
    encrypted_value bytea NOT NULL,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE vault_secrets IS 'User-managed secrets stored encrypted at rest; injected into agents at build or start according to scope.';

CREATE UNIQUE INDEX vault_secrets_org_name_idx
    ON vault_secrets (organization_id, name) WHERE deleted_at IS NULL;
CREATE INDEX vault_secrets_owner_idx
    ON vault_secrets (owner_id) WHERE owner_id IS NOT NULL AND deleted_at IS NULL;

-- ---------------------------------------------------------------------------
-- Connection logs (available on all tiers, free feature)
-- ---------------------------------------------------------------------------

-- ---------------------------------------------------------------------------
-- Provisioner jobs and logs
-- ---------------------------------------------------------------------------

-- ---------------------------------------------------------------------------
-- Files
-- ---------------------------------------------------------------------------

CREATE TABLE files (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    hash text NOT NULL,
    storage text NOT NULL DEFAULT 'embedded',
    media_type text NOT NULL DEFAULT '',
    content bytea NOT NULL,
    size bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE files IS 'Content-addressed file store (terraform plans, configs, icons) identified by content hash.';

CREATE UNIQUE INDEX files_hash_idx ON files (hash) WHERE deleted_at IS NULL;
