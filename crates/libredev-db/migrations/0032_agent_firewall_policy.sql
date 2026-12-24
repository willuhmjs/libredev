-- Agent Firewall (spec 15 governed design, inventory 36 D15): versioned
-- organization-scoped rules plus the network-decision audit trail the agent
-- reports. The legacy per-agent `agent_firewall_rules` table stays an unused
-- schema stub; nothing reads or writes it. Enforcement happens in the agent
-- from the CURRENT policy version; every decision the agent makes is reported
-- into the session/decision tables here for owner and auditor reads.

-- ---------------------------------------------------------------------------
-- Versioned policy (organization scope)
-- ---------------------------------------------------------------------------

CREATE TABLE agent_firewall_policies (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id uuid NOT NULL,
    enabled boolean NOT NULL DEFAULT false,
    default_action text NOT NULL DEFAULT 'deny' CHECK (default_action IN ('allow', 'deny')),
    version integer NOT NULL DEFAULT 1 CHECK (version >= 1),
    updated_by uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz,
    deleted_at timestamptz
);

COMMENT ON TABLE agent_firewall_policies IS
  'One live agent firewall policy per organization. Agents enforce the CURRENT version''s rules; an organization without a row (or with enabled = false) enforces nothing. Every edit writes an immutable row into agent_firewall_policy_versions and bumps version.';

CREATE UNIQUE INDEX agent_firewall_policies_organization_idx
    ON agent_firewall_policies (organization_id) WHERE deleted_at IS NULL;

CREATE TABLE agent_firewall_policy_versions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    policy_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    version integer NOT NULL CHECK (version >= 1),
    enabled boolean NOT NULL,
    default_action text NOT NULL CHECK (default_action IN ('allow', 'deny')),
    rules jsonb NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE agent_firewall_policy_versions IS
  'Immutable edit history of agent_firewall_policies: one row per published version, rules stored as the validated normalized JSON array the agent evaluates (first match wins in priority order). Never updated or deleted.';

CREATE UNIQUE INDEX agent_firewall_policy_versions_policy_version_idx
    ON agent_firewall_policy_versions (policy_id, version);
CREATE INDEX agent_firewall_policy_versions_organization_idx
    ON agent_firewall_policy_versions (organization_id, version DESC);

-- ---------------------------------------------------------------------------
-- Network decision trail (lazy sessions + decision log)
-- ---------------------------------------------------------------------------

CREATE TABLE agent_network_sessions (
    id uuid PRIMARY KEY,
    agent_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    owner_id uuid NOT NULL,
    confined_process_name text NOT NULL DEFAULT '',
    last_sequence_number bigint NOT NULL DEFAULT 0,
    started_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz
);

COMMENT ON TABLE agent_network_sessions IS
  'One row per agent firewall session (id minted by the agent). Created lazily by the first decision batch that references it, like the reference boundary_sessions path; decisions attribute to the workspace owner for owner/auditor reads.';

CREATE INDEX agent_network_sessions_agent_idx
    ON agent_network_sessions (agent_id, started_at DESC);
CREATE INDEX agent_network_sessions_owner_idx
    ON agent_network_sessions (owner_id, started_at DESC);
CREATE INDEX agent_network_sessions_organization_idx
    ON agent_network_sessions (organization_id, started_at DESC);

CREATE TABLE agent_network_decisions (
    sequence_number bigserial PRIMARY KEY,
    id uuid NOT NULL DEFAULT uuidv7(),
    session_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    owner_id uuid NOT NULL,
    client_sequence_number bigint NOT NULL CHECK (client_sequence_number >= 0),
    action text NOT NULL CHECK (action IN ('allow', 'deny')),
    protocol text NOT NULL DEFAULT 'tcp' CHECK (protocol IN ('tcp', 'udp', 'any')),
    direction text NOT NULL DEFAULT 'outbound' CHECK (direction IN ('inbound', 'outbound')),
    destination text NOT NULL,
    port integer CHECK (port >= 0 AND port <= 65535),
    matched_rule text,
    policy_version integer,
    captured_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE agent_network_decisions IS
  'Every allow/deny the agent decided, in server-arrival order. sequence_number is the server-assigned read cursor (never the agent-supplied client_sequence_number, which only dedups replays per session via the unique index). matched_rule is recorded for allows only; destinations arrive redacted of URL credentials.';

CREATE UNIQUE INDEX agent_network_decisions_session_client_seq_idx
    ON agent_network_decisions (session_id, client_sequence_number);
CREATE INDEX agent_network_decisions_agent_seq_idx
    ON agent_network_decisions (agent_id, sequence_number);
CREATE INDEX agent_network_decisions_workspace_seq_idx
    ON agent_network_decisions (workspace_id, sequence_number);
CREATE INDEX agent_network_decisions_organization_seq_idx
    ON agent_network_decisions (organization_id, sequence_number);
