-- 0040_agent_listening_ports.sql - shared agent listening-port snapshots
--
-- The listening-port registry is latest-state, not an event log. One row per
-- agent is upserted by the agent-authenticated report route and read by the
-- authorized user route. Keeping the row in Postgres makes the projection
-- survive a replica restart/failover and gives every replica the same answer.
-- organization_id/workspace_id are derived from the agent's current build
-- chain by the store; they are never accepted from the agent request.
--
-- There is deliberately no FK here, matching the baseline schema's keyless
-- domain-row convention. The store derives the chain on write and the bounded
-- GC removes rows whose chain disappeared (or which are beyond retention).
--
-- Down (forward-only runner; for a manual revert):
--   DROP INDEX IF EXISTS agent_listening_ports_collected_idx;
--   DROP INDEX IF EXISTS agent_listening_ports_workspace_idx;
--   DROP TABLE IF EXISTS agent_listening_ports;

CREATE TABLE agent_listening_ports (
    agent_id        uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    workspace_id    uuid NOT NULL,
    ports           integer[] NOT NULL,
    collected_at    timestamptz NOT NULL,
    received_at     timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE agent_listening_ports IS
  'Latest TCP loopback-listener snapshot reported by each workspace agent. Shared Postgres state for multi-replica reads, failover, and restart survival; stale is derived from collected_at at read time.';

COMMENT ON COLUMN agent_listening_ports.ports IS
  'Sorted, deduplicated forwardable TCP ports (9..=65535), stored as integers because PostgreSQL smallint cannot hold the upper u16 range.';

COMMENT ON COLUMN agent_listening_ports.collected_at IS
  'Server-observed collection/report time. Staleness is computed from this value, never from a process-local clock or an agent-supplied timestamp.';

COMMENT ON COLUMN agent_listening_ports.received_at IS
  'Server receipt time for the accepted upsert; retained for diagnostics and does not extend the collected_at freshness window.';

CREATE INDEX agent_listening_ports_collected_idx
  ON agent_listening_ports (collected_at, agent_id);
CREATE INDEX agent_listening_ports_workspace_idx
  ON agent_listening_ports (workspace_id, agent_id);
