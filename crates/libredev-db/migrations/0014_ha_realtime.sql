-- 0014_ha_realtime.sql - HA coordination columns (spec 21 sections 2.5-2.6).
-- Owner: R5.3 HA coordination lane. Additive only: existing columns, rows,
-- and defaults are untouched, so the file is safe on every deployed schema.
--
-- 1. nodes.is_replica marks the 0004 bridge columns (hostname, started_at,
--    ...) as belonging to a control-plane replica row written at boot,
--    distinguishing those rows from the 0002 mesh endpoint nodes that share
--    the table (inventory 36, D5). Replicas heartbeat the row every 5 s and
--    set heartbeat_interval to their dead-after threshold, so the 0002
--    liveness rule (unhealthy when now() exceeds heartbeat_at +
--    heartbeat_interval) is the membership staleness test with no extra
--    column. Replica rows are deployment-wide, not org-owned: organization_id
--    carries the nil-UUID sentinel, mirroring how control-plane paths use
--    synthetic identities.
--
-- 2. workspace_agents.last_connected_replica_id stamps the replica that
--    carried the agent's control connection (spec 21 section 2.6 "also
--    stamped on agent rows for observability"). When a replica dies its
--    heartbeat ages out, the membership reap marks the node stopped, and the
--    same sweep stamps disconnected_at on agents still marked connected
--    through that replica, so no ghost "connected" rows survive a replica
--    crash (spec 21 section 3 reconnect_churn). The stamp itself is kept for
--    observability.

ALTER TABLE nodes
  ADD COLUMN is_replica boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN nodes.is_replica IS
  'Row is a control-plane replica registry entry (spec 21 section 2.6): registered at boot, heartbeated every 5 s, reaped when heartbeat_at + heartbeat_interval ages past now(). False for 0002 mesh endpoint nodes.';

CREATE INDEX nodes_replica_live_idx ON nodes (heartbeat_at)
  WHERE is_replica AND deleted_at IS NULL;

ALTER TABLE workspace_agents
  ADD COLUMN last_connected_replica_id uuid;

COMMENT ON COLUMN workspace_agents.last_connected_replica_id IS
  'Replica (nodes.id) that last carried this agent''s control connection (spec 21 section 2.6). The membership reap disconnects agents still connected through a reaped replica; the stamp itself stays for observability.';

CREATE INDEX workspace_agents_last_connected_replica_idx
  ON workspace_agents (last_connected_replica_id)
  WHERE last_connected_replica_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Down. This repo's runner applies on-disk migrations forward-only; the
-- exact rollback is mirrored below, pinned byte-for-byte by
-- `crates/libredev-db/tests/coord_pg.rs::migration_0014_down_mirror_rolls_back`,
-- and executed as one transaction for a manual revert:
--
--   DROP INDEX IF EXISTS workspace_agents_last_connected_replica_idx;
--   ALTER TABLE workspace_agents DROP COLUMN IF EXISTS last_connected_replica_id;
--   DROP INDEX IF EXISTS nodes_replica_live_idx;
--   ALTER TABLE nodes DROP COLUMN IF EXISTS is_replica;
-- ---------------------------------------------------------------------------
