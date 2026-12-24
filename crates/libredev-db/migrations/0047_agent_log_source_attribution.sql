-- 0047_agent_log_source_attribution.sql - honest per-row agent log sources
--
-- Closes two audit findings on the agent log surface:
--
-- 1. Attribution: `workspace_agent_logs` gains `log_source_id` (nullable,
--    keyless reference to `workspace_agent_log_sources.id`, matching the
--    baseline's keyless domain-row convention). The log writers bind the id
--    of the source the line was appended through — the agent API binds the
--    resolved source id of `POST /logs/{source_id}`; the server-originated
--    devcontainer line binds the child's reserved source. The startup-log
--    read reports each row's own source instead of fabricating one from
--    the agent's first registered source. NULL means "unknown": rows
--    written before this migration, lines appended through an unregistered
--    source string (`source_id: nil` on the wire), and nothing else.
-- 2. Durability: `workspace_agent_logs` and `workspace_agent_metadata`
--    were UNLOGGED, so every committed agent log line and reported
--    metadata value was lost on crash/postmaster restart (the reads only
--    work across replica restarts). SET LOGGED persists them; retention
--    stays the bounded-store behavior it already has. Rewriting an UNLOGGED
--    table reclaims the same relfilenode for its indexes and TOAST, so the
--    dependent indexes move to logged storage with it.
--
-- Historical rows deliberately keep `log_source_id = NULL`: backfilling
-- them with the old fabricated "first source" value would perpetuate the
-- misattribution this migration removes.
--
-- `workspace_agent_metadata` gets no new column: the agent API's
-- `POST /agent/metadata` carries no source reference and the wire entry has
-- no source field, so there is nothing honest to attribute there yet.
--
-- Down (forward-only runner; for a manual revert):
--   DROP INDEX IF EXISTS workspace_agent_logs_source_idx;
--   ALTER TABLE workspace_agent_logs DROP COLUMN log_source_id;
--   ALTER TABLE workspace_agent_metadata SET UNLOGGED;
--   ALTER TABLE workspace_agent_logs SET UNLOGGED;

ALTER TABLE workspace_agent_logs
  SET LOGGED,
  ADD COLUMN log_source_id uuid;

CREATE INDEX workspace_agent_logs_source_idx
  ON workspace_agent_logs (agent_id, log_source_id)
  WHERE log_source_id IS NOT NULL;

ALTER TABLE workspace_agent_metadata SET LOGGED;
