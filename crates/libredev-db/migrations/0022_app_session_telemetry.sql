-- Telemetry retention for agent stats and workspace-app sessions
-- (spec 09 "App usage", spec 07 "Stats"; reference behaviour: the upstream
-- proxy collector refreshes session rows while the app is in use, so a
-- crashed proxy leaves a stale heartbeat instead of a row that is open
-- forever).
--
-- 1. workspace_app_stats gains a liveness heartbeat. Live proxied
--    connections refresh it (and their request counts) periodically; a
--    background-free sweeper closes rows whose heartbeat went stale. The
--    partial index keeps the sweeper predicate cheap while closed history
--    stays unindexed for writes.
ALTER TABLE workspace_app_stats
  ADD COLUMN last_heartbeat_at timestamptz NOT NULL DEFAULT now();

COMMENT ON COLUMN workspace_app_stats.last_heartbeat_at IS
  'Last liveness refresh by the serving proxy (requests also bump requests). '
  'Rows open past the stale window are swept: the serving proxy died.';

CREATE INDEX workspace_app_stats_open_heartbeats
  ON workspace_app_stats (last_heartbeat_at)
  WHERE session_ended_at IS NULL;

-- 2. agent_stats gains the per-application live-session map the extended
--    agent stats report carries. Packet counters and the connection-latency
--    median already had columns that the report handler never wrote; the
--    handler now fills them, so no schema change is needed for those.
ALTER TABLE agent_stats
  ADD COLUMN apps_session_count jsonb NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE agent_stats
  ADD CONSTRAINT agent_stats_apps_object
  CHECK (jsonb_typeof(apps_session_count) = 'object');

COMMENT ON COLUMN agent_stats.apps_session_count IS
  'Agent-reported live proxied sessions per app label (host:port); '
  'absent labels mean zero sessions (the agent prunes empty gauges).';
