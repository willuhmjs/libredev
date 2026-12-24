-- 0056_agent_resource_samples.sql - agent CPU/memory sample persistence +
-- metadata collector failure honesty
--
-- Claims prefix 0056 for the resource-statistics lane (see
-- `reports/resource-statistics-pipeline.md` for the steward handoff).
-- Adjudicated 2026-12-23 21:22 under the wave's first-claimer rule: this
-- file landed 20 seconds before the weekly-failed-build-digest candidate
-- that collided on 0056; the retained claim is this file and the digest
-- lane renumbered to `0057_weekly_failed_build_digest.sql`.
--
-- 1. Resource samples. The agent's `POST /agent/stats` has carried real
--    `cpu_percent` / `memory_bytes` measurements since the stats collector
--    landed, but the server only debug-logged them ("no relational home
--    yet", `agents/reports.rs`). `agent_resource_samples` gives those
--    samples a home: one row per stats report with the same tenant
--    identity tuple `agent_stats` already carries (owner `user_id`,
--    `agent_id`, `workspace_id`, `template_id`) and a server-clock
--    `collected_at` (receive time, never the agent clock, so a skewed
--    agent cannot back-date a sample). Reads are agent-scoped through the
--    existing `GET /agents/{agent_id}` detail path behind workspace-read
--    RBAC; no new public route and no OpenAPI surface change is implied.
--
--    Retention is EXPLICIT and table-owned, not inherited: the ingest path
--    deletes this agent's rows older than the server's declared retention
--    window (`agents/resource_stats.rs::RESOURCE_SAMPLE_RETENTION_SECS`,
--    24h) on every accepted sample. This deliberately does NOT resolve or
--    assume the open OQ2 partition/retention question recorded for
--    `agent_stats` in 0004 (`agent_stats` is untouched here); the two
--    tables may adopt different policies when that question lands.
--
--    The CHECKs keep dishonest values out of the table at the storage
--    boundary: NaN fails `cpu_percent = cpu_percent` (unknown CHECKs pass,
--    so the identity guard is load-bearing), positive infinity fails the
--    `< 'Infinity'` guard, and negatives fail `>= 0`. The server clamps
--    and filters before insert; these constraints are the last line.
--
-- 2. Metadata collector failures. `workspace_agent_metadata` rows stored
--    a failed collection as an empty value with no failure marker, and the
--    read projection always answered `error: ""` — a failure rendered as
--    an empty success-looking row. `last_error` carries the server-
--    sanitized single-line failure message (control characters stripped,
--    bounded by the CHECK below) for the latest collection of the key;
--    NULL means the latest collection succeeded. Values are unchanged:
--    the agent now reports its last good value on collector failure, so a
--    failed collection preserves the last good value instead of blanking
--    it, and the error rides alongside it.
--
-- Repository conventions: no foreign keys, triggers, or functions. This
-- file is forward-only in the migration runner. The manual Down mirror
-- used by migration tests is:
--
--   ALTER TABLE workspace_agent_metadata DROP COLUMN IF EXISTS last_error;
--   DROP INDEX IF EXISTS agent_resource_samples_workspace_time;
--   DROP INDEX IF EXISTS agent_resource_samples_agent_time;
--   DROP TABLE IF EXISTS agent_resource_samples;

CREATE TABLE agent_resource_samples (
  id           uuid NOT NULL DEFAULT uuidv7(),
  collected_at timestamptz NOT NULL DEFAULT now(),
  user_id      uuid NOT NULL,
  agent_id     uuid NOT NULL,
  workspace_id uuid NOT NULL,
  template_id  uuid NOT NULL,
  cpu_percent  double precision NOT NULL,
  memory_bytes bigint NOT NULL,
  CONSTRAINT agent_resource_samples_cpu_honest CHECK (
    cpu_percent >= 0
    AND cpu_percent = cpu_percent
    AND cpu_percent < 'Infinity'::double precision
  ),
  CONSTRAINT agent_resource_samples_memory_nonnegative CHECK (memory_bytes >= 0)
);

COMMENT ON TABLE agent_resource_samples IS
  'CPU/memory resource samples from POST /agent/stats, one row per report, keyed by the agent_stats tenant identity tuple (user/agent/workspace/template) with server-clock collected_at. Table-owned explicit retention: the ingest path prunes rows older than RESOURCE_SAMPLE_RETENTION (24h); this is independent of the open OQ2 policy question on agent_stats (0004), which stays open.';
COMMENT ON COLUMN agent_resource_samples.collected_at IS
  'Server receive time of the stats report that carried the sample; never the agent clock.';
COMMENT ON COLUMN agent_resource_samples.cpu_percent IS
  'Agent-measured global CPU utilization (0..=100 in practice); CHECK rejects negatives, NaN, and infinity.';
COMMENT ON COLUMN agent_resource_samples.memory_bytes IS
  'Agent-measured used memory in bytes (sysinfo used_memory); CHECK rejects negatives.';

-- Read path: current + bounded recent history per agent (newest first).
CREATE INDEX agent_resource_samples_agent_time
  ON agent_resource_samples (agent_id, collected_at DESC);
-- Tenant-scoped sweeps and future workspace rollups without an agent id.
CREATE INDEX agent_resource_samples_workspace_time
  ON agent_resource_samples (workspace_id, collected_at DESC);

ALTER TABLE workspace_agent_metadata
  ADD COLUMN last_error text
    CONSTRAINT workspace_agent_metadata_last_error_bounded
    CHECK (last_error IS NULL OR char_length(last_error) <= 1024);

COMMENT ON COLUMN workspace_agent_metadata.last_error IS
  'Server-sanitized one-line message from the latest collection of this key (control characters stripped, bounded); NULL means the latest collection succeeded. The agent reports its last good value alongside a failure, so `value` stays truthful while `last_error` explains the miss. Projected read-only into AgentMetadataEntry.error.';
