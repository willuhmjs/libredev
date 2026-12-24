-- 0060_agent_token_expiry.sql - agent credential expiry metadata
-- (agent.token_ttl enforcement, gate 64 agent-credential-lifecycle lane)
--
-- Prefix claim: a read-only audit of crates/libredev-db/migrations
-- immediately before this file landed found 59 files with contiguous
-- prefixes 0001-0059 and no duplicates (0059_verified_email_change.sql is
-- the gate-66 email lane's claim, recorded in that file's own header with
-- this lane named as the handoff receiver). 0060 is therefore the next
-- actually free contiguous prefix; this agent-credential-lifecycle lane
-- claims it on 2026-12-23. Steward handoff: any later lane must re-audit
-- the directory and take the next free prefix; do not rename this file.
--
-- Why a schema change is required: `agent.token_ttl`
-- (libredev-config `AgentConfig.token_ttl`, projected by
-- server/meta.rs as `agent.token_ttl_ms`) had no enforcement point at all.
-- `workspace_agents` carried no expiry column and the agent auth lookup
-- matched only `auth_token_hash` + `deleted_at IS NULL`, so an agent token
-- verified forever once minted. The agent token format
-- (`ldv_ag_<id>_<secret>`, libredev-agent-token) carries no signed
-- expiry field, and widening it would break every already-minted token;
-- the additive-column form of "expiry metadata" is the compatible shape.
--
-- Semantics of `auth_token_expires_at`:
--   * mint paths stamp `now() + agent.token_ttl` (build projection,
--     devcontainer bootstrap-to-permanent upgrade, instance-id exchange);
--   * authentication refuses a row whose expiry has passed with the same
--     uniform 401 as any other credential miss (no state leak);
--     `NULL` means "no expiry recorded" — every pre-migration row keeps
--     its existing behavior until its credential is next minted/rotated;
--   * the sliding keyring re-hash rewrites only `auth_token_hash`, never
--     the expiry: rotation migrates the hash, it does not extend life.
--
-- No index: authentication resolves by the existing exact-index lookup on
-- `auth_token_hash`; the expiry is a filter on the matched row, not a
-- scan key. No foreign keys, triggers, or functions (repo conventions);
-- the runner wraps each file in one transaction. Forward-only in the
-- runner. The manual Down mirror used by migration tests is:
--
--   ALTER TABLE workspace_agents DROP COLUMN IF EXISTS auth_token_expires_at;
--   DELETE FROM schema_migrations WHERE version = '0060_agent_token_expiry';

ALTER TABLE workspace_agents
  ADD COLUMN IF NOT EXISTS auth_token_expires_at timestamptz;

COMMENT ON COLUMN workspace_agents.auth_token_expires_at IS
  'Credential expiry for the auth_token_hash material (agent.token_ttl); NULL = no expiry recorded (pre-migration or bootstrap-reserved rows). Agent tokens are never api_keys rows and this column is their only expiry.';
