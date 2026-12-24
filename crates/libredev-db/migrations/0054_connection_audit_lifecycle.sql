-- 0054_connection_audit_lifecycle.sql - connection-audit attribution + destination
--
-- Three honesty fixes for the `connection_logs` audit rows the agent reporter
-- (`POST /agent/connections`) and the terminal attach path write:
--
-- 1. End-user attribution (2C). `user_id` was NOT NULL, so the agent-side
--    reporter attributed every event to the workspace OWNER even though the
--    wire DTO carries no end-user identity. The column becomes nullable and
--    the semantics split: `user_id` is the *end user*, resolved only from an
--    authenticated server-side terminal attach grant recorded in
--    `connection_log_attributions` (2 below); NULL means "unknown end user",
--    which the projection and RBAC must treat as unknown (never an owner
--    fallback, never a guess). Existing rows are legacy owner-attributed
--    data and are deliberately NOT rewritten here.
-- 2. A durable attribution source. Nothing in the schema mapped a terminal
--    session (`client_session_id`) to the end user who opened it, so the
--    agent-reported rows could never be correlated honestly.
--    `connection_log_attributions` is written by the terminal WebSocket
--    layer at each authorized attach (user identity comes from the server's
--    own authentication, never from agent-reported content) and read by the
--    reporter when it inserts a connect event. Re-attaches refresh the same
--    key. Rows expire on a rolling window, cleaned best-effort on attach.
-- 3. Destination (2D). The agent event's `app_name` (app slug or
--    `host:port` forward target) had no column and was dropped on insert.
--    `destination` stores it as reported agent content: it is audit text,
--    projected and redacted at read time, and is never consulted for
--    authorization.
--
-- The partial index serves the attach-time attribution UPDATE (correlate a
-- terminal session with already-landed unattributed rows) without scanning
-- the whole log: it covers exactly the rows that update can match.
--
-- Repository conventions: no foreign keys, triggers, or functions. This
-- file is forward-only in the migration runner. The manual Down mirror
-- used by the migration tests is:
--
--   DROP INDEX IF EXISTS connection_logs_unattributed_session;
--   DROP TABLE IF EXISTS connection_log_attributions;
--   ALTER TABLE connection_logs DROP COLUMN IF EXISTS destination;
--   UPDATE connection_logs SET user_id = organization_id WHERE user_id IS NULL;
--   ALTER TABLE connection_logs ALTER COLUMN user_id SET NOT NULL;
--   DELETE FROM schema_migrations WHERE version = '0054_connection_audit_lifecycle';
--
-- (The rollback UPDATE is a placeholder backfill: SET NOT NULL cannot hold
-- unknown end users, so a rollback re-fills them with the row's
-- organization id. Prefer deleting post-0054 rows over fabricating.)

ALTER TABLE connection_logs ALTER COLUMN user_id DROP NOT NULL;

ALTER TABLE connection_logs ADD COLUMN IF NOT EXISTS destination text;

CREATE TABLE IF NOT EXISTS connection_log_attributions (
    agent_id uuid NOT NULL,
    client_session_id text NOT NULL,
    user_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, client_session_id)
);

CREATE INDEX IF NOT EXISTS connection_log_attributions_granted_at
    ON connection_log_attributions (granted_at);

CREATE INDEX IF NOT EXISTS connection_logs_unattributed_session
    ON connection_logs (agent_id, client_session_id)
    WHERE user_id IS NULL;

COMMENT ON COLUMN connection_logs.user_id IS
  'end user resolved from an authenticated server-side attach grant (connection_log_attributions); NULL is an unknown end user and never a stand-in for the workspace owner (0054; rows written before 0054 carry legacy owner attribution and are not rewritten)';
COMMENT ON COLUMN connection_logs.destination IS
  'agent-reported destination (app slug or host:port) from the connection event; audit content only, never an authorization input (0054)';
COMMENT ON TABLE connection_log_attributions IS
  'server-side record of which authenticated end user opened which terminal session on which agent; the only trusted source for connection_logs.user_id written from agent-reported events (0054)';
