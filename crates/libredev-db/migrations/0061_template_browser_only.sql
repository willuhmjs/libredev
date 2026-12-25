-- 0061_template_browser_only.sql - template-scoped browser-only connection policy
-- (deployment-connection-policies lane)
--
-- Prefix claim: a read-only audit of crates/libredev-db/migrations
-- immediately before this file landed found 60 files with contiguous
-- prefixes 0001-0060 and no duplicates (0060_agent_token_expiry.sql is the
-- gate-64 agent-credential-lifecycle claim, recorded both in that file's
-- own header and in reports/migration-coordination.md, which names 0061 as
-- the next free prefix). 0061 is therefore the next actually free
-- contiguous prefix; this deployment-connection-policies lane claims it on
-- 2026-12-24. Steward handoff: any later lane must re-audit the directory
-- and take the next free prefix; do not rename this file.
--
-- Why a schema change is required: the template-level half of the
-- browser-only connection policy ("refuse SSH, port forwarding, terminal,
-- and desktop connections to workspaces built from this template unless the
-- request arrives through a browser session") is a durable per-template
-- setting. It is created at template create time, mutated through the
-- lifecycle PATCH, audited through the template audit diff, and read live
-- at every connection boundary, so it must ride the templates row exactly
-- like allow_user_cancel_jobs does. The deployment-wide half lives in
-- server configuration only (libredev-config `browser_only`) and needs no
-- column.
--
-- Semantics of `browser_only`:
--   * FALSE is the schema default: every pre-migration row keeps today's
--     behavior (all connection paths allowed, subject to RBAC), so the
--     rollout is default-current on upgrade;
--   * TRUE makes the connection boundaries (ssh.rs, portforward.rs,
--     terminal ticket issuance, and the manifest's disable_direct
--     connections posture on the deployment side) refuse non-browser
--     credentials for workspaces whose template row says TRUE; browser
--     cookie-session traffic keeps working;
--   * the flag is evaluated live per connection together with the
--     deployment-wide config flag (either refusing is enough); no
--     workspace-level copy is materialized, so a saved change applies to
--     EXISTING workspaces at their next connection attempt.
--
-- No index: the column is read through the existing agent-to-template join
-- by primary key, never scanned. No foreign keys, triggers, or functions
-- (repo conventions); the runner wraps each file in one transaction.
-- Forward-only in the runner. The manual Down mirror used by migration
-- tests is:
--
--   ALTER TABLE templates DROP COLUMN IF EXISTS browser_only;
--   DELETE FROM schema_migrations WHERE version = '0061_template_browser_only';

ALTER TABLE templates
  ADD COLUMN IF NOT EXISTS browser_only boolean NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN templates.browser_only IS
  'When true, non-browser connections (raw SSH tunnel, TCP port forward, non-session terminal tickets, desktop SSH transports) to workspaces built from this template are refused; browser dashboard app and terminal traffic is unaffected. Stacks on top of the deployment-wide browser_only configuration; the deployment-wide flag applies to every template regardless of this column.';
