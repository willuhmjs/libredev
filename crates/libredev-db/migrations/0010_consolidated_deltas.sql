-- 0010_consolidated_deltas.sql
-- Consolidated schema deltas, each one documented by a delivered lane and
-- verified against the shipped DDL before writing. Forward-only and
-- additive-only (ADD COLUMN IF NOT EXISTS, CREATE INDEX IF NOT EXISTS,
-- COMMENT ON): no foreign keys, no triggers, no rebuilds; updated_at stays
-- application-maintained (baseline conventions, inventory 36 D8). Every new
-- column is nullable or defaulted so the consuming lanes' current SQL shapes
-- keep working until those lanes adopt the columns.
--
-- Sections: session state (spec 35 P3 contradiction C2), one-time key binding
-- and lookup (P3 C3/C8), the mint-IP disposition (P3 C6, no DDL), the
-- autostop reminder ledger (spec 05), agent token uniqueness (agents lane
-- HANDOFFS), and the vault CHECK disposition (no DDL).

-- ---------------------------------------------------------------------------
-- 1. api_keys: durable session state (spec 10 session model; spec 35 section
--    5 PgAuthStore; P3 contradiction C2).
-- The Pg store carries no CSRF proof or pending-MFA flag: create_token and
-- the token reads return None/false (authn/pg_store.rs, "Divergence D3,
-- contradiction C2"), and tests/pg_auth_store.rs pins that fail-closed read.
-- Spec 10 keeps both on the session row: the libredev_csrf readable cookie is
-- "set with session" and verified per mutating request (cookie and header
-- matrix), and a required-MFA login yields a pending_mfa session that gates
-- /auth/mfa/* until the second factor completes.
-- ---------------------------------------------------------------------------

ALTER TABLE api_keys
  ADD COLUMN IF NOT EXISTS csrf_token text,
  ADD COLUMN IF NOT EXISTS pending_mfa boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN api_keys.csrf_token IS
  'CSRF proof paired with the session at login (spec 10 CSRF strategy and cookie/header matrix): the readable libredev_csrf cookie value, echoed as X-CSRF-Token on cookie-authed mutations. NULL for bearer-only credentials, which are CSRF-exempt (PAT, provisioner, oauth_app). Never an authentication secret.';
COMMENT ON COLUMN api_keys.pending_mfa IS
  'Session awaiting a required second factor (spec 10 MFA): short-TTL, cookie-authed, gated to /auth/mfa/* until TOTP or passkey completion clears this flag and upgrades amr. False for every pre-0010 row and for non-session credentials.';

-- ---------------------------------------------------------------------------
-- 2. one_time_keys: user binding and id lookup (spec 10 account recovery;
--    spec 35 section 3.5; P3 contradictions C3/C8).
-- Today a password-reset passcode cannot be bound to its user: the store
-- cannot supersede prior codes for a user (set_one_time_passcode discards
-- user_id) and cannot hydrate UserRecord.hashed_otp (authn/pg_store.rs
-- divergence D5), and login-code redemption scans reason plus a
-- hashed_secret LIKE pattern because nothing indexes the token id. These
-- columns let the store insert shape stay valid while reads tighten.
-- ---------------------------------------------------------------------------

ALTER TABLE one_time_keys
  ADD COLUMN IF NOT EXISTS user_id uuid,
  ADD COLUMN IF NOT EXISTS token_id text;

COMMENT ON COLUMN one_time_keys.user_id IS
  'Owning user: set for password-reset passcodes (spec 10: request by email, redeem for a new password, supersede prior codes) so the redemption flow resolves a user''s live rows directly. NULL for bootstrap login codes, which are minted before any user exists (spec 10 create-admin-user), and for pre-0010 rows.';
COMMENT ON COLUMN one_time_keys.token_id IS
  'The id12 segment of an ldv_ot_ login code (spec 35 section 3.5 layout ldv_ot_<id12>_<secret43>), same construction as api_keys.token_id; redemption becomes a single indexed lookup instead of scanning v1-prefixed rows. NULL for 6-digit password-reset codes, which carry no id segment.';

-- Redemption resolves live rows by user (spec 10 OTP flow) and login codes by
-- token id (mirrors the 0009 refresh-prefix unique lookup).
CREATE INDEX IF NOT EXISTS one_time_keys_user
    ON one_time_keys (user_id) WHERE user_id IS NOT NULL AND used_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS one_time_keys_token_id_lookup
    ON one_time_keys (token_id) WHERE token_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- 3. P3 C6, mint IP on api_keys: disposition only, no DDL.
-- The column exists since 0001 (ip_address inet NOT NULL DEFAULT
-- '0.0.0.0') and 0008 pinned its semantics: ip_address stays the minting IP
-- while last_used_ip records the most recent use (spec 18 section 1.9
-- forensics split). The gap is purely code-side: NewToken carries no mint IP
-- and INSERT_TOKEN_SQL omits the column. Deferred to the P3 lane; the inet
-- bind precedent already exists in the store (touch_plan binds
-- last_used_ip with ::inet).
-- ---------------------------------------------------------------------------

-- ---------------------------------------------------------------------------
-- 4. workspace_builds: autostop reminder ledger (spec 05 data model, column
--    named verbatim: notified_autostop_deadline TIMESTAMPTZ NULL; spec 05
--    scheduler; the schedules lane HANDOFFS records the missing column).
-- Dormancy-warning bookkeeping deliberately stays on its current audit-trail
-- dedupe (scheduler/runner.rs warn_dormant): no spec defines a dormancy
-- warning column, and spec 14 assigns delivery dedupe to the notification
-- queue (dedupe_key, shipped in 0004), which the schedules HANDOFFS names as
-- the owner. Revisit only after the notification enqueue lands.
-- ---------------------------------------------------------------------------

ALTER TABLE workspace_builds
  ADD COLUMN IF NOT EXISTS notified_autostop_deadline timestamptz;

COMMENT ON COLUMN workspace_builds.notified_autostop_deadline IS
  'Autostop reminder ledger (spec 05): stamped with the deadline value the reminder was sent for, so there is one reminder per deadline and a deadline bump re-arms it. The lead window is templates.autostop_warn_ms (spec 05 time_til_autostop_notify). NULL means no reminder sent for this build.';

-- ---------------------------------------------------------------------------
-- 5. workspace_agents: DB-enforced agent-token uniqueness (agents lane
--    HANDOFFS section 5: duplicate hashes are detected at lookup fail-closed,
--    but mint-time collisions were not enforced). Live-row partial unique per
--    the baseline natural-key convention; the 0001 column comment is restated
--    so the uniqueness note travels with it. All other agents HANDOFFS gaps
--    stay deferred with them: env/metadata-collector/resource-address/
--    disable-direct-connections/secret-ack columns have no writer until the
--    provisioner bridge populates them (spec 01 carries no such columns and
--    the manifest emits honest fallbacks); terminal stays normalized to
--    reconnecting_pty because the spec 01 connection_log_method vocabulary has
--    no terminal member; agent cpu/memory columns are spec 07 deferrals.
-- ---------------------------------------------------------------------------

CREATE UNIQUE INDEX IF NOT EXISTS workspace_agents_auth_token_hash_active
    ON workspace_agents (auth_token_hash) WHERE deleted_at IS NULL;

COMMENT ON COLUMN workspace_agents.auth_token_hash IS
  'HMAC of the ldv_ag_ build-scoped agent token secret (spec 26 T4/T7); agent tokens are never api_keys rows. Unique across live rows since 0010: mint-time collisions are rejected by the database, not only refused at lookup.';

-- ---------------------------------------------------------------------------
-- 6. Secrets vault: disposition only, no DDL.
-- The delivered store column lists (secrets/store.rs projections and inserts)
-- match the shipped vault_secrets and workspace_secrets shapes, so nothing is
-- missing. One contradiction is code-side: the store inserts vault rows
-- without injection targets, and the canonical spec 01 vault_secrets DDL
-- carries this CHECK verbatim, CHECK (NOT enabled OR env_name <> '' OR
-- file_path <> ''), which 0004 shipped as vault_secrets_enabled_target, so
-- those inserts are rejected today. The DDL is spec-correct; the fix belongs
-- in the store (insert spec-valid rows: targets from the DTO, or enabled
-- false while targetless) and the stale "no target columns" note in
-- secrets/mod.rs should be corrected.
-- ---------------------------------------------------------------------------
