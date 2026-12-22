-- 0008_durable_auth.sql
-- Durable canonical auth credential schema (spec 35 section 4; approved
-- decisions 1, 2, and 5; prefix registry spec 22 section 3.8, decision F2).
-- Forward-only, no foreign keys, no triggers (baseline conventions).
--
-- The migration runner wraps each file in one transaction, so the enum
-- recreate in section 1 (park the column, drop, recreate, rebuild) lands
-- atomically. Drop-and-recreate is legal because no durable auth rows exist
-- pre-R2 (spec 35 section 1); the text UPDATE below still carries any
-- pre-existing rows across the rename. 0005 stays reserved for R2.1.

-- ---------------------------------------------------------------------------
-- 1. api_key_kind: rename personal -> pat via type recreate (spec 35 4.2)
-- ---------------------------------------------------------------------------

-- The partial unique index predicates on the enum value, so it goes first.
DROP INDEX api_keys_user_name_active;

-- Park kind as text so the enum type can be dropped and recreated in place.
ALTER TABLE api_keys
  ALTER COLUMN kind TYPE text USING kind::text;

DROP TYPE api_key_kind;

CREATE TYPE api_key_kind AS ENUM ('session', 'pat', 'provisioner', 'oauth_app');

UPDATE api_keys SET kind = 'pat' WHERE kind = 'personal';

ALTER TABLE api_keys
  ALTER COLUMN kind TYPE api_key_kind USING kind::api_key_kind;

CREATE UNIQUE INDEX api_keys_user_name_active
    ON api_keys (user_id, name) WHERE kind = 'pat' AND name <> '';

COMMENT ON COLUMN api_keys.kind IS
  'Credential class aligned with the ldv_ token prefixes (spec 22 section 3.8): session (at), pat, provisioner (pr), oauth_app. Renamed from personal in 0008 (spec 35 section 4.2).';

-- ---------------------------------------------------------------------------
-- 2. api_keys durable auth columns (spec 35 4.1, spec 10 session model)
-- ---------------------------------------------------------------------------

-- Defaults keep existing-shape inserts working: auth_method defaults to the
-- password family and amr to the empty bitfield.
ALTER TABLE api_keys
  ADD COLUMN auth_method text NOT NULL DEFAULT 'password'
    CONSTRAINT api_keys_auth_method_canonical
    CHECK (auth_method IN ('password', 'oidc', 'passkey', 'token')),
  ADD COLUMN amr smallint NOT NULL DEFAULT 0,
  ADD COLUMN absolute_expires_at timestamptz,
  ADD COLUMN last_used_ip inet,
  ADD COLUMN revoked_at timestamptz;

COMMENT ON COLUMN api_keys.auth_method IS
  'Authentication family that established the credential: password, oidc, passkey, or token (spec 10).';
COMMENT ON COLUMN api_keys.amr IS
  'Amr (authentication methods references) bitfield per spec 10; 0 means unrecorded.';
COMMENT ON COLUMN api_keys.absolute_expires_at IS
  'Absolute lifetime ceiling; NULL means expires_at plus the deployment ceiling applied at mint. Sliding refresh never passes it (spec 10).';
COMMENT ON COLUMN api_keys.last_used_ip IS
  'IP of the most recent successful use, NULL until first touch; ip_address stays the minting IP (spec 18 section 1.9 forensics split).';
COMMENT ON COLUMN api_keys.revoked_at IS
  'Soft revoke: set by revoke_token; lookups treat revoked rows as invalid, rows are kept for audit, and only the retention job hard-deletes (spec 35 section 4.1).';

-- Expiry sweep scan over live rows (spec 35 4.4).
CREATE INDEX api_keys_expiry_sweep ON api_keys (expires_at) WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- 3. Comment corrections (spec 35 4.3; hashed_secret format per spec 35 3.1)
-- ---------------------------------------------------------------------------

COMMENT ON TABLE api_keys IS
  'Single credential store for sessions, personal access tokens, provisioner keys and OAuth2 app tokens. '
  'Token layout ldv_<type>_<id12>_<secret32> with registry types at, pat, ot, ag, pr, dl (spec 22 section 3.8); ldv_pr_ is the sole provisioner prefix (decision F2). '
  'Agent tokens are never rows here; they live on workspace_agents.auth_token_hash.';

COMMENT ON COLUMN api_keys.hashed_secret IS
  'Seq-prefixed peppered HMAC: 4-byte big-endian keyring sequence concatenated with HMAC-SHA256(k_tok(seq), secret) over the secret segment, where k_tok derives from encryption_keys (feature token_hash, this seq) via HKDF label libre/token-hash/v1 (spec 35 section 3.1). '
  'Verification resolves the seq ring entry (a sequence past deletes_at never verifies), compares in constant time, and slides the row to the active seq. '
  'The raw secret is shown exactly once at creation.';
