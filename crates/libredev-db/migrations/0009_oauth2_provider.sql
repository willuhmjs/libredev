-- 0009_oauth2_provider.sql
-- OAuth2 provider server-side conformance (spec 10 "OAuth2 provider (server
-- side)"; naming spec 22 section 3.6/3.8; storage hash spec 35 section 3.1;
-- error shape spec 17 section 2.1). Forward-only, no foreign keys, no
-- triggers (baseline conventions).
--
-- The provider registry tables themselves (oauth2_clients,
-- oauth2_client_secrets, oauth2_authorization_codes, oauth2_tokens) shipped
-- in 0004 (inventory 36 D4). This migration is purely additive: it supplies
-- the columns those flows demand but 0004 lacked -- a public client_id per
-- spec 22, client scope grants and creator attribution, single-use auth-code
-- consumption, and refresh-token rotation families with reuse revocation --
-- plus the lookup and expiry-sweep indexes the provider hot paths need.
-- api_keys rows of kind 'oauth_app' remain the single credential store for
-- issued access tokens (spec 10); no table here replaces them.

-- ---------------------------------------------------------------------------
-- 1. oauth2_clients: public client_id, granted scopes, creator (spec 10,
--    spec 22 resource-identifier style)
-- ---------------------------------------------------------------------------

-- Defaults keep existing-shape inserts working; the server always writes a
-- client_<id> public identifier, and the CHECK pins its shape for every row
-- that carries one.
ALTER TABLE oauth2_clients
  ADD COLUMN client_id text NOT NULL DEFAULT ''
    CONSTRAINT oauth2_clients_client_id_shape
    CHECK (client_id = '' OR client_id ~ '^client_[0-9A-Za-z]{12}$'),
  ADD COLUMN scopes text[] NOT NULL DEFAULT '{}',
  ADD COLUMN created_by uuid;

COMMENT ON COLUMN oauth2_clients.client_id IS
  'Public OAuth2 client identifier, client_<12 base62> (spec 22 resource identifiers; the value presented as client_id on /oauth2/authorize and /oauth2/tokens). Empty only for pre-0009 rows; the provider never accepts them as identifiers.';
COMMENT ON COLUMN oauth2_clients.scopes IS
  'Scope grants the client may request (spec 10 scope catalog). An empty array means no restriction beyond the consent grant.';
COMMENT ON COLUMN oauth2_clients.created_by IS
  'User that created the client (spec 03 "new resources carry provenance"); NULL for pre-0009 rows.';

CREATE UNIQUE INDEX oauth2_clients_public_id_active
    ON oauth2_clients (client_id) WHERE client_id <> '' AND deleted_at IS NULL;
CREATE INDEX oauth2_clients_organization
    ON oauth2_clients (organization_id) WHERE deleted_at IS NULL;

COMMENT ON COLUMN oauth2_client_secrets.hashed_secret IS
  'Seq-prefixed peppered HMAC per spec 35 section 3.1: 4-byte big-endian keyring sequence concatenated with HMAC-SHA256(k_tok(seq), secret). secret_prefix carries the client_secret lookup segment so the row resolves without reversible storage.';

-- ---------------------------------------------------------------------------
-- 2. oauth2_authorization_codes: single-use consumption + hot-path indexes
-- ---------------------------------------------------------------------------

ALTER TABLE oauth2_authorization_codes
  ADD COLUMN used_at timestamptz;

COMMENT ON COLUMN oauth2_authorization_codes.used_at IS
  'Single use: set inside the exchange transaction (SELECT ... FOR UPDATE then UPDATE); a code with used_at set never redeems (spec 10, RFC 6749 section 4.1.2). Codes live ~10 minutes; the exchange transaction is the redemption point.';
COMMENT ON COLUMN oauth2_authorization_codes.secret_prefix IS
  'Lookup segment of the presented code (<prefix>_<secret>); hashed_secret stores the spec 35 section 3.1 hash of the secret segment.';
COMMENT ON COLUMN oauth2_authorization_codes.state_hash IS
  'Forensic binding of the resource-owner state parameter; the redirect echoes the caller value, this column is never the echo source.';

-- Code exchange resolves rows by prefix (hashed-at-rest secrets are never
-- scanned) and the expiry sweeper walks unconsumed codes only.
CREATE INDEX oauth2_authorization_codes_prefix_lookup
    ON oauth2_authorization_codes (secret_prefix);
CREATE INDEX oauth2_authorization_codes_expiry_sweep
    ON oauth2_authorization_codes (expires_at) WHERE used_at IS NULL;

-- ---------------------------------------------------------------------------
-- 3. oauth2_tokens: rotation families + lifecycle (reuse detection)
-- ---------------------------------------------------------------------------

-- One row is one issued token pair: the access token is mirrored by an
-- api_keys row (api_key_id, kind oauth_app) plus this row's secret columns;
-- the refresh token is this row's refresh_prefix/refresh_hash pair. Rotation
-- consumes the old row (rotated_at) and inserts a successor sharing family_id;
-- presenting a rotated or revoked refresh token revokes the whole family
-- (OAuth 2.0 Security BCP reuse detection, spec 10 refresh rotation).
ALTER TABLE oauth2_tokens
  ADD COLUMN family_id uuid,
  ADD COLUMN rotated_at timestamptz,
  ADD COLUMN revoked_at timestamptz,
  ADD COLUMN refresh_expires_at timestamptz;

COMMENT ON COLUMN oauth2_tokens.refresh_expires_at IS
  'Refresh-token lifetime (spec 10 Sessions.RefreshDefaultDuration default); NULL means the grant was issued without a refresh token.';

COMMENT ON COLUMN oauth2_tokens.family_id IS
  'Rotation family shared by every refresh token descended from one authorization-code grant; the reuse-detection unit. NULL for pre-0009 rows.';
COMMENT ON COLUMN oauth2_tokens.rotated_at IS
  'Set when a refresh rotation consumed this row; a re-presented rotated refresh token means theft or duplication and revokes the family.';
COMMENT ON COLUMN oauth2_tokens.revoked_at IS
  'Soft revoke of this grant (revocation endpoint, client/user removal, family reuse); the paired api_keys row is revoked in the same transaction, rows are kept for audit.';
COMMENT ON COLUMN oauth2_tokens.refresh_hash IS
  'Spec 35 section 3.1 seq-prefixed peppered HMAC of the refresh secret segment; refresh_prefix is the bytea lookup key. Lifetime tracks the session refresh default (spec 10); expires_at stays the ACCESS-token expiry mirror.';
COMMENT ON COLUMN oauth2_tokens.hashed_secret IS
  'Spec 35 section 3.1 hash of the access-token secret segment (the same secret the api_keys row hashes); the api_keys row remains the authentication source of truth.';

-- Refresh rotation resolves rows by prefix; reuse detection and revocation
-- fan out over families; the expiry sweeper walks live grants only.
CREATE UNIQUE INDEX oauth2_tokens_refresh_prefix_lookup
    ON oauth2_tokens (refresh_prefix) WHERE refresh_prefix IS NOT NULL;
CREATE INDEX oauth2_tokens_family
    ON oauth2_tokens (family_id) WHERE family_id IS NOT NULL;
CREATE INDEX oauth2_tokens_expiry_sweep
    ON oauth2_tokens (expires_at) WHERE revoked_at IS NULL;
