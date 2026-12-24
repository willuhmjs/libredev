-- Migration 0020: per-user external Git OAuth links and single-use flows.
--
-- OAuth access/refresh tokens and PKCE verifiers are envelope ciphertext, not
-- plaintext. Key-version mirrors must match the version inside each envelope.
-- Provider configuration remains deployment configuration; no client secrets
-- are stored in these tables. Template requirements contain provider IDs only.

CREATE TABLE IF NOT EXISTS external_auth_links (
    id                      uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id                 uuid NOT NULL,
    provider_id             text NOT NULL,
    oauth_access_token      bytea NOT NULL,
    access_key_version      integer NOT NULL,
    oauth_refresh_token     bytea,
    refresh_key_version     integer,
    expires_at              timestamptz,
    provider_username       text NOT NULL DEFAULT '',
    refresh_lease_id        uuid,
    refresh_lease_expires_at timestamptz,
    refresh_failure         text NOT NULL DEFAULT '',
    created_at              timestamptz NOT NULL DEFAULT now(),
    updated_at              timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT external_auth_links_user_provider_unique UNIQUE (user_id, provider_id),
    CONSTRAINT external_auth_links_access_key CHECK (access_key_version > 0),
    CONSTRAINT external_auth_links_refresh_key CHECK (
        (oauth_refresh_token IS NULL AND refresh_key_version IS NULL)
        OR (oauth_refresh_token IS NOT NULL AND refresh_key_version > 0)
    ),
    CONSTRAINT external_auth_links_refresh_lease CHECK (
        (refresh_lease_id IS NULL AND refresh_lease_expires_at IS NULL)
        OR (refresh_lease_id IS NOT NULL AND refresh_lease_expires_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS external_auth_links_user_idx
    ON external_auth_links (user_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS external_auth_links_refresh_lease_idx
    ON external_auth_links (refresh_lease_expires_at)
    WHERE refresh_lease_expires_at IS NOT NULL;

COMMENT ON TABLE external_auth_links IS
    'Per-user external Git OAuth links. Access and refresh tokens are row-bound envelope ciphertext; metadata projections exclude both value columns.';
COMMENT ON COLUMN external_auth_links.oauth_access_token IS
    'AES-256-GCM envelope bound to external_auth_links_access, row id, OauthToken purpose, and key version.';
COMMENT ON COLUMN external_auth_links.oauth_refresh_token IS
    'AES-256-GCM envelope bound to external_auth_links_refresh, row id, OauthToken purpose, and key version.';

CREATE TABLE IF NOT EXISTS external_auth_oauth_states (
    id                  uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id             uuid NOT NULL,
    provider_id         text NOT NULL,
    state_hash          bytea NOT NULL UNIQUE,
    pkce_verifier       bytea,
    pkce_key_version    integer,
    redirect_path       text NOT NULL,
    expires_at          timestamptz NOT NULL,
    consumed_at         timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT external_auth_oauth_states_pkce_key CHECK (
        (pkce_verifier IS NULL AND pkce_key_version IS NULL)
        OR (pkce_verifier IS NOT NULL AND pkce_key_version > 0)
    )
);

CREATE INDEX IF NOT EXISTS external_auth_oauth_states_expiry_idx
    ON external_auth_oauth_states (expires_at)
    WHERE consumed_at IS NULL;
CREATE INDEX IF NOT EXISTS external_auth_oauth_states_user_idx
    ON external_auth_oauth_states (user_id, provider_id, created_at DESC);

COMMENT ON TABLE external_auth_oauth_states IS
    'Short-lived, single-use OAuth state bound to one user and provider. Only SHA-256 state digests and encrypted PKCE verifiers are stored.';

ALTER TABLE template_versions
    ADD COLUMN IF NOT EXISTS external_auth_providers jsonb NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE template_versions
    DROP CONSTRAINT IF EXISTS template_versions_external_auth_providers_array;
ALTER TABLE template_versions
    ADD CONSTRAINT template_versions_external_auth_providers_array
    CHECK (jsonb_typeof(external_auth_providers) = 'array');

COMMENT ON COLUMN template_versions.external_auth_providers IS
    'Immutable external Git provider requirements: [{"id":"github","optional":false}]. Contains no credentials.';

-- Down (explicit operator rollback, not run by the migration runner):
-- ALTER TABLE template_versions DROP CONSTRAINT IF EXISTS template_versions_external_auth_providers_array;
-- ALTER TABLE template_versions DROP COLUMN IF EXISTS external_auth_providers;
-- DROP TABLE IF EXISTS external_auth_oauth_states;
-- DROP TABLE IF EXISTS external_auth_links;
