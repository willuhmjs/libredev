-- Non-interactive machine principals. Existing human rows keep their current
-- login projection; identity rows are used to backfill the new durable column.
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS login_type text NOT NULL DEFAULT 'password',
  ADD COLUMN IF NOT EXISTS is_service_account boolean NOT NULL DEFAULT false;

UPDATE users AS u
SET login_type = identity.login_type
FROM (
  SELECT user_id,
         CASE
           WHEN bool_or(method = 'oidc') THEN 'oidc'
           WHEN bool_or(method = 'token') THEN 'token'
           WHEN bool_or(method = 'oauth2_app') THEN 'oauth2_app'
           ELSE 'password'
         END AS login_type
  FROM user_identities
  GROUP BY user_id
) AS identity
WHERE u.id = identity.user_id
  AND NOT u.is_service_account;

-- A service account is deliberately not an email or password identity. The
-- login_type half of the constraint also prevents a human account from being
-- silently converted into a token-only principal through an update.
ALTER TABLE users
  ADD CONSTRAINT users_service_account_login_type CHECK (
    (is_service_account AND login_type = 'none' AND email = '' AND hashed_password IS NULL)
    OR (NOT is_service_account AND login_type <> 'none')
  );

CREATE INDEX IF NOT EXISTS users_service_account_idx
  ON users (is_service_account) WHERE deleted_at IS NULL;

COMMENT ON COLUMN users.login_type IS
  'Interactive login method. Machine principals use none and authenticate only with scoped API tokens.';
COMMENT ON COLUMN users.is_service_account IS
  'True for an admin-managed, non-interactive machine principal.';
