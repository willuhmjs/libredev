-- Scoped provisioner keys: the HTTP CRUD surface mints ldv_pr_ tokens in the
-- canonical `ldv_pr_<id12>_<secret43>` layout (spec 22 section 3.8). The
-- daemon plane resolves a presented token to its row by the id12 part, so
-- the key row must carry it. Only the id part — which proves nothing on its
-- own — is stored in the clear; the secret lives exclusively as the
-- HMAC bytes in hashed_secret (0001 decision F2).
--
-- Rows created before this column existed (or by repairs) have NULL
-- token_id: they cannot authenticate until rotated, which is exactly one
-- delete + create through the new CRUD surface. A partial unique index
-- keeps NULLs (unmints) from colliding.

ALTER TABLE provisioner_keys
  ADD COLUMN token_id text NULL;

ALTER TABLE provisioner_keys
  ADD CONSTRAINT provisioner_keys_token_id_shape
  CHECK (token_id IS NULL OR (
    length(token_id) = 12
    AND token_id ~ '^[0-9A-Za-z]+$'
  ));

CREATE UNIQUE INDEX provisioner_keys_token_id_idx
  ON provisioner_keys (token_id)
  WHERE token_id IS NOT NULL;

COMMENT ON COLUMN provisioner_keys.token_id IS
  'Public id12 segment of the key''s ldv_pr_ daemon token (spec 22 section 3.8); selects the row, proves nothing. NULL until the key is minted through POST /provisioners/keys; the secret itself is only ever stored in hashed_secret.';
