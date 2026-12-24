-- 0028_pat_resource_allowlist.sql - PAT resource allow-list (spec 22 tokens,
-- Coder `allow_list` parity). Forward-only and additive: legacy rows keep the
-- empty array, which means "no resource-id restriction" and preserves the
-- pre-feature behavior byte-for-byte.
--
-- A personal token may pin the concrete resource ids it can reach. Creation
-- inherits the caller token's list when the request omits one, and an explicit
-- list must be covered by the caller's (inherit-and-intersect). Requests then
-- enforce the list through the authorization engine's token-scope intersection
-- (`Actor.scope`): a role allow outside the list is a `scope_denied` refusal.
--
-- The list travels with the credential record in its canonical text form
-- (`resource:<uuid>` scope entries, see `authn::store`); this column is the
-- queryable durable home. PgAuthStore splits the entries out of `scopes` on
-- write and rejoins them on read, so every store echoes the same record.

ALTER TABLE api_keys
  ADD COLUMN allowed_resources uuid[] NOT NULL DEFAULT '{}';

COMMENT ON COLUMN api_keys.allowed_resources IS
  'Concrete resource ids a personal token may touch; empty means unrestricted (any id the caller roles reach). Inherited from, and intersected with, the creating credential at mint time (spec 22); enforced per request through the authorization token-scope intersection.';
