-- Organization workspace-sharing policy: one persisted mode per organization
-- deciding whose workspaces may carry sharing ACLs.
--
--   none              workspace sharing is off; no workspace row may hold
--                     grants (the server strips existing ACLs on entry)
--   everyone          the pre-policy behavior: every workspace owner may
--                     share their own workspace (default, so existing
--                     deployments keep their current semantics)
--   service_accounts  only workspaces owned by machine principals
--                     (users.is_service_account) may carry sharing ACLs
--
-- The policy is a column on the organization row, not a side table: the
-- sharing enforcement point and the policy-change transaction both need it
-- with the organization, and `SELECT ... FOR UPDATE` on the row is the
-- serialization point between a policy flip and concurrent grant writes.
-- The text CHECK keeps the wire vocabulary (spec-17 enum spellings) as the
-- single source of truth; adding a mode stays a migration plus a handler
-- change, never a cast hazard.

ALTER TABLE organizations
  ADD COLUMN shareable_workspace_owners text NOT NULL DEFAULT 'everyone'
    CHECK (shareable_workspace_owners IN ('none', 'everyone', 'service_accounts'));

COMMENT ON COLUMN organizations.shareable_workspace_owners IS
  'Whose workspaces may carry sharing ACLs: none forbids workspace sharing, everyone allows every workspace, service_accounts restricts sharing to workspaces owned by machine principals.';
