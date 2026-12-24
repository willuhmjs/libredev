-- 0043_oidc_group_sync.sql
--
-- Row-level provenance tags for returning-user OIDC reconciliation (spec 10
-- group sync). Membership and assignment rows carry a `source` text marking
-- who granted them: 'user' (an administrator or the user themselves; the
-- pre-existing state, hence the default) or 'oidc' (granted by the OIDC
-- claim-to-group/role/organization sync during a login). Login-time
-- reconciliation removes ONLY 'oidc'-tagged rows that the claims no longer
-- justify, so manual grants survive claim churn. The column is plain text
-- with no CHECK so a future SCIM lane can add its own source tag (e.g.
-- 'scim') without a schema change.
--
-- Group-row provenance is distinct from `groups.source` (0001, group
-- provenance: who created the group itself). A user-managed group can carry
-- oidc-synced members, and vice versa.

ALTER TABLE group_members
  ADD COLUMN source text NOT NULL DEFAULT 'user';

COMMENT ON COLUMN group_members.source IS
  'Grant provenance: ''user'' manual, ''oidc'' claim-synced. Reconciliation revokes only ''oidc'' rows.';

ALTER TABLE organization_members
  ADD COLUMN source text NOT NULL DEFAULT 'user';

COMMENT ON COLUMN organization_members.source IS
  'Grant provenance: ''user'' manual (including provisioning defaults), ''oidc'' claim-synced. Reconciliation removes only ''oidc'' rows.';

ALTER TABLE role_assignments
  ADD COLUMN source text NOT NULL DEFAULT 'user';

COMMENT ON COLUMN role_assignments.source IS
  'Grant provenance: ''user'' manual, ''oidc'' claim-synced. Reconciliation revokes only ''oidc'' rows; an admin rewrite of the role set re-materializes rows as ''user'' and thereby shields them from sync.';

-- Reconciliation looks one user's synced rows up per login; the existing
-- user-side indexes (group_members PK, role_assignments_user,
-- organization_members PK) already lead with user_id, so no new index is
-- required.

-- Explicit operator rollback, not run by the migration runner:
-- ALTER TABLE group_members DROP COLUMN IF EXISTS source;
-- ALTER TABLE organization_members DROP COLUMN IF EXISTS source;
-- ALTER TABLE role_assignments DROP COLUMN IF EXISTS source;
