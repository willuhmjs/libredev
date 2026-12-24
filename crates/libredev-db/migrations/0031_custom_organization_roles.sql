-- 0031_custom_organization_roles.sql
--
-- Organization custom roles use the baseline roles/role_grants/role_assignments
-- tables. This additive index supports the transactional delete path, which
-- removes every assignment for a role before marking the role deleted.
-- No role rows or permissions are changed by this migration.

CREATE INDEX IF NOT EXISTS role_assignments_role
    ON role_assignments (role_id);

COMMENT ON INDEX role_assignments_role IS
  'Lookup assignments when deleting an organization custom role and cleaning up role scope.';

-- Explicit operator rollback, not run by the migration runner:
-- DROP INDEX IF EXISTS role_assignments_role;
