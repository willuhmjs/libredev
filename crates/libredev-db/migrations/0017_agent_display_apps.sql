-- 0017_agent_display_apps.sql - optional built-in apps surfaced by an agent.
-- Forward-only and additive: existing agents receive an empty array, preserving
-- the behavior of templates that do not declare display_apps. No foreign keys,
-- triggers, or transaction control; the migration runner supplies the transaction.

ALTER TABLE workspace_agents
  ADD COLUMN display_apps text[] NOT NULL DEFAULT '{}',
  ADD CONSTRAINT workspace_agents_display_apps_no_nulls
    CHECK (cardinality(display_apps) = cardinality(array_remove(display_apps, NULL)));

COMMENT ON COLUMN workspace_agents.display_apps IS
  'Ordered built-in display apps declared by libredev_agent.display_apps and projected from provisioner state. Current wire values: vscode, vscode_insiders, web_terminal, port_forwarding_helper, ssh_helper. An empty array means no display apps; null array elements are forbidden. Newer values are read as unknown rather than rejected so external provisioners can roll forward independently.';

-- Manual Down (the runner applies migrations forward-only):
--   ALTER TABLE workspace_agents DROP COLUMN IF EXISTS display_apps;
-- Dropping the column also drops workspace_agents_display_apps_no_nulls.
