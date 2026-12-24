-- 0041_template_port_sharing_cap.sql
-- Use the canonical template cap name and close pre-cap port-share bypasses.
-- The baseline schema called this column max_port_sharing. Rename in place so
-- existing values survive upgrades; the public API retains max_port_share_level.

ALTER TABLE templates
  RENAME COLUMN max_port_sharing TO max_port_sharing_level;

COMMENT ON COLUMN templates.max_port_sharing_level IS
  'Maximum delegated port-sharing level for workspaces using this template. owner disables delegated shares; organization, authenticated, and public progressively widen access. Workspace connect is still required for every dial.';

-- Existing rows may predate the cap. Apply the same reconciliation as an
-- administrative cap change, in this migration's transaction. App sharing is
-- text, while port-share levels use the app_sharing_level enum.
UPDATE workspace_apps a
SET sharing_level = t.max_port_sharing_level::text
FROM workspace_agents ag, workspace_resources r, workspace_builds wb, workspaces w, templates t
WHERE a.agent_id = ag.id
  AND ag.resource_id = r.id
  AND r.job_id = wb.job_id
  AND wb.workspace_id = w.id
  AND w.template_id = t.id
  AND a.deleted_at IS NULL
  AND CASE a.sharing_level
        WHEN 'owner' THEN 0
        WHEN 'organization' THEN 1
        WHEN 'authenticated' THEN 2
        WHEN 'public' THEN 3
        ELSE 4
      END > CASE t.max_port_sharing_level::text
        WHEN 'owner' THEN 0
        WHEN 'organization' THEN 1
        WHEN 'authenticated' THEN 2
        WHEN 'public' THEN 3
        ELSE 4
      END;

DELETE FROM workspace_agent_port_shares ps
USING workspaces w, templates t
WHERE ps.workspace_id = w.id
  AND w.template_id = t.id
  AND t.max_port_sharing_level = 'owner';

UPDATE workspace_agent_port_shares ps
SET share_level = t.max_port_sharing_level
FROM workspaces w, templates t
WHERE ps.workspace_id = w.id
  AND w.template_id = t.id
  AND t.max_port_sharing_level IN ('organization', 'authenticated')
  AND CASE ps.share_level::text
        WHEN 'owner' THEN 0
        WHEN 'organization' THEN 1
        WHEN 'authenticated' THEN 2
        WHEN 'public' THEN 3
        ELSE 4
      END > CASE t.max_port_sharing_level::text
        WHEN 'owner' THEN 0
        WHEN 'organization' THEN 1
        WHEN 'authenticated' THEN 2
        WHEN 'public' THEN 3
        ELSE 4
      END;
