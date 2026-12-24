-- 0025_agent_template_config.sql - template-declared agent configuration.
-- Forward-only and additive. Existing agents and scripts retain their legacy
-- defaults; no foreign keys, triggers, or transaction control are introduced.

ALTER TABLE workspace_agents
  ADD COLUMN environment_variables jsonb NOT NULL DEFAULT '{}'
    CONSTRAINT workspace_agents_environment_variables_object
    CHECK (jsonb_typeof(environment_variables) = 'object');

COMMENT ON COLUMN workspace_agents.environment_variables IS
  'Environment map declared by libredev_agent/coder_agent and merged extra-env resources. The agent manifest receives this map; dashboard reads use the same persisted value.';

ALTER TABLE workspace_agent_scripts
  ADD COLUMN log_path text NOT NULL DEFAULT '',
  ADD COLUMN resource_address text NOT NULL DEFAULT '',
  ADD COLUMN provisioner_managed boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN workspace_agent_scripts.resource_address IS
  'Full Terraform address for coder_script/libredev_script. Empty for legacy rows and legacy startup/shutdown scripts synthesized from agent attributes.';
COMMENT ON COLUMN workspace_agent_scripts.provisioner_managed IS
  'True when the build projector owns this row. Reprojection replaces only managed rows and leaves agent-registered log sources and legacy rows intact.';

-- Collector definitions are configuration, not the latest values reported by
-- an agent. Keep them separate from workspace_agent_metadata, which remains
-- the runtime result table used by POST /metadata and dashboard metadata.
CREATE TABLE workspace_agent_metadata_collectors (
  agent_id      uuid NOT NULL,
  key           text NOT NULL,
  display_name  text NOT NULL DEFAULT '',
  script        text NOT NULL,
  interval_ms   bigint NOT NULL DEFAULT 0,
  timeout_ms    bigint NOT NULL DEFAULT 0,
  display_order integer NOT NULL DEFAULT 0,
  PRIMARY KEY (agent_id, key)
);

CREATE INDEX workspace_agent_metadata_collectors_agent
  ON workspace_agent_metadata_collectors (agent_id, display_order, key);

COMMENT ON TABLE workspace_agent_metadata_collectors IS
  'Template-declared metadata collector definitions projected from libredev_agent/coder_agent. Runtime values remain in workspace_agent_metadata.';

COMMENT ON COLUMN workspace_agent_metadata_collectors.key IS
  'Stable collector identifier/configuration key, not secret material.';
COMMENT ON COLUMN workspace_agent_metadata_collectors.display_name IS
  'Human-readable collector label/configuration, not a secret identifier.';
COMMENT ON COLUMN workspace_agent_metadata_collectors.script IS
  'Executable collector configuration and potentially sensitive script content. The agent manifest intentionally receives it for execution; dashboard metadata projections must not expose it or treat it as public identifier material.';

-- Manual Down (the runner applies migrations forward-only):
--   DROP TABLE IF EXISTS workspace_agent_metadata_collectors;
--   ALTER TABLE workspace_agent_scripts
--     DROP COLUMN IF EXISTS log_path,
--     DROP COLUMN IF EXISTS resource_address,
--     DROP COLUMN IF EXISTS provisioner_managed;
--   ALTER TABLE workspace_agents DROP COLUMN IF EXISTS environment_variables;
