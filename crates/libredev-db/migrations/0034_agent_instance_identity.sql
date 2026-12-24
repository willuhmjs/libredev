-- Cloud instance-identity exchange: the public
-- `/api/v1/agent/exchange/{aws,azure,google}-instance-identity` routes look
-- an agent up by its projected cloud instance id, so live rows in
-- `workspace_agent_instances` must be findable by `instance_id` alone. The
-- baseline (0002) only indexed (agent_id, instance_id); lookups by instance
-- id cannot use that prefix.
--
-- Partial (live rows only) so soft-deleted history stays out of the index,
-- mirroring `workspace_agent_instances_agent_instance_idx`.

CREATE INDEX workspace_agent_instances_instance_id_idx
    ON workspace_agent_instances (instance_id) WHERE deleted_at IS NULL;

COMMENT ON INDEX workspace_agent_instances_instance_id_idx IS
    'Instance-id lookup for the cloud instance-identity exchange routes; live rows only.';
