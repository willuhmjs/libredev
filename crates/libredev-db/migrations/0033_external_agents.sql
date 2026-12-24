-- 0033_external_agents.sql - external (physical-machine / VM) agent support.
-- Owner: external-agent lane (credentials endpoint, install surface, and the
-- provisioner projection that feeds them).
--
-- Everything below is additive. Existing rows keep their current behavior:
-- every pre-0033 agent authenticates with a token (`auth_kind = 'token'`) and
-- no build claims an external agent. No column is renamed or retyped and no
-- existing row changes value.
--
-- The install token itself is NOT stored here: the terraform provider mints
-- it into state (`libredev_external_agent.token`) and the state document is
-- already persisted on `workspace_builds.provisioner_state`. The credentials
-- endpoint reads it from that document for the latest build, exactly like
-- projection reads regular agent tokens today, so no parallel plaintext or
-- sealed copy of the token exists.
--
-- Naming follows the baseline conventions (no foreign keys, `deleted_at`
-- soft deletes); the runner supplies the transaction.

ALTER TABLE workspace_builds
  ADD COLUMN has_external_agent boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN workspace_builds.has_external_agent IS
  'True when this build projected at least one `libredev_external_agent` (or the coder_* compatibility spelling) resource. Written by the build projection from the terminal payload resource list; the external-agent credentials endpoint answers 404 for a latest build without this flag.';

ALTER TABLE workspace_agents
  ADD COLUMN auth_kind text NOT NULL DEFAULT 'token'
    CHECK (auth_kind IN ('token', 'instance_id'));

COMMENT ON COLUMN workspace_agents.auth_kind IS
  'How this agent authenticates: token (the only mechanism the agent API verifies today) or instance_id (declared by a `libredev_external_agent` with auth = "instance-id"; verification is not implemented, so such agents carry a minted-but-unusable hash and the credentials endpoint must refuse to hand out a token for them).';

CREATE INDEX IF NOT EXISTS workspace_agents_name_live
    ON workspace_agents (lower(name), resource_id) WHERE deleted_at IS NULL;

-- Manual Down (the runner applies migrations forward-only):
--   DROP INDEX IF EXISTS workspace_agents_name_live;
--   ALTER TABLE workspace_agents DROP COLUMN IF EXISTS auth_kind;
--   ALTER TABLE workspace_builds DROP COLUMN IF EXISTS has_external_agent;
