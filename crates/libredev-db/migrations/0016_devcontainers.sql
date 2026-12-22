-- 0016_devcontainers.sql - devcontainer child agents, the container-handle
-- registry, and the parent/child token audience (spec 38 section 5).
-- Owner: R6-B DC-DB lane (the integrator's recorded R6-B claim, R6-PLAN
-- section 3 item 7; 0015 stayed with R6-A MFA).
--
-- Everything below is additive except one deliberate relaxation: the
-- workspace_agents.auth_token_hash NOT NULL drop that lets a child agent row
-- exist before its bootstrap upgrade (spec 38 section 5 item 1). No existing
-- column is renamed or retyped and no existing row changes value, so the file
-- is safe on every deployed schema: pre-0016 agents all carry a token hash and
-- satisfy the new CHECK, and the 0010 unique live-token-hash index
-- (workspace_agents_auth_token_hash_active) is NULL-tolerant, so NULL-token
-- child rows cannot collide with each other in it.
--
-- Citations use spec 38 (libredev-specs/38-devcontainers.md); naming follows
-- the spec-36 reconcile order (spec 22 naming, then spec 17 errors, then
-- spec 01 DDL).
--
-- Schema decisions where this migration resolves spec 38 against repo
-- doctrine, recorded per the README's "Adding migrations" rules:
--
-- 1. No foreign keys. Spec 38 section 5 item 3 sketches workspace_devcontainers
--    columns with REFERENCES ... ON DELETE CASCADE. The binding baseline
--    convention (README "Conventions", restated and gated by validate.sh for
--    every later migration: 0001, 0003, 0004, 0006, 0007, 0008, 0011, 0014)
--    ships no foreign keys: the control plane owns referential integrity.
--    The FK columns therefore ship as plain uuid columns with lookup indexes,
--    and every ON DELETE CASCADE in the spec sketch becomes a control-plane
--    obligation on the DC lanes: deleting a parent agent row, a workspace, or
--    a build lineage must delete the dependent workspace_devcontainers rows
--    in the same transaction (spec 38 sections 2 and 3 already state these
--    deletes as controller/lineage steps: "the delete build's success path
--    removes all child containers, then the normal lineage cleanup deletes
--    child agent rows"). The audit-free orphan reconcile (section 3) is the
--    backstop for a crash between the container removal and the row delete.
-- 2. Constraint names. The audience, status, limit, and bootstrap CHECKs are
--    added as named table constraints (the 0011 style) so consuming crates can
--    key error mapping off constraint names; the constraint the spec names
--    verbatim keeps its name, agent_token_or_child.
-- 3. Bootstrap pair CHECK. Spec 38 lists bootstrap_token_hash bytea and
--    bootstrap_expires_at timestamptz independently. Mint writes both and
--    consume clears both to NULL in one UPDATE (section 4 "sets
--    bootstrap_token_hash = NULL" after expiry-checked verification), so a
--    CHECK requires the pair to be all-set or all-NULL: a half-minted row is
--    a bug the database refuses instead of a state every reader must tolerate.
-- 4. Limit CHECKs. cpu_limit_milli and memory_limit_mb are NULL when unset
--    (spec 01 convention: optional values are NULL, no zero sentinels), and
--    the CHECK pins "> 0" so "unset" has exactly one spelling. Spec 38
--    section 7 places cap enforcement (devcontainers_child_*_max knobs, the
--    LDC06 refusal) in the controller, not here: caps are deployment config,
--    not schema constants.
-- 5. Reserved log source (spec 38 section 5 item 4): no schema change. The
--    one server-owned workspace_agent_log_sources row per child is written by
--    the apply transaction with id = UUIDv5(namespace = the child agent id,
--    name = ASCII "devcontainer-log/v1") per RFC 9562 section 4.3 (the same
--    computation as Postgres uuid_generate_v5(child_agent_id,
--    'devcontainer-log/v1')), display_name = 'devcontainer'. Reservation is
--    enforced in the agent API (409 LDC05), not by a schema constraint,
--    because the table is shared with agent-created script sources.
-- 6. Index set. The spec names the organization_id and parent_agent_id
--    indexes; the extras mirror the spec's own query list (section 5 item 5)
--    plus terminal resolution (section 10): (parent_agent_id, name) for
--    "child name unique among that parent's rows", partial container_id for
--    the label/row reconcile scan, and a partial status index for live-row
--    sweeps.
--
-- Conventions: id DEFAULT uuidv7(); created_at/updated_at with updated_at set
-- by the control plane (no triggers); snake_case plural names; the new
-- resource is organization-scoped with organization_id NOT NULL (repo
-- guardrail: every new resource is organization-scoped).

-- ---------------------------------------------------------------------------
-- 1. workspace_agents: audience and the child token allowance
--    (spec 38 section 5 items 1-2).
-- ---------------------------------------------------------------------------

ALTER TABLE workspace_agents
  ALTER COLUMN auth_token_hash DROP NOT NULL;

ALTER TABLE workspace_agents
  ADD CONSTRAINT agent_token_or_child
  CHECK (auth_token_hash IS NOT NULL OR parent_id IS NOT NULL);

ALTER TABLE workspace_agents
  ADD COLUMN audience text NOT NULL DEFAULT 'workspace';

ALTER TABLE workspace_agents
  ADD CONSTRAINT workspace_agents_audience
  CHECK (audience IN ('workspace', 'devcontainer_child'));

CREATE INDEX workspace_agents_parent_idx
  ON workspace_agents (parent_id) WHERE parent_id IS NOT NULL;

COMMENT ON COLUMN workspace_agents.auth_token_hash IS
  'HMAC of the ldv_ag_ build-scoped agent token secret (spec 26 T4/T7); agent tokens are never api_keys rows. Unique across live rows since 0010: mint-time collisions are rejected by the database, not only refused at lookup. NULL is legal only for devcontainer child rows before their bootstrap upgrade (agent_token_or_child, spec 38 section 5); the upgrade writes the child''s first hash and any second upgrade replaces it ("one child, one live token", spec 38 section 4).';

COMMENT ON COLUMN workspace_agents.parent_id IS
  'Self-reference for devcontainer sub-agents; NULL for the top-level agent. Children point at the parent agent row (spec 38 section 5).';

COMMENT ON COLUMN workspace_agents.audience IS
  'Token audience of record (spec 38 section 5 item 2): workspace for agents created through the normal build pipeline, devcontainer_child for rows with parent_id set. Agent tokens keep the single ldv_ag_ grammar (spec 22-product-concepts section 3.8 prefix registry); the audience is resolved at authentication from the matched row and selects the route allow-list (spec 38 section 13).';

-- ---------------------------------------------------------------------------
-- 2. workspace_devcontainers: the container handle and ownership resource
--    (spec 38 section 5 item 3, sections 2-4, 6-8, 12-13, 18).
--    Column names are the contract for the DC-API, DC-BOOT, and DC-TERM
--    lanes and for the section 18 Devcontainer DTO.
-- ---------------------------------------------------------------------------

CREATE TABLE workspace_devcontainers (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id     uuid NOT NULL,
  workspace_id        uuid NOT NULL,
  parent_agent_id     uuid NOT NULL,
  agent_id            uuid NOT NULL,
  name                text NOT NULL,
  workspace_folder    text NOT NULL,
  config_path         text NOT NULL,
  image               text NOT NULL,
  image_digest        text,
  config_hash         text NOT NULL,
  container_id        text,
  status              text NOT NULL DEFAULT 'stopped',
  error               text NOT NULL DEFAULT '',
  dirty               boolean NOT NULL DEFAULT false,
  bootstrap_token_hash bytea,
  bootstrap_expires_at timestamptz,
  cpu_limit_milli     integer,
  memory_limit_mb     integer,
  gpu_ids             text[] NOT NULL DEFAULT '{}',
  forward_ports       integer[] NOT NULL DEFAULT '{}',
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT workspace_devcontainers_status
    CHECK (status IN ('starting', 'running', 'stopping', 'stopped',
                      'deleting', 'error')),
  CONSTRAINT workspace_devcontainers_limits_positive
    CHECK ((cpu_limit_milli IS NULL OR cpu_limit_milli > 0)
           AND (memory_limit_mb IS NULL OR memory_limit_mb > 0)),
  CONSTRAINT workspace_devcontainers_bootstrap_pair
    CHECK ((bootstrap_token_hash IS NULL) = (bootstrap_expires_at IS NULL)),
  UNIQUE (agent_id),
  UNIQUE (parent_agent_id, workspace_folder)
);

CREATE INDEX workspace_devcontainers_org
  ON workspace_devcontainers (organization_id);

CREATE INDEX workspace_devcontainers_parent
  ON workspace_devcontainers (parent_agent_id);

CREATE INDEX workspace_devcontainers_parent_name
  ON workspace_devcontainers (parent_agent_id, name);

CREATE INDEX workspace_devcontainers_workspace
  ON workspace_devcontainers (workspace_id);

CREATE INDEX workspace_devcontainers_container
  ON workspace_devcontainers (container_id) WHERE container_id IS NOT NULL;

CREATE INDEX workspace_devcontainers_live_status
  ON workspace_devcontainers (status) WHERE status <> 'stopped';

COMMENT ON TABLE workspace_devcontainers IS
  'Server-side container handle and ownership record for devcontainer child agents (spec 38 sections 1 and 5): one row per configured child, inserted at build apply from the libredev_devcontainer provider resource, updated by the devcontainer controller. Organization-scoped per repo guardrail; referential integrity (workspace, parent agent, child agent) is control-plane-owned like the whole schema, so lineage deletes must remove these rows explicitly (spec 38 section 3).';

COMMENT ON COLUMN workspace_devcontainers.organization_id IS
  'Owning organization, copied from the parent workspace; every DC-API query path runs through org-scoped RBAC (spec 38 section 13).';

COMMENT ON COLUMN workspace_devcontainers.parent_agent_id IS
  'Parent agent (workspace_agents.id) whose container hosts this child (spec 38 section 2, libredev_devcontainer.agent_id). Terminal authorization re-checks child ownership against this column (spec 38 section 10).';

COMMENT ON COLUMN workspace_devcontainers.agent_id IS
  'Child agent row (workspace_agents.id, parent_id set, audience devcontainer_child). The child agent UUID is also the io.libredev.child-agent Docker label, the ownership anchor for reaping (spec 38 section 3).';

COMMENT ON COLUMN workspace_devcontainers.name IS
  'Child agent name: default derived from the workspace folder basename, sanitized to the agent-name rule; collision suffixes (-2, -3, ...) applied server-side at apply (spec 38 section 2).';

COMMENT ON COLUMN workspace_devcontainers.workspace_folder IS
  'Absolute project path inside the parent container (libredev_devcontainer.workspace_folder); unique per parent via UNIQUE (parent_agent_id, workspace_folder).';

COMMENT ON COLUMN workspace_devcontainers.config_path IS
  'Path to devcontainer.json as configured (libredev_devcontainer.config_path); may name a folder containing it (spec 38 section 1).';

COMMENT ON COLUMN workspace_devcontainers.image IS
  'Image reference from the parsed config (v1 requires an image field; build/features/compose/initializeCommand configs fail LDC07, spec 38 sections 3 and 19), policy-checked against the registry allow/deny lists before any pull (spec 38 section 6).';

COMMENT ON COLUMN workspace_devcontainers.image_digest IS
  'Resolved RepoDigests entry recorded at pull (pull-by-digest when the config pins one, otherwise the tag resolved once at create/rebuild). The audit truth of what ran; never auto-re-pulled, and config_hash-plus-digest equality is the reuse/dirty test (spec 38 sections 3, 6, and 8).';

COMMENT ON COLUMN workspace_devcontainers.config_hash IS
  'Hash of the devcontainer.json content the row was built from; a changed hash at rebuild means recreate instead of reuse (spec 38 section 8) and feeds the UI outdated signal together with dirty (spec 38 section 6).';

COMMENT ON COLUMN workspace_devcontainers.container_id IS
  'Docker container id owned by this row; NULL before the first successful create. The controller refuses to operate on containers whose io.libredev.* label set does not agree with a row (spec 38 section 14); the orphan reconcile scans both directions (spec 38 section 3).';

COMMENT ON COLUMN workspace_devcontainers.status IS
  'Container lifecycle state on the spec 16 section 4 DevcontainerStatus wire vocabulary (starting, running, stopping, stopped, deleting, error). Tracks the container, not the child agent connection: running-plus-agent-disconnected is a valid derived-unreachable state (spec 38 section 12). Terminal states carry the reason in error.';

COMMENT ON COLUMN workspace_devcontainers.error IS
  'Failure explanation tail for status error (LDC02/LDC03/LDC04/LDC06/LDC07 wording or "container no longer exists" from the reconcile); empty otherwise (spec 38 sections 3, 6, and 16).';

COMMENT ON COLUMN workspace_devcontainers.dirty IS
  'Server-set flag marking the row for recreate (UI outdated signal is dirty OR config_hash change, never an upstream probe, spec 38 section 6).';

COMMENT ON COLUMN workspace_devcontainers.bootstrap_token_hash IS
  'Hash of the live single-use bootstrap credential for the child''s two-variable exec (spec 38 section 4). NULL means no live bootstrap: none minted yet, or consumed at the child''s POST /hello upgrade (the hello handler hashes the presented token, matches this column for the connecting agent id, then mints the child build-scoped agent token and clears the pair). Consume is a single-row UPDATE guarded by bootstrap_token_hash IS NOT NULL.';

COMMENT ON COLUMN workspace_devcontainers.bootstrap_expires_at IS
  'Absolute expiry of the bootstrap credential (60 s per spec 38 section 12; a child that never completes hello is recovered by supervision re-injection with a fresh mint, not by extending this value). Written and cleared together with bootstrap_token_hash (workspace_devcontainers_bootstrap_pair).';

COMMENT ON COLUMN workspace_devcontainers.cpu_limit_milli IS
  'Effective CPU limit in milli-cores, already clamped against the deployment caps (devcontainers_child_cpu_default_milli / devcontainers_child_cpu_max_milli; over-cap requests fail LDC06 with the cap named, spec 38 section 7). Enforced once at Docker create as HostConfig NanoCpus; a limit change is a rebuild.';

COMMENT ON COLUMN workspace_devcontainers.memory_limit_mb IS
  'Effective memory limit in whole megabytes, same clamp-and-refuse posture as cpu_limit_milli; enforced at Docker create as HostConfig Memory (spec 38 section 7).';

COMMENT ON COLUMN workspace_devcontainers.gpu_ids IS
  'GPU device ids requested for the child; empty when none. Non-empty requires devcontainers_gpu_enabled or the start fails LDC06; mapped to Docker HostConfig DeviceRequests (spec 38 sections 6 and 7).';

COMMENT ON COLUMN workspace_devcontainers.forward_ports IS
  'forwardPorts from devcontainer.json: advertised listening-port candidates only, never a sharing grant (sharing uses the C05 surface unchanged, spec 38 section 11).';

-- ---------------------------------------------------------------------------
-- Down. This repo's runner applies on-disk migrations forward-only; the exact
-- rollback is mirrored below for a manual revert, executed as one transaction
-- (crates/libredev-db/tests/devcontainers_pg.rs pins and re-executes it):
--
--   DROP TABLE IF EXISTS workspace_devcontainers;
--   DROP INDEX IF EXISTS workspace_agents_parent_idx;
--   ALTER TABLE workspace_agents DROP CONSTRAINT IF EXISTS workspace_agents_audience;
--   ALTER TABLE workspace_agents DROP COLUMN IF EXISTS audience;
--   ALTER TABLE workspace_agents DROP CONSTRAINT IF EXISTS agent_token_or_child;
--   ALTER TABLE workspace_agents ALTER COLUMN auth_token_hash SET NOT NULL;
--
-- SET NOT NULL on the way down fails while any child row still has a NULL
-- token hash, which is the honest shape: those rows are only valid under
-- 0016 and must be deleted (or given a token) before reverting.
