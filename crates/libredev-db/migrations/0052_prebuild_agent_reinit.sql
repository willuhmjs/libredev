-- 0052_prebuild_agent_reinit.sql - durable prebuild-claim reinit intents
--
-- A prebuild claim transfers an already-running workspace to a new owner, but
-- the agent inside the member was provisioned under the pool's (system-user)
-- identity: after the claim it must re-fetch its manifest so the new owner's
-- environment, secrets, scripts, and apps land through the standard delivery
-- paths. The wait/reinit stream that consumes this table is a later slice;
-- this migration (and the claim transaction's INSERT into it) is only the
-- durable substrate: one row per claim, written inside the claim transaction
-- itself, so a rolled-back claim can never leave a phantom intent behind and
-- a committed claim can never lose one.
--
-- Semantics of one row per claim (a workspace can only be claimed once - its
-- member row is terminal and re-prebuild takes a new workspace, so
-- `workspace_id` is the natural primary key):
--
-- * `build_id` / `build_number` identify the claim's start build (member
--   build #1 stays attributed to the prebuilds system user; the claim build
--   is the new owner's first build forever). The id is the identity key the
--   agent later uses for its applied-marker, the number drives supersede.
-- * `owner_id` is the NEW owner, read from the claim transaction's rewrite
--   target - never from any request a future stream serves.
-- * `reason` is fixed to 'prebuild_claimed' today; the column exists so the
--   event body is stored, not assembled from convention.
-- * `emitted_at` is stamped by the build projector when the claim build's
--   job succeeds (the durable "one event may be seeded" fact); NULL until
--   then, including for waiters that reconnect after downtime.
-- * `terminal_status` marks the claim build fail/cancel-terminalized
--   ('failed' covers both; the reference treats them identically here).
--   Emission and terminal failure are mutually exclusive, CHECK-enforced.
-- * Supersede is DERIVED, never stored: a row is superseded exactly when a
--   `workspace_builds` row with a higher `build_number` for the same
--   workspace exists. Storing a derived flag would add a second write path
--   that can disagree with the build ledger it derives from.
--
-- Conventions: no foreign keys, no triggers, no functions (validate.sh).
-- Rows point at `workspaces`/`workspace_builds`/`users` ids like every other
-- lane's table; workspaces are soft-deleted (`deleted_at`), so a claimed
-- workspace's row is never orphaned by a user delete, and this table carries
-- no `deleted_at` of its own - the row is the terminal claim audit fact, read
-- by the reinit stream and cleaned with the workspace by the same operational
-- purge that owns every other workspace-scoped table. No secondary index:
-- every reader keys on the `workspace_id` primary key (the projector gate
-- knows the build's workspace); a later lane adds a follow-up migration if a
-- new access path ever needs one.
--
-- Sequence note: this lane audited the directory before claiming 0052
-- (0001-0051 unique and contiguous; `0051_lifecycle_notification_kinds` is
-- the notification lane's landed file). `reports/runtime-idp-sync-plan.md`
-- also proposed 0052 on paper: it has no landed file, so this lane's landed
-- file wins and the IdP-sync lane re-claims at the next free prefix (0053
-- or later) via reports/migration-coordination.md. See
-- reports/prebuild-agent-reinit-substrate-lane.md.
--
-- Forward-only (like every other forward migration): down-to-zero refuses
-- this schema, it never reverts it silently; the down-mirror test performs
-- the equivalent manual revert without editing this file's checksum.

CREATE TABLE prebuild_claim_reinits (
    workspace_id    uuid PRIMARY KEY,
    build_id        uuid NOT NULL,
    build_number    integer NOT NULL,
    owner_id        uuid NOT NULL,
    reason          text NOT NULL DEFAULT 'prebuild_claimed',
    claimed_at      timestamptz NOT NULL DEFAULT now(),
    emitted_at      timestamptz,
    terminal_status text,
    CONSTRAINT prebuild_claim_reinits_build_number_positive CHECK (
        build_number > 0
    ),
    CONSTRAINT prebuild_claim_reinits_reason CHECK (
        reason = 'prebuild_claimed'
    ),
    -- NULL (pending) | 'failed' (fail/cancel terminalized together).
    CONSTRAINT prebuild_claim_reinits_terminal_status CHECK (
        terminal_status IS NULL OR terminal_status = 'failed'
    ),
    -- A claim build either succeeded (emitted_at stamped) or terminally
    -- failed; a row with both would let the stream seed an event AND answer
    -- the terminal 409 for one claim.
    CONSTRAINT prebuild_claim_reinits_emission_xor_terminal CHECK (
        NOT (emitted_at IS NOT NULL AND terminal_status IS NOT NULL)
    )
);

COMMENT ON TABLE prebuild_claim_reinits IS
    'one durable reinit intent per prebuild claim, inserted inside the claim '
    'transaction; supersede is derived from a later workspace_builds row, '
    'never stored';
COMMENT ON COLUMN prebuild_claim_reinits.build_id IS
    'the claim''s start build id (member build #1 keeps its prebuilds-system '
    'attribution); identity key for the agent''s applied-marker';
COMMENT ON COLUMN prebuild_claim_reinits.build_number IS
    'the claim build''s number; a higher build_number on the same workspace '
    'derives supersede at read time';
COMMENT ON COLUMN prebuild_claim_reinits.owner_id IS
    'the NEW owner from the claim transaction''s ownership rewrite; the '
    'reinit stream reads it here and never echoes a caller-supplied id';
COMMENT ON COLUMN prebuild_claim_reinits.emitted_at IS
    'stamped by the build projector when the claim build''s job succeeded; '
    'NULL means no event may be seeded yet';
COMMENT ON COLUMN prebuild_claim_reinits.terminal_status IS
    'NULL while the claim build is pending or succeeded; ''failed'' once the '
    'projector fail/cancel-terminalizes it (mutually exclusive with '
    'emitted_at)';
