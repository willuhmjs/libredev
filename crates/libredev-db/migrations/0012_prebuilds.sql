-- Migration 0012: prebuilds lane (R4.1).
--
-- Continues the prebuilds slice started by 0001 (template_presets,
-- template_preset_parameters, prebuild_pools, prebuild_instances, and the
-- workspaces prebuild columns). The pool row gains the runtime state the
-- reconciler owns (health, failure backoff, schedule timezone), members gain
-- a uniqueness guarantee that keeps the claim path unambiguous, and the
-- prebuilds system actor gains its seeded identity.
--
-- Conventions: no foreign keys, no triggers, no functions (validate.sh).

-- ============================================================================
-- Prebuilds system actor
-- ============================================================================
-- The reconciler creates and deletes pool member workspaces, and a pool's
-- first builds carry this user as initiator. The row is a dormant machine
-- actor: password login is impossible (hashed_password IS NULL fails the
-- login guard), it holds no organization membership by seeding (pool writes
-- are made by humans in their organizations; the reconciler acts as the
-- deployment-internal marker, not through this user's grants), and it owns
-- no quota policy row, so pool creations reserve nothing (the R3.2 exemption
-- path never reaches a policy lookup for is_prebuild workspaces anyway).
--
-- Fixed constant: must match PREBUILDS_SYSTEM_USER_ID in the server's
-- prebuilds module. Changing it requires a follow-up migration. The
-- ON CONFLICT target mirrors the partial unique index on lower(username)
-- (there is no bare unique constraint on users.username).
-- Machine actors are not accounts. The marker keeps them out of user lists
-- and out of the first-owner (bootstrap) emptiness checks; login and token
-- issuance stay impossible for such rows regardless of the marker.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS is_system boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN users.is_system IS
    'true only for seeded machine actors (prebuilds): never presented as users, never counted as accounts, cannot authenticate';

INSERT INTO users (
    id,
    username,
    email,
    hashed_password,
    name,
    status,
    created_at,
    updated_at,
    last_seen_at,
    is_system
)
VALUES (
    'a1f3c9d2-6b4e-7a05-9c8d-2e7f1b6a4e53',
    'prebuilds',
    'prebuilds@libredev.local',
    NULL,
    'Prebuilds System',
    'dormant',
    now(),
    now(),
    to_timestamp(0),
    true
)
ON CONFLICT (lower(username)) WHERE deleted_at IS NULL DO NOTHING;

-- ============================================================================
-- Prebuild pools: reconciler runtime state
-- ============================================================================
COMMENT ON COLUMN prebuild_pools.min_ready IS
    'desired number of ready members while the pool''s schedule window is open (0 disables prebuilding); template_presets.desired_instances is NOT consulted - the pool row is the reconciler input (lanes do not read each other''s fields)';
COMMENT ON COLUMN prebuild_pools.max_ready IS
    'hard ceiling on live (building + ready) members, bounding transient overshoot; steady state holds at min_ready';
COMMENT ON COLUMN prebuild_pools.schedule_cron IS
    'five-field cron gating the desired window, evaluated in schedule_timezone (UTC when unset); empty string means always open; out-of-window desired is 0 and surplus members age out through expiry/extraneous pruning (stop-then-delete, never an unannounced keep)';

ALTER TABLE prebuild_pools
    ADD COLUMN status TEXT NOT NULL DEFAULT 'healthy'
        CHECK (status IN ('healthy', 'backoff', 'hard_limited', 'validation_failed')),
    ADD COLUMN failure_count INTEGER NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
    ADD COLUMN last_failure_at TIMESTAMPTZ,
    ADD COLUMN last_failure_build_id UUID,
    ADD COLUMN schedule_timezone TEXT NOT NULL DEFAULT 'UTC';

COMMENT ON COLUMN prebuild_pools.status IS
    'reconciler health: healthy, backoff (linear re-arm after failures), hard_limited (backoff failures reached the fixed limit; freezes until the next admin pool write), validation_failed (no buildable active version or pool preset no longer matches it; same freeze); stale rows converge because every tick re-observes';
COMMENT ON COLUMN prebuild_pools.last_failure_build_id IS
    'id of the failed workspace build the pool last counted, so one failure increments the counter once no matter how many sweeps run while the failed build is still the newest';
COMMENT ON COLUMN prebuild_pools.schedule_timezone IS
    'IANA timezone for schedule_cron, validated at the API boundary; the server resolves UTC only today, so a non-UTC zone is stored but treated as UTC with a warning until a timezone database is added';

-- ============================================================================
-- Prebuild members: claim-path guarantees
-- ============================================================================
-- One member row per workspace. Claim consumes the row (state -> claimed,
-- kept as the claim audit trail), so re-prebuilding the same workspace would
-- need a second row; the unique index makes that impossible rather than
-- silently ambiguous for the claim's oldest-first pick.
CREATE UNIQUE INDEX IF NOT EXISTS prebuild_instances_workspace_key
    ON prebuild_instances (workspace_id);

COMMENT ON COLUMN prebuild_instances.state IS
    'lifecycle: building -> ready -> claimed (terminal, the row is the claim audit trail); building -> discarded and ready -> discarded on expiry, pruning, and pool deletion. Claiming consumes membership: the row is not recycled to another claimer';
