-- 0039_ha_control_plane.sql - shared control-plane coordination state
-- (spec 21 sections 2.5-2.6; HA prerequisite lane). Additive only: no
-- existing column, row, or default is touched, so the file is safe on every
-- deployed schema and on single-replica deployments, where every object
-- below is simply idle (or, for the role-cache epoch, cheap and invisible).
--
-- Everything multi-replica correctness depends on lives here, in shared
-- Postgres, because Postgres is the only state two server replicas share:
--
-- 1. `coordination_state` - one-row-per-key monotonic epochs. Two keys seed
--    out of the gate: 'role_cache' (the authorization role-cache epoch,
--    bumped by the write triggers below so ANY writer - any lane, any
--    replica - invalidates every replica's cached grants) and 'dial_keys'
--    (the dial-grant signing-key epoch, see terminal_auth::dial_keys:
--    every replica derives the same P-256 signing key from
--    (deployment root key, epoch), so epoch is the only rotation material
--    that must be shared). `bump_coordination_state()` advances a key and
--    transactionally notifies a channel; the notify rides the mutating
--    transaction's commit, so listeners never observe a bump whose write
--    rolled back.
--
-- 2. `coordination_leaders` - the durable side of session-advisory-lock
--    leader election (`libredev_server::ha::leader`). The advisory lock
--    itself (live connection = live leadership) never lands in a table;
--    this row records who WON LAST so observers (`/api/v1/replicas`,
--    health) can name the current holder, and hands out a monotonic
--    fencing token per acquisition so guarded work can reject a stale
--    ex-leader that wakes up late.
--
-- 3. `token_replay_state` - the shared one-time-use (JTI) ledger: a
--    (namespace, jti) primary key consumed with INSERT ... ON CONFLICT DO
--    NOTHING, so a token claimed on one replica is provably claimed on
--    every replica. Rows are consumed-until-expiry; the prune sweep drops
--    them once past `expires_at` plus the verifier skew allowance.
--
-- 4. `mesh_peer_state` - the durable mesh peer registry (spec 08's Postgres-
--    backed multi-replica peer store, deferred from v1). Peer facts written
--    through `libredev_server::ha::peers::PgPeerStore` survive a coordinator
--    replica dying, so the next leader hydrates the peer set (public keys,
--    endpoints, ULA) instead of starting empty and waiting for every agent
--    to re-register. Rows are bounded by the live+resumable node set, not
--    user-controlled.
--
-- 5. Role-cache write triggers - the cross-replica half of role-cache
--    invalidation (spec 03 "Expansion": the invalidation entry point is the
--    writer's contract). Triggers on the five grant-affecting tables bump
--    'role_cache' on every write; replicas LISTEN on `libredev_role_cache`
--    and drop cached principals at the new epoch. Triggers rather than
--    call-site plumbing so a writer anywhere (every lane, backfill jobs,
--    SQL console) is covered without sharing a file.

-- ---------------------------------------------------------------------------
-- 1. Shared epochs + bump function
-- ---------------------------------------------------------------------------

CREATE TABLE coordination_state (
    key text PRIMARY KEY CHECK (key <> ''),
    epoch bigint NOT NULL DEFAULT 1 CHECK (epoch >= 1),
    updated_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE coordination_state IS
  'Deployment-wide monotonic epochs for shared control-plane state (spec 21 section 2.6). Keys: ''role_cache'' (grant-cache invalidation epoch, bumped by the write triggers below), ''dial_keys'' (dial-grant signing-key epoch; replicas derive keys from (root, epoch)). Advance only through bump_coordination_state().';

INSERT INTO coordination_state (key) VALUES ('role_cache'), ('dial_keys');

CREATE OR REPLACE FUNCTION bump_coordination_state(state_key text, notify_channel text)
RETURNS bigint
LANGUAGE plpgsql
AS $$
DECLARE
    next_epoch bigint;
BEGIN
    INSERT INTO coordination_state (key, epoch, updated_at)
    VALUES (state_key, 1, now())
    ON CONFLICT (key) DO UPDATE
      SET epoch = coordination_state.epoch + 1,
          updated_at = now()
    RETURNING epoch INTO next_epoch;
    IF notify_channel <> '' THEN
        PERFORM pg_notify(notify_channel, next_epoch::text);
    END IF;
    RETURN next_epoch;
END;
$$;

COMMENT ON FUNCTION bump_coordination_state(text, text) IS
  'Advance coordination_state.epoch for state_key (seeding at 1) and, when notify_channel is not empty, pg_notify it transactionally: delivery happens at the caller''s COMMIT, so listeners never see a bump that rolled back. Returns the new epoch.';

-- ---------------------------------------------------------------------------
-- 2. Leader-election registry (durable side; the lock itself is the session
--    advisory lock held by the leader's dedicated connection).
-- ---------------------------------------------------------------------------

CREATE TABLE coordination_leaders (
    section text PRIMARY KEY CHECK (section <> ''),
    holder uuid NOT NULL,
    fencing_token bigint NOT NULL CHECK (fencing_token >= 1),
    acquired_at timestamptz NOT NULL DEFAULT now(),
    renewed_at timestamptz NOT NULL DEFAULT now(),
    released_at timestamptz
);

COMMENT ON TABLE coordination_leaders IS
  'Last/actual leader per coordination section (spec 21 section 2.6 leader election). A row exists once a section has had a leader; fencing_token increments per acquisition under the section''s advisory lock, so guarded work can reject a stale ex-leader. renewed_at is stamped by the holder each poll; a row whose heartbeat goes stale has no lock behind it and the next candidate takes over.';

-- ---------------------------------------------------------------------------
-- 3. Shared replay/JTI ledger
-- ---------------------------------------------------------------------------

CREATE TABLE token_replay_state (
    namespace text NOT NULL CHECK (namespace <> ''),
    jti text NOT NULL CHECK (jti <> ''),
    subject uuid,
    expires_at timestamptz NOT NULL,
    claimed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (namespace, jti)
);

COMMENT ON TABLE token_replay_state IS
  'Shared one-time-use token ledger across replicas: claim = INSERT ... ON CONFLICT DO NOTHING, and exactly one replica wins per (namespace, jti). Namespaces: ''dial'' (terminal/app dial grants), ''relay-token'' (relay admission mints). Rows are only replay material until expires_at; the prune sweep deletes expired rows.';

CREATE INDEX token_replay_state_expires_idx ON token_replay_state (expires_at);

-- ---------------------------------------------------------------------------
-- 4. Durable mesh peer registry
-- ---------------------------------------------------------------------------

CREATE TABLE mesh_peer_state (
    node_id uuid PRIMARY KEY,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    mesh_addr text NOT NULL,
    endpoints text[] NOT NULL DEFAULT ARRAY[]::text[],
    transport text NOT NULL DEFAULT 'direct' CHECK (transport IN ('direct', 'relay')),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE mesh_peer_state IS
  'Shared mesh peer facts (WireGuard public key, mesh ULA, endpoint list, preferred transport, last coordination heartbeat) written by the leader coordinator''s PgPeerStore so peer state survives replica failover (spec 08 multi-replica store; spec 21 section 2.6). The live connection table stays per-process; this registry is the rehydrate set plus cross-replica reads.';

CREATE INDEX mesh_peers_last_seen_idx ON mesh_peer_state (last_seen_at);

-- ---------------------------------------------------------------------------
-- 5. Role-cache write triggers (cross-replica invalidation)
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION role_cache_epoch_touch()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM bump_coordination_state('role_cache', 'libredev_role_cache');
    RETURN NULL;
END;
$$;

COMMENT ON FUNCTION role_cache_epoch_touch() IS
  'Statement trigger: any write to a grant-affecting table advances the shared role_cache epoch and notifies libredev_role_cache, so every replica drops cached principals at the new epoch (spec 03 Expansion; spec 21 section 2.6). Extra bumps (zero-row statements, non-authorization updates) cost one cache miss - the conservative direction.';

CREATE TRIGGER roles_role_cache_touch
    AFTER INSERT OR UPDATE OR DELETE ON roles
    FOR EACH STATEMENT EXECUTE FUNCTION role_cache_epoch_touch();
CREATE TRIGGER role_assignments_role_cache_touch
    AFTER INSERT OR UPDATE OR DELETE ON role_assignments
    FOR EACH STATEMENT EXECUTE FUNCTION role_cache_epoch_touch();
CREATE TRIGGER role_grants_role_cache_touch
    AFTER INSERT OR UPDATE OR DELETE ON role_grants
    FOR EACH STATEMENT EXECUTE FUNCTION role_cache_epoch_touch();
CREATE TRIGGER organization_members_role_cache_touch
    AFTER INSERT OR UPDATE OR DELETE ON organization_members
    FOR EACH STATEMENT EXECUTE FUNCTION role_cache_epoch_touch();
CREATE TRIGGER group_members_role_cache_touch
    AFTER INSERT OR UPDATE OR DELETE ON group_members
    FOR EACH STATEMENT EXECUTE FUNCTION role_cache_epoch_touch();

-- ---------------------------------------------------------------------------
-- Down. This repo's runner applies on-disk migrations forward-only; the
-- exact rollback is mirrored below and executed as one transaction for a
-- manual revert:
--
--   DROP TRIGGER IF EXISTS group_members_role_cache_touch ON group_members;
--   DROP TRIGGER IF EXISTS organization_members_role_cache_touch ON organization_members;
--   DROP TRIGGER IF EXISTS role_grants_role_cache_touch ON role_grants;
--   DROP TRIGGER IF EXISTS role_assignments_role_cache_touch ON role_assignments;
--   DROP TRIGGER IF EXISTS roles_role_cache_touch ON roles;
--   DROP FUNCTION IF EXISTS role_cache_epoch_touch();
--   DROP FUNCTION IF EXISTS bump_coordination_state(text, text);
--   DROP INDEX IF EXISTS token_replay_state_expires_idx;
--   DROP INDEX IF EXISTS mesh_peer_state_last_seen_idx;
--   DROP TABLE IF EXISTS mesh_peer_state;
--   DROP TABLE IF EXISTS token_replay_state;
--   DROP TABLE IF EXISTS coordination_leaders;
--   DROP TABLE IF EXISTS coordination_state;
-- ---------------------------------------------------------------------------
