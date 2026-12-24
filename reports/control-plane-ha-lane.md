# Control-plane HA lane — shared-file touches

Control-plane high-availability prerequisites on shared Postgres (spec 21
§2.5/§2.6): session-advisory-lock **leader election** with a durable fenced
registry, a **shared mesh peer store**, **root-derived shared dial-signing
keys** with DB-epoch rotation + grace, a **shared replay/JTI ledger**,
**cross-replica role-cache invalidation** (trigger→epoch→LISTEN), and
leader-gated mesh coordinator/dial-node assembly. Behavior is unchanged for
single-replica deployments: the one replica wins the election immediately and
installs exactly what the old unconditional wiring installed. The helm
`replicaCount` cap stays at 1 until an operator lifts it (exact change at the
bottom of this report); nothing in this lane edits `helm/`.

Coder Enterprise HA (`/home/will/git/coder`) was read as a behavioral
reference only; everything here is independently implemented.

## Files owned by this lane (new)

- `crates/libredev-db/migrations/0039_ha_control_plane.sql` —
  `coordination_state` (shared epochs, seeded `role_cache` + `dial_keys`),
  `bump_coordination_state(key, channel)` (transactional epoch+1 with
  COMMIT-time `pg_notify`), `coordination_leaders` (fenced leader registry),
  `token_replay_state` (namespaced JTI ledger with expiry), `mesh_peer_state`
  (durable mesh peer registry; **renamed from `mesh_peers`, which the 0004
  baseline already owns as an UNLOGGED spec-08 table** — collision found by
  the full-bundle migrate, mirrored down block updated in lockstep),
  plus five statement triggers (`*_role_cache_touch`) on `roles`,
  `role_assignments`, `role_grants`, `organization_members`,
  `group_members` bumping + notifying `libredev_role_cache`.
  Runner versions are file stems, so the second `0039_*` prefix currently in
  the tree (`0039_scim_provisioning`) is collision-safe; dense renumbering is
  the migration steward's call, same as the 0040–0044 batch.
- `crates/libredev-server/src/ha/` —
  `mod.rs`; `leader.rs` (election: session advisory lock on a **detached**
  pool connection so a crash/abort kills the lock, fencing tokens from
  `coordination_leaders` assigned under the lock, `Weak`-driven task teardown
  so dropping the last handle ends the term; unit tests); `peers.rs`
  (`PgPeerStore` over `mesh_peer_state` + store-issued `pg_notify` +
  LISTEN/resync mirror; hydration on connect is the failover rehydrate path);
  `replay.rs` (`claim`/`is_claimed`/`prune` + `DialMintLedger` minter
  recorder); `dial_keys.rs` (deterministic P-256 ring derived from
  (root, `dial_keys` epoch), `build_minter`, rotation listener on
  `libredev_dial_keys`, `mesh_tokens` root-derived resume/relay seed);
  `cache_sync.rs` (role-cache epoch listener → `adopt_shared_role_epoch`);
  `coordination.rs` (`LeaderCoordination` implementing the realtime
  `Coordination` trait via the election — no consumer of that trait exists
  yet, see follow-ups); `mesh_runtime.rs` (`MeshRuntime` slot +
  `RuntimePtyDial`/`RuntimeAppDial` honest-refusal wrappers so `AppState`
  wiring never moves with leadership).
- `crates/libredev-server/tests/ha_failover_pg.rs` — 7 pg tests: election
  exclusivity + durable fencing increments across graceful terms, dead-holder
  session-lock release (the crash-failover property), handle-drop lock
  teardown, cross-replica peer store (notify mirror + late-connect
  rehydrate + removals), peer durability across process death, 0039 seeds +
  transactional bump semantics, and the 0039 down-mirror rollback/reapply
  round-trip.
- `crates/libredev-server/tests/ha_shared_state_pg.rs` — 3 pg tests: all
  five role-cache triggers bump + notify with the epoch as payload (and
  rolled-back writes notify nothing), cross-replica replay-claim exclusivity
  + namespace isolation + prune, and dial-key rotation from the shared epoch
  (same key derived independently, cross-replica bump adopted by the
  listener, grace key verifies pre-rotation grants, mint jtis land in the
  shared ledger, mesh tokens deployment-shared).

## Shared files touched (pre-existing)

- `crates/libredev-db/src/coord.rs` — `LockSection::MeshCoordinatorLeader`
  and `LockSectionLeader(&'static str)` registry entries (pinned keys,
  regression-pinned by the existing key-registry tests).
- `crates/libredev-db/migrations/` — one new file (above); no existing
  migration edited.
- `crates/libredev-mesh-proto/src/dial.rs` — additive shared-key primitives:
  `DialSigningKey::from_pkcs8`, `Jwks::merge`, `decode_claims_unverified`
  (+3 unit tests). No wire-format change.
- `crates/libredev-mesh/src/resume.rs` — additive `ResumeTokens::from_seed`
  and `mint_relay_token` (+2 unit tests) so resume/relay HMAC keys derive
  from shared material instead of process entropy.
- `crates/libredev-server/src/mesh.rs` — `MeshService` is now
  interior-mutable: `pending()` constructor, `install_coordinator`/
  `remove_coordinator`, `coordinator()` returns an owned
  `Option<Coordinator>` (call sites must not `.cloned()`; `mesh_routes.rs`
  call updated). New `SeedRelayTokenMinter` (root-derived relay admission
  keys). Route gates unchanged in behavior.
- `crates/libredev-server/src/terminal_auth/authorizer.rs` + `mod.rs` —
  `DialMinter` holds current+grace keys (`with_keys`,
  `rotate_with_grace`, `grace_key`; manual `Clone`), optional `MintRecorder`
  (best-effort shared-ledger mirror on mint), JWKS publishes current+grace;
  `DIAL_TTL_MAX`/`MintRecorder` re-exported from the module root.
- `crates/libredev-server/src/authorization/` (`mod.rs`, `resolve.rs`) —
  shared role epoch slot (`adopt_shared_role_epoch`, effective epoch =
  max(local, shared)) for cross-replica cache invalidation; TTL backstop
  unchanged.
- `crates/libredev-server/src/boot.rs` — mesh assembly is leader-gated:
  `build_mesh` returns `MeshService::pending(SeedRelayTokenMinter)` + a
  `MeshRuntime`; the election task's win path calls `assemble_mesh_leader`
  (PgPeerStore with in-memory fallback, control-plane policy, shared resume
  tokens, dial side build, runtime install); loss path clears runtime +
  removes coordinator; pty/app dial transports are the runtime wrappers;
  dial minter pinned to the shared epoch (falls back to the old ephemeral
  key with a warning when `coordination_state` is missing); role-cache
  listener + replay-ledger prune sweeper spawn here.
- `crates/libredev-server/src/lib.rs` — `AppState.ha_leader` field +
  `with_ha_leader`.
- `crates/libredev-server/tests/mesh_routes.rs` — one-line `coordinator()`
  signature fix (owned option).

## Notes for other lanes / follow-ups

- **Relay binary JTI enforcement stays local.** The relay is DB-less; the
  ledger claims for relay tokens are cross-replica *claims* bookkeeping, not
  relay-side verification. If relay-side dedup is wanted, the relay needs a
  Postgres handle (new seam, not this lane's files).
- **Agent-side HELLO jti** is still enforced by each agent's in-process set
  plus dial-jti enforcement at the control plane; agents reconnecting to a
  different replica within the resume window is the remaining cross-replica
  replay gap (agent lane owns the fix; `token_replay_state` +
  `ha::replay::claim` are ready to use, namespace is the call site's).
- **Apps sign-in `USED_SIGNINS`** (`apps`) remains per-process; same ledger
  and namespace pattern applies when that lane wants cross-replica single
  use.
- **Realtime `Coordination` trait has no consumer yet**
  (`realtime/coordination.rs` `CoordinationHandle` is only referenced by its
  own module). When the realtime lane mounts singleton jobs,
  `ha::coordination::LeaderCoordination` is the HA implementation to install
  at boot; no boot wiring added until a consumer exists.
- **Stale-replica reap** of `coordination_leaders` rows is deliberately not
  attempted: rows are observability + fencing only; correctness is the
  session lock. `recorded_leader().renewed_at` staleness names a dead holder.
- Dial-key rotation trigger is operator-issued SQL
  (`SELECT bump_coordination_state('dial_keys', 'libredev_dial_keys')`); no
  admin route/UI is wired yet (needs an authz decision this lane shouldn't
  make unilaterally).

## Lifting the single-replica gate (exact change, deliberately NOT made here)

The behavior now exists; the gate is documentation-adjacent config and needs
its own reviewed change with a staging HA run. Exactly:

1. `helm/libredev/values.schema.json` `replicaCount`: raise `"maximum": 1`
   (e.g. to 5) and replace the `$comment` ("HA coordination is not
   implemented" is now false).
2. `helm/libredev/values.yaml` lines 9–15 comment: the listed preconditions
   are now implemented (leader election exists); keep the RWO warning:
   template-store persistence (`values.yaml:156`,
   `accessModes: [ReadWriteOnce]` at 132/162) still pins pods to one node,
   so HA with `persistence.enabled=true` remains unsupported — the gate lift
   targets external Postgres + object-storage template store deployments.
3. Migration ownership is already multi-replica-safe as structured: the
   pre-upgrade hook Job (`templates/migration-job.yaml`) runs `migrate` and
   server containers run `server` (never migrate at boot). No change needed;
   do not add boot-time migration to the server.
4. Keep `maxUnavailable: 0` rolling updates (already the default) so the
   session-lock handoff never sees zero live holders.
