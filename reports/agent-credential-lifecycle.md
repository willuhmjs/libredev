# Agent credential lifecycle (gate 64)

Lane report for the two gate-64 findings, implemented write-only (no
builds/tests were executed by this lane — see *Validation* for exactly what
must run):

- **Finding A** — `workspace_agents` rows were invisible to the token-hash
  keyring's reference counting and retirement guard, and agent minting /
  verification / build projection ran on a process-ephemeral ring instead of
  the durable `token_hash` ring the authn and rotation lanes share.
- **Finding B** — the `agent.token_ttl` and `agent.disconnect_grace` config
  keys (`libredev-config` `AgentConfig`, advertised through
  `/api/v1/config`) had no enforcement point at all: agent tokens verified
  forever once minted, and a silently lost connection kept projecting
  `connected` indefinitely.

Reference checkout `/home/will/git/coder` was consulted for behavior only
(`coderd/cryptokeys/rotate.go` derives the keep-old convention
`deletes_at = start + 1h + feature token duration`); all code here is
independent.

## Finding A — agents in the durable ring's lifecycle

### Durable ring sharing (`crates/libredev-server/src/agents/keyring.rs`)

New `DurableAgentKeyRing` implements the agents `KeyRing` trait over the ONE
`SharedTokenRing` handle (`authn::tokens::SharedTokenRing`) that
`boot::load_shared_token_ring` returns and the rotation lane publishes into:

- `root_key(seq)` reads the `token_hash` entry and honors its lifecycle
  (`is_live` covers `deletes_at` reached **and** `starts_at` not yet
  reached) — a retired sequence verifies false forever;
- `active_seq()` = `active_entry(FEATURE_TOKEN_HASH, now)` (fallback
  `FIRST_SEQUENCE`);
- `live_seqs()` lists live sequences, newest first, feeding the
  exact-index `lookup_hashes` candidate set;
- `root_key_any(seq)` ignores `deletes_at` so `hash_with_seq` (the sliding
  re-hash of `agents/auth.rs`) can re-hash live rows under a retiring
  sequence before its material is cleared.

Because every read goes through the shared handle, rotation apply, the
commit-bound epoch listener, and a restart's reload all reach agent
minting/verification with zero reconstruction — HA convergence is the
durable ring, never process state. The adapter holds no key material and its
`Debug` carries none (unit-tested).

### Retirement reference count (`authn/rotation/store.rs`, `service.rs`)

`TOKENS_BY_SEQUENCE_SQL` became a `UNION ALL` over both credential
populations that verify through this ring:

```sql
SELECT seq, sum(total)::bigint AS total FROM (
    SELECT substring(hashed_secret FROM 1 FOR 4) AS seq, count(*)::bigint AS total
      FROM api_keys GROUP BY 1
    UNION ALL
    SELECT substring(auth_token_hash FROM 1 FOR 4) AS seq, count(*)::bigint AS total
      FROM workspace_agents
     WHERE auth_token_hash IS NOT NULL AND deleted_at IS NULL GROUP BY 1
) carriers GROUP BY seq
```

Soft-deleted agents never verify again (excluded), and bootstrap-reserved
child rows without a permanent token (`auth_token_hash IS NULL`) are
excluded. This fixes both the admin-visible `tokens_by_sequence` view
(shape unchanged: `Vec<(u32, u64)>` → `TokenCountView`) and the forced
`retire()` guard (`RotationError::TokensExist`) at once — the count is
already the guard's input (`service.rs` `retire`, ~:438). The guard's
documented soundness argument now spells out the agent leg: the count of a
non-signing sequence only decreases concurrently, and the decrease is
precisely the sliding re-hash of live agent rows inside the keep-old window;
a forced retirement that still sees agent rows refuses rather than silently
revoking running workspaces.

### Sequence versus secret — what retirement actually ends

A stored agent credential is `seq(4BE) || HMAC_seq(secret)`; the wire token
carries the SECRET only (`ldv_ag_<id>_<secret>` carries no sequence), and
verification resolves the sequence from the stored ROW. "A credential" is
therefore a (secret, stored-under-sequence) pair, and rotation/retirement
act on the sequence leg only:

- **A row that authenticated inside the keep-old window** was rewritten by
  the sliding re-hash (`agents/auth.rs`: match on a non-active sequence
  re-stores the same secret's HMAC under the signing sequence). Its
  ORIGINAL token keeps verifying — through retirement of the old sequence
  and forever after — because verification now lands on sequence 2's
  material. This is intended: the keep-old window exists precisely to let
  live rows slide without forcing agent-side re-issue. Retirement does NOT
  invalidate these secrets, and nothing in this lane claims it does
  (pg test 3 pins this direction).
- **A row that never authenticated** keeps its sequence-1 stored hash. It
  verifies while sequence-1 material is live, and answers the uniform 401
  the moment that material is gone — at `deletes_at` (a wall-clock
  schedule announced by `rotate`), independent of whether an admin ever
  called `retire()`. Such an agent needs replacement material (plan
  re-projection, instance-id exchange, or a stopped workspace); that is
  the "old tokens fail after the grace, replacement tokens work"
  invariant, and it is pinned by
  `unmigrated_old_sequence_credential_dies_at_deletes_at`, not by test 3.
- **Sequence material itself** never verifies after `deletes_at`:
  `DurableAgentKeyRing::root_key` resolves `is_live` at call time, so the
  retired sequence drops out of `lookup_hashes` candidates and out of
  `verify`. Pinned at ring level by the unit test
  `durable_ring_refuses_retired_sequences_and_root_key_any_serves_rehash`
  (whose `root_key_any` leg keeps only the migration re-hash seam alive
  under a retiring sequence, per the trait contract).

Reachability given the guard: minting always uses the signing sequence and
the guard counts live rows by stored prefix regardless of the sequence's
own state, so (a) a live row cannot newly acquire an old-sequence hash
after rotation, and (b) retirement can never clear material while any live
row still carries the prefix — the "live unmigrated row + cleared
material" state is UNREACHABLE through the service, and the guard keeps
refusing `TokensExist` even past `deletes_at` until the row drains
(re-minted or deleted). The pg test pins exactly this conservative
ordering: refusal before the schedule, uniform-401 AT the schedule (both
through a fresh durable load — the restart/new-replica shape — and through
`refresh_shared` on the existing handle — the epoch-listener shape), guard
still refusing past the schedule, and `encryption_keys.secret` NULL only
after the drain commit.

### Boot wiring (`boot.rs`, minimal edits as released)

- `:510-513` — `EphemeralKeyRing::new(vec![RingEntry { seq: FIRST_SEQUENCE,
  root_key: *keys.root(), .. }])` → `DurableAgentKeyRing::new(Arc::clone(
  &token_ring))` where `token_ring` is the `Arc<SharedTokenRing>` from
  `load_shared_token_ring` (`:479`, defined `:1187`), plus
  `.with_token_ttl(deployment.agent.token_ttl)` on `AgentService`.
- `:673-680` — `BuildProjector` keeps sharing `agent_keyring` through
  `PepperedAgentTokenHasher` and gains
  `.with_token_ttl(state.config.agent.token_ttl)`.
- `:894-905` — `NodeMembership` gains
  `.with_disconnect_grace(state.config.agent.disconnect_grace)`.

Every gate-62 `agent-local.v1` / support-dial line and the HA runtime
installation are untouched; the boot header doc (key fan-out paragraph) and
the import list (`agents::{AgentService, DurableAgentKeyRing}`) were updated
to match.

## Finding B — `agent.token_ttl` and `agent.disconnect_grace`

### Migration `0060_agent_token_expiry.sql`

Additive column `workspace_agents.auth_token_expires_at timestamptz NULL`
with a COMMENT and a Down-mirror comment per house style. **Prefix claim:**
the audit immediately before landing found 59 files, `0001`–`0059`
contiguous, `0059_verified_email_change.sql` being gate 66's claim whose
header explicitly handed this lane the next free prefix; `0060` was free and
was claimed here. `reports/migration-coordination.md` already records the
claim (post-claim concurrency section: chain `0001`–`0060`, next free
`0061`). `NULL` = "no expiry recorded" — every pre-migration row keeps its
existing behavior until its credential is next minted/rotated. The devcontainer
bootstrap path keeps expiring through its own `bootstrap_expires_at`; the
projector's bootstrap-reserved child insert (auth kind `instance-id`
children) intentionally leaves the new column NULL.

`token_ttl` is enforced as expiry metadata because the `ldv_ag_` token
format carries no signed expiry and widening it would break every
already-minted token; HMAC storage makes "re-hash to extend" impossible, and
the sliding re-hash deliberately never touches the expiry column (re-hashing
migrates the storage form, it does not extend life — `agents/store.rs`
`rehash_token_best_effort` doc).

### Mint paths stamp `now() + token_ttl`

- build projection of plan agents — `builds/project.rs` agent `INSERT`
  (`auth_token_expires_at = now() + $10::interval`, bound from
  `BuildProjector.token_ttl` via `chrono::TimeDelta::from_std`);
- devcontainer bootstrap-to-permanent upgrade on `hello` —
  `agents/handlers.rs` upgrade `UPDATE` (bound via
  `agents/store.rs::token_ttl_interval(service)`);
- instance-id exchange rotation — `agents/instance_identity/handlers.rs`
  `UPDATE`; `InstanceIdentityService` gained a `token_ttl` field +
  `with_token_ttl`, and `agent_routes_with_verifiers` builds it from the
  `AgentService` value so the whole `/agent` nest shares one knob.

`AgentService` (`agents/mod.rs`) carries `token_ttl` (default
`AgentConfig::default().token_ttl`, builder `with_token_ttl`, accessor
`token_ttl()`); `AppState` dev assemblies (`lib.rs`) stamp
`config.agent.token_ttl` as well.

### Authentication enforces it (`agents/auth.rs`)

The lookup (now exported as `AGENT_TOKEN_LOOKUP_SQL` so the pg gate pins the
predicate against real rows) gained

```sql
AND (auth_token_expires_at IS NULL OR auth_token_expires_at > now())
```

so an expired credential misses the exact-hash lookup and answers the
byte-identical uniform 401 of any other credential miss — expiry state
never leaks, and the clock is the database's, never a client hint.

### Status projection (`builds/store.rs`, consumers)

`AGENT_STATUS_SQL` / `AGENT_LIVE_SQL` (now `pub`, re-exported from
`builds/mod.rs` as the single source of truth) embed the grace as
`$2::interval`:

- `connected` requires `first_connected_at` set, `disconnected_at` clear,
  **and** `COALESCE(last_connected_at, first_connected_at) + $2::interval >
  now()`;
- explicit close still answers `disconnected` immediately;
- the never-connected `timeout` branch (`connection_timeout_s` vs
  `created_at`) is untouched by the window.

Threading: `fetch_build_resources` / `fetch_agent_view` /
`project_agent_rows` take `disconnect_grace`; `BuildService` and
`WorkspaceService` gained the field + `with_disconnect_grace` (constructors
default to `AgentConfig::default().disconnect_grace`, `from_state` reads
`state.config.agent.disconnect_grace`); `agents/detail.rs` passes
`state.config.agent.disconnect_grace`; realtime's
`fetch_agent_liveness`/`agent_event_pump` bind `$2` per tick (SSE and WS
handlers read `state.config.agent.disconnect_grace`), and the pump's query
now interpolates the shared fragment instead of repeating it verbatim, so
watch and read cannot drift.

### Ghost reaping (`scheduler/membership.rs`)

New `DEFAULT_DISCONNECT_GRACE` (60 s, pinned equal to the
`AgentConfig::default()` by a unit test) and `with_disconnect_grace`.
`reap_guarded` gained an every-tick sweep (behind the same
`MembershipReap` single-reaper election) that stamps `disconnected_at` on
rows still marked connected whose `COALESCE(last_connected_at,
first_connected_at)` aged past the window — the silent-loss case on a
replica that is itself alive. Never-connected rows (they ride
`connection_timeout_s` into `timeout`) and explicitly closed rows are
excluded; the negotiated 20 s heartbeat is comfortably inside the default
window, so a connected agent can never be swept, and since the projection
applies the same window, the sweep only persists what the read already
answers. `ReapReport.ghosts_disconnected` now counts both the replica-linked
ghosts and the grace-expired ones.

## Tests written (NOT executed)

Unit (in-file `#[cfg(test)]`):

- `agents/keyring.rs` — `DurableAgentKeyRing` mint-under-signing-seq +
  grace-retained verify, retired-sequence refusal + `root_key_any` re-hash,
  adoption of a swapped shared ring without reconstruction, `Debug` leak
  check.
- `agents/mod.rs` — `token_ttl` default/builder.
- `scheduler/membership.rs` — default grace equals the config default and
  heartbeats stay inside it; builder override.
- `authn/rotation/store.rs` — `TOKENS_BY_SEQUENCE_SQL` covers `api_keys`
  **and** `workspace_agents`, excludes soft-deleted and token-less rows.

Integration — `crates/libredev-server/tests/agent_credentials_pg.rs`
(real-PostgreSQL, skip-if-unavailable, full fresh-chain migration
assertion; follows the `agent_instance_identity_pg.rs` /
`external_agent_pg.rs` patterns):

1. `expired_agent_credentials_read_as_the_uniform_unauthorized` — expired
   row = byte-identical 401 of an unknown credential; live row 200; NULL
   expiry unaffected.
2. `projected_agent_credentials_carry_the_deployment_token_ttl` — projector
   mint stamps `now() + ttl` and mints under the signing sequence.
3. `agent_rows_join_the_retirement_reference_guard` — full finding-A
   lifecycle through `RotationService` + `agent_routes`: live agent rows
   block `retire(1)` with the exact count (deleted/token-less rows don't),
   authenticating slides each row through the shared ring, retirement then
   proceeds, and each slid row keeps authenticating with its ORIGINAL
   token — the slide migrated the row's stored HMAC to the signing
   sequence, so retirement of sequence 1 ends that sequence's material,
   not those secrets.
4. `unmigrated_old_sequence_credential_dies_at_deletes_at` — the
   stranded population: a row that never authenticated keeps its
   sequence-1 stored hash and answers the byte-identical 401 of an
   unknown credential once the `deletes_at` schedule passes (harness
   time-travels the row value; no material is cleared early, the guard is
   untouched), through BOTH the fresh-durable-load (restart/new-replica)
   ring and `refresh_shared` on the live handle (epoch-listener shape);
   the current-sequence credential works on both; the guard still refuses
   past the schedule while the dead-hash row is live; material is cleared
   only after the row drains.
5. `disconnect_grace_projects_silent_loss_as_disconnected` — the shared
   status/live fragments on real rows across all five connection states,
   with the grace as the knob.
6. `membership_grace_sweep_closes_ghost_rows` — `reap_once` closes exactly
   the grace-expired ghost, idempotently, leaving live and never-connected
   rows untouched.

## Preserved invariants

- Constant-time hash comparison (`crypto::token::verify_secret` path)
  unchanged; no token/key material in logs or `Debug` output.
- Agent RBAC, rotation authorization, credential redaction, and the admin
  rotation view shape are untouched.
- Keep-old grace semantics, stated per population (see *Sequence versus
  secret*): a credential whose row SLID inside the window keeps its
  original secret valid across and beyond retirement of the old sequence
  (the stored HMAC now lives under the signing sequence — pg test 3); a
  credential whose row never slid dies with its old sequence's material at
  the `deletes_at` schedule, answering the uniform 401, and needs
  replacement material minted under the current sequence, which works
  throughout (pg test 4). Retiring a sequence never clears key material
  while any live credential row still carries its prefix (pg tests 3 and
  4 pin the ordering on both sides of the schedule).
- HA/restart behavior: the durable ring + epoch listener remain the only
  convergence mechanism; the agent ring is the same handle.
- Explicit-close and never-connected-timeout projection behavior unchanged.

## Validation still outstanding (NOT run by this lane)

- `cargo fmt`, `cargo clippy --workspace --all-targets`, `cargo check --workspace`
  — several signatures changed (`fetch_build_resources`, `fetch_agent_view`,
  `project_agent_rows`, `InstanceIdentityService`, boot wiring); any call
  sites outside the audited set will surface here first.
- `cargo test -p libredev-server --lib` (keyring, membership, agents,
  rotation-store unit tests) and the rotation gates
  (`token_rotation`, `token_rotation_boot_pg`, `ha_failover_pg`) to confirm
  the widened `TOKENS_BY_SEQUENCE_SQL` breaks no existing expectation.
- Real-PostgreSQL: `cargo test -p libredev-db --test migrations` (0060 in
  the full chain, up/down/dry-run), plus
  `cargo test -p libredev-server --test agent_credentials_pg` — including
  the focused sequence-vs-secret boundary gate
  `unmigrated_old_sequence_credential_dies_at_deletes_at` —
  `--test agent_instance_identity_pg`, `--test external_agent_pg`,
  `--test realtime_ha_coordination_pg`, `--test build_resources_pg`,
  `--test agents_api`.
- The 0060 Down mirror in the migration header was never executed against a
  database that had applied 0060.

## Proof gaps for main review (honest limits of the written evidence)

- The `deletes_at` boundary is reached by harness time travel (a direct
  `UPDATE encryption_keys SET deletes_at = now() - interval '1 second'`)
  rather than a real keep-old wait. The loader and `KeyEntry::is_live` read
  the schedule purely as that row value, so the converged state is
  identical to what wall-clock expiry produces, but no test sleeps an hour.
- No test drives a STRANDED agent through a live re-mint path (plan
  re-projection or instance-id exchange) after the deadline; the
  replacement population is represented by a credential minted under the
  signing sequence (which is exactly what those paths would produce), and
  the mint paths themselves are pinned separately (projector mint, exchange
  bootstrap shape, `token_ttl` gates).
- The "live unmigrated row + cleared material" state is deliberately NOT
  tested: the retirement reference guard makes it unreachable through the
  service (see *Sequence versus secret*), and fabricating it would require
  bypassing the guard the lane just widened. What IS reachable at the
  boundary — refusal, uniform 401 through both convergence shapes, and
  post-drain clearing — is pinned by the pg gate.
- No implementation change is required by this reconciliation: the
  contradiction was report wording only. The sliding re-hash
  (`agents/auth.rs`) intentionally migrates rows without touching the
  secret or the `auth_token_expires_at` expiry, and `RotationService`'s
  guard/`deletes_at` state machine behaves as pinned; nothing here weakens
  the guard or clears material early.
