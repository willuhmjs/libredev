# Usage-ping & agent-log retention lane

Two coordinated, opt-in, HA-coordinated retention workers for the two
unbounded growth surfaces that existing retention (audit logs, connection
logs, expired API keys) never touched:

1. **`workspace_usage_pings`** — raw uptime pings, previously kept forever
   next to their rollups, purged only inside the durable rollup watermark.
   Includes the `lag()` full-history-rescan fix in the rollup aggregate.
2. **`workspace_agent_logs`** — historical agent output, previously kept
   forever (`logs_overflowed` is a write-pressure flag that never deletes),
   purged for superseded-build disconnected agents only.

Both default to **disabled** (zero windows) and stay disabled until an
operator opts in. No migration is added or required (§ Migrations).

## Files changed

- `crates/libredev-db/src/coord.rs` — two new `LockSection`s (§ Locks).
- `crates/libredev-server/src/scheduler/rollup.rs` — `AGGREGATE_SQL`
  rewritten: per-row top-1 LATERAL predecessor probe replaces the full
  history `lag()` window pass; `read_watermark` is `pub(crate)` for the
  purger; docs cite the companion invariant.
- `crates/libredev-server/src/scheduler/usage_retention.rs` — **new**:
  `UsagePingPurger`, `purge_cutoff`, `purge_expired_tx`,
  `UsageRetentionMetrics`.
- `crates/libredev-server/src/scheduler/mod.rs` — module + re-exports.
- `crates/libredev-server/src/agents/store.rs` —
  `retention_candidate_agents_tx`, `purge_agent_logs_tx`;
  `agent_log_bytes` docs now state the overflow/retention separation.
- `crates/libredev-server/src/agents/log_retention.rs` — **new**:
  `AgentLogPurger`, `retention_cutoff`, `purge_expired_tx`,
  `AgentLogRetentionMetrics`.
- `crates/libredev-server/src/agents/mod.rs` — `pub mod log_retention;`.
- `crates/libredev-server/src/agents/logs.rs` — docs + comments making the
  overflow-signal / fleet-cleanup independence explicit.
- `crates/libredev-config/src/lib.rs` — `retention.usage_pings` and
  `retention.agent_logs` (§ Config).
- `crates/libredev-server/tests/usage_ping_retention_pg.rs` — **new** pg
  suite (unrun, § Validation).
- `crates/libredev-server/tests/agent_log_retention_pg.rs` — **new** pg
  suite (unrun, § Validation).

`boot.rs` was **not** edited (boot-compatibility lane is active); the
sweeper registration is a handoff (§ Boot wiring handoff).

## Rollup purge design (`scheduler/usage_retention.rs`)

The deletion bound per pass is

```text
cutoff = min(watermark, now - window) - PURGE_SAFETY_MARGIN   (margin = 15 min)
```

- **No watermark ⇒ delete nothing.** The watermark (`settings` row
  `usage_rollup_watermark_at`) is the durable proof a row is represented in
  `usage_rollups`; `None` fails closed.
- **`min` with the window edge** means neither a stalled rollup (stale
  watermark) nor a small window can widen deletion past the other bound.
- **Never delete unrolled rows**: only `pinged_at <= cutoff` is considered,
  and `cutoff < watermark` always, so any row above the watermark survives
  regardless of age.
- **Predecessor preservation**: within each workspace's candidate set
  (`pinged_at <= cutoff`) the newest row is excluded via `DISTINCT ON`.
  This row is exactly the `lag()` predecessor of the first not-yet-folded
  ping, so attribution never changes across a purge (§ Rollup fix).
- **Bounded**: at most `batch_limit` rows per pass (default 1 000);
  backlog converges over ticks (test asserts the exact per-pass profile).
- **HA**: one pass runs inside the `coord::acquire` election transaction
  (advisory xact lock + tx = same durability unit); losers get `Locked`;
  failures roll the deletes back with the lock and retry next tick.
- **Metrics**: `libredev_usage_pings_purged_rows_total` (counter) and
  `libredev_usage_ping_retention_watermark_seconds` (gauge, last observed
  watermark); singleton wins/skips/errors ride `CoordinationTelemetry`.

## Rollup fix (`scheduler/rollup.rs`)

The old `AGGREGATE_SQL` computed `lag()` over *every* ping at or before the
window end — a full-history scan on every tick that only got worse with
age. Each folded row now probes its predecessor directly: the row with the
greatest `(pinged_at, id)` strictly below it, via a top-1 `LATERAL` over
the `(workspace_id, pinged_at DESC)` index. This names the same row
`lag()` over full history would, provided nothing between the predecessor
and the row was deleted — which is precisely what the purger's
per-workspace predecessor preservation guarantees (the surviving boundary
row is the true predecessor of every later surviving row). Hand-verified
against every case in `tests/insights_rollup_pg.rs`; that suite is the
regression net for the rewrite.

## Agent-log retention design (`agents/log_retention.rs`)

Per pass: scan at most `agent_batch` (default 50) candidate agents, then
delete at most `row_batch` (default 1 000) of their rows with
`created_at <= now - window`, oldest first, by PK `(agent_id, id)`.

An agent is a candidate only when **all** hold:

- **Superseded build.** Through agent → resource (`workspace_resources
  .job_id`) → `workspace_builds`, its build is *not* its workspace's newest
  by `build_number`. Every log row of the workspace's latest build always
  survives — current troubleshooting material, at any age.
- **Chain resolves.** Unresolvable agent → … → build chains are never
  candidates (non-latest cannot be proven).
- **Aged out on its liveness clock.** Connected-then-disconnected agents
  age from `disconnected_at`; never-connected agents
  (`first_connected_at IS NULL`) age from `created_at`. An agent still
  connected (`disconnected_at IS NULL`) is never a candidate.
- **Has aged rows.** `EXISTS` a log row past the cutoff, so a drained
  candidate cannot re-enter the bounded scan and starve the agents behind
  it.

Recent rows always survive (row-level age is enforced in the delete
statement itself), live agents always survive, and the workspace's latest
build always survives. Consequence worth stating: a stopped build whose
workspace has **no newer build** keeps its agent logs forever — that is the
contract, not a gap.

**Overflow independence.** The per-agent `logs_overflowed` byte cap
(`store::agent_log_bytes`) is a live write-pressure signal that never
deletes; this sweep reads no bytes and the append path reads no retention
state. A tiny old row on a superseded build purges; a multi-megabyte
latest-build row never does (test asserts both directions).

**HA / metrics** mirror the usage lane: `LockSection::AgentLogRetention`
election transaction carries scan + delete as one unit;
`libredev_agent_log_rows_purged_total`,
`libredev_agent_log_candidate_agents_total`,
`libredev_agent_log_retention_cutoff_seconds`.

## Config (`libredev-config`)

| knob | default | floor (when non-zero) | flag | env | TOML |
| --- | --- | --- | --- | --- | --- |
| usage-ping window | `0` (disabled) | 1 h (`MIN_USAGE_PING_RETENTION_SECS`) | `--usage-pings-retention` | `LIBREDEV_USAGE_PINGS_RETENTION` | `retention.usage_pings` |
| agent-log window | `0` (disabled) | 24 h (`MIN_AGENT_LOG_RETENTION_SECS`) | `--agent-logs-retention` | `LIBREDEV_AGENT_LOGS_RETENTION` | `retention.agent_logs` |

- The 1 h usage floor keeps at least one full rollup catch-up step
  (`MAX_CATCH_UP_WINDOW`) of raw pings on disk beside the watermark clamp;
  the 24 h agent-log floor keeps a day of troubleshooting history.
- Zero always validates and disables. Neither window is implied by
  `retention.enabled()` (audit/connection) or
  `expired_api_keys_enabled()`; each deletion surface is its own opt-in, so
  both workers check their own `usage_pings_enabled()` /
  `agent_logs_enabled()` predicate.

## Locks (`libredev-db::coord`)

| section | name | key |
| --- | --- | --- |
| `LockSection::UsagePingRetention` | `usage-ping-retention` | `1_141_385_291_065_058_720` |
| `LockSection::AgentLogRetention` | `agent-log-retention` | `2_716_263_950_159_624_898` |

Keys are FNV-1a-derived from the section names, pinned in
`keys_are_stable`, and added to the pairwise-distinctness list, per the
registry's sanctioned extension procedure.

## Migrations

Re-checked: **no migration is added and none is required.** Both deletes
use existing access paths (`workspace_usage_pings (workspace_id,
pinged_at DESC)` index; `workspace_agent_logs` PK `(agent_id, id)` prefix
scans driven by a candidate-agent `uuid[]` batch). Current highest
migration remains `0053_idpsync_settings.sql`; **0054 is free** for other
lanes. Non-required follow-up idea if ops ever sees churn: a
`workspace_agent_logs (created_at)` index — deliberately not added, since
the sweep's shape (PK-prefix scans of known agents) doesn't need it.

## Boot wiring handoff (boot lane owns `boot.rs`)

Do **not** bundle these with the existing `retention.enabled()` guard —
each is its own opt-in. Mirror the `ExpiredKeyPurger` block
(boot.rs ~616-625) and the `Rollup` sweeper block (~931-934):

```rust
// Usage-ping retention (opt-in; the rollup watermark clamps every delete).
if state.config.retention.usage_pings_enabled() {
    sweeper_tasks.push(
        Arc::new(
            crate::scheduler::usage_retention::UsagePingPurger::new(
                db.clone(),
                state.config.retention.usage_pings,
            )
            .with_telemetry(telemetry.clone()),
        )
        .spawn_sweeper(crate::scheduler::usage_retention::DEFAULT_TICK),
    );
}
// Historical agent-log retention (opt-in; latest-build and live agents
// are never in scope; independent of the logs_overflowed byte cap).
if state.config.retention.agent_logs_enabled() {
    sweeper_tasks.push(
        Arc::new(
            crate::agents::log_retention::AgentLogPurger::new(
                db.clone(),
                state.config.retention.agent_logs,
            )
            .with_telemetry(telemetry.clone()),
        )
        .spawn_sweeper(crate::agents::log_retention::DEFAULT_TICK),
    );
}
```

`telemetry` here is the same `Arc<...CoordinationTelemetry>` the `Rollup`
line uses (clone it; place these near the rollup registration so all
usage/coordination sweeps share the cadence context). Metric installation
follows the `CoordinationMetrics::install(&metrics_handle)` line in boot:

```rust
let _usage_retention_metrics =
    crate::scheduler::usage_retention::UsageRetentionMetrics::install(&metrics_handle)?;
let _agent_log_retention_metrics =
    crate::agents::log_retention::AgentLogRetentionMetrics::install(&metrics_handle)?;
```

Install unconditionally (counters existing at zero is honest), *not*
gated on the windows; keep the handles alive for process lifetime.
`DEFAULT_TICK` is 600 s on both purgers; the usage purger's docs note it
may equally ride `rollup::DEFAULT_TICK` if ops prefers purge-per-fold.

## Tests (written, **not executed**)

`tests/usage_ping_retention_pg.rs`: disabled-never-deletes; the
`min(watermark, window)` clamp and per-workspace predecessor exception;
unrolled rows survive until the watermark advances (survivor set rotates
to the newest covered row); no-watermark deletes nothing; **first interval
after a purge equals its capped full-history interval** (the `lag()`
equivalence promise, asserted through `Rollup` + `usage_rollups` totals);
batch bounds converge with the exact pass profile; peer lock ⇒ `Locked`,
rollback deletes nothing, restart-after-release converges; metrics count
only committed passes and fail-pass counts zero. In-module unit tests for
cutoff arithmetic and metrics install.

`tests/agent_log_retention_pg.rs`: disabled-never-deletes; latest-build
preservation through the full agent→resource→job→build chain (including a
connected agent on the *superseded* build); never-connected agents aging
from `created_at` with latest-build immunity; unresolvable-chain immunity;
row- and agent-batch bounds converging with exact profiles; HA peer lock /
rollback / rerun; overflow independence both directions (tiny old row dies,
giant latest-build row survives, `DEFAULT_MAX_AGENT_LOG_BYTES` untouched by
the sweep); metrics rows/agents/cutoff. In-module unit tests for cutoff
fail-closed and metrics install.

## Validation still required (this lane never executed anything)

- `cargo fmt`, `cargo clippy --all-targets -- -D warnings`
- `cargo test -p libredev-config` (new fields/bindings/floors; no golden
  flag inventories exist, so bindings are covered by the pg test's
  `retention_windows_are_opt_in_with_safe_floors` and config unit patterns)
- `cargo test -p libredev-server --test insights_rollup_pg` — the
  regression net proving the `AGGREGATE_SQL` rewrite preserves fold
  semantics exactly
- `cargo test -p libredev-server --test usage_ping_retention_pg`
- `cargo test -p libredev-server --test agent_log_retention_pg`
- Boot-lane wiring of the two sweepers + metric installs (§ above), after
  which a smoke boot with both windows zero must show neither worker
  registering.
