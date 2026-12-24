# Prebuild Prometheus telemetry lane

Date: 2026-12-23
Status: **collector + reconciler instrumentation landed**. Registry/boot/ops-listener
attachment and the claim-counter call sites are **documented handoffs** (§6) — this
lane does not edit `metrics/mod.rs`, `middleware/metrics.rs`, `boot.rs`,
`prebuilds/claim.rs`, `prebuilds/reinit.rs`, generated files, or the OpenAPI
surface. Tests are written (§7) and were **not executed** (§8).

## 1. Scope and ownership

Owned by this lane:

- `crates/libredev-server/src/prebuilds/metrics.rs` (new) — the independent
  collector: family definitions, install/registration, the exactly-once
  counter sink (`PendingEvents` + `PrebuildMetrics::observe_event`), the
  bounded replace-all gauge snapshot, pause/freshness/duration surfaces, and
  its unit tests.
- `crates/libredev-server/src/prebuilds/reconciler.rs` — instrumentation
  only: the `metrics: Option<Arc<PrebuildMetrics>>` field +
  `with_metrics` builder, the commit-boundary flush in `sweep_once`, and the
  status projection helpers `status_flags`, `live_counts`, `gauge_sample`
  plus the per-pool `snapshot_row` closure in `reconcile_pool`. Pool
  decisions are unchanged by attachment (`None` keeps the sweep
  byte-for-byte the pre-metrics behavior).
- `reports/prebuild-prometheus-lane.md` — this report.

Explicitly **not** touched (handoffs, §6): `prebuilds/claim.rs`,
`prebuilds/reinit.rs`, `metrics/mod.rs` (ops listeners),
`middleware/metrics.rs` (the `Metrics` registry owner), `boot.rs`,
`prebuilds/mod.rs` beyond its existing `pub mod metrics;` declaration line,
generated files, OpenAPI. No HTTP endpoint, no database schema, no scrape-time
query.

## 2. Exported families

All names carry the `libredev_` server prefix and render on the existing ops
metrics listener (`GET :9121/metrics`) once installed, beside the HTTP and
process families. Pool label sets are
`(organization, template, preset)` — **UUID text, never display names**, so a
renamed template or preset cannot fork a pool's series history.

| Family | Type | Labels | Semantics |
| --- | --- | --- | --- |
| `libredev_prebuild_events_total` | counter vec | `organization,template,preset,kind` | One increment per durable fact. `kind ∈ {created, failed, claimed, replacement}` (`EventKind::as_str`, wire-stable). `created`/`failed` come from committed sweeps; `claimed`/`replacement` from committed claims (§6.2). |
| `libredev_prebuild_pool_desired` | gauge vec | pool | Desired ready count the reconciler last decided (0 out-of-window, frozen, or validation-failed). |
| `libredev_prebuild_pool_running` | gauge vec | pool | Live members (`building` + `ready`) at the post-mutation view of the last committed sweep, including members created that tick. |
| `libredev_prebuild_pool_eligible` | gauge vec | pool | Claim-eligible members (`ready`), same view. |
| `libredev_prebuild_pool_hard_limited` | gauge vec | pool | 1 while pool health is `hard_limited` (failure limit reached; creates frozen until an admin write). |
| `libredev_prebuild_pool_validation_failed` | gauge vec | pool | 1 while pool health is `validation_failed` (no buildable active version, missing preset, or invalid stored schedule zone). |
| `libredev_prebuild_pool_last_updated_seconds` | gauge vec | pool | Unix seconds of the pool row's `updated_at` as the snapshot observed it. |
| `libredev_prebuild_reconciliation_paused` | gauge | — | 1 while the settings key `prebuilds.reconciliation_paused` stands the reconciler down (fail-closed: an unrecognized value reads as paused, per the existing store predicate). |
| `libredev_prebuild_metrics_last_update_timestamp_seconds` | gauge | — | Unix seconds of the last snapshot install. Staleness is `time() - this` on the Prometheus side; `PrebuildMetrics::snapshot_age()` in-process. |
| `libredev_prebuild_reconcile_duration_seconds` | histogram | — | End-to-end one executed sweep (lock acquisition through commit). Buckets 10 ms..120 s — sweeps serialize behind one advisory-lock transaction. A lock-deferring no-op tick is *not* observed; the early pause return *is* (it did acquire, read, and stop). |

No family is new-generation scrape-cost: **scrapes read only in-memory
values**. Every gauge and the counter vec live entirely in the collector; a
scrape never touches Postgres.

## 3. Consistency model — counters commit, scrapes cache

- The reconciler accumulates a `PendingEvents` tally *inside* the sweep
  transaction (per pool: `created = outcome.members_created`,
  `failed = outcome.failures_counted`, both after the same observations that
  drive backoff). The flush `PrebuildMetrics::record_sweep_events(pending)`
  runs only after `tx.commit()` succeeded. `record_sweep_events` consumes the
  tally **by value**, so double-application is not expressible through the
  API; an early `Err` (or a failed commit) simply drops it — a rolled-back
  tick applies nothing. Per-member creates run under the existing
  `prebuild_member_create` savepoint: a failed create is charged as `failed`
  (the same counted-backoff fact the sweep persists), never as `created`.
- The claim lane's `claimed`/`replacement` counts use the same
  post-commit contract at the claim transaction's commit boundary (§6.2).
  Semantics: `claimed` = one member transferred to a user by a committed
  claim; `replacement` = one committed claim that left the pool below its
  desired count and therefore created a refill obligation. A claim against a
  pool already at/over desired (out-of-window drain, lowered `min_ready`) is
  `claimed` only.
- **Gauges are a cached snapshot**, installed by the reconciler right after
  each committed sweep from data the sweep already read (pool targets,
  post-mutation member view, pause key) — zero extra queries per tick, zero
  per scrape.

## 4. Bounded cache, replace-all semantics, staleness

- **Replace-all:** every pool gauge vec is `reset()` before fresh rows are
  installed. The exported series set always equals the *last observed fleet*
  — a deleted/soft-deleted pool stops rendering on the next tick instead of
  pinning a phantom at its last values.
- **Cap:** at most `MAX_SNAPSHOT_POOLS = 256` pools per snapshot; excess
  (sweep order is by pool id, so the cut is deterministic) is dropped with a
  `tracing::warn!`.
- **Counter label cardinality:** the event counter opens at most
  `DEFAULT_EVENT_LABEL_SET_LIMIT = 1024` distinct pool label sets (install
  knob: `install_with_event_label_limit`). Beyond the cap, events for new
  pools fold onto a single `organization="overflow",template="overflow",preset="overflow"`
  set per kind (`OVERFLOW_LABEL` is not a UUID, so it can never collide). The
  fold keeps per-kind totals exact while series count stays bounded; it is
  warned once per install, not per event.
- **Freshness/staleness:** the snapshot keeps its last values while the
  reconciler stalls; `libredev_prebuild_metrics_last_update_timestamp_seconds`
  does not move, so `time() - last_update` is the staleness signal for a dead
  or starved reconciler. A paused (or lock-deferring) sweep deliberately
  keeps the previous snapshot — the fleet was not observed, so its state must
  not be erased — while `set_reconciliation_paused` moves the pause gauge
  independently. Erasing on pause would read as "fleet drained" while the
  warm fleet is untouched.

## 5. Reconciler integration details

- `PrebuildReconciler::with_metrics(Arc<PrebuildMetrics>)` — builder,
  default `None`. Attachment never gates or alters a pool decision;
  collection observes commits.
- `sweep_once` commit boundary: pause return → `set_reconciliation_paused(true)`
  + duration only; lock-held return → nothing (a no-op is not a duration);
  any `Err` before commit → nothing; after `Ok(commit)` →
  `record_sweep_events(pending)`, `record_snapshot(&samples, false)`
  (which also clears the pause gauge: a non-paused committed sweep observed
  the key as unpaused), `observe_reconcile_duration(started.elapsed())`.
- Per-pool `PoolGaugeSample` assembly (`gauge_sample` / `snapshot_row` /
  `live_counts` / `status_flags` in `reconciler.rs`): desired from the
  schedule-window decision this tick; running/eligible from the post-mutation
  member view flipped in place by this tick's discards plus members created
  this tick; frozen flags from the *fresh* status the sweep itself may have
  written (`status_now`), so a pool that flips to `hard_limited` mid-sweep is
  exported that way the same tick. Early returns (validation failure, version
  drain, frozen states, backoff-not-due) produce the honest zero-fleet rows;
  `updated_at` rides in from the loaded pool row via
  `DateTime<Utc> -> SystemTime`.

## 6. Handoffs (exact, intentionally not executed by this lane)

### 6.1 Registry / boot / ops-listener attachment — boot lane

The collector registers into the *existing* shared registry; the ops metrics
listener already exports exactly what that registry holds, so `metrics/mod.rs`
and the listener need no change. Boot-side lines (alongside the existing
reconciler construction):

```rust
// next to where the HTTP `Metrics` (middleware/metrics.rs) is built:
let prebuild_metrics = std::sync::Arc::new(
    libredev_server::prebuilds::metrics::PrebuildMetrics::install(metrics.registry())
        .expect("prebuild collectors install"),
);
// and on the reconciler it already assembles:
let reconciler = std::sync::Arc::new(
    libredev_server::prebuilds::reconciler::PrebuildReconciler::new(pg.clone(), access_url)
        .with_metrics(prebuild_metrics.clone())
        // ... existing .with_parameter_keyring(..) / .with_intervals(..) chain
);
```

`install` fails only on a name collision (double install into one registry) —
exactly one install per process. The `:9121` listener (`serve_ops_listeners`
/ `serve_metrics`) then renders the prebuild families with no further wiring.

### 6.2 Claim-counter call sites — claim lane

`prebuilds/claim.rs` is untouched by this lane. In `try_claim`, at the single
`tx.commit()` boundary (after it succeeds, before assembling `ClaimOutcome`),
with `Arc<PrebuildMetrics>` threaded in (field on the claim entry point or a
parameter — claim lane's structural call):

```rust
let labels = libredev_server::prebuilds::metrics::PoolLabels {
    organization: member.organization_id, // already in scope
    template: request.template_id,        // already in scope
    preset: pool_preset_id,               // already in scope
};
metrics.observe_event(&labels, EventKind::Claimed);
// `replacement` iff this claim left the pool below its desired count (a
// refill obligation). The claim tx already locks the member and reads the
// pool row; compare the pool's live (building+ready) count *after* this
// claim against `min_ready` (desired) — the pool's committed post-claim
// view, not the pre-claim candidate list, since concurrent claims change
// it. Emitting replacement from the same committed view keeps the pair
// (claimed, replacement) honest; a claim that took the pool below desired
// counts once, a claim that didn't counts zero.
metrics.observe_event(&labels, EventKind::Replacement); // conditional
```

The conditional's exact "post-claim live vs desired" read is left to the
claim lane because it owns that transaction's query budget; the sink contract
(this module) is: one `Claimed` per committed claim, one `Replacement` per
committed claim that created a refill obligation, both only after commit.
`prebuilds/reinit.rs` needs nothing: reinit rides the claim's transaction and
does not change member counts.

### 6.3 Dashboard/alert notes

- Pool starvation alert: `libredev_prebuild_pool_eligible == 0 and
  libredev_prebuild_pool_desired > 0` sustained, `unless on(...)
  libredev_prebuild_pool_validation_failed or
  libredev_prebuild_pool_hard_limited` (frozen pools are expected-zero, not
  starved).
- Reconciler liveness alert: `time() -
  libredev_prebuild_metrics_last_update_timestamp_seconds > 3 * interval`
  (default 3×60 s sweep cadence).
- Backoff churn: `rate(libredev_prebuild_events_total{kind="failed"}[10m])`;
  backoff itself is deliberately event-driven, not a gauge.

## 7. Tests written (not executed)

`prebuilds/metrics.rs` (`#[cfg(test)] mod tests`):

1. `install_is_per_registry_and_rejects_double_install` — registration
   ownership.
2. `sweep_tally_applies_once_per_commit_and_never_on_rollback` — a dropped
   (rolled-back) tally opens no series and applies nothing; a flushed tally
   lands exactly once, per-kind totals exact, zero counts never open a
   series.
3. `claim_kinds_render_as_stable_label_values` — the claim-lane handoff API:
   `claimed`/`replacement` increment at 1 each; `EventKind::as_str` spellings
   pinned as the wire contract.
4. `gauge_snapshot_projects_desired_running_eligible_and_flags` — the full
   gauge projection incl. `hard_limited`/`validation_failed` rows and
   `last_updated` / `last_update` unix-second stamps (explicit-time install,
   wall-clock-free).
5. `stale_snapshots_age_and_removed_pools_stop_rendering` — staleness
   (`snapshot_age`, exported freshness gauge) and replace-all: a removed
   pool's series disappear from the rendering.
6. `pause_flips_the_gauge_without_erasing_the_fleet_view` — pause state:
   gauge moves, snapshot and its age untouched; the next committed snapshot
   clears pause.
7. `event_label_cardinality_is_capped_and_totals_stay_exact` — label
   cardinality bound: past the cap only the overflow series grows; per-kind
   totals stay exact.
8. `gauge_snapshot_is_bounded_at_the_pool_cap` — cache bound: every pool
   gauge vec exports exactly `MAX_SNAPSHOT_POOLS` for an oversized snapshot.
9. `reconciliation_duration_observes_one_sample_per_sweep` — histogram count
   and sum per observed sweep.
10. `exposition_renders_every_prebuild_family` — `TextEncoder` output
    contains `# TYPE` for all ten families and the pool renders under UUID
    label values.

`prebuilds/reconciler.rs` (`#[cfg(test)] mod tests`, projection helpers):

11. `status_flags_light_only_the_frozen_health_values` — pause/validation/
    hard-limit flag mapping from pool status (backoff lights neither).
12. `live_counts_split_running_and_eligible_and_ignore_terminal_members` —
    running = building+ready, eligible = ready, claimed/discarded excluded.
13. `gauge_sample_labels_the_pool_by_stable_ids_and_carries_row_freshness` —
    UUID label identity + lossless `updated_at` → `SystemTime`.

## 8. Validation still required

Nothing in this lane was built, run, or linted (write-only restriction).
Before landing, run at least:

- `cargo test -p libredev-server` (the 13 unit tests above) and
  `cargo clippy -p libredev-server` — especially the prometheus `0.14`
  `default-features = false` (plain proto model) accessors used by the tests
  (`get_field_type`, `get_counter/get_gauge/get_histogram`,
  `encode_to_string`), which were verified against the vendored crate source
  but not compiled here.
- With the boot handoff (§6.1) landed: an end-to-end scrape of `:9121`
  (e.g. the ops-listener test harness) asserting the prebuild families
  render next to HTTP/process families, and `curl | promtool check metrics`
  if available.
- After the claim handoff (§6.2) lands: extend `tests/prebuilds_pg.rs` (or
  the claim lane's own suite) with a claim-commit test asserting exactly one
  `claimed` increment (and `replacement` only when the pool fell below
  desired) and zero increments on a rolled-back claim.
- Cardinality soak at `MAX_SNAPSHOT_POOLS` + overflow fold under real sweep
  load (the unit tests cover the collector side only).
