# Static experiments and effective-state reporting

## Scope and catalog

LibreDev now has a closed, static, deployment-owned experiment catalog in
`crates/libredev-config/src/lib.rs`:

| Experiment | TOML / JSON key | Default | Runtime meaning |
| --- | --- | --- | --- |
| `FleetBuildUpdates` | `experiments.fleet_build_updates` | `true` | Publish the global `workspace_updates:all` build-update wake. |
| `FleetNotifications` | `experiments.fleet_notifications` | `true` | Enqueue, direct-deliver, lease, and dispatch fleet notifications. |

The corresponding server configuration layers are:

- TOML: `[experiments]`, with `fleet_build_updates` and
  `fleet_notifications` boolean keys.
- Environment: `LIBREDEV_FLEET_BUILD_UPDATES` and
  `LIBREDEV_FLEET_NOTIFICATIONS`.
- Server config flags: `--fleet-build-updates` and `--fleet-notifications`.

Both flags default to enabled, preserving pre-catalog behavior. They are
independent; setting one does not imply a value for the other. The catalog is
an enum plus `EXPERIMENT_CATALOG`, not a dynamic user-scoped experiment system.
There are no Coder user-scoped experiments, Coder Agents experiments, or CEL
runtime-rule framework entries.

Unknown TOML keys are rejected by the existing dotted-key schema check and by
`deny_unknown_fields`; unknown environment variables and server flags are
rejected by the existing loader. Unknown SDK experiment keys are also refused
instead of being silently treated as enabled.

## Runtime gates

### Fleet build updates

`crates/libredev-server/src/realtime/wake.rs` now selects the workspace wake
topics from the effective process policy:

- `workspace_owner:<owner>` is always published.
- `workspace_updates:all` is published only when `fleet_build_updates` is true.
- Both transactional Postgres/local delivery and post-commit local delivery use
  the same selection, so the two transports cannot disagree.

Other realtime topics, including notification topics and unrelated workspace
owner wakes, are not gated by this flag.

### Fleet notifications

`crates/libredev-notify/src/store.rs` and
`crates/libredev-notify/src/dispatcher.rs` enforce the notification policy at
the enqueue, delivery-state, claim, and dispatch boundaries:

- Disabled `Store::enqueue` returns an empty ID list without rendering or
  writing queue rows.
- Disabled stores report delivery as paused and do not claim due rows.
- A disabled dispatcher returns the default `TickReport` before leasing, while
  leaving queued rows pending for a later enabled dispatcher.
- Retention still runs before the dispatch gate; it is independent of delivery.
- Persisted notifier pause and recipient preference behavior remain intact when
  the experiment is enabled.
- `crates/libredev-server/src/notify/store.rs` also makes the direct lifecycle
  inbox writer a no-op while the process policy is disabled, avoiding rows that
  could never be dispatched.

Explicit `Store::with_fleet_notifications_enabled` policies allow isolated
consumers and tests. Stores using the process default follow configuration
adoption, including stores that already exist when a policy is restated.

## Effective-state projections

### Build info

The existing `GET /api/v1/buildinfo` route in
`crates/libredev-server/src/router.rs` now returns the original build identity
plus a credential-free object:

```json
{
  "version": "0.1.0",
  "experiments": {
    "fleet_build_updates": false,
    "fleet_notifications": true
  }
}
```

The projection reads `state.config.experiments` on every request. It does not
serialize `ServerConfig`, credentials, connection strings, or key material.
No experiment route was added.

The existing secret-safe `GET /api/v1/deployment/config` projection in
`crates/libredev-server/src/meta.rs` also allow-lists the two boolean options as
`experiments.fleet_build_updates` and `experiments.fleet_notifications`.
Sensitive options retain their existing null/redacted representation.

### Support bundles

`crates/libredev-cli/src/operations.rs` projects only the two known booleans
from build info into `server.experiments`; it does not copy arbitrary experiment
objects. The nested `server.buildinfo.experiments` value remains available as
well. The full ZIP path reuses the basic support document, so both basic and
full bundles carry the effective state. Existing response limits, whole-bundle
redaction, per-entry limits, entry-count limits, and total ZIP limits remain in
force.

### Typed SDK

`crates/libredev-client/src/deployment.rs` now provides:

- `ExperimentState` / `DeploymentExperiments` with the two typed booleans.
- `BuildInfoWithExperiments`, retaining the original `LocalBuildInfo` fields.
- `Client::build_info_with_experiments()` over the existing `/buildinfo` route.
- `Client::deployment_experiments()` returning only the typed effective state.

Missing or malformed state is an error, not a synthetic enabled default. The
existing `deployment` module was already registered in `client/lib.rs`, so no
client module-registration edit was needed.

### CLI helper (intentionally unregistered)

New `crates/libredev-cli/src/experiments.rs` contains JSON/table rendering and
build-info/support-bundle decoding helpers. It is deliberately not registered
in `cli/lib.rs` in this lane and no CLI command family was added.

Later CLI integration should register the module with exactly
`pub mod experiments;` in `crates/libredev-cli/src/lib.rs`, then add any desired
command variant/dispatch using these helpers. No `cli/cli.rs` or `cli/lib.rs`
edit was made here.

## Configuration adoption and reload/restart

`AppState::with_options` in `crates/libredev-server/src/lib.rs` and
`boot::assemble_with` in `crates/libredev-server/src/boot.rs` adopt the same
`ExperimentsConfig` snapshot into:

- `realtime::wake::configure_experiments`, and
- `notify::store::configure_fleet_notifications`.

The constructor seam covers direct state fixtures; boot repeats the adoption at
the durable replica boundary. Thus normal boot, restart, and any reload path
that rebuilds the serving state/assembly restate both runtime gates as well as
the request projections. Each replica process adopts its own serving
configuration; the policy atomics are process-local.

This repository does not currently contain an in-place configuration reload
loop. An in-place reload must rebuild the server assembly (or call the two
configuration functions with the new snapshot); mutating only an `Arc` config
field would not be a supported runtime reload path. The normal server boot
wiring is implemented in `boot.rs`; there is no separate boot handoff.

## Files changed

- `crates/libredev-config/src/lib.rs`
- `crates/libredev-config/tests/static_experiments.rs` (new)
- `crates/libredev-server/src/realtime/wake.rs`
- `crates/libredev-server/src/boot.rs`
- `crates/libredev-server/src/lib.rs`
- `crates/libredev-server/src/router.rs`
- `crates/libredev-server/src/meta.rs`
- `crates/libredev-server/src/notify/store.rs`
- `crates/libredev-server/tests/static_experiments.rs` (new)
- `crates/libredev-notify/src/dispatcher.rs`
- `crates/libredev-notify/src/store.rs`
- `crates/libredev-notify/tests/static_experiments.rs` (new)
- `crates/libredev-client/src/deployment.rs`
- `crates/libredev-cli/src/experiments.rs` (new, unregistered)
- `crates/libredev-cli/src/operations.rs`
- `crates/libredev-cli/src/support_bundle.rs`
- `reports/static-experiments-effective-state.md`

## Focused tests added (not executed)

- `crates/libredev-config/tests/static_experiments.rs`: defaults, independent
  TOML/env/flag toggles, unknown-key refusal, and snapshot round trips.
- `crates/libredev-server/src/realtime/wake.rs`: global-topic suppression,
  owner-topic preservation, and re-enable behavior.
- `crates/libredev-notify/tests/static_experiments.rs`: disabled enqueue and
  dispatcher no-op, pending-row preservation, and enabled delivery.
- `crates/libredev-server/tests/static_experiments.rs` and `meta.rs`: default,
  independent, reload/restart/replica projections, and credential exclusion.
- `crates/libredev-cli/src/operations.rs` and `support_bundle.rs`: fixed support
  projection, redaction, malformed-input handling, and archive bounds.
- `crates/libredev-client/src/deployment.rs`: typed decoding, unknown-key
  refusal, and the existing-route SDK method.
- `crates/libredev-cli/src/experiments.rs`: JSON/table and support decoding
  helpers (these tests become active when the module is registered).

No compilation, test, formatter, generator, migration, commit, push, deploy, or
live-system command was run. Required later validation is focused
`libredev-config`, `libredev-server`, `libredev-notify`, `libredev-client`, and
CLI tests, followed by the repository's `cargo check`, `cargo clippy`, and
`cargo fmt` checks. Run the final handler/registry/drift probe as well; the
additive build-info JSON was not used to edit OpenAPI inventory or generated
files. CLI module/command registration remains the only intentional later
integration handoff; client registration needs no change because the existing
`deployment` module is reused.

No generated files, `types.gen.ts`, OpenAPI inventory, migration SQL,
authorization core, Svelte/workspace/group files, `cli/lib.rs`, `cli/cli.rs`, or
`client/lib.rs` were edited for this work.
