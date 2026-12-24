# Transport/pool configuration lane: TLS minimum version + Postgres idle bound

One shared-boot-file lane covering two config-surface findings:

- **(2)** `tls.min_version` (`libredev-config/src/lib.rs:1329-1330`,
  `TlsMinVersion` enum at 289-297) existed but was inert:
  `shutdown.rs::load_tls_acceptor_with_client_auth` took no minimum-version
  argument and unconditionally called `with_safe_default_protocol_versions()`.
- **(4)** `postgres.max_idle_conns` (`libredev-config/src/lib.rs:691-707`)
  existed but was dropped on the floor: boot copied only `max_open_conns`
  into the pool config, and `libredev-db` had no maximum-idle concept.

No changes to `libredev-config/src/lib.rs` were required (both settings and
their bindings already existed; none were touched). No generated files,
OpenAPI surface, authorization core, or health/metrics files were touched.

## TLS minimum version

- **`crates/libredev-server/src/shutdown.rs`.** New pure helper
  `rustls_versions_for_min(TlsMinVersion) -> &'static [&'static
  rustls::SupportedProtocolVersion]`: `tls12` (the config default, spec 17
  section 2.7) selects `[TLS12, TLS13]`, `tls13` selects `[TLS13]`.
  `load_tls_acceptor_with_client_auth` gained a `min_version` parameter
  (third position, after the key path) and now builds the server config with
  `builder_with_provider(...).with_protocol_versions(rustls_versions_for_min(min_version))`
  instead of `with_safe_default_protocol_versions()`. Everything else is
  byte-preserved: the same `build_client_verifier` client-auth matrix
  (`none`/`request`/`require-any`/`verify-if-given`/`require-and-verify`),
  the same aws-lc-rs provider, and the same `http/1.1` ALPN advertisement.
  The floor is config-driven, not provider-driven.
- **`crates/libredev-server/src/lib.rs::resolve_tls`.** Carries
  `state.config.tls.min_version` into acceptor construction (default
  `Tls12` when TLS config is absent). Note: the "directly related acceptor
  construction" named as boot.rs in the task brief lives in `lib.rs`
  `resolve_tls` (boot.rs has no acceptor construction; verified by grep) —
  it is the single TLS construction path in the server (`RustlsListener`
  has exactly one consumer in `serve`).
- **Legacy compatibility.** `load_tls_acceptor(cert, key)` keeps its
  two-argument signature and delegates with `TlsMinVersion::default()`
  (`tls12`) — the pre-lane TLS 1.2+ surface. The existing
  `tests/tls_client_auth.rs` call sites were updated to pass
  `TlsMinVersion::default()` explicitly (no semantics change there).

## Postgres idle-connection enforcement

- **SQLx cannot express the bound directly** (verified against sqlx 0.9.1
  `sqlx-core/src/pool/options.rs`: `max_connections`, `min_connections`,
  `acquire_timeout`, `idle_timeout`, `max_lifetime`, no maximum-idle).
  `idle_timeout` bounds duration idle, not the count. So enforcement is a
  **bounded idle-connection reaper**, and `min_connections` is *not*
  substituted for the bound anywhere.
- **`crates/libredev-db/src/pool.rs`.** `PoolConfig` gains
  `max_idle_connections: Option<u32>` (default `None` = unbounded, i.e. the
  exact pre-lane surface — no reaper spawns, no option drift for existing
  consumers such as `bootstrap_pool` and the test fixtures) and
  `idle_reap_interval: Duration` (default 15s, only consulted when bound
  set). New `PoolConfig::validate()` rejects `max_idle > max_connections`
  via the new `PoolError::InvalidIdleBound` variant, and
  `effective_min_connections()` clamps the SQLx minimum to the bound so
  SQLx's maintenance task can never reconnect exactly what the reaper
  closes (consistency guard only; the clamp is not the enforcement).
  `connect()` validates before any URL parsing or socket, and
  `connect_with_retry_policy` hands a configured bound to
  `idle_reaper::spawn` after building the lazy pool.
- **`crates/libredev-db/src/idle_reaper.rs` (new, declared in
  `libredev-db/src/lib.rs`).** Loop: while `num_idle > bound`,
  `try_acquire` → `detach` → graceful `Connection::close`; the detached
  connection never returns, so each reap permanently shrinks the idle set.
  SQLx's `try_acquire` is fair (returns `None` when a real acquirer is
  queued), so the reaper never steals from waiters. Between ticks the loop
  waits on `Pool::close_event()` raced against the interval, so
  `pool.close()` (the shutdown pool-close leg) stops the reaper
  immediately. The loop is generic over a private `IdlePool` seam so the
  arithmetic, waiter priority, zero-bound case, and shutdown edge are unit
  tested without Postgres.
- **`crates/libredev-server/src/boot.rs`.** `connect_pool` is split: new
  pure `pub fn pool_config(&Deployment) -> Result<PoolConfig, BootError>`
  carries `max_open_conns` → `max_connections` and `max_idle_conns` →
  `Some(max_idle_connections)`, then validates. An inverted pair
  (`max_idle_conns > max_open_conns`) fails as
  `BootError::Pool(PoolError::InvalidIdleBound)` **before any connection
  attempt**; `connect_pool` is then `pool_config` + `connect`, so the CLI
  (`libredev-cli`) server verb inherits both.

## Tests written (NOT executed — build/test were forbidden in this lane)

Server (unit, `lib.rs::tls_min_version_wiring_tests`):

- `configured_tls13_floor_flows_into_the_acceptor` — deployment config with
  `min_version: tls13` produces (via `resolve_tls`, in-memory duplex
  handshake) an acceptor that negotiates TLS 1.3 + `http/1.1` ALPN, refuses
  a TLS-1.2-pinned client; the `tls12` default still serves TLS 1.2
  (default compatibility).

Server (integration, `tests/tls_min_version.rs`):

- `tls12_min_negotiates_12_and_13` — version pinning observed from the
  client side (`TLSv1_2` / `TLSv1_3` negotiated, ALPN `http/1.1` on both).
- `tls13_min_negotiates_13_only` — TLS 1.3 accepted, TLS-1.2-only client
  handshake refused.
- `legacy_entry_point_defaults_to_tls12` — `load_tls_acceptor` unchanged
  behavior.
- `floor_preserves_server_cert_trust` — untrusted-CA client refused at the
  tls13 floor (certificate verification preserved).
- `floor_preserves_client_certificate_verifier` — `require-and-verify` at
  the tls13 floor: right CA passes, certless client refused.
- `tests/tls_client_auth.rs` updated to the new signature (full policy
  matrix re-pins verifier preservation at the default floor).

DB (unit):

- `pool.rs`: `default_config_has_no_idle_bound`,
  `validate_rejects_idle_bound_above_max_open`,
  `min_connections_clamps_to_the_idle_bound`,
  `connect_rejects_invalid_idle_bound_before_any_io`.
- `idle_reaper.rs`: `trims_surplus_idle_down_to_the_bound` (including a
  later burst re-trimmed), `never_reaps_at_or_below_the_bound`,
  `yields_to_queued_acquirers_instead_of_stealing`,
  `exits_immediately_on_a_pool_that_is_already_closed`,
  `zero_bound_keeps_no_idle_connections`.

DB (integration, `tests/idle_reaper.rs`, `TestPg` skip convention):

- `connect_enforces_max_idle_connections` — real Postgres: 6 connections
  returned to a bound-2 pool converge to `num_idle <= 2`, hold steady at
  the bound (no over-reaping), pool stays usable, reaper exits on
  `pool.close()`.
- `unconfigured_bound_keeps_the_pre_lane_surface` — with the `None`
  default, all 6 returned connections stay idle (no reaper).

Server (unit, `boot.rs`):

- `pool_config_carries_both_ceilings_and_refuses_inverted_bounds` —
  defaults (25/5) carry verbatim; equal ceilings OK; inverted pair refuses
  boot before connecting; zero-idle boots with `effective_min == 0`;
  missing URL still outranks bounds.

## Files changed

- `crates/libredev-server/src/shutdown.rs` — min-version parameter +
  explicit rustls version selection.
- `crates/libredev-server/src/lib.rs` — `resolve_tls` carries
  `tls.min_version`; wiring test module added.
- `crates/libredev-server/src/boot.rs` — `pool_config` split, idle bound
  carried + validated at boot; boot carry/refusal test.
- `crates/libredev-server/tests/tls_min_version.rs` — new negotiation/
  preservation matrix.
- `crates/libredev-server/tests/tls_client_auth.rs` — call sites updated to
  the new acceptor signature (default floor; matrix unchanged).
- `crates/libredev-db/src/pool.rs` — idle bound, validation, clamp, reaper
  spawn, unit tests.
- `crates/libredev-db/src/idle_reaper.rs` — new bounded reaper + unit tests.
- `crates/libredev-db/src/lib.rs` — one `pub mod idle_reaper;` line.
- `crates/libredev-db/tests/idle_reaper.rs` — live-DB enforcement tests.
- `reports/transport-pool-config.md` — this report.

## Semantics & deliberate choices

- `postgres.max_idle_conns = 0` means "keep no idle connections" (literal
  reading of the existing field docs, not Go's unlimited alias); the SQLx
  minimum clamps to 0 so boot stays valid instead of erroring on the
  default `min_connections = 1`.
- The reaper task holds a pool handle and exits on `pool.close()`. Until
  the shutdown lane wires its planned pool-close leg (noted as a future
  drain leg in `shutdown.rs` docs), a process that drops pool handles
  without closing keeps a lazy pool alive via the reaper; harmless for the
  server (handles live for the process) and documented in the module.
- Validation lives in two places on purpose: boot (deployment-pair
  refusal) and `connect()` (library consumers like `bootstrap_pool`).

## Validation status

**Not validated.** Per lane restrictions no build, compile, or test
execution was performed (plain `rustfmt --edition 2024` formatting was run
on every edited/created file; it parses but does not type-check). Still
required: `cargo test -p libredev-db` (incl. docker-gated integration
tests), `cargo test -p libredev-server tls` + boot tests, `cargo clippy
--workspace` under the workspace `all`+`pedantic` lint set, and the full CI
gate. Points most likely to need adjustment on first run: rustls
`SupportedProtocolVersion` reference ergonomics in the const helper, and
tokio-rustls `get_ref().1` negotiated-version accessors in the tests.
