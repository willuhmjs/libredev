# Listening-port shared-state lane

## Design

- Replaced the process-wide `HashMap` listening-port registry with the
  PostgreSQL table `agent_listening_ports` (migration
  `0040_agent_listening_ports.sql`). There is one latest-state row per agent;
  no report history is fabricated.
- `ListeningPortStore` derives `organization_id` and `workspace_id` from the
  authenticated agent's live workspace build chain. The agent request cannot
  supply either identity. Reads are additionally scoped by the workspace ID
  returned by the existing `connect` authorizer.
- Reports are canonicalized (sorted/deduplicated, ports 9..=65535). A newer
  server `collected_at` replaces the row; an equal-timestamp retry is a no-op
  and an older delayed report cannot regress it. `received_at` is diagnostic
  and does not extend freshness. The existing wire DTO is unchanged for
  compatibility with current agents.
- Reads retain the existing response shape and 45-second stale projection.
  Pool-less state-only shells retain honest no-data reads; durable deployments
  always use PostgreSQL. The authorized TCP `/listen` route, scoped dial,
  `tcp.v1:localhost:{port}` grant, and port validation are unchanged.
- GC is traffic-driven after reports and reads. It uses two bounded (256-row)
  idempotent DELETE statements with `FOR UPDATE SKIP LOCKED`: one for rows
  older than 24 hours and one for rows whose agent/workspace chain disappeared.
  Concurrent replicas do not need a singleton leader or a new HA coordinator
  file because deletion is idempotent and row-locked. GC failures are
  best-effort and never undo an accepted report.
- HA convention reviewed: named singleton jobs use `LockSection::Leader` /
  leader leases, while shared epochs use transactional Postgres state. This
  registry deliberately needs neither because its only multi-writer operation
  is idempotent latest-state upsert plus idempotent GC. No HA coordinator or
  `libredev-db::coord` files were edited.

## Files owned by this lane

- `crates/libredev-db/migrations/0040_agent_listening_ports.sql`
- `crates/libredev-db/tests/listening_ports_migration.rs`
- `crates/libredev-server/src/listening_ports.rs`
- `crates/libredev-server/src/portforward.rs`
- `crates/libredev-server/src/lib.rs` (module registration only)
- `crates/libredev-server/tests/listening_ports_pg.rs`
- `crates/libredev-server/tests/listening_ports_routes_pg.rs`

The stream owner's projection seam now calls the async workspace-scoped
`listening_ports_answer`; this lane did not edit `ports_stream.rs` or the
agent scanner.

## Tests

- `cargo test -p libredev-db --test listening_ports_migration -- --nocapture`
  — PASS (isolated real-PostgreSQL DDL test).
- `cargo test -p libredev-server --test listening_ports_pg -- --nocapture`
  — PASS (4 tests): independent-pool replica reads/failover, restart,
  cross-replica replay and delayed reports, stale projections,
  cross-agent/cross-organization/workspace isolation, concurrent bounded GC,
  and orphan cleanup. The fixture uses baseline + registry migrations to stay
  independent of unrelated HA schema work.
- `cargo test -p libredev-server --test listening_ports_routes_pg -- --nocapture`
  — PASS (1 test): real agent-token reports through one app state, reads via a
  second pool, replay, cross-org/cross-agent authorization, stale reads,
  failover, and a newly assembled restart app.
- `cargo test -p libredev-server --test portforward_routes -- --nocapture`
  — PASS (7 tests): existing authentication, honest no-data reads, exact TCP
  scope, port validation, refusal, and byte relay coverage.
- Final combined run: `cargo test -p libredev-db --test
  listening_ports_migration && cargo test -p libredev-server --test
  listening_ports_pg --test listening_ports_routes_pg --test
  portforward_routes` — PASS (1 + 4 + 1 + 7 tests).
- `cargo check -p libredev-server` — PASS at the final check; remaining output
  was warnings from other lanes.

## External blockers observed (not edited)

- Full `libredev-db` migration test encountered the pre-existing
  `0039_ha_control_plane` / `0004_schema_inventory_reconcile` duplicate
  `mesh_peers` relation before reaching this lane's migration.
- Full library unit-test compilation was attempted but is blocked by
  unrelated concurrent errors in `connectionlog/api.rs` (`Uuid::now_v4`) and
  `scim` test helpers. The focused integration suites above compile and pass.
