# Gate 134 — logging contract corrections

Status: **narrow write-only follow-up to gate 121; not compiled, executed, formatted, generated, committed, pushed, deployed, or published**. The new tests are written but have not been run. No Cargo manifest or lockfile, generated file, migration, loadtest file, CLI source file, or `tracing_setup.rs` was changed.

## Finding 1 — deterministic JSON key ordering

### Exact ordering contract

`crates/libredev-common/src/logging.rs` now guarantees that every top-level key in a JSON log event is emitted in ascending lexicographic Rust `String` order. The standard keys (`timestamp`, `level`, `target`, `message`, and conditional `span_id`) and all event-field keys participate in one sorted sequence; standard keys are not emitted as a separate leading group. The existing compact one-object-per-line JSON shape is unchanged.

The encoder now collects the completed event into a `BTreeMap<String, Value>` and then collects that sorted iterator into `serde_json::Map<String, Value>` immediately before serialization. This makes the result independent of Cargo feature unification:

- without `serde_json/preserve_order`, the map's default sorted backend retains the same order;
- with `serde_json/preserve_order`, the map retains the explicitly sorted insertion order supplied by the `BTreeMap` iterator.

The public module documentation now states the precise top-level lexicographic contract instead of relying on an implementation-specific statement about `serde_json::Map`.

This guarantee is for the top-level event object. Structured Debug payloads remain strings, as before; no new recursive nested-object ordering or redaction behavior was introduced. Field collection, message extraction, span correlation, sensitive-field replacement, PEM/query/token scrubbing, and value rendering are unchanged. The human-formatting branch was not edited.

### Test written (NOT run)

`json_key_order_is_explicit_with_nested_and_sensitive_fields` emits fields in deliberately non-alphabetical order inside a span. It checks the raw JSON line against this exact top-level sequence:

```text
alpha, level, message, nested, password, span_id, target, timestamp, zeta
```

The test helper rebuilds the expected raw line in that sequence rather than comparing parsed maps, so the assertion remains meaningful when `preserve_order` changes map iteration behavior. The same test verifies that:

- `password` is replaced with `[redacted]`;
- a token inside a nested Debug payload is scrubbed while its non-secret label remains visible;
- neither the original password nor token reaches the output;
- `span_id` participates in the same sorted top-level sequence.

## Finding 2 — current tracing initialization ownership

Only the module documentation in `crates/libredev-server/src/ops/mod.rs` was corrected. It now states that the CLI's `server start` already delegates logging/OTLP installation to `ops::init_tracing` before connecting the pool and retains the returned trace handle for the process lifetime. The stale claim that the CLI installs logging itself and needs a future one-line migration was removed. Configuration warnings still flow through `AppState::with_config_warnings` as documented.

`crates/libredev-cli/src/lib.rs` was inspected to establish the current call path but was not edited.

## Preserved gate 121 behavior

No file-sink or initialization logic was redesigned. The changes do not alter destination selection, the single stderr/file destination, file permissions, rotation, per-event flush, explicit shutdown, human or JSON formatting structure, PEM/query/token redaction, or duplicate-stderr prevention. No other server ops logic was changed.

## Files changed by this gate

- `crates/libredev-common/src/logging.rs` — explicit JSON key ordering, contract documentation, and focused tests.
- `crates/libredev-server/src/ops/mod.rs` — initialization-ownership documentation only.
- `reports/logging-contract-corrections.md` — this report.

Pre-existing edits elsewhere in the worktree were preserved.

## Required later validation

No cargo/rustc invocation, test, build, clippy run, formatter, generator, migration, network access, or live-system check occurred in this gate. Later validation must include:

1. Run the focused ordering test with the default `serde_json` map backend:
   `cargo test -p libredev-common json_key_order_is_explicit_with_nested_and_sensitive_fields`.
2. Run the same test with `serde_json/preserve_order` explicitly enabled:
   `cargo test -p libredev-common --features serde_json/preserve_order json_key_order_is_explicit_with_nested_and_sensitive_fields`.
   This second run is essential to prove the raw-wire ordering assertion under the feature-unified representation.
3. Run the full `libredev-common` logging tests under both map configurations, including existing human/JSON redaction, file permission, rotation, flush/shutdown, destination, and concurrency tests.
4. Run focused server ops tests and check the common/server/CLI dependency path, followed by clippy for the affected crates and `cargo fmt --all -- --check`.
5. Review the final diff and, if desired, smoke one raw JSON line in each map configuration to confirm the same lexicographic key sequence and unchanged redaction output.
