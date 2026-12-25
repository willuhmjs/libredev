# Gate 121 — `log.file` sink

Status: **write-only implementation; not compiled, executed, generated, committed, pushed, deployed, or published**. Compilation and tests remain required.

## Scope and behavioral reference

The existing `LogConfig.file` binding for `log.file`, `--log-file`, and
`LIBREDEV_LOG_FILE` was retained. The option is now implemented rather than
accepted and rejected. `/home/will/git/coder`'s `codersdk/deployment.go` and
`cli/clilog/clilog.go` were inspected only as behavioral reference for a
file-backed, bounded sink. This implementation is independent;
`LICENSE.enterprise` and generated/OpenAPI/SDK files were not changed.

## Exact initialization paths

1. `crates/libredev-cli/src/lib.rs::server_start` resolves the deployment and
   calls `libredev_server::ops::init_tracing` before connecting the pool. The
   old `guard_log_file` call and function were removed. Thus CLI boot reaches
   the same file initialization as other server callers, and an invalid path
   fails before database work.
2. `crates/libredev-server/src/ops/mod.rs::log_options` now maps
   `config.log.filter`, `config.log.format`, **and `config.log.file`** into
   `libredev_common::LogOptions`.
3. Without `otel`, `ops::init_tracing` calls
   `libredev_common::logging::init`, which opens the destination before
   installing the global subscriber.
4. With `otel`, `ops::init_tracing` calls
   `libredev_common::tracing_setup::maybe_init`; both the disabled and enabled
   paths use the same destination selector. The enabled path opens/validates
   the log file in `tracing_setup::init` before constructing an exporter or
   changing the global OpenTelemetry provider.
5. `LogOptions::from_env` also reads `LIBREDEV_LOG_FILE`; the config engine's
   existing flag/env/file precedence remains authoritative for server boot.

`LogOptions` has a custom `Debug` implementation that reports only whether a
file is configured, not its path. No new public route, migration, OpenAPI
schema, command, or generated surface was added.

## Writer, redaction, and rotation behavior

- `crates/libredev-common/src/logging.rs` adds `FileWriter`/`FileHandle`, a
  mutex-protected `MakeWriter`, and a `LogWriter` destination enum. The enum
  selects exactly one of stderr or the configured file; it is not a tee, so a
  configured file does not also receive a duplicate stderr copy of normal
  events. With no file configured, the default remains stderr.
- Both human and JSON output continue through `RedactingFormat`. Existing
  sensitive-field, token, credential, and URL redaction is retained. Logging-
  local scrubbers also remove private-key PEM blocks (including unterminated
  blocks) and sensitive URL query parameters from ordinary fields, so PEM or
  query credentials cannot bypass redaction because of an innocuous field name.
- On Unix, new and existing regular files are set to mode `0600`; rotated
  backups retain those permissions. Other platforms retain the platform's
  default permissions because no equivalent permission API is assumed.
  Non-regular files and empty paths are refused. Files are opened read/write
  so unreadable and unwritable existing paths both fail during initialization;
  parent directories are not created implicitly.
- The default rotation policy is a 5 MiB active-file threshold with one
  backup (`DEFAULT_FILE_LOG_MAX_BYTES` and
  `DEFAULT_FILE_LOG_MAX_BACKUPS`). `FileWriter::with_rotation` exposes
  explicit limits for embedders and small tests. Rotation removes the oldest
  backup, shifts retained backups, renames the active file to `.1`, and opens
  a new active file with `create_new` and restrictive permissions. An
  individual event larger than the threshold is kept intact rather than split
  into invalid JSON/human output.
- `tracing-subscriber` formats an event into a string and calls `write_all`
  once. `FileHandle` holds the state mutex across that complete write, so
  concurrent events within the process cannot interleave. Every complete event
  is flushed before
  the write returns. `FileWriter::flush` is available to embedders;
  `FileWriter::shutdown` flushes and `sync_all`s the active file and refuses
  subsequent writes. Dropping the final state performs a best-effort flush;
  the process-global subscriber is intentionally process-lifetime, so the
  per-event flush is the shutdown guarantee for that path.
- File open, permission, rotation, write, flush, sync, and lock failures are
  returned as errors. `LogFileError` deliberately contains only an operation
  and `std::io::ErrorKind`; it does not include the configured path, OS error
  text, or file contents. A failed file event is not silently redirected to
  stderr or discarded without an error result. The tracing-subscriber's own
  internal error reporting may print that sanitized I/O error to stderr; it
  never replays the event itself.

There is no intentional deprecation alternative: the documented option is
implemented, not removed or deprecated.

## Tests written (NOT run)

- `crates/libredev-common/src/logging.rs`: default stderr destination;
  human and JSON file output; sensitive fields, tokens, credential-bearing
  userinfo/query URLs, and free-form PEM redaction; Unix `0600` permissions for
  new/existing files; flush on events and explicit shutdown; bounded rotation with complete
  events; invalid, unreadable (where mode bits are enforced), and
  unwritable-parent errors without path/content disclosure; and concurrent
  complete-JSON-line/write-integrity checks.
- `crates/libredev-server/src/ops/mod.rs`: filter/format/file mapping is
  preserved together.
- `crates/libredev-cli/tests/server.rs`: a child-process boot with a valid
  `--log-file` reaches the refused database connection and creates the
  configured file, proving the old refusal is gone without installing a global
  subscriber in the test process. An invalid credential-like
  `LIBREDEV_LOG_FILE` path fails before the database attempt and does not
  disclose that path.

These tests are written only. They have not been compiled or executed.

## Files changed by this gate

- `crates/libredev-common/src/logging.rs`
- `crates/libredev-common/src/tracing_setup.rs` (directly related OTLP logging
  initialization path)
- `crates/libredev-server/src/ops/mod.rs`
- `crates/libredev-cli/src/lib.rs`
- `crates/libredev-cli/tests/server.rs`
- `reports/file-logging-sink.md`

Pre-existing edits in shared files were preserved. No generated file, loadtest
driver/run file, boot.rs, migration SQL, authorization core, Svelte file, or
OpenAPI surface was edited by this gate.

## Validation and joint handoff

No cargo/rustc build, test, clippy, formatter, generator, migration,
OpenAPI/SDK regeneration, commit, push, deployment, publication, or live-system
access occurred. An accidental `rustc --version` probe was issued during
inspection; it did not compile project code or produce build artifacts. A
whitespace-only `git diff --check` on the owned paths reported no errors; the
final actual diff review and all compilation/tests remain required.

Required later validation:

1. Focused logging/config/server tests, including the new file-sink tests.
2. `cargo check -p libredev-common -p libredev-config -p libredev-server -p libredev-cli`
3. `cargo clippy --all-targets` for those crates.
4. `cargo fmt --all -- --check`.
5. Local file-sink smokes for human/JSON output, redaction, permissions,
   rotation, invalid paths, concurrent writers, and graceful shutdown.
6. Final actual diff review.

**Joint 119/121 review is required.** Gate 119 released the shared CLI
registration changes used here. Gate 120's independent AgentControl work was
not edited; coordinate with gate 120 for any loadtest logging smoke, but do not
treat that optional coordination as a substitute for the focused logging
validation above.
