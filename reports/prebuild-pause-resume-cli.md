# Prebuild pause/resume CLI domain lane

Status: implemented as a write-only, intentionally unregistered domain module.
**Compilation, tests, formatting, and clippy have NOT been run.** The later CLI
integration lane must register the command and run the validation listed below.

## Evidence and scope

At entry, the root command tree in `crates/libredev-cli/src/cli.rs` and the
dispatch tail in `crates/libredev-cli/src/lib.rs` had no prebuild command.
Operators therefore had no CLI path for the existing deployment-wide
reconciliation control.

The implementation consumes the already mounted and typed surfaces without
changing them:

- `crates/libredev-client/src/endpoints.rs:1665-1679` provides
  `put_prebuild_reconciliation` for `PUT /prebuilds/reconciliation` and the
  shared `ReconciliationRequest`/`ReconciliationView` DTOs.
- `crates/libredev-server/src/prebuilds/handlers.rs:99-100,797-881` mounts the
  reconciliation routes and implements their authorization, durable state,
  and audit behavior.
- `coder enterprise/cli/prebuilds.go:13-90` was used only as a behavioral
  reference. The Rust implementation is independent; `LICENSE.enterprise` was
  respected and no enterprise code was copied.

No server, migration, OpenAPI, generated-file, authorization-core, boot,
`libredev-config`, client endpoint, client module-registration, or other
active-lane file was changed.

## Domain implementation

New file: `crates/libredev-cli/src/prebuilds.rs`.

- `PrebuildsArgs` and `PrebuildsCommand` define the `prebuilds` grammar with
  `pause` and `resume` subcommands. The standalone `command()` builder and
  `parse_from()` function provide a registration-independent parser seam;
  the future root variant explicitly supplies the `prebuild` alias.
- `run` maps pause to `ReconciliationRequest { paused: true }` and resume to
  `ReconciliationRequest { paused: false }`, calls the existing
  `Client::put_prebuild_reconciliation`, and renders the returned
  `ReconciliationView` as:

  ```text
  reconciliation_paused: true
  ```

  or `reconciliation_paused: false`. It renders the server response, not an
  assumed request result.
- `run` propagates SDK API, RBAC, transport, decoding, and output errors with
  operation context. `execute` is the small exit-code adapter used by the
  future dispatch arm: it writes `error: ...` to stderr and returns exit code
  1 on failure, and returns exit code 0 after successful rendering.
- Missing and unknown subcommands remain clap usage errors (exit code 2 when
  driven through the normal clap error path); neither silently selects an
  operation.

The module is deliberately not declared in `crates/libredev-cli/src/lib.rs`
in this lane. Its
inline tests consequently become part of the CLI library test build only after
the integration lane adds the module declaration.

## Tests written (not executed)

The focused tests are inline in `crates/libredev-cli/src/prebuilds.rs` so they
do not depend on root registration:

1. Standalone `command().debug_assert()` validates the parser tree without the
   root `Cli` command.
2. `prebuilds pause` and `prebuild resume` parse through `parse_from`, covering
   both the canonical name and alias.
3. Missing and unknown subcommands return usage errors and name the expected
   operations/input rather than defaulting silently.
4. Rendering covers both returned boolean states and exact output text.
5. Local wiremock tests require exactly `PUT
   /api/v1/prebuilds/reconciliation` with `{"paused": true}` for pause and
   `{"paused": false}` for resume, one request each, and render the returned
   state.
6. A 403 `FORBIDDEN` envelope produces exit code 1, no success output, and the
   server error on stderr.
7. A dropped local mock server produces a transport failure with exit code 1,
   no success output, and operation/transport context on stderr.

## Exact post-gate-85 registration handoff

Only the following glue is needed in the queued integration lane. Do not move
or duplicate the domain parser, request construction, rendering, or error
handling into `cli.rs` or `lib.rs`.

### 1. Declare the module in `crates/libredev-cli/src/lib.rs`

Add beside the other operation modules:

```rust
pub mod prebuilds;
```

### 2. Add the root command variant in `crates/libredev-cli/src/cli.rs`

Add to the top-level `Command` enum (near the other resource groups):

```rust
/// Manage deployment-wide prebuild reconciliation
#[command(visible_alias = "prebuild")]
Prebuilds(crate::prebuilds::PrebuildsArgs),
```

The non-optional `action` field in `PrebuildsArgs` retains clap's required
subcommand behavior. The explicit variant attribute supplies the alias in the
registered root tree; the standalone `command()` builder supplies the same
alias for parser-only tests.

### 3. Add dispatch in `crates/libredev-cli/src/lib.rs`

Add to the existing `match cli.command` in `dispatch`, next to the other
top-level resource-group arms (not inside the `server` subcommand match):

```rust
Command::Prebuilds(args) => {
    let client = libredev_client::Client::new(
        ctx.require_url()?.as_str(),
        ctx.require_token()?,
    );
    Ok(prebuilds::execute(args, &client, out, err).await)
}
```

This uses the resolved CLI URL/token and the existing typed SDK client. Missing
URL/token errors continue through the root handled-error path. API and
transport failures from `prebuilds::execute` return a nonzero status without
printing a success state.

## Required later validation

After the registration glue is applied, run at least:

```text
cargo test -p libredev-cli --lib prebuilds
cargo test -p libredev-client --test prebuild_authorization_contracts
cargo test -p libredev-cli --test cli --test honesty
cargo check -p libredev-cli
cargo clippy -p libredev-cli --all-targets
cargo fmt --all -- --check
```

The first command runs the new inline parser/output/wire/RBAC/transport tests;
the second rechecks the existing typed client contract. The CLI parser and
honesty suites check that registration did not disturb existing behavior.
These commands are requirements for the integration lane, not claims of
validation performed here.

## Files changed in this lane

- `crates/libredev-cli/src/prebuilds.rs` — new unregistered domain module and
  focused inline tests.
- `reports/prebuild-pause-resume-cli.md` — this implementation and integration
  handoff report.

Not touched: `crates/libredev-cli/src/lib.rs`,
`crates/libredev-cli/src/cli.rs`, `crates/libredev-client/src/lib.rs`,
`crates/libredev-client/src/endpoints.rs`, server files, generated files,
OpenAPI surface/inventory, authorization core, `boot.rs`, `libredev-config`,
migration SQL, or other active-lane files.
