# Operator-workflow CLI/client registration (gate 85)

Lane: queued gate 85 — register the finished gate 80–84 operator workflows
in the CLI/client surfaces. Strictly write-only: no compilation, no tests,
no generation, no migrations, no commits, no pushes were performed by this
lane (see [Validation](#validation-required-by-the-operator)).

## What was registered

| Gate | Domain module (untouched) | New surface | Path |
| --- | --- | --- | --- |
| 80 | `crates/libredev-cli/src/oidc_migration.rs` | `libredev server oidc-migration -- <flags>` | direct-database break-glass; no HTTP route |
| 81 | `crates/libredev-cli/src/migration_preflight.rs` | `libredev server migration-preflight-check [--pg-connection-url URL]` | read-only; zero-write |
| 82 | `crates/libredev-cli/src/vapid_rotation.rs` | `libredev server rotate-vapid-keypair [--confirm rotate]` | confirmation-gated rotation |
| 84 | `crates/libredev-cli/src/experiments.rs` | `libredev experiments [-o table\|json] [--bundle FILE\|-]` | existing `GET /buildinfo` content; no new route |

Gate 83 needs no registration (its `+1`/`+1` claim route and SDK surface are
already registered client-side through `oidc_claims`; the route/OpenAPI work
stays with the surface owner). Gate 75 already registered
`pub mod workspace_resolution;` in the client — verified, not edited. Gate
84 reuses the already-registered client `deployment` module
(`ExperimentState`, `build_info_with_experiments`).

## Exact files changed

- `crates/libredev-cli/src/lib.rs`
  - Module declarations added (each exactly once): `pub mod experiments;`,
    `pub mod migration_preflight;`, `pub mod oidc_migration;`,
    `pub mod vapid_rotation;`.
  - `server()`: new `match args.command.take()` arms.
    - `MigrationPreflightCheck` is inserted **before** the existing hidden
      `Migrate` arm and calls only `migration_preflight::run_url` against
      `db_connection_url` (flag → `LIBREDEV_PG_CONNECTION_URL`) and the
      bundled migrations. It never touches `server_start`,
      `boot::connect_pool`, `boot::assemble_with`, or
      `run_schema_migrations`, any of which can apply migrations. `Ok(0)`
      renders success, `Ok(1)` a typed refusal; operational errors propagate
      as handled failures (exit 1).
    - `OidcMigration { args: raw }`: loads config via
      `server_config_loader(&args, env).load()`, opens the pool with
      `libredev_server::boot::connect_pool` (connect-only; migrations are not
      part of `connect_pool`), passes the configured issuer as
      `config.oidc.as_ref().map(|o| o.issuer.clone())`, and delegates to
      `oidc_migration::parse_invocation` / `oidc_migration::execute`.
      `CliError::Usage` maps to exit 2 (spec 11 usage idiom); every other
      refusal is a handled error (exit 1). The dry run stays the default:
      the module discards its synthetic preview confirmation and only the
      operator's literal `--confirm-issuer` reaches the single
      `apply_relink` write path.
    - `RotateVapidKeypair { confirm }`: loads config and delegates to
      `vapid_rotation::rotate_vapid_keypair` with the module's own
      `RotateVapidKeyPairArgs { confirm }`. The module's refusal order is
      preserved as written: config-supplied VAPID keys refuse before URL
      resolution and before any pool exists; wrong `--confirm` phrase errors
      loudly; non-TTY without confirmation refuses; the single
      `rotate_vapid_identity` call is the only write.
  - `dispatch()`: `Command::Experiments` arm plus a thin
    `experiments_command` helper. Default reads the existing
    `GET /api/v1/buildinfo` through `client::remote` and decodes with
    `experiments::from_build_info`; `--bundle FILE` / `--bundle -` (stdin)
    decodes with `experiments::from_support_bundle` with no network access.
    Missing, incomplete, or unknown-key state is a decode error (exit 1),
    never a synthetic default; output is `experiments::render` (typed JSON
    object, or the stable two-row enabled/disabled table).
- `crates/libredev-cli/src/cli.rs`
  - `ServerCommand` gains `MigrationPreflightCheck(MigrateDbArgs)`,
    `OidcMigration { #[arg(last = true, value_name = "ARGS")] args:
    Vec<String> }`, and `RotateVapidKeypair { confirm: Option<String> }`.
    The hidden `Migrate` verb stays hidden and unchanged.
  - New top-level `Command::Experiments(ExperimentsArgs)` with
    `--output table|json` (default table) and `--bundle FILE`.
  - The hand-rolled `Args`/`FromArgMatches` impl for `ServerArgs` routes
    subcommands through `Subcommand::has_subcommand` + derived
    `from_arg_matches_mut`, so the new variants plug in without touching it.
    `last = true` keeps clap a thin pass-through: the raw OIDC tail arrives
    verbatim after `--`, and the hand-rolled `parse_invocation` stays the
    authority (it names unknown flags and required-argument problems).
- `crates/libredev-cli/tests/gate85_cli_registration.rs` (new): focused
  registration tests only — clap variant/help goldens, pass-through
  contracts into each module's authoritative parser/gate, before-contact
  safety invariants (URL-missing refusal, config-supplied-key refusal
  without any database, closed-catalog decode refusals, table/JSON/bundle
  output shapes), preflight arm never referencing a startup/apply path,
  no duplicate module declarations, and the client-registration-unchanged
  pin. No domain fakes are re-implemented; PG-backed behaviors stay in each
  report's own suite.
- `crates/libredev-client/src/lib.rs`: **not edited** — verified already
  registers `workspace_resolution` (gate 75), `oidc_claims` (gate 83), and
  `deployment` (extended in place by gate 84).

## Deliberately not done

- No server route, migration SQL, OpenAPI surface/inventory, authorization
  core, `boot.rs`, `libredev-config`, or gate 80–84 domain-module change.
- No changes to files owned by other active lanes; the pre-existing
  uncommitted working-tree state (gates 75–84 outputs, the `ws schedule`
  reorder, and the `find_template_row` re-export) was preserved untouched.
- Nothing was compiled, tested, generated, committed, or pushed. All work
  is uncommitted on top of the earlier pushed checkpoint `8f01e5a`.

## Blockers

None. Every API the four report handoffs specified was found exactly as
documented (`parse_invocation`/`execute`, `run_url`,
`rotate_vapid_keypair`/`RotateVapidKeyPairArgs`,
`render`/`from_build_info`/`from_support_bundle` over
`libredev_client::deployment::ExperimentState`), so registration applied
cleanly without any domain change.

## Validation required by the operator

None of the following ran in this lane; compilation and tests remain
required:

```sh
cargo fmt --all -- --check
cargo clippy -p libredev-cli -p libredev-client --all-targets
cargo test -p libredev-cli
cargo test -p libredev-client
```

Focused command smokes (against a real or containerized Postgres/deployment,
per each report's operator notes):

```sh
libredev server migration-preflight-check --help
libredev server migration-preflight-check --pg-connection-url "$URL"
libredev server oidc-migration -- --from <OLD> --to <NEW> --as <ADMIN>     # dry run
libredev server rotate-vapid-keypair --help
libredev experiments -o json
libredev experiments --bundle - < bundle.json
```

And each gate's own suite as named in its report:
`reports/oidc-issuer-migration-recovery.md`,
`reports/migration-preflight-operator-workflow.md`,
`reports/explicit-vapid-key-rotation.md`, and
`reports/static-experiments-effective-state.md`.
