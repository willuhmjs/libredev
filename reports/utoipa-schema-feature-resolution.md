# Utoipa schema feature resolution

## Investigation

- `cargo tree --offline -i utoipa` resolves `utoipa 6.0.0` and its semver-compatible `utoipa-gen 6.0.1` dependency.
- `cargo tree --offline -e features -p libredev-types` confirms that default features enable `libredev-types/utoipa`, Utoipa's default `macros` feature, workspace `preserve_order`, and the `chrono`/`uuid` features. Those two features are forwarded to `utoipa-gen`.
- `cargo tree --offline -e features -p libredev-types --no-default-features` contains no Utoipa dependency, so wire-only consumers remain isolated from schema registration.
- The local `utoipa-6.0.0/Cargo.toml` defines `chrono = ["utoipa-gen?/chrono"]` and `uuid = ["utoipa-gen?/uuid"]`. The features are already enabled correctly; adding more Chrono or UUID features cannot fix the failure.
- The local `utoipa-gen-6.0.1/src/schema_type.rs` recognizes `Uuid` and the Chrono names only by the literal final type segment. Consequently, fields using the crate aliases `Id = uuid::Uuid` and `Timestamp = DateTime<Utc>` are treated as objects and produce the reported missing `ToSchema`/`PartialSchema` bounds. Utoipa 6.0.0 does not provide standalone schema implementations for those external types.
- The same local derive source documents and implements `schema(value_type = ...)` as the override for third-party types without `ToSchema`. Its `KnownFormat` generation still emits `KnownFormat::Uuid` and `KnownFormat::DateTime`, preserving the intended schemas.
- The shared `Cargo.lock` diff contains only an unrelated pre-existing `tempfile` dependency addition. Its Utoipa/Utoipa-gen resolution is unchanged, so lockfile resolution is not the cause and no lockfile edit is needed.

## Resolution

Keep the existing dependency versions and feature registration unchanged. The narrowly scoped Utoipa 6 migration is to annotate aliased fields with `schema(value_type = Uuid)`, `schema(value_type = DateTime<Utc>)`, or the corresponding `Option<...>`/`Vec<...>` override. This avoids hand-written implementations and preserves wire-only `--no-default-features` consumers.

The shared worktree already contained that field-level migration when this investigation ran, in `account.rs`, `connectionlog.rs`, `firewall.rs`, `insights.rs`, `notifications.rs`, `rotation.rs`, and `template_principals.rs`. This agent did not edit those DTO files, the gate-107 files, or any generated/OpenAPI files. No manifest or lockfile change was made by this agent.

## Validation

All commands were run offline from `/home/will/git/libredev` against the current shared worktree:

- `cargo check --offline -p libredev-types --all-targets` — **PASS** (exit 0).
- `cargo test --offline -p libredev-types` — **PASS** (exit 0): 222 unit/integration tests passed; 0 failed; doc-tests passed.
- `cargo check --offline -p libredev-types --no-default-features` — **PASS** (exit 0).
- Additional preservation check: `cargo check --offline -p libredev-types --no-default-features --all-targets` — **PASS** (exit 0).

There are no remaining errors in the requested `libredev-types` targets. The gate-107 errors are no longer present because the shared worktree already contains their fixes. Gate-108 client errors were outside these package-scoped commands and were not edited or validated here.

## Files changed by this investigation

- `reports/utoipa-schema-feature-resolution.md` (new).

No changes were made to `Cargo.toml`, `crates/libredev-types/Cargo.toml`, or `Cargo.lock`. No network access, commit, push, deploy, OpenAPI regeneration, or SDK regeneration was performed.
