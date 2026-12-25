# Resolver error downcast tests

## Classification

**Confirmed test-code bug by static inspection.** The two `resolve_workspace_id`
assertions in `crates/libredev-cli/src/resolution.rs` downcast the outer
`anyhow::Error` directly to `ClientError`, although the concrete outer error is
`WorkspaceResolutionError`. The assertions now check that outer type explicitly
and find `ClientError` through `error.chain()`. No production resolver behavior
was changed.

This was a write-only review: no compilation or tests were run, and no runtime
validation is claimed. The corrected assertions still require the test commands
listed below.

## Static evidence

- `WorkspaceResolutionError::Failed(ClientError)` is declared with
  `#[error(transparent)]` in `crates/libredev-cli/src/resolution.rs`.
  `read_json` constructs this variant from the original `ClientError`.
- `resolve_workspace_id` converts that enum with
  `map_err(|error| anyhow::anyhow!(error))`, so the concrete value stored as the
  outer anyhow error is `WorkspaceResolutionError`, not `ClientError`.
- `Cargo.lock` locks anyhow to **1.0.105**. In that version's
  `src/error.rs`, the ordinary `object_downcast<E>` compares only the concrete
  outer `E` with the requested `TypeId` and otherwise returns `None`. The
  additional source-chain recursion in that file is for anyhow's context-error
  representation, not for an arbitrary `StdError::source` chain.
- Consequently, `error.downcast_ref::<ClientError>()` does not match through
  `WorkspaceResolutionError::Failed`'s transparent source. In contrast,
  `error.chain()` visits the standard error source chain; thiserror's transparent
  variant exposes the `ClientError` as that source. The outer
  `error.downcast_ref::<WorkspaceResolutionError>()` remains valid and is now
  asserted explicitly.

## Test-only changes

In `crates/libredev-cli/src/resolution.rs`:

1. Updated the preserved-404 assertion in
   `uuid_id_404_falls_back_to_a_name_only_for_legal_names` to check:
   - the outer error downcasts to `WorkspaceResolutionError`;
   - a `ClientError::Api { status: 404, .. }` occurs in `error.chain()`;
   - the existing request-sequence assertion still proves that a digit-leading,
     non-name-shaped id gets no name retry, while the preceding legal-name case
     still proves the 404 fallback succeeds.
2. Updated `non_404_failures_are_preserved_without_a_name_retry` for statuses
   401, 403, and 500 to check:
   - the same outer `WorkspaceResolutionError` identity;
   - the matching `ClientError::Api` status through `error.chain()`;
   - the existing one-request/no-retry assertion.
3. Restored the test module's `crate::session::SessionStore` import, which is
   needed by the `Context` builder's `store` field.

No direct `error.downcast_ref::<ClientError>()` assertion remains in this
module's resolver tests.

## Context builder review

The builder at `crates/libredev-cli/src/resolution.rs` was compared field by
field with `Context` in `crates/libredev-cli/src/lib.rs`. It contains all 14
current fields: `url`, `token`, `token_from_store`, `stored_token_url`,
`refused_stored_token`, `organization`, `headers`, `proxy_headers`,
`header_command`, `global_config_dir`, `store`, `verbose`, `no_open`, and
`force_tty`. No field is missing or extra, so no production change or handoff is
required. The mirrored builder in `external_workspaces.rs` also has the same
field set and already imports `SessionStore`; it was not edited.

## Files changed in this review

- `crates/libredev-cli/src/resolution.rs` — test imports and test assertions only.
- `reports/resolution-error-downcast-tests.md` — this report.

Pre-existing uncommitted changes elsewhere in `resolution.rs` were left intact.

## Required later validation

Not run during this write-only review:

```text
cargo test -p libredev-cli resolution
cargo test -p libredev-cli
```

These commands must confirm the actual anyhow downcast/source-chain behavior and
the test builder's compilation. No commits or pushes were made.
