# Gate 138: support-bundle authorization-denial status preservation

## Status

Implemented in the owned CLI source files. **All newly written tests are unrun** under this gate's restrictions; compilation and validation remain pending.

## Root cause

`HttpClient::get_raw` enforced the streaming byte ceiling before mapping a non-success status. An oversized 401/403 therefore became `ClientError::ResponseTooLarge`, whose display string contains no HTTP status. The support bundle's fatal-denial classifier could not recognize that error and recorded only a best-effort collection issue, allowing archive completion.

## Fix

- `crates/libredev-cli/src/client.rs:569-613` now gives HTTP 401/403 precedence over the body-size error. On the first chunk that would cross `max_bytes`, it stops reading the denial stream, retains only the already-bounded prefix, and returns `ClientError::Api` with the original status and a truncation notice.
- The chunk that would cross the ceiling is never appended. Thus the accumulated response body remains at or below `max_bytes`; the denial stream is dropped rather than drained without bound.
- Existing error-message extraction is retained for the bounded prefix: JSON `message`/`detail`, then a raw-text prefix capped at 4096 characters, then the canonical status reason for an empty prefix. The fixed truncation notice is appended only for an oversized 401/403.
- Success responses still use the same byte ceiling and are returned without re-encoding. Support-bundle redaction, archive bounds, and sanitization were not changed.
- No production support-bundle classifier change was needed: the preserved `ClientError::Api` display begins with `control plane returned HTTP 401:` or `control plane returned HTTP 403:`, so the existing basic-document scan and `BundleBuilder::note_read_error` fatal lane classify it correctly. `ensure_no_denied_read` and `BundleBuilder::finish` still run before ZIP creation or summary output.

## Exact status/error precedence

| Response/result | Body within `max_bytes` | Body crosses `max_bytes` |
| --- | --- | --- |
| HTTP 401 or 403 | `ClientError::Api { status: 401/403, message }` with the existing error-body extraction | Stop at the first exceeding chunk; return `ClientError::Api` with the original status, bounded-prefix message, and truncation notice—**not** `ResponseTooLarge` |
| Other non-2xx, including ordinary 4xx/5xx | Existing `ClientError::Api` mapping | Existing `ClientError::ResponseTooLarge { max_bytes }` |
| HTTP 2xx | Existing `Ok` bytes/header result | Existing `ClientError::ResponseTooLarge { max_bytes }` |

Transport and response-stream failures remain `ClientError::Unreachable` if encountered before a size overflow; request timeout behavior is unchanged. For support bundles, either an ordinary or oversized 401/403 now remains fatal and produces neither a ZIP nor a summary. Non-denial collection failures remain best-effort.

## Tests written but NOT run

Real `HttpClient` + `wiremock` tests in `crates/libredev-cli/src/client.rs`:

- `bounded_bytes_preserve_oversized_authorization_statuses` (`:971`): oversized 401 and 403 retain `Api` status and report the bounded/truncated body.
- `bounded_bytes_keep_ordinary_denials_and_error_body_limits` (`:1007`): ordinary 401/403 JSON messages retain their mapping; a long raw 403 body retains the 4096-character message cap.
- `bounded_bytes_keep_success_and_other_http_size_precedence` (`:1062`): oversized 200 and 500 responses remain `ResponseTooLarge`; an ordinary 500 remains `Api`.
- The pre-existing `bounded_bytes_enforce_response_and_timeout_limits` also continues to cover oversized success and timeout behavior; it was not run or modified.

Real-HTTP support-bundle regression tests in `crates/libredev-cli/src/support_bundle.rs` route only `/api/v1/agents/agent-1/debug/logs` through `HttpClient`, while using the established fake for unrelated fixture reads:

- `oversized_http_401_debug_log_denial_writes_no_bundle_or_summary` (`:1884`).
- `oversized_http_403_debug_log_denial_writes_no_bundle_or_summary` (`:1889`).
- `ordinary_http_debug_log_denials_write_no_bundle_or_summary` (`:1894`), covering both 401 and 403.

Each support-bundle test asserts a fatal status-bearing error, no output ZIP, and empty summary output. None of these tests was executed.

## Later validation (not performed)

When the gate restrictions permit local builds/tests:

```text
cargo test -p libredev-cli bounded_bytes_
cargo test -p libredev-cli support_bundle::tests::oversized_http_
cargo test -p libredev-cli support_bundle::tests::ordinary_http_debug_log_denials_write_no_bundle_or_summary
cargo test -p libredev-cli
cargo clippy -p libredev-cli --all-targets
```

No cargo/rustc/pnpm command, test, build, compilation, generator, formatter, migration, network/live-system operation, commit, push, deploy, or OpenAPI-SDK generation was performed for this gate. No generated or Cargo files were edited.
