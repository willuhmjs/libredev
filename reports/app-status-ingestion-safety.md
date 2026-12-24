# App-status ingestion safety

Date: 2026-12-23

## Owned changes

- `crates/libredev-server/src/apps/handlers.rs`
- `crates/libredev-server/src/apps/store.rs`
- `reports/app-status-ingestion-safety.md`

The existing unrelated app-token, sharing, proxy, and telemetry work in these files was preserved. No generated files, OpenAPI surface, or Svelte files were changed.

## Ingestion and projection behavior

`POST /api/v1/agent/app-status` now prepares the transition before calling `apps/store.rs::insert_app_status`:

- The validated `state` is carried through unchanged.
- `message` is reduced to tag-free, single-line printable plain text. Tag-like markup and ANSI escape sequences are removed, control and Unicode formatting/private-use characters are removed or treated as separators, and whitespace is trimmed and collapsed to single ASCII spaces.
- The normalized message is clipped to at most 160 UTF-8 bytes at a codepoint boundary. The limit is applied after normalization, so the value actually bound for insertion is bounded.
- `uri` is parsed independently with `url::Url`. Only `http`, `https`, and `file` schemes are retained; scheme matching accepts mixed-case input. Empty, malformed, raw-whitespace, control-character, formatting-character, and disallowed-scheme values are refused.
- URI refusal clears only `uri` (`NULL` on insertion and an empty string in the existing wire projection). It does not reject the status transition or discard its sanitized message.

The store repeats transition validation at its SQL boundary for defense in depth. `latest_statuses` also reapplies message and URI validation when constructing `AppStatus`, covering legacy rows and any out-of-band writer.

## Focused tests

The `app_status_safety_tests` module in `crates/libredev-server/src/apps/store.rs` covers:

- multibyte UTF-8 preservation and non-splitting clipping;
- markup, comments, and quoted tag attributes;
- ANSI CSI/OSC sequences, control characters, and formatting controls;
- whitespace trimming and collapsing;
- malformed and disallowed URIs;
- mixed-case `http`, `https`, and `file` schemes;
- oversized ASCII and multibyte messages;
- state/message preservation when a URI is refused;
- re-sanitization of legacy values in latest-status projections.

**These tests were written but not executed.** Per the write-only restriction, no build or test command was run. Compilation, the focused Rust tests, formatting/lint checks, and endpoint/Postgres integration validation are still required.

## Future status-link rendering

No Svelte change is required for this ingestion lane. Any future status links must independently repeat scheme validation at render time rather than trusting stored values. `file:` values must be rendered as text, not navigable links. External links must use `rel="noreferrer noopener"`.
