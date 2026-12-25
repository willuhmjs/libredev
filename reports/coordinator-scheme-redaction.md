# Coordinator URL-scheme redaction (gate 129)

## Status

Write-only fix for the confirmed gate 110 coordinator URL-scheme sanitization
bypass. No compiler, build, test runner, formatter, generator, migration,
network, live-system, commit, push, or deployment command was run. OpenAPI/SDK
generation was not run. Every test listed below is written but **not run**.
Only read-only file inspection and Git diff/status inspection were used.

## Root cause and exact code edits

### Server: `crates/libredev-mesh/src/coordinator.rs`

- Added the shared, ordered `SENSITIVE_ENDPOINT_MARKERS` constant containing the
  existing twelve markers and changed `has_sensitive_endpoint_marker` to use it.
  Marker matching remains ASCII-case-insensitive substring matching.
- Changed `valid_endpoint_scheme` to reject a scheme when that same marker
  helper matches, before applying the existing ASCII scheme grammar. Thus a
  syntactically valid credential-looking scheme now returns `[redacted]`
  instead of being copied into the debug label.
- Added a cross-reference to the browser's `validEndpointScheme` and
  `VALID_ENDPOINT_SCHEME` so the grammar and marker policy have an explicit
  drift-review contract.
- Left valid scheme/host spelling, userinfo removal, authority validation, and
  path/query/fragment stripping unchanged. No snapshot DTO, route, cache, or
  availability code was edited.

### Browser: `site/src/lib/api/coordinator.ts`

- Replaced the separate sensitive-marker regular expression with the same
  ordered twelve-marker array and case-insensitive substring helper used for
  schemes, authorities/hosts, and direct endpoints.
- Added `VALID_ENDPOINT_SCHEME` with the same grammar as the Rust helper:
  an ASCII alphabetic first character followed by ASCII alphanumerics, `+`,
  `-`, or `.`.
- Added `validEndpointScheme`, combining that grammar with the shared marker
  policy. The browser now validates both the original scheme spelling before
  `new URL(...)` and the normalized `parsed.protocol` after parsing. The
  returned protocol is therefore no longer unchecked.
- Kept the existing host checks and scheme-plus-host output shape. Userinfo,
  path, query, and fragment data remain omitted; parser errors still fail closed
  to `[redacted]`.

## Shared fixtures and intentional parser differences

The Rust and browser source files cross-reference the same conceptual marker
and grammar constants; there is no generated or runtime cross-language
dependency. Their focused test files also contain identical 29-case
`ENDPOINT_REDACTION_FIXTURES` tables in the same order. Common cases with
accepted URL labels use lowercase hosts/schemes and non-default or omitted ports
so their expected safe labels are identical. Changing one projection's policy
therefore has a focused consistency fixture to update and review in the other
projection.

Intentional URL-parser differences are explicit rather than hidden:

- The server's focused parser preserves the validated input's scheme/host case
  and explicit port spelling, including an explicit default port.
- The browser's WHATWG `URL` parser normalizes protocol/host case for special
  schemes and elides default ports. Its output can therefore differ in spelling
  from the server even after both apply the same scheme/marker rejection policy.
- The browser validates the raw scheme before parsing and the normalized
  protocol after parsing. If WHATWG parsing rejects an otherwise ambiguous
  value, the existing catch returns `[redacted]`.
- The common fixtures avoid those normalization differences. A separate pair of
  Rust/browser tests documents the case/default-port difference using the same
  input and their respective intended outputs.

## Tests written (not run)

### Rust focused tests

- `endpoint_sanitizer_matches_shared_browser_redaction_fixtures`
  - exercises the confirmed canary-bearing sensitive-scheme bypass;
  - covers mixed-case token/secret/nonce variants and credential, password,
    passwd, private-key, API-key, key, authorization, and cookie scheme variants;
  - covers valid `https`, `wss`, and custom `+`/`.`/`-` scheme acceptance;
  - regresses sensitive/mixed-case authorities, userinfo removal, direct
    endpoint query/fragment stripping, URL path/query/fragment stripping,
    malformed ports, ambiguous direct endpoints, IPv6 zone rejection, empty
    hosts, and empty input;
  - checks case-insensitively that no canary survives in any result.
- `endpoint_sanitizer_preserves_spelling_that_browser_url_normalizes`
  - records the server's intentional valid-scheme/host case and explicit
    default-port preservation while still stripping path/query/fragment data.
- The existing sanitized-snapshot test remains in place. Its canary assertion
  no longer includes the rendered snapshot in failure output.

### Browser focused tests

- `matches the shared server/browser endpoint redaction fixtures`
  - runs the same 29 inputs and expected labels as the Rust fixture table,
    including the sensitive-scheme canary, mixed-case markers, valid schemes,
    authority redaction, and suffix/userinfo regressions.
- `documents WHATWG case and default-port normalization after scheme validation`
  - records the browser's normalized output for the same parser-difference input
    used by the Rust spelling-preservation test.
- The existing fixed-route/manual-DTO API test is unchanged.

The new fixture assertions compare booleans and fixture indexes rather than
printing raw endpoints or result labels, so a failing regression test does not
intentionally emit canary material. No logging statements were added, and no
tests or other executable project code were run during this write-only lane.

## Unchanged DTO, cache, and availability contracts

This lane did not edit the closed server DTOs, manual browser wire types, route
handler, response headers, query behavior, or availability mapping. Existing
`deny_unknown_fields` behavior, `no-store` behavior, available-empty snapshots,
and honest disabled/unwired 503 snapshots therefore have no new code changes
from this fix. They remain subject to the previously owed test/check runs; this
lane did not execute them.

## Still-owed surface work after clearance

1. Record exactly **+1 path and +1 GET operation** for `GET /debug/coordinator`
   (mounted publicly as `/api/v1/debug/coordinator`) in the owning OpenAPI
   surface workflow.
2. Register and reference the coordinator response DTO/schema, including its
   node and tunnel row schemas, from the owning OpenAPI source of truth. Any
   generated OpenAPI/browser SDK artifacts must be produced only by that owning
   workflow; none were edited or generated here.
3. Add the route/operation and response DTO inventory classification rows in the
   owning inventory workflow.
4. After consolidated clearance, run the machine handler/registry/inventory/
   OpenAPI drift probe and confirm the exact +1 path/+1 GET delta and DTO
   references.

No `surface.rs`, xtask, inventory manifest, generated file, ledger, feature list,
or continuation-file edit was made; those rows remain owed as listed above.

## Files changed by this lane

- `crates/libredev-mesh/src/coordinator.rs`
- `site/src/lib/api/coordinator.ts`
- `site/src/lib/api/coordinator.test.ts`
- `reports/coordinator-scheme-redaction.md` (new)

Focused Rust/browser tests, formatting checks, compilation, and the surface
machine drift probe all remain required after clearance.
