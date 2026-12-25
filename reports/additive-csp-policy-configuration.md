# Additive CSP policy configuration

Status: **implemented as a write-only domain lane — NOT compiled or executed.**
All tests written in this lane still require validation. Configuration registration,
CLI registration, and boot validation are deliberate later handoffs; this lane does
not make the setting live.

## Domain implementation

`crates/libredev-server/src/middleware/csp.rs` owns the validated additive-policy
model and composer:

- `AdditiveCspPolicy::new` accepts entries in the form
  `<directive> <origin> [<origin> ...]`. The closed directive set is
  `script-src`, `frame-src`, `img-src`, and `connect-src`.
- Origins are parsed as absolute URLs and normalized to their network-origin
  serialization. HTTP and HTTPS are accepted for all four directives; WS and WSS
  are additionally accepted for `connect-src`. Userinfo, paths, queries,
  fragments, wildcards, CSP keywords, non-ASCII/control input, and unsupported
  schemes are rejected. Repeated directives and origins are coalesced in stable
  first-seen order.
- `compose_csp`/`AdditiveCspPolicy::compose` merges origins into an existing
  baseline directive. It does not accept a complete replacement policy, and it
  rejects a target directive missing from the baseline rather than allowing a new
  directive to override `default-src`.
- Existing baseline source expressions, including inline-script hashes and
  `report-uri`, are retained. Empty additions return the baseline string
  byte-for-byte. `ResponseClass::App` also returns the baseline unchanged because
  the workspace-app proxy owns a separate response/header boundary.
- A baseline target containing `'none'` is rejected for additions. This is
  intentional: CSP ignores `'none'` when other sources are present, so appending
  an origin would silently disable that restriction. Thus the current default
  `frame-src 'none'` cannot be broadened by additive input. Frame additions are
  supported for a baseline that already contains another frame source (the tests
  use `frame-src 'self'`). Broadening the default frame policy requires a
  separately reviewed explicit policy; it is not silently emulated here.
- Unsafe baseline source lists (`*`, `'unsafe-inline'`, `'unsafe-eval'`,
  `'unsafe-hashes'`, and `'strict-dynamic'`) are rejected for additive merging.
  This prevents composition from becoming a way to launder a weaker policy into
  the response.

## Current server integration

- `middleware/mod.rs` exports the new focused module.
- `security_headers.rs` recognizes an optional
  `axum::Extension<AdditiveCspPolicy>`. It composes against `CSP` for dashboard
  responses and against `SiteCsp` for embedded responses. With neither extension
  the original static `CSP` header is used. If composition fails at request time,
  the unmodified baseline is used and an error is logged; no partial policy is
  emitted. Production config integration must validate before serving rather than
  relying on this fallback.
- `embedded.rs` factors the existing hash/style baseline into
  `csp_with_inline_hashes_baseline` and exposes
  `csp_with_inline_hashes_and_additions`. The existing `site_assets` path calls
  the composer with an empty list, preserving its previous default bytes.
- The app proxy remains outside the dashboard security-header chain. No app
  response scoping or proxy behavior was changed.

## Queued config/boot registration handoff

No file in this handoff was edited by this lane.

1. **Gate 86 — config schema and bindings**  
   In `crates/libredev-config/src/lib.rs`, add the operator setting as an empty-by-
   default string list on `HttpConfig`, recommended as
   `pub additional_csp_policy: Vec<String>`. Register the canonical TOML key
   `http.additional_csp_policy`, environment name
   `LIBREDEV_HTTP_ADDITIONAL_CSP_POLICY`, and list parsing through the existing
   config binding machinery. Keep unknown-key rejection and the empty default so
   existing deployments are unchanged. Gate 85 should register the corresponding
   `--http-additional-csp-policy` CLI option in its owned CLI files; this lane did
   not edit either gate's files.
2. **Boot validation**  
   In `crates/libredev-server/src/boot.rs`, immediately after
   `deployment.validate()?`, parse the list once with
   `AdditiveCspPolicy::new(deployment.http.additional_csp_policy.iter())`.
   Add a `BootError` variant carrying `CspError` and abort assembly on any parse
   error. Also validate `compose_csp(CSP, &policy, ResponseClass::Dashboard)` and
   the actual embedded baseline through
   `csp_with_inline_hashes_and_additions` (or `compose_csp` on the resulting
   `SiteCsp`) before the listener starts. In particular, do not log-and-continue
   for malformed input or for a `frame-src` addition against `'none'`; those are
   configuration errors. The current `base_router` is infallible, so the
   integration lane must thread a validated policy/assembly result through boot
   rather than silently discarding a validation error.
3. **Router projection**  
   In the router assembly owned by the config-integration lane, install the
   validated `AdditiveCspPolicy` as an outer `axum::Extension`, alongside the
   existing `SiteCsp` extension and visible to `security_headers`. Do not parse
   configuration in `request_csp` or on each request. Empty lists should not add
   an extension and should retain the current byte-identical header path. If the
   lane instead chooses to pass the validated value through `AppState`, use that
   value for the extension; do not maintain a second raw-config parsing path.
4. **Explicit policy review boundary**  
   The additive grammar cannot remove or replace baseline directives, inline
   hashes, or `report-uri`. Any future feature that replaces `frame-src 'none'`,
   adds keywords/wildcards, or changes `report-uri` needs a separate explicit
   security policy and review; it must not be hidden behind this setting.

## Tests written (not run)

### `crates/libredev-server/src/middleware/csp.rs`

- Script, frame, image, and connection additions, including multiple origins.
- Repeated directive/origin coalescing and stable ordering.
- Malformed directive, unsupported directive, keyword, wildcard, URL, path,
  query, fragment, userinfo, and scheme rejection.
- Dashboard/embed versus app response-class scoping.
- Byte-identical empty-addition behavior for dashboard and embedded baselines.
- Preservation of `report-uri`, inline hashes, and the existing style exception.
- Proof that keyword/wildcard input, missing baseline targets, unsafe baselines,
  and `'none'` replacement are rejected.

### `crates/libredev-server/src/middleware/security_headers.rs`

- An optional additive extension composes the middleware header while preserving
  `report-uri`.
- With no extension, CSP, nosniff, frame options, and referrer policy retain
  their existing values.

### `crates/libredev-server/src/embedded.rs`

- Embedded additive composition preserves inline-script hashes, style behavior,
  image additions, and `report-uri`.
- Embedded frame additions against the default `'none'` baseline are rejected.

## Files changed by this lane

- `crates/libredev-server/src/middleware/csp.rs` (new)
- `crates/libredev-server/src/middleware/mod.rs`
- `crates/libredev-server/src/middleware/security_headers.rs`
- `crates/libredev-server/src/embedded.rs`
- `reports/additive-csp-policy-configuration.md` (this report)

No changes were made to `libredev-config/src/lib.rs`, `boot.rs`, CLI registration
files, `client/lib.rs`, generated files, OpenAPI surface/inventory, authorization
core, migration SQL, or other active-lane files.

## Validation still required

No build, compile, formatting, generator, migration, or test command was run in
this write-only lane. Run at minimum after the config-integration handoff:

```text
cargo test -p libredev-server --lib middleware::csp
cargo test -p libredev-server --lib middleware::security_headers
cargo test -p libredev-server --lib embedded::tests
cargo test -p libredev-server --test security_headers_matrix
cargo check -p libredev-server
cargo clippy -p libredev-server --all-targets
cargo fmt --check
```

Also exercise a real embedded-site response with and without additions, verify
that inline hashes and `report-uri` remain present, and verify that app-proxy
responses retain their independent policy.
