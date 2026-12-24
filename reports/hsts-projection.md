# HSTS projection

Status: **implemented (write-only lane) — NOT compiled or executed.** All new
tests still require validation.

## Projection and validation

`crates/libredev-server/src/middleware/security_headers.rs` now owns a validated
`HstsPolicy` constructed from `tls.strict_transport_security` and
`tls.strict_transport_security_options`.

- Zero lifetime produces no policy. Supported options have no effect at zero;
  option syntax is still validated so an invalid configuration is not hidden.
- Positive lifetimes project to `max-age=<whole seconds>`. Positive sub-second
  durations round up to one second rather than collapsing to `max-age=0`.
- `max-age` is bounded to `HSTS_MAX_AGE_CAP_SECS` (`u32::MAX` seconds). Values
  above the cap are rejected, not silently clamped.
- Only `includeSubDomains` and `preload` are accepted (surrounding whitespace is
  ignored). Output uses canonical spelling and stable order, and duplicate
  options are idempotent. Any other option returns `HstsError::UnsupportedOption`.
- The resulting `HeaderValue` is validated when the policy is constructed;
  request handling only clones that value.

At router assembly, an invalid policy is logged and HSTS is withheld. This
fail-closed behavior avoids emitting a partial or invalid header. This lane
did not edit the config crate; config-loader validation remains a separate
possible follow-up if boot-time rejection is desired.

## Attribution and `/deployment/config` surface

The HSTS lifetime/options fields and bindings are **baseline configuration,
not changes made by this lane**. The available Git evidence is:

- `git blame -L 1335,1346` and `git blame -L 3224,3243` on the current
  `crates/libredev-config/src/lib.rs` attribute every HSTS field/binding line
  to `^7a6312c` (`Initial commit`, `7a6312ce8d550257fb2ee1b3b1aac5ac274e1307`).
- `git show 7a6312c:crates/libredev-config/src/lib.rs` already contains the
  fields (then at lines 793-795) and both bindings (then at lines 2022-2034).
  `git show HEAD:...` contains them as well.
- The current uncommitted diff for `crates/libredev-config/src/lib.rs` has no
  added or removed lines containing `strict_transport_security` or
  `strict-transport-security`. Its other uncommitted changes are not attributed
  to this lane.
- `git log --all -- crates/libredev-config/src/lib.rs` shows the root commit as
  the available history for this path; there is no later HSTS-attribution commit
  in the available history.

Therefore the fields/bindings predate this lane; they are not evidence of a
config edit by this lane, nor of a separate active lane's uncommitted HSTS
change. They remain untouched.

For the `/deployment/config` content surface, the inspected implementation is
separate from this lane: `crates/libredev-server/src/meta.rs` is currently
untracked and builds an explicit allowlisted `options`/`config` view, with no
TLS/HSTS entries; `crates/libredev-types/src/deployment.rs` explicitly says no
full deployment configuration is serialized. This lane did not edit `meta.rs`,
that DTO, `crates/xtask/src/surface.rs`, `openapi.json`, or any inventory. On
the inspected tree, this lane adds no `/deployment/config` content keys from
the pre-existing HSTS fields.

**Surface-owner handoff:** before a verified-zero-wire classification, the
surface owner should independently verify the current untracked `meta.rs`
allowlist and the separate OpenAPI/inventory surface. This is not a blanket
zero-wire clearance for the HSTS lane: emitting `Strict-Transport-Security` on
HTTPS responses is intentional wire-visible behavior, even though it is not a
`/deployment/config` schema/content change. If HSTS settings are intended to be
exposed through `/deployment/config`, that requires an explicit surface-owner
change and validation; none is made here.

## Response classification and coverage

- `base_router` attaches a validated policy as a request extension. The
  `security_headers` middleware removes any downstream HSTS value, then emits
  its own value only when both a nonzero policy and an HTTPS transport marker
  are present.
- `HttpsRequest` is server-only extension state. It is **not** inferred from
  `Forwarded`, `X-Forwarded-Proto`, or an absolute-form URI. Consequently plain
  HTTP and spoofed forwarding headers cannot enable HSTS.
- The TLS branch of `serve_with_graceful_shutdown` in `crates/libredev-server/src/lib.rs`
  adds `HttpsRequest` outside the router after `RustlsListener` has completed
  the handshake. The plain-HTTP branch is unchanged and has no marker.
- The middleware wraps the common router fallback, so the same conditional
  projection covers static/site fallback responses as well as API and error
  responses. CSP, nosniff, frame options, and referrer policy are applied
  unchanged alongside HSTS.
- `SECURITY_HEADERS` now includes `strict-transport-security`; its inventory
  documentation and matrix assertion identify it as conditional rather than
  requiring it on every plain-HTTP response.

No changes were made **by this lane** to `shutdown.rs`, `boot.rs`,
`libredev-config/src/lib.rs`, generated files, or the OpenAPI surface. The
current serving path has no additional transport handoff: its only
`RustlsListener` construction site is the TLS branch in `lib.rs` described
above. A reverse-proxy deployment must not infer HTTPS from an untrusted
forwarded header; if proxy termination is to be supported, the transport layer
must explicitly classify a trusted proxy and attach the same marker.

## Tests written (not run)

### `crates/libredev-server/src/middleware/security_headers.rs`

- zero lifetime with supported options is disabled;
- `includeSubDomains`/`preload` support, canonical ordering, and deduplication;
- unsupported option rejection;
- maximum accepted `max-age`, above-cap rejection, and positive sub-second
  rounding;
- static `ServeDir` site responses on HTTPS and plain HTTP, including
  coexistence with CSP, nosniff, frame options, and referrer policy.

### `crates/libredev-server/tests/security_headers_matrix.rs`

- zero lifetime remains absent on an HTTPS-marked response even with options;
- nonzero lifetime emits the expected value on HTTPS and remains absent on
  plain HTTP, including a spoofed `X-Forwarded-Proto` header;
- invalid options fail closed at router assembly;
- existing fixed-header and response-shape assertions continue to cover the
  other owned headers while treating HSTS as conditional.

## Files changed by this lane

- `crates/libredev-server/src/middleware/security_headers.rs`
- `crates/libredev-server/src/router.rs` (targeted HSTS policy wiring only;
  pre-existing concurrent edits were preserved)
- `crates/libredev-server/src/lib.rs` (targeted TLS response classification
  only; pre-existing concurrent edits were preserved)
- `crates/libredev-server/tests/security_headers_matrix.rs`
- `reports/hsts-projection.md`

`crates/libredev-config/src/lib.rs` is intentionally not in this list: its HSTS
fields and bindings are baseline content, and its unrelated current diff was
left untouched.

## Validation still required

No build, compile, formatting, or test command was run in this write-only lane.
Run at minimum:

```text
cargo test -p libredev-server --lib middleware::security_headers
cargo test -p libredev-server --test security_headers_matrix
cargo test -p libredev-server
cargo clippy -p libredev-server --all-targets
cargo fmt --check
```

Also exercise a real TLS listener and a plain-HTTP listener to verify the
post-handshake marker and the absence of HSTS on plain HTTP end to end.
