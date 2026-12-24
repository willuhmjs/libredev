# HTTP canonicalization and timeout lane

## Scope

This lane implements the two serving findings without changing `boot.rs`,
`libredev-config`, authorization, rotation/agent authentication, scheduler or
membership code, email handlers, generated OpenAPI files, or public routes.
The implementation is independent Rust code; no Coder Enterprise source or
license-key functionality is used.

### Files changed for this lane

- `crates/libredev-server/src/middleware/canonicalization.rs` (new)
- `crates/libredev-server/src/middleware/timeouts.rs` (new)
- `crates/libredev-server/src/middleware/mod.rs`
- `crates/libredev-server/src/router.rs`
- `crates/libredev-server/src/lib.rs`
- `crates/libredev-cli/src/lib.rs`
- `crates/libredev-cli/tests/server.rs`
- `reports/http-canonicalization-timeouts.md` (this file)

`crates/libredev-server/Cargo.toml` was reviewed but no dependency change is
required. In particular, the implementation uses axum's existing serving loop
and body APIs so the existing locked dependency graph remains intact.

## Finding A: canonicalization and listeners

`CanonicalPolicy` is projected once by `router::base_router` from the existing
`Deployment` fields. The middleware is outside the application proxy guard and
the rest of the dashboard chain.

- Redirect destinations are constructed only from `access_url` (including its
  configured host, port, scheme, and optional base path). Request `Host`,
  `X-Forwarded-Host`, `Forwarded`, absolute-form URIs, and query values are never
  copied into `Location`.
- Host comparison handles case, a trailing DNS dot, bracketed IP authorities,
  and default ports. Ambiguous, duplicate, malformed, or userinfo-bearing
  authorities fail closed to a redirect rather than being trusted.
- `redirect_to_access_url` enables full host and scheme canonicalization.
- `tls.redirect_http_to_https` enables the narrower HTTP-to-HTTPS upgrade for an
  HTTPS `access_url`; it also closes the non-canonical-host gap on that HTTPS
  origin. It does not downgrade an `access_url` whose scheme is deliberately
  `http`.
- Transport scheme is proved by the server-only `HttpsRequest` extension installed
  after the TLS handshake. Forwarded scheme and host values are consulted only
  when the direct socket peer is in `trusted_proxies`; untrusted forwarding
  headers are ignored. Invalid trusted forwarding values fail closed.
- Redirects use 307 and `Cache-Control: no-store`.
- Explicit exceptions are `/healthz`, `/readyz`, `/api/v1/health`, mesh and relay
  protocol paths (including DERP-style paths), valid wildcard workspace app
  hosts, configured path-form apps, and WebSocket upgrades. The relay exception
  is restricted to protocol paths so an arbitrary dashboard route cannot use a
  relay header to bypass canonicalization.

### Dedicated TLS address

`primary_listen_address` is unchanged. When all of these are true, the CLI also
binds `http_address` as a redirect-only plain listener:

1. `tls.address` is present and differs from `http_address`;
2. `tls.redirect_http_to_https` or `redirect_to_access_url` is enabled; and
3. `access_url` uses HTTPS.

TLS without a dedicated address retains its existing single listener; no second
socket is silently bound on the same address. A redirect-only listener never
falls through to application routing for non-exempt requests. If it is used
without an access URL, non-exempt requests receive 503; the CLI does not create
that listener merely because a redirect flag is set without a canonical target.

`serve_with_redirect_listener` drives the existing bounded `shutdown::drive`
sequence once and fans its completion out to both listeners. The existing
`serve` and `serve_with_graceful_shutdown` APIs remain available for current
callers. TLS certificate loading, ALPN (`http/1.1`), protocol-version floor, and
client authentication still use `resolve_tls` and `RustlsListener` unchanged.

## Finding B: HTTP deadlines

`HttpTimeouts::from_config` consumes all three existing keys:

- `http.read_timeout`: an absolute read-header deadline and a bounded/stalled
  request-body policy. Request bodies also receive an absolute data-stream
  deadline, so slow-drip uploads cannot extend the request indefinitely.
- `http.write_timeout`: an absolute handler/finite-response deadline plus a
  socket write-stall deadline.
- `http.idle_timeout`: inactivity between requests and before the first request;
  it is suspended while a request or established stream is active.

`None` and zero disable the corresponding deadline, matching the usual HTTP
server convention. No timeout key is left unsupported or silently ignored when
it has a nonzero value.

The listener wrapper keeps one `ConnectionControl` per socket. Request IDs make
overlapping HTTP/2 requests independent. The socket wrapper distinguishes
header, active-body, active-without-body, idle, and exempt phases. A small
make-service wrapper installs the controller and the existing
`ConnectInfo<SocketAddr>` before axum's normal serving machinery.

WebSocket upgrades and long-lived event streams are explicit exclusions after
their response is established. This avoids a blanket header/read timeout
breaking established realtime connections. Uploads are not excluded: they use
the configured read deadline as their separately bounded policy. Finite
responses retain an exact `Content-Length` when their body size is known;
unknown-length streams remain streamed. With all timeout settings unset, the
middleware passes requests and bodies through unchanged.

The body deadline wrapper uses axum's data-stream API to avoid adding a new
locked dependency. Consequently, HTTP trailers are not propagated through a
body while that deadline wrapper is active. Ordinary finite bodies and streaming
data frames are preserved; trailer-specific integration coverage remains a
validation item.

## Tests written (not executed)

The new unit tests cover:

- hostile `Host` and forwarded-host values and fixed redirect destinations;
- HTTP versus HTTPS, canonical/non-canonical hosts and schemes;
- trusted versus untrusted proxy host/protocol headers;
- redirect-only behavior, including the no-access-URL 503 path;
- health, mesh, relay, wildcard-app, path-app, and WebSocket exceptions;
- projection of all three timeout settings and zero-as-disabled behavior;
- slow headers, stalled bodies, idle clients, and stalled writes using paused
  Tokio time;
- finite body deadlines and streaming exemptions;
- loopback plain-HTTP and TLS SSE, WebSocket, upload, and long-running-stream
  checks.

The CLI tests also cover dedicated-TLS redirect listener selection and the
same-address/no-redirect cases.

## Boot and configuration wiring

No `boot.rs` or `libredev-config` edit was needed. The exact path is:

1. `libredev-cli::server_start` resolves and validates the existing deployment,
   assembles state, and calls `primary_listen_address` as before.
2. It calls `redirect_listen_address`; when that returns an address it binds the
   additional plain listener before entering the server.
3. `router::base_router` projects `CanonicalPolicy` and `HttpTimeouts` from
   `state.config` and registers both outer middleware layers.
4. `serve_with_graceful_shutdown_and_redirect` resolves the existing TLS
   acceptor and passes the appropriate listener(s) to the timeout-aware axum
   serving wrapper. The TLS branch alone adds `HttpsRequest`.
5. `TimeoutListener`/`TimeoutMakeService` add per-connection timeout state,
   `ConnectInfo<SocketAddr>`, and (only for the second listener) `RedirectOnly`.

Dedicated ops health/metrics listeners and their serving behavior are unchanged.

## Validation still required

No build, test, formatter, clippy, or live integration command was run under the
write-only restriction. Before merging, run at least:

```text
cargo test -p libredev-server middleware::canonicalization
cargo test -p libredev-server middleware::timeouts
cargo test -p libredev-cli --test server dedicated_tls_address_gets_a_redirect_only_plain_listener
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Also run real loopback/plain-TLS integration covering the redirect-only pair,
hostile Host/forwarded-host inputs, slow headers and bodies, idle and blocked
writers, and healthy SSE/WebSocket/upload/long-running streams on both
transports. Include a trailer-bearing request/response check because the
dependency-free data-stream deadline wrapper does not preserve trailers while
active. Verify graceful shutdown with both listeners and confirm TLS ALPN and
client-auth behavior remain unchanged.
