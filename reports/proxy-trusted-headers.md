# Proxy trusted headers

## Decision

`deployment.proxy_trusted_headers` now controls which forwarding headers can
supply the client IP when the direct TCP peer is in `trusted_proxies`.

The compatibility default is deliberate: an empty configured list selects
`Forwarded` first and `X-Forwarded-For` second, preserving the behavior that
existed before the allowlist was introduced. A non-empty list is authoritative:
only its headers are read, in the configured order. Header names are trimmed,
normalized to lowercase `HeaderName` values, and de-duplicated while retaining
first-seen order. Invalid names are ignored; a non-empty list with no valid
names therefore resolves to the socket peer rather than silently enabling the
standard headers.

`Forwarded` retains its `for=` parsing and `X-Forwarded-For` retains comma-chain
parsing. Other allowlisted names, such as `X-Real-IP`, are parsed as one IP
address value. All sources retain the existing right-to-left selection of the
first untrusted hop (or the leftmost entry when every hop is trusted), skip
unparseable entries, and ignore values over 8 KiB. Repeated values are considered
in header order, with the same per-value byte bound.

## Implementation

- Added `crates/libredev-server/src/middleware/proxy_trust.rs` with the shared
  `ProxyTrust` value, CIDR handling, normalized ordered headers, and resolver.
- Registered the module in `crates/libredev-server/src/middleware/mod.rs`.
- Updated `crates/libredev-server/src/middleware/real_ip.rs` to resolve through
  `ProxyTrust`; the old CIDR-only extension remains as a compatibility fallback.
- Updated the router's existing trusted-proxy extension to install `ProxyTrust`
  from deployment configuration in `crates/libredev-server/src/router.rs`.
- Updated only the app-guard IP/trust portion of
  `crates/libredev-server/src/apps/serve.rs` to use the same resolver, removing
  its synthetic-request and duplicate-parser path.
- Extended `crates/libredev-server/tests/security_trusted_proxy.rs` for
  allowlisted versus unlisted headers, single-value headers, configured order
  and normalization, rate-limit bucket consistency, and the 8 KiB bound.
- Added unit coverage in the new module and `real_ip.rs`, plus app-guard parity
  and compatibility-default tests in `apps/serve.rs`.

No changes were made to `libredev-config/src/lib.rs`, generated files, the
OpenAPI surface, authorization core, or rate-limit decision logic.

## Validation required

Validation was **not run** in this write-only lane. Run the Rust formatting,
compilation, and relevant tests, especially:

- `libredev-server` unit tests for `middleware::proxy_trust`,
  `middleware::real_ip`, and the app-guard proxy-trust tests.
- `crates/libredev-server/tests/security_trusted_proxy.rs` through the committed
  router and rate-limit chain.
- The broader server test suite to catch integration or lint issues.

The worktree already contained unrelated modifications; they were preserved.
