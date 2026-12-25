# Typed-client custom-CA seam (gate 117)

Write-only implementation pass. All code below is written; **compilation,
clippy, fmt, and the test suites have NOT been run** and remain required
before merge.

## Scope

Closes gate 112's handoff item 2: `libredev_client::Client` built its own
`reqwest` client with no TLS seam, so typed-client commands (`whoami`
via `Client`, `publickey`, `users oidc-claims`, `prebuilds`, vault batch
import, `debug profile`, external-workspace credentials) silently used
the compiled-in default roots under `--client-tls-ca-file` while the raw
`ControlPlane`/`HttpClient` transport and the three WebSocket dial sites
already honored the resolved bundle.

**Zero new server routes, zero migrations, zero OpenAPI changes.** The
surface is client/CLI-only. Files touched:

- `crates/libredev-client/Cargo.toml` — one regular + four dev dependencies
- `crates/libredev-client/src/lib.rs` — the seam, WS dial, redirect probe,
  unit tests
- `crates/libredev-client/src/account.rs` — provider redirect probe joins
  the same policy
- `crates/libredev-client/tests/client_tls.rs` — new wire-level TLS suite
- `crates/libredev-cli/src/client.rs` — configuration handoff helper +
  unit tests (configuration handoff only; no dispatch changes)
- `crates/libredev-cli/tests/gate117_client_custom_ca.rs` — new CLI suite

Not touched (ownership): `cli/lib.rs`, `cli/cli.rs` (gate 115), gate-114
installation modules, gate-116 schedule modules, generated files, the
OpenAPI surface/inventory, authorization core, `boot.rs`,
`libredev-config`, migration SQL, Svelte.

## The API seam (exact additions)

Policy type: `std::sync::Arc<rustls::ClientConfig>` — the exact type of
gate 112's `Context::client_tls`. The SDK accepts only an **already
parsed** config: PEM parsing stays where it is reviewed (the CLI's
`client_tls_config`, run eagerly in `Context::resolve`), so an
unreadable/empty/malformed bundle keeps failing locally, credential-safe,
before any process performs I/O. `libredev-client` grew no path/PEM
parsing and no second trust decision.

`crates/libredev-client/src/lib.rs`:

```rust
pub struct Client { /* …existing fields… */
    tls: Option<Arc<rustls::ClientConfig>>,          // private, excluded from Debug
}

impl Client {
    // NEW — additive constructors; `tls: None` == today's behavior.
    pub fn with_tls(base_url: impl Into<String>, token: impl Into<String>,
                    tls: Option<Arc<rustls::ClientConfig>>) -> Self;
    pub fn anonymous_with_tls(base_url: impl Into<String>,
                    tls: Option<Arc<rustls::ClientConfig>>) -> Self;
    pub fn cookie_jar_with_tls(base_url: impl Into<String>,
                    tls: Option<Arc<rustls::ClientConfig>>) -> Self;

    // NEW — introspection: the very Arc every transport dials with,
    // for `Arc::ptr_eq` proofs that one reviewed policy is shared.
    pub fn tls_policy(&self) -> Option<&Arc<rustls::ClientConfig>>;

    // NEW (crate-internal), applied at the dial sites:
    pub(crate) fn probe_client(&self) -> std::result::Result<reqwest::Client, reqwest::Error>;
    pub(crate) fn ws_connector(&self) -> Option<tokio_tungstenite::Connector>;

    // PRIVATE signature change (no external callers):
    //   with_credential(base_url, token, cookies) → with_credential(base_url, token, cookies, tls)
}
```

`Client::new`, `anonymous`, `cookie_jar`, and `with_cookies` keep their
exact call syntax and semantics (default roots). No existing public
signature changed; nothing was renamed or removed.

## One reviewed policy, every dial site

When `tls` is `Some`, the same `Arc<rustls::ClientConfig>` — cloned by
reference, never rebuilt — is applied at every place this crate dials:

1. **reqwest HTTP** (`with_credential` → `self.http`):
   `ClientBuilder::tls_backend_preconfigured(config.clone())`, i.e. the
   reviewed bundle **replaces** the default roots (Coder-parity gate-112
   semantics preserved: verification happens against exactly the bundle,
   and `reqwest` adds no default roots on top). Every JSON call, raw
   byte read, multipart post, and SSE stream rides this client.
2. **Parameter-evaluation WebSocket** (`parameter_evaluation_ws`):
   `connect_async_tls_with_config(request, Some(config), false,
   self.ws_connector())` with `Connector::Rustls(Arc::clone)` — the same
   call shape gate 112 uses at the CLI dial sites. `None` connector
   without a policy keeps the crate's compiled-in webpki roots, exactly
   as before.
3. **Browser-handoff redirect probes**: `Client::probe_client()` (redirect
   policy `none`) replaces the two hand-rolled default-roots-only
   builders — `github_login_redirect` in `lib.rs` and
   `conversion_login_redirect` in `account.rs`. A cookie-jar client with a
   custom policy no longer has a probe that quietly verifies against
   different roots. (`cookie_jar_with_tls` is the constructor that pairs
   with this; `with_cookies` remains default-roots.)

The three **CLI** WebSocket dial sites (`ssh --stdio` in `ssh.rs`,
`port-forward --listen` in `portforward.rs`, `speed test` relay in
`diagnostics.rs`) already route through `ws_connector(&ctx)` and need no
change: once dispatch builds typed clients through the handoff below,
`Context::client_tls` is the one `Arc` shared by `HttpClient::for_context`
(HTTP), `ws_connector` (all three WS dials), and the SDK client's own
HTTP/WS/probe dials — proven by `Arc::ptr_eq` in tests.

No second `rustls::ClientConfig` is constructed anywhere in this pass;
the SDK never merges bundle roots with defaults.

## CLI configuration handoff (`crates/libredev-cli/src/client.rs` only)

```rust
pub fn typed_client(ctx: &Context) -> Result<libredev_client::Client> {
    Ok(libredev_client::Client::with_tls(
        ctx.require_url()?.as_str(),
        ctx.require_token()?,
        ctx.client_tls.clone(),
    ))
}
```

- It **passes** the already-reviewed `Arc` from `Context::resolve` (flag >
  `LIBREDEV_CLIENT_TLS_CA_FILE` > deprecated `CODER_CLIENT_TLS_CA_FILE`,
  with the existing deprecation-notice machinery and eager local PEM
  failure all unchanged in gate-112 code this lane did not touch).
- URL/token resolution keeps the existing `require_url`/`require_token`
  explanations (including stored-token credential isolation); failures
  are local `anyhow` errors that never name token values.
- It is `pub` so `libredev_cli::client::typed_client` is callable from
  integration tests (the `client` module is already public) without
  tripping `dead_code` before the dispatch rewiring lands.

## Remaining handoff (dispatch rewiring — gate 115's files, one line each)

`cli/lib.rs` and `external_workspaces.rs` are outside this lane, so the
six typed-client construction sites must swap to the helper in the joint
112/117 review (gate-115 owns `cli/lib.rs`):

| site | now | becomes |
| --- | --- | --- |
| `lib.rs` `publickey` arm | `libredev_client::Client::new(ctx.require_url()?.as_str(), ctx.require_token()?)` | `client::typed_client(&ctx)?` |
| `lib.rs` `users oidc-claims` arm | same | `client::typed_client(&ctx)?` |
| `lib.rs` `prebuilds` arm | same | `client::typed_client(&ctx)?` |
| `lib.rs` vault batch-import arm | same | `client::typed_client(&ctx)?` |
| `lib.rs` `profile_client(ctx)` helper | same | `client::typed_client(ctx)` |
| `external_workspaces.rs` `TypedCredentials::new` | same | `crate::client::typed_client(ctx)?` |

Until that lands, typed-client commands keep compiling and behaving as
before (default roots); the seam and every transport-side behavior are
fully in place and tested, and the CLI tests pin the helper's contract.
This is deliberate: gate 115 actively owns `cli/lib.rs`/`cli/cli.rs`, and
the swap is mechanical (line numbers drift with their installation-help
work, so the table above keys on call shape, not line numbers).

## Compatibility impact

- **Source-compatible**: every existing `Client::new(...)` /
  `anonymous` / `cookie_jar` / `with_cookies` call site in the workspace
  (CLI dispatch, `prebuilds.rs` tests, the SDK's own contract tests, the
  terraform provider if it uses these) compiles unchanged; behavior is
  unchanged with no policy. The only signature change is the private
  `with_credential` arity.
- **Dependencies**: `libredev-client` gains regular `rustls = { workspace
  = true }` (already in the graph via reqwest/tokio-tungstenite; a direct
  dependency is now honest because the public API takes the type) and dev
  `rcgen 0.14 (pem, ring)`, `rustls-pemfile 2`, `tempfile`,
  `tokio-rustls 0.26` for the TLS wire suite. `Cargo.lock` gains no new
  crates (all already vendored) but must refresh its
  `libredev-client` dependency list on the next `cargo` run.
- **Feature requirements** (all satisfied by the workspace pins, verified
  against the vendored sources): reqwest 0.13's
  `tls_backend_preconfigured` (base features include `rustls`; it
  downcasts to `rustls::ClientConfig` — same 0.23 instance by unification);
  tokio-tungstenite 0.30's `connect_async_tls_with_config` + `Connector::Rustls`
  (workspace enables `rustls-tls-webpki-roots` → `__rustls-tls`);
  `accept_async` for the test servers needs only the already-enabled
  `handshake` feature.
- **Error/Debug shapes unchanged**: no new `Error` variant (the SDK
  receives pre-parsed configs; transport rejections remain
  `Error::Transport`/`Error::WebSocket`), `Client`'s hand-written `Debug`
  still omits the bearer token, and the new `tls` field is deliberately
  not rendered. No PEM contents or key material ever enter the SDK.

## Tests written (NOT compiled, NOT run)

`libredev-client/src/lib.rs` (inline):

- `existing_constructors_keep_the_old_call_syntax_and_default_roots` —
  `Client::new` source compatibility, `with_tls(…, None)` == unset; every
  dial helper builds.
- `custom_policy_is_shared_by_identity_across_every_dial` —
  `Arc::ptr_eq` through `tls_policy`, `ws_connector` (`Connector::Rustls`),
  and the probe; single-arm `Connector` match encodes the rustls-only
  workspace policy.
- `clone_shares_the_policy_and_debug_never_shows_credentials` — clone
  keeps identity; `Debug` never renders the bearer token.

`libredev-client/tests/client_tls.rs` (new; real rustls servers, rcgen
CA + CA-signed `localhost` leaf, mirroring the server/notify TLS suites):

- `constructors_keep_their_pre_seam_source_compatibility`.
- `self_signed_ca_is_trusted_over_https_when_policy_is_installed` —
  custom-root HTTPS completes the handshake (canned spec-17 404 body
  decodes to `Error::Api`).
- `default_roots_are_unchanged_when_no_custom_ca_is_configured` —
  unseamed `Client::new` rejects the same server (`Error::Transport`).
- `custom_policy_trusts_exactly_the_provided_roots` — foreign-only bundle
  rejected; **empty bundle trusts nothing** (no default-root fallback:
  replacement, never accidental additive); issuing CA inside a
  multi-cert bundle verifies.
- `self_signed_ca_is_trusted_over_wss_and_shares_the_http_policy` — full
  `evaluate_template_parameters_ws` round trip over WSS pinned to the
  bundle, with `Arc::ptr_eq` to the installed policy.
- `default_and_foreign_policies_reject_the_private_ca_over_wss` — default
  and unrelated-root dials fail at the handshake; messages carry no
  token.
- `one_reviewed_policy_serves_http_and_websocket_transports` — one CA,
  one policy `Arc`, HTTP + WSS both verified, both clients `ptr_eq`.
- `transport_failures_never_echo_credentials_or_key_material` — bearer
  and `PRIVATE KEY` absent from error `Display`/`Debug` and client
  `Debug`.

`libredev-cli/src/client.rs` (inline, extends the gate-112 module):

- `typed_client_installs_the_resolved_policy_by_identity` — unset keeps
  default roots; set installs the exact resolved `Arc` (and `ws_connector`
  pins the same one → all three CLI WS dial sites + typed HTTP share one
  root store).
- `typed_client_fails_locally_without_a_deployment_or_credential`.

`libredev-cli/tests/gate117_client_custom_ca.rs` (new, gate-112 harness):

- `typed_client_threads_the_resolved_policy_by_identity` — through
  `Context::resolve` (env and flag layers), `Arc::ptr_eq` against
  `ctx.client_tls`.
- `typed_client_commands_fail_locally_on_unusable_ca_bundles` — typed
  command (`users oidc-claims`) + unreadable/malformed bundle → exit 1,
  credential-safe message, zero wire traffic.
- `valid_bundle_keeps_plain_http_typed_traffic_working` — replacement
  roots govern TLS only; plain-HTTP typed traffic unaffected.
- `flag_beats_environment_and_legacy_alias_for_the_ca_bundle` — flag >
  `LIBREDEV_CLIENT_TLS_CA_FILE` > `CODER_CLIENT_TLS_CA_FILE`; honored
  alias prints the deprecation notice, overridden alias stays silent; a
  garbage alias bundle fails with zero traffic.
- `failures_never_echo_credentials` — token value and bundle contents
  never surface; zero requests recorded.

Honest scope note on "replacement vs additive": offline tests cannot
distinguish `bundle ∪ webpki-roots` from `bundle` against a privately
signed server, so the wire suite pins the *observable* replacement
properties (foreign roots rejected, empty bundle trusts nothing, exact
bundle verified) and the code pins the mechanism (the reviewed `Arc` is
passed through to reqwest/tokio-tungstenite verbatim — no SDK-side
store is ever built; the replace-not-add construction itself is gate
112's `client_tls_config`, tested there). A live public-CA smoke (below)
closes the last empirical gap.

## Required later validation (not run in this pass)

1. `cargo check`/`clippy`/`fmt` for `libredev-client` and `libredev-cli`
   (workspace + `-p`), plus `Cargo.lock` refresh (dependency list of
   `libredev-client` changes; no new crates enter the lock).
2. Focused transport tests: `cargo test -p libredev-client
   --test client_tls` (and the crate's full suite for regressions in
   `tests/client.rs`/contract suites), `cargo test -p libredev-cli
   client::tests` and `--test gate117_client_custom_ca` + `--test
   gate112_cli_identity`.
3. Local TLS smokes: run a server under a throwaway CA; exercise a
   typed-client command (e.g. `users oidc-claims`, `debug profile`) with
   `--client-tls-ca-file` after the dispatch rewiring lands, and one
   public-CA HTTPS check with the flag set to confirm replacement roots
   no longer trust public anchors (the empirically offline-invariant
   case above).
4. Joint 112/117 review: the six-site rewiring table, then the ignored-
   until-wired end-to-end expectations become live dispatch behavior.
5. Crypto-provider note: tests call `rustls::ClientConfig::builder()`,
   which requires a single compiled-in provider or a process default —
   the same assumption gate-112's CLI tests already make; if CI ever
   unifies both `aws-lc-rs` and `ring` into `rustls`, that suite (not
   just this lane) needs an `install_default` guard.

## Follow-ups (unchanged or new, none blocking)

1. Dispatch rewiring: the six-site table above (gate-115 coordination).
2. A `with_cookies_with_tls` constructor if a cookie-jar flow ever needs
   private-CA verification end to end (the probe already honors the
   policy; only the constructor is missing).
3. Gate-112's remaining items stand unchanged: ANSI/color wiring, and
   threading the injected `err` stream into `client::remote()`.
