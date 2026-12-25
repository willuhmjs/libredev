# Client TLS identity-claims addendum — gate 135

Date: 2026-12-25
Status: **WRITE ONLY — tests written, not compiled or run**

## Scope and supersession

This dated addendum corrects the TLS allocation-identity wording in
`reports/client-custom-ca-seam.md`, especially lines 61-62 and 78-109 (and
the equivalent shared-identity summaries at lines 195-198 and 256-258). The
old report is intentionally unchanged; this addendum supersedes those
identity claims. It does not retract the reported functional custom-policy
rewiring.

Only these files were changed in this lane:

- `crates/libredev-client/tests/client_tls.rs`
- `reports/client-tls-identity-claims.md` (new)

No production client/CLI file, manifest, lockfile, generated file, old
report, ledger, or feature/continuation document was edited. No Cargo,
rustc, pnpm, test, build, compilation, generator, formatter, migration,
network, live-system, commit, push, deploy, or OpenAPI-SDK command was run.

## Corrected TLS contract

The precise contract is **the same reviewed policy contents and root store
at every dial site**, not “the very same `Arc` every transport dials with”:

- The SDK retains the caller's `Arc<rustls::ClientConfig>` and returns that
  stored allocation from `Client::tls_policy`.
- WebSocket connectors explicitly receive `Arc::clone` of that stored policy
  (`crates/libredev-client/src/lib.rs:529-538` and
  `crates/libredev-cli/src/client.rs:346-355`). `Arc::ptr_eq` can prove this
  retained-policy/WebSocket identity.
- Reqwest receives a **cloned `rustls::ClientConfig`**, not the original
  `Arc`: `crates/libredev-client/src/lib.rs:479-495,518-527` and
  `crates/libredev-cli/src/client.rs:475-484`. Reqwest 0.13.5's
  preconfigured rustls backend downcasts specifically to `ClientConfig`, not
  `Arc<ClientConfig>`.
- Consequently, existing `Arc::ptr_eq` assertions do **not** prove the
  allocation identity of reqwest's internal TLS configuration. They prove
  the stored policy identity and, where the connector is inspected, the
  WebSocket connector identity. Wire tests prove the observable trust
  contents instead.

Approved replacement wording:

> One reviewed policy supplies every transport. The client retains its
> original `Arc` for introspection and `Arc`-clones it for WebSocket
> connectors. Reqwest receives a cloned `ClientConfig` carrying the same
> reviewed policy contents and roots. `Arc::ptr_eq` proves retained-policy
> and WebSocket identity, not reqwest allocation identity.

This is a documentation/claim correction only. **No trust bug is alleged**:
the functional custom-policy rewiring exists, and cloning where reqwest
requires it does not imply different reviewed roots. Inspection found no
functional TLS gap requiring a production change, so production TLS code
remains untouched. The owned test-file comments and assertion messages were
also narrowed so they no longer describe `ptr_eq` as proof of reqwest
identity.

## Confirmed account-probe siting

- `crates/libredev-client/src/account.rs:348-380`:
  `conversion_login_redirect` validates the same-origin login path, obtains
  cookie/CSRF headers, and calls `self.probe_client()` at line 368.
- `crates/libredev-client/src/lib.rs:518-527`: the shared `probe_client`
  helper installs redirect policy `none` and applies the stored custom TLS
  policy through reqwest's preconfigured-backend seam.
- `crates/libredev-client/src/lib.rs:642-667`: the separate legacy GitHub
  login probe uses the same helper.
- Before this addendum, `crates/libredev-client/tests/client_tls.rs` had no
  directed custom-CA wire test driving the account.rs conversion probe.

## Focused tests written — NOT COMPILED, NOT RUN

Two tests were appended to `crates/libredev-client/tests/client_tls.rs`.
They reuse its existing rcgen private-CA, localhost-leaf, server-config, and
client-policy fixtures. They drive the public
`Client::begin_github_conversion_for` flow through the real initiation POST
and account.rs redirect-probe GET; they do not call a private helper or
reimplement the client flow.

The fixture deliberately uses separate reqwest clients/connections for
initiation and probe. This makes the negative case directed at the probe:
initiation can complete under a trusted certificate before the probe presents
a certificate outside the installed roots.

1. `account_conversion_probe_honors_custom_roots_and_does_not_follow_redirects`
   - Requires both the initiation and the second, probe TLS connection to
     verify under the installed private CA.
   - Requires exactly two accepted connections and two HTTP requests, then
     verifies the POST body and probe GET path.
   - Starts `cookie_jar_with_tls` empty, captures session and CSRF cookies
     from the initiation response, and verifies those cookies actually ride
     the probe request.
   - Returns the probe's `Location` as the browser handoff and asserts a
     local-only redirect destination receives **zero** requests, proving the
     redirect was not followed without using an external network target.
   - Checks client and handoff `Debug` renderings for absence of the
     password, session cookie, CSRF cookie, and private-key marker.

2. `account_conversion_probe_rejects_a_foreign_ca_without_leaking_credentials`
   - Completes initiation with a leaf signed by the installed CA, then
     presents a probe leaf signed by a different, uninstalled CA.
   - Requires `Error::Transport`, exactly two connection attempts, and only
     the initiation HTTP request to be recorded. Thus the failure cannot be
     masked by an earlier foreign-root initiation failure.
   - Requires zero requests at the local redirect destination.
   - Checks error `Display`, error `Debug`, and client `Debug` for absence of
     the password, session cookie, CSRF cookie, and private-key marker.

These are test definitions only. They have not been compiled, formatted,
linted, or executed, and no pass is claimed.

## BLOCKED — stale `Cargo.lock` package edges (not fixed)

**Blocker:** the current `Cargo.lock` package entries are stale relative to
the declared gate-117/118 dependencies, so `--locked` CI/Docker consumers
cannot be treated as validated. Dependency resolution was not authorized in
this lane; `Cargo.lock` was not edited.

Confirmed current state:

- `Cargo.lock:2799-2814` (`libredev-client`) omits the declared `rustls`
  regular dependency and the declared `rcgen`, `rustls-pemfile`, `tempfile`,
  and `tokio-rustls` dev-dependency edges from
  `crates/libredev-client/Cargo.toml:19,28-37`.
- `Cargo.lock:2754-2796` (`libredev-cli`) omits the declared `tokio-rustls`
  dev-dependency edge from `crates/libredev-cli/Cargo.toml:69-73`. Its
  `rustls`, `rcgen`, and `tempfile` edges are already present; the CLI
  manifest does not declare `rustls-pemfile`.
- The corresponding package versions already exist elsewhere in
  `Cargo.lock`; the confirmed staleness is in these workspace packages'
  dependency lists, not evidence that new crate versions must be resolved.

### Exact later authorized Cargo refresh and validation required

The following are **instructions for a later explicitly authorized pass, not
commands executed for this report**:

1. From the workspace root, perform a minimal unlocked Cargo resolution
   (without a broad `cargo update`):

   ```sh
   cargo metadata --format-version 1 > /dev/null
   ```

   This refresh pass may need registry access and therefore requires separate
   network/dependency-resolution authorization.

2. Inspect `git diff -- Cargo.lock`. Require the `libredev-client` package
   list to gain exactly `rcgen`, `rustls`, `rustls-pemfile`, `tempfile`, and
   `tokio-rustls`, and the `libredev-cli` package list to gain exactly
   `tokio-rustls`. Stop for review if unrelated packages or versions change;
   no generated-file refresh is authorized by this addendum.

3. Prove the refreshed lockfile is self-consistent and compile all focused
   targets under the locked contract:

   ```sh
   cargo metadata --locked --format-version 1 > /dev/null
   cargo check --locked -p libredev-client -p libredev-cli --all-targets
   ```

4. Execute the focused gate-117/118 suites, including the two new tests:

   ```sh
   cargo test --locked -p libredev-client --test client_tls
   cargo test --locked -p libredev-cli --test gate117_client_custom_ca --test gate118_verbose_injected_stream
   ```

Until those authorized steps complete, the lockfile issue remains **BLOCKED,
not fixed**, and all newly written tests remain unrun.
