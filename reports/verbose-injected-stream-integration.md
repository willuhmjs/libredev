# Verbose injected-stream integration + typed-client call-site rewiring (gate 118)

Write-only implementation pass (combined CLI transport/diagnostics lane).
All code below is written; **compilation, clippy, fmt, and every test suite
have NOT been run** and remain required. No commits, pushes, deploys, or
code generation were performed. Checkpoint 8f01e5a remains the pushed head;
all work here is uncommitted.

## Scope

Gate 118 was originally the verbose injected-stream integration (gate-112
handoff item 4); gate 117's report then handed over six
`libredev_client::Client::new` call sites that still bypassed the new
TLS seam. Both live in `cli/lib.rs`, so the lanes are combined here on
purpose (no separate gate 119). Gate 115's installation help and gate 117's
typed-client seam are complete and released their files; this pass touches
neither gate's behavior — it only routes clients through the seam and
routes verbose lines through the injected stream.

**Zero new server routes, zero migrations, zero OpenAPI changes.** The
surface is CLI/client-only. Files changed in this pass:

- `crates/libredev-cli/src/client.rs` — the verbose transport sink
  (`VerboseSink`, `with_verbose_sink`, `buffering_verbose_sink`,
  `verbose_sink_installed`, `emit_verbose`), the `remote()` reroute, and
  inline unit tests
- `crates/libredev-cli/src/lib.rs` — `execute_with_input` capture wrapper +
  private `execute_streams` core, the live-sink binary `main()`, five typed
  call-site rewires, unit-test doc references unchanged
- `crates/libredev-cli/src/external_workspaces.rs` — `TypedCredentials::new`
  rewired (the sixth site)
- `crates/libredev-cli/tests/gate118_verbose_injected_stream.rs` — new CLI
  suite (injected-buffer capture, fallback subprocess, redaction, six-site
  pin, private-CA HTTPS/WSS through rewired commands, gate-115 stability)
- `crates/libredev-cli/tests/gate94_cli_registration.rs` — one consequential
  expectation update (see "Consequential test change")
- `crates/libredev-cli/Cargo.toml` — one dev-dependency (see "Dependencies")

Not touched (ownership honored): gate-115 installation-help behavior and
artifact logic, gate-117 SDK/domain modules (`libredev-client/*`),
`cli/cli.rs` (no registration fix was needed — every command variant is
still registered exactly as before; the gate-118 suite re-parses the hidden
verbs to prove it), `generated files`/`types.gen.ts`, the OpenAPI
surface/inventory, authorization core, `boot.rs`, `libredev-config`,
migration SQL, and Svelte.

## 1. Verbose injected-stream integration

Gate 112 shipped: flag > env (`LIBREDEV_VERBOSE`, count or boolean) > the
legacy `CODER_VERBOSE` alias with its deprecation notice, the `debug:`
block written to the injected stderr stream (version/target, deployment URL
redacted, token **source** never value, header names only, TLS policy, TTY
state), `redact_secrets` for bearer/authorization/secret-named query
params/userinfo passwords, and a per-request `libredev: METHOD path` line
from `client::remote()` — but that last line went to the **process** stderr
(`eprintln!`) because `remote()` has ~67 call sites and no stream in its
signature (the gate-112 report documented this caveat).

Gate 118 closes it with the "transport-level observer" option the handoff
explicitly allowed, because threading `err` through the signature would
have rewritten ~20 call sites in files owned by other active lanes, and
adding a `Context` field would break struct literals in nine non-owned
files:

```rust
// crates/libredev-cli/src/client.rs
pub type VerboseSink = Arc<Mutex<dyn Write + Send>>;   // task-local sink
pub async fn with_verbose_sink<T>(sink: VerboseSink, future: impl Future<Output = T>) -> T;
pub fn buffering_verbose_sink() -> (VerboseSink, Arc<Mutex<Vec<u8>>>);
pub fn verbose_sink_installed() -> bool;               // sink vs fallback probe
pub(crate) fn emit_verbose(line: &str);                // sink, else process stderr
```

- `emit_verbose` writes-and-flushes through the sink installed on the
  current tokio task (`tokio::task_local!`), and falls back to the exact
  gate-112 `eprintln!` when no sink is installed. **Exactly one destination
  per line** — sink or fallback, never both — so lines cannot duplicate.
  Sink write errors are swallowed exactly like `eprintln!`'s: verbose
  diagnostics never change a command's handled-error message, exit code, or
  wire behavior.
- `execute` / `execute_with_input` (the injected-stream entry points)
  install a `buffering_verbose_sink` for the whole parse-and-dispatch run
  and drain the captured bytes into the caller's `err` when the run ends,
  so embedders see per-request lines in the same buffer as the `debug:`
  block. Honest ordering caveat (documented on the function): drained lines
  follow whatever the command itself wrote to `err`, because deep call
  sites cannot interleave into a borrow they do not hold. Spawned child
  tasks do not inherit the task-local sink; their lines take the
  process-stderr fallback (documented, and the pre-existing behavior).
- `main()` (the real binary) keeps live streaming UX by installing a direct
  `Mutex<Stderr>` sink instead of the buffer: per-request lines stream the
  moment each request starts, identical to gate 112 for real users.
- `remote()` keeps emitting exactly one `libredev: {method} {path}` line
  when `ctx.verbose > 0`, pre-redacted via `redact_secrets` — only the
  destination changed. The `debug:` block, quiet-by-default behavior,
  precedence chain, `CODER_*` aliases, and every command/hidden verb are
  untouched.
- The direct-fallback path (`remote()` outside any injected-stream run —
  embedder code, other binaries) is unchanged process stderr; the
  subprocess test pins that its bytes still land on the real stderr,
  redacted, exactly once.

## 2. Typed-client call-site rewiring (the six-site table)

The gate-117 table, keyed on call shape, executed in full:

| site | was | now |
| --- | --- | --- |
| `lib.rs` `publickey` arm | `libredev_client::Client::new(ctx.require_url()?.as_str(), ctx.require_token()?)` | `client::typed_client(&ctx)?` |
| `lib.rs` `users oidc-claims` arm | same | `client::typed_client(&ctx)?` |
| `lib.rs` `prebuilds` arm | same | `client::typed_client(&ctx)?` |
| `lib.rs` vault batch-import arm | same | `client::typed_client(&ctx)?` |
| `lib.rs` `profile_client(ctx)` helper (`debug profile`) | same | `client::typed_client(ctx)` |
| `external_workspaces.rs` `TypedCredentials::new` | same | `crate::client::typed_client(ctx)?` |

`client::typed_client` (landed by gate 117, unchanged) passes the already
reviewed `Arc<rustls::ClientConfig>` from `Context::resolve` — flag >
`LIBREDEV_CLIENT_TLS_CA_FILE` > deprecated `CODER_CLIENT_TLS_CA_FILE` with
the existing deprecation-notice machinery, and eager, credential-safe PEM
failures — by identity, never re-parsed, never merged.

**Intentional remaining `Client::new` uses** (deliberately not rewired):
`crates/libredev-cli/src/prebuilds.rs` unit tests (test-local wiremock
clients with no `Context`; plain HTTP, default roots correct), and
`libredev-client`'s own contract suites — these exercise the source-
compatible default-roots constructor, which gate 117 keeps for external
callers. `reqwest::Client::new()` in CLI integration tests and
`HttpClient::new()` are different types entirely.

## 3. Gate-117 transport contract preserved across every rewired command

One reviewed config serves every dial of a rewired command:
reqwest via `tls_backend_preconfigured`, the SDK parameter-evaluation
WebSocket via `connect_async_tls_with_config`/`Connector::Rustls`, and both
browser-handoff redirect probes via the SDK's shared `probe_client()`.
Default roots remain unchanged when the flag is unset; a configured bundle
**replaces** (never merges) the default roots — pinned behaviorally by the
foreign-bundle-rejected and unusable-bundle-zero-socket tests here, and by
`libredev-client/tests/client_tls.rs` (including the empty-bundle-trusts-
nothing wire case). `Client::new`/`anonymous`/`cookie_jar`/`with_cookies`
stay source-compatible; the `tls` field stays excluded from `Debug`;
`tls_policy()` (used for `Arc::ptr_eq` proofs here) is unchanged. The
three CLI WebSocket dial sites keep routing through `ws_connector(&ctx)`,
so after this rewiring `Context::client_tls` is the one `Arc` shared by
raw HTTP, all three CLI WS dials, and every typed client's HTTP/WS/probe
dials. Plain HTTP is governed by none of this and is tested to keep working
with the flag set.

## 4. Gate-115 stability

`version --install`, `BuildInfo` identity, the credential-free
`/api/v1/cli-install` call (`public_install_context`), canonical-origin /
platform / release-path / checksum validation, version-skew reporting, and
the unavailable/mismatched refusal are untouched. The gate-118 suite pins
that after the rewiring: the public metadata call still sends **no**
Authorization header and no token in any output; the refusal still exits 1
naming only the whitelisted reason; `version` help still carries
`--install` / `/api/v1/cli-install` / `SHA-256`; the command tree still
parses every rewired verb (visible or hidden). As a side effect of the
sink, `--verbose version --install` now also shows
`libredev: GET /api/v1/cli-install` on the injected stream — the public
route rides `remote()` like every other call.

## Consequential test change (reported)

`tests/gate94_cli_registration.rs::dispatch_arms_delegate_without_own_domain_logic`
pinned the `prebuilds` arm's literal text, including
`"libredev_client::Client::new("`, `"ctx.require_url()?"`, and
`"ctx.require_token()?"`. The rewiring (mandated by the gate-117 table)
moves all three resolutions inside `client::typed_client`, so the arm's
expected strings became `"client::typed_client(&ctx)?"` +
`"prebuilds::execute(args, &client, out, err)"`. The test's actual contract
— pure delegation, no domain logic in the arm — is unchanged and still
enforced (the forbidden-string checks were left in place). `cli/cli.rs`
itself needed no change.

## Dependencies

`crates/libredev-cli/Cargo.toml` gains **one dev-dependency**:
`tokio-rustls = "0.26"`, mirroring gate 117's client pin, required by the
new gate-118 tests to dial real rustls servers from the rewired CLI
commands (the requirement explicitly asks for HTTPS/WSS coverage through
those commands). It is already vendored via `libredev-client`, so **no new
crates enter `Cargo.lock`** — only the `libredev-cli` dependency list
refreshes on the next `cargo` run, alongside gate 117's pending
`libredev-client` list refresh (rustls + 4 dev-dependencies).
`Cargo.toml` was outside the literal ownership list; it is test-only,
additive, and flagged here for the joint review. The servers build their
`rustls::ServerConfig` from rcgen DER APIs directly, so no
`rustls-pemfile` dev-dependency was needed on the CLI side.

## Tests written (NOT compiled, NOT run)

`libredev-cli/src/client.rs` (inline, extends the gate-112/117 module):

- `verbose_request_lines_route_through_the_installed_sink` — two `remote()`
  calls produce exactly two flushed, ordered lines in the sink; the scope
  restores the fallback on exit.
- `verbose_sink_capture_redacts_secret_shaped_paths` — `session_token`/
  `api_key` query values arrive as `[redacted]`; raw values never do.
- `quiet_runs_write_no_verbose_lines_anywhere` — `verbose == 0` captures
  nothing.
- `without_an_installed_sink_the_fallback_path_keeps_working` — the
  fallback never turns a request into an error (bytes-on-real-stderr is
  pinned by the subprocess integration test; unit tests cannot capture the
  harness' own stderr).

`libredev-cli/tests/gate118_verbose_injected_stream.rs` (new):

- `injected_stderr_captures_per_request_verbose_lines_without_duplicates` —
  `--verbose logout`: debug block + exactly one request line in the
  injected buffer, one recorded request, no token value.
- `quiet_runs_never_emit_request_lines`.
- `verbose_flag_beats_environment_and_the_legacy_alias_stays_honest` —
  `-vv` over `LIBREDEV_VERBOSE=1`; honored `CODER_SESSION_TOKEN` reported
  as source `environment` with its deprecation notice, value never shown.
- `deployment_userinfo_password_is_redacted_in_the_injected_stream` —
  `admin:hunter2@` renders as `admin:[redacted]@`.
- `process_stderr_fallback_when_no_stream_is_installed` — self-spawned
  child calls `remote()` outside any sink scope; exactly one redacted line
  on real process stderr, sink and fallback mutually exclusive.
- `every_targeted_call_site_builds_through_the_seam` — source pin: zero
  `libredev_client::Client::new(` remain in `lib.rs`/
  `external_workspaces.rs`; five + one `typed_client` call shapes present.
- `rewired_typed_commands_trust_a_private_ca_over_https` — real rustls
  server (rcgen CA + CA-signed `localhost` leaf, the `client_tls.rs`
  shape): `users oidc-claims` **and** `publickey` complete end-to-end with
  `--client-tls-ca-file`.
- `default_roots_are_unchanged_when_no_bundle_is_configured` — the same
  command without the flag fails at the handshake, credential-safe.
- `a_foreign_bundle_replaces_and_does_not_merge_the_default_roots` —
  foreign-only bundle rejected on the wire (no hidden additive roots).
- `an_unusable_bundle_fails_locally_before_any_wire_traffic` — garbage and
  missing bundles: exit 1, contents/credentials unechoed, **zero TCP
  connections** counted by the fixture (CLI-layer half of
  "empty-bundle-trusts-nothing"; the SDK half stays pinned in
  `libredev-client/tests/client_tls.rs`).
- `typed_client_shares_the_single_resolved_policy_arc` — `Arc::ptr_eq`
  between the rewired command's client policy and `ctx.client_tls`.
- `wss_round_trip_through_the_rewired_seam` — full
  `evaluate_template_parameters_ws` round trip over WSS through the exact
  client the rewired commands build, verifying against the resolved bundle.
- `plain_http_typed_traffic_is_unaffected_by_the_bundle` — both rewired
  typed commands keep working over plain HTTP with the flag set.
- `version_install_metadata_handling_survives_the_rewiring_credential_free`,
  `unavailable_artifacts_still_refuse_without_exposing_urls`,
  `installation_help_and_command_tree_are_stable` — gate-115 surface pins
  (no Authorization on the public route, refusal shape, help text, hidden
  verbs parse).

No domain fakes were re-implemented: TLS fixtures mirror
`libredev-client/tests/client_tls.rs`; CLI harness mirrors the
gate-112/gate-117 files; wiremock stays plain-HTTP.

## Blockers / risks for the compile pass (none blocking)

1. `rcgen::Certificate::der()` and `KeyPair::serialize_der()` are used to
   build the CLI-side `ServerConfig` without `rustls-pemfile` (both verified
   against the vendored `rcgen-0.14.12` source, as is
   `Issuer::from_params`).
2. `rustls::ServerConfig::builder()`/`ClientConfig::builder()` in the new
   tests rely on the same single-provider/process-default assumption the
   gate-112 CLI tests already make (gate-117's report note applies
   unchanged).
3. The fallback subprocess test re-executes the test binary with
   `--exact`/`--nocapture` and an env marker (standard self-spawn pattern);
   it must run under the default libtest harness, which the workspace uses.
4. `tokio::task_local!` does not propagate into `tokio::spawn`ed children;
   documented as an accepted fallback (per-request lines from spawned
   futures land on process stderr, matching pre-gate-118 behavior).

## Required later validation (nothing executed in this pass)

1. `cargo check` / clippy / fmt (workspace + `-p libredev-cli`
   `-p libredev-client`) and the `Cargo.lock` refresh (CLI gains
   `tokio-rustls` as a dev-dependency, client keeps its gate-117
   additions; no new lock crates expected).
2. `cargo test -p libredev-client --test client_tls`;
   `cargo test -p libredev-cli` — the inline `client::tests`,
   `gate117_client_custom_ca`, `gate112_cli_identity`, gate-115 help/
   installation tests, `gate94_cli_registration` (updated expectation), and
   the new `gate118_verbose_injected_stream`.
3. Local TLS smokes: a private-CA typed command (e.g. `users oidc-claims`
   or `publickey`) with `--client-tls-ca-file` against a throwaway-CA
   server now that dispatch is rewired, plus one public-CA check with the
   flag set to confirm replacement roots no longer trust public anchors.
4. Joint 112/117/118 review: this report's six-site table replaces the
   handoff table in `reports/client-custom-ca-seam.md`; the seam's
   "ignored until wired" expectations are now live dispatch behavior and
   stay open until the suites above execute green.

## Follow-ups

1. If a command ever streams verbose progress through a spawned task, that
   task should be entered with `with_verbose_sink` explicitly (one-line
   change at the spawn site) rather than widening the task-local to the
   process.
2. Optional mid-run flush points could interleave drained lines earlier in
   injected-stream runs (e.g. before interactive prompts); deferred —
   capture completeness and no-duplication are the contracts under test.
3. Gate-112's remaining items stand unchanged: ANSI/color wiring, and a
   `with_cookies_with_tls` constructor if a cookie-jar flow needs private-CA
   verification end to end.
