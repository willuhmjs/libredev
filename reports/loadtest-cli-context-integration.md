# Gate 136 — loadtest CLI context, stream, environment, and TLS integration

Date: 2026-12-25
Status: **WRITE ONLY — implementation and tests authored; NOT compiled, formatted, linted, executed, or operationally validated**. No Cargo/rustc/pnpm/test/build/compilation/generator/formatter/migration/network/live-system/commit/push/deploy/OpenAPI-SDK action was performed. Every test listed below was **written but not run**. No live scenario or measurement was produced.

## 1. Scope and starting gaps

The released gate-119/120/132/137 reports and current source were inspected. The starting loadtest dispatch passed only `LoadtestArgs`; clap `env` attributes read process-global state instead of the `Env` supplied to `libredev_cli::execute`; report rendering used process-global `println!`; and the already-resolved `Context::client_tls` did not reach either loadtest transport.

This lane changed only:

- the loadtest dispatch arm in `crates/libredev-cli/src/lib.rs`;
- `crates/libredev-loadtest/src/cli.rs`;
- the `RestDriver` construction block in `crates/libredev-loadtest/src/driver.rs`;
- gate-119's focused registration test and new gate-136 focused tests;
- this new report.

No command definition in `crates/libredev-cli/src/cli.rs`, manifest, lockfile, generated file, scenario logic, installer/verbose identity logic, ledger, `FEATURES_IMPLEMENTED.md`, or `continue.md` was edited. Gate-120's pre-existing `driver.rs`/`run.rs` work was preserved. In particular, no AgentControl lifecycle, measurement, payload-`seq` BLOCKED behavior, scenario cap, or cleanup code was changed; the driver edit is confined to `new` delegating to the additive `with_client` constructor and raw-transport construction.

## 2. Exact loadtest-owned context/runner API

`crates/libredev-loadtest/src/cli.rs` now owns the integration types, so `libredev-loadtest` does not depend on `libredev-cli` and no circular dependency or new rustls manifest edge was introduced.

```rust
pub struct LoadtestCliContext<'a> {
    pub url: Option<String>,
    pub token: Option<String>,
    pub stored_token: Option<StoredLoadtestToken>,
    pub metrics_url: Option<String>,
    pub build_digest: Option<String>,
    pub deprecation_notices: Vec<String>,
    pub driver_factory: Option<&'a LoadtestDriverFactory<'a>>,
    pub out: &'a mut dyn std::io::Write,
    pub err: &'a mut dyn std::io::Write,
}

pub struct StoredLoadtestToken {
    pub token: String,
    pub url: Option<String>,
}

pub type LoadtestDriverFactory<'a> = dyn Fn(
    &str,
    Option<&str>,
    TargetConfig,
    ChaosConfig,
) -> Arc<dyn LoadDriver> + 'a;

pub async fn run_cli_with_context(
    args: LoadtestArgs,
    context: LoadtestCliContext<'_>,
) -> Result<i32, CliError>;

// Existing entry point retained as a compatibility wrapper:
pub async fn run_cli(args: LoadtestArgs) -> Result<i32, CliError>;
```

Supporting input types are:

- `LoadtestEnv`: an owned `BTreeMap` snapshot with `from_process`, `with`, `get`, and canonical-first `resolve`;
- `ResolvedLoadtestEnv { value, deprecation_notice }`: returns a notice only when the deprecated alias actually wins that variable's resolution;
- `LoadtestDriverFactory`: called only after final URL/token/target resolution. It lets the CLI map its resolved TLS policy into the existing typed-client constructor and lets tests inject a fake driver without I/O.

`run_cli(args)` snapshots process env and supplies stdio, preserving the old call shape for direct callers. `run_cli_with_context` is the no-process-global path used by `libredev-cli`. All report lines now use `writeln!` on injected `out`; notices use injected `err`; stream and JSON write failures use `CliError::Io` and the root handled-error path.

### Unstable argument DTO detail

`LoadtestArgs::digest` is now `Option<String>` and the clap `default_value` was removed. This is necessary to distinguish an absent flag from an explicit `--digest unknown`; a string sentinel cannot honor flag precedence exactly. The runner applies the honest `unknown` fallback only after flag and environment layers. The command remains explicitly experimental/unstable, and the existing `run_cli(args)` function signature is retained. No other argument field changed shape.

All four environment-backed clap attributes (`--url`, `--token`, `--metrics-url`, and `--digest`) were removed. Final precedence is applied once in the runner: loadtest-specific values are resolved from the injected map in dispatch, standard `Context` resolution is retained, and canonical session/loadtest names are mapped into one final token layer. No clap process-environment read remains.

## 3. Dispatch mapping and precedence

The single `Command::Loadtest` arm still validates `ScenarioId` before constructing a driver, so an unknown scenario exits 2 without workload activity. Valid report codes pass through unchanged: 0 PASS, 1 FAIL, 2 BLOCKED. Configuration, credential-scope, missing-input, and output I/O errors use the root exit-1 path. Clap help/usage behavior remains 0/2.

The arm maps the existing CLI values as follows:

- **URL:** loadtest/global flag > `Context`'s resolved `LIBREDEV_URL` > `CODER_URL` > session URL > file `[target].base_url`. Root trailing slashes are normalized consistently with `libredev_client::Client`.
- **Explicit token:** loadtest/global flag > canonical `LIBREDEV_TOKEN` or `LIBREDEV_SESSION_TOKEN` > deprecated `CODER_SESSION_TOKEN` or `CODER_TOKEN` > file/default absence. Canonical variables win over either deprecated alias. The loadtest-specific alias notice is emitted only if that alias is selected; standard session alias notices remain on the existing common dispatch path, exactly once.
- **Stored token:** carried separately as `StoredLoadtestToken`. It is used only when its issuing URL equals the final normalized loadtest URL. A local `--url` or file-target mismatch returns `CliError::CredentialIsolation` before driver construction or network I/O. Explicit flag/env credentials retain their existing explicit-scope meaning. Matching stored sessions continue to work, including root-slash/default-port/host-case normalization.
- **Metrics URL:** flag > `LIBREDEV_LOADTEST_METRICS_URL` > `CODER_LOADTEST_METRICS_URL` > file target.
- **Digest:** flag (including explicit `unknown`) > `LIBREDEV_LOADTEST_BUILD_DIGEST` > `CODER_LOADTEST_BUILD_DIGEST` > `unknown`.
- **Streams:** the existing dispatch `out`/`err` are moved into `LoadtestCliContext`; no loadtest report path calls `println!`/`eprintln!`.
- **Notices:** standard URL/session notices remain in the common path. Only loadtest-specific notices not already emitted there are carried in `deprecation_notices`, and the runner writes each once. Notice text contains variable names, never values.

The existing experimental/unstable help in `cli/cli.rs` and gate-137 BuildInfo/verbose identity code were not edited. Loadtest text and result JSON now redact the resolved bearer, credential-shaped query values, bearer strings, and URL userinfo passwords after the run has finalized measurements and verdicts. Redaction is presentation-only; the driver used the original configuration.

## 4. Exact TLS construction and allocation contract

The additive constructor is:

```rust
impl RestDriver {
    pub fn with_client(
        client: libredev_client::Client,
        token: Option<&str>,
        target: TargetConfig,
        chaos: ChaosConfig,
    ) -> Self;
}
```

`RestDriver::new(base_url, token, target, chaos)` keeps its existing signature and constructs the same default typed client before delegating to `with_client`, preserving gate-120 callers.

The dispatch factory waits until final loadtest configuration is known, then calls:

- `libredev_client::Client::with_tls(base_url, token, ctx.client_tls.clone())`, or
- `Client::anonymous_with_tls(base_url, ctx.client_tls.clone())`.

Those existing gate-117 constructors retain the reviewed `Arc<rustls::ClientConfig>` for the typed client and its existing WebSocket connector seam. `RestDriver::with_client` reads `client.tls_policy()` and installs `config.as_ref().clone()` into the independent raw reqwest builder used for SSE, agent API, and metrics traffic.

The precise claim is **one reviewed policy and root store at every transport**, not one allocation everywhere:

- the typed client retains the original policy `Arc`;
- its existing WebSocket connector receives an `Arc` clone;
- reqwest receives a cloned `ClientConfig` value with the same reviewed contents/replacement roots because its preconfigured-backend seam requires that value;
- no `Arc::ptr_eq` claim is made for reqwest's internal allocation.

Without a custom policy, the existing default-root constructors and raw default reqwest builder remain in use. No roots are merged or re-parsed in the loadtest crate.

## 5. Focused tests written (NONE RUN)

### `crates/libredev-loadtest/src/cli.rs` inline tests

1. `injected_env_prefers_canonical_then_alias_and_notices_only_the_winner` — canonical/alias resolution and value-free, single notice behavior.
2. `credential_scope_comparison_normalizes_root_slash_case_and_default_ports` — stored-credential URL matching and invalid-url refusal.
3. `redaction_covers_tokens_query_credentials_and_url_userinfo` — exact token, query, bearer, and userinfo redaction.

### `crates/libredev-cli/tests/gate136_loadtest_context_integration.rs` (new)

1. `loadtest_clap_flags_have_no_process_env_side_channel` — gate-119 experimental/unstable registration, no clap env side channel on all four flags, and gate-120 constructor source compatibility.
2. `process_env_cannot_override_the_injected_env` — launches an isolated child test binary with poisoned process env; no unsafe `set_var`/`remove_var` is used.
3. `injected_env_beats_process_env_and_injected_streams_capture_the_report` — child-side proof that injected URL/token/metrics/digest beat process values, injected streams capture text, the config hash uses injected metrics, the expected bearer is sent, and a blocked health check creates no workload.
4. `flags_beat_canonical_env_and_aliases_without_alias_notices` — flag URL/token/metrics/digest win over both env layers, including explicit `--digest unknown`, with no overridden-alias notices in the covered canonical-plus-alias setup.
5. `canonical_env_beats_alias_and_honored_aliases_notice_exactly_once` — canonical session auth beats `CODER_TOKEN`; alias-only URL/token/metrics/digest resolve with exactly one notice per honored alias and no token rendering.
6. `stored_token_never_follows_a_loadtest_local_url_override` — mismatched stored scope exits 1 before either HTTP server receives a request and writes no report or secret.
7. `stored_token_is_used_only_for_its_matching_normalized_url` — a matching stored session authenticates after root-slash normalization while its token stays out of text/JSON.
8. `context_runner_applies_flag_then_context_precedence_with_no_driver_io` — fake-factory proof of flag/context URL/token/metrics/digest precedence, injected out/err, blocked exit 2, cleanup rendering, and zero driver I/O.
9. `verbose_loadtest_preserves_gate137_identity_and_redacts_text_and_json` — exact shared BuildInfo identity/platform line, one diagnostic copy, no stdout debug contamination, and secret redaction in injected streams and JSON.

### `crates/libredev-cli/tests/gate136_loadtest_tls_integration.rs` (new)

1. `custom_ca_is_accepted_by_loadtest_constructor_and_cli_for_typed_and_raw_http` — a throwaway CA/local rustls fixture proves the typed request and independent raw reqwest/SSE request both reach the HTTP 503 layer with the custom root; real `--client-tls-ca-file` dispatch then honors the same bundle and stops after one health request.
2. `foreign_ca_is_refused_by_loadtest_constructor_and_cli_without_secret_leaks` — a different root causes typed and raw transport refusal before HTTP; real CLI dispatch produces an honest blocked report, zero HTTP requests, and no token/private-key leakage.

The fixture's `Arc::ptr_eq` assertion covers only the typed client's retained policy. Wire behavior, not allocation identity, proves reqwest's cloned policy.

### Gate-119/120/137 regressions

- Updated `crates/libredev-cli/tests/gate119_loadtest_cli_registration.rs` for the new context delegate and `Option<String>` digest while retaining its command-tree/help/scenario/exit/render/blocked-no-workload checks. Its blocked case now also asserts injected stdout.
- Existing `gate120_live_agent_control.rs` still calls `RestDriver::new` unchanged; no gate-120 test or scenario file was edited.
- Existing `gate137_cli_buildinfo_identity.rs` was not edited; the new loadtest verbose case exercises the same identity/redaction contract through the changed dispatch arm.

## 6. Static checks actually performed

Only read-only source/diff/status inspection, content searches, and `git diff --check` on owned tracked Rust files were performed. The tracked-file whitespace check reported no errors; focused searches found no trailing whitespace in the new files. These are not compilation, lint, formatting, test, or live-validation results.

## 7. Joint 119/120/136 validation handoff (DEFERRED)

No command below was executed. An authorized validation lane should first review concurrent gate-117/118/120/132/137 changes and the gate-135 report's stale lockfile package-edge blocker; any lock refresh requires separate authorization and must not be treated as part of this lane.

1. Compile all targets and run the loadtest unit tests:
   - `cargo check -p libredev-loadtest -p libredev-cli --all-targets`
   - `cargo test -p libredev-loadtest --lib cli::tests`
2. Run the focused registration/context/TLS/identity suites:
   - `cargo test -p libredev-cli --test gate119_loadtest_cli_registration --test gate136_loadtest_context_integration --test gate136_loadtest_tls_integration --test gate137_cli_buildinfo_identity`
3. Run joint transport and AgentControl regressions:
   - `cargo test -p libredev-loadtest --test gate120_live_agent_control`
   - `cargo test -p libredev-client --test client_tls`
   - `cargo test -p libredev-cli --test gate117_client_custom_ca --test gate118_verbose_injected_stream`
   - In particular, retain gate-117's real WSS coverage: gate 136 proves policy construction and typed/raw HTTP behavior but does not independently claim a new loadtest WebSocket live measurement.
4. Run the complete `cargo test -p libredev-loadtest` and `cargo test -p libredev-cli` suites, then authorized Clippy and formatting checks. Review any formatter output separately; no formatter was run here.
5. Exercise both global-before-subcommand and loadtest-local flag positions, canonical/alias combinations, matching/mismatched stored sessions, explicit `--digest unknown`, broken injected streams, custom/foreign CA bundles, and stamped/unstamped gate-137 builds.
6. Only with separate environment authorization, smoke `libredev loadtest --help` and authorized local scenarios. Registration and mock/TLS fixtures are not operational proof. Gate-120 payload completeness remains intentionally BLOCKED where real payloads have no `seq`; no live scalability, cleanup, or AgentControl measurement is claimed by gate 136.
