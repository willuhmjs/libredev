# Gate 86: deployment security configuration integration

Status: **implemented as a write-only lane — NOT compiled or executed.**
No cargo/rustc/pnpm run, no tests executed, no generation, no migrations, no
commit, no push. Everything written here still requires the normal
compile + test + review pass.

This lane applied the four queued handoffs from the domain lanes
(`reports/oidc-pki-jwt-client-assertions.md`,
`reports/aws-rds-iam-postgresql-authentication.md`,
`reports/smtp-client-certificate-authentication.md`,
`reports/additive-csp-policy-configuration.md`) as the single
config → boot → pool/transport/middleware registration surface. The four
frozen domain modules (`oidc/pki.rs`, `libredev-db/src/aws_iam.rs`,
`libredev-notify/src/mtls.rs`, `middleware/csp.rs`) were not touched.

## Files changed

Configuration (`libredev-config`):

- `crates/libredev-config/src/lib.rs` — the four registrations:
  - `HttpConfig.additional_csp_policy: Vec<String>`
    (env `LIBREDEV_HTTP_ADDITIONAL_CSP_POLICY`, flag
    `http-additional-csp-policy`, TOML `http.additional_csp_policy`,
    comma list via `parse_strings`). `validate` refuses only structurally
    empty entries; the additive grammar stays owned by
    `middleware::csp` (boot composes once).
  - `PostgresConfig.authentication_mode: Option<String>` +
    `PostgresConfig.aws_region: Option<String>` (env
    `LIBREDEV_POSTGRES_AUTHENTICATION_MODE` /
    `LIBREDEV_POSTGRES_AWS_REGION`). The env/flag binding enforces the
    closed set (`password` | `awsiamrds`, trimmed) so a typo can never
    silently fall back to passwords; `validate` (TOML backstop) repeats the
    closed set without echoing the rejected value, requires `aws_region` in
    AWS mode, and requires a credential-free URL in AWS mode: no URL
    password, and a username (the RDS `DBUser` source). Password mode keeps
    the existing credential-bearing URL behavior untouched.
  - `OidcConfig`: six new fields — `client_key_file`, `client_cert_file`
    (paths only; PEM bytes never enter TOML/env/`Debug`/audit/support
    surfaces), `assertion_subject`, `assertion_kid`, `assertion_x5t`,
    `assertion_lifetime_secs` — with the credential matrix in `validate`:
    empty secret alone still refuses (message now names
    `client_key_file`), secret + key refuse as mutually exclusive, a
    certificate requires its key, assertion mode requires an explicit
    non-empty `flow_cookie_key` (no ephemeral flow-key fallbacks),
    `assertion_x5t` is the closed set `none`/empty/`sha1`/`sha256` with a
    certificate required for thumbprints, and
    `assertion_lifetime_secs ∈ 1..=300` (mirrors
    `pki::AssertionParams::validate`).
  - `SmtpConfig.client_cert_file` / `client_key_file` (paths only):
    `validate` refuses half-configured pairs and empty paths, so client
    authentication can never be silently dropped.
  - All new bindings follow the engine's naming contract
    (`LIBREDEV_<FLAG>`, enforced by `canonical_env_names_derive_from_flags_…`),
    and the gate-94 CLI surface picks the flag names up automatically from
    `flag_names()` — no CLI file was edited here.
- `crates/libredev-config/tests/deployment_security_config.rs` (new) —
  focused registration tests: defaults, TOML/env/flag loading of every new
  key, the closed-set refusal at the binding boundary, the AWS-mode
  validation matrix (including no URL-echo on refusal), the OIDC credential
  matrix, the SMTP pair rule, the empty-CSP-entry rule, and a
  paths-are-visible/secrets-stay-masked redaction boundary over `Debug` and
  `to_toml_string()`.

Database (`libredev-db`) — pool lane registration only:

- `crates/libredev-db/src/pool.rs`:
  - `ConnectorError::Sqlx(sqlx::Error)` added (with `ConnectionFailed`
    kept) so SQLx-backed factories preserve the existing `is_retryable`
    classification; the enum lost its `Clone`/`Copy`/`PartialEq`/`Eq`
    derives as a consequence (only construction/matching sites exist, all
    compatible).
  - `PoolError::Connector(#[from] ConnectorError)` and
    `PoolError::RefreshingAdapterAwsOnly` added.
  - `SqlxPgConnectionFactory` implements the existing `ConnectionFactory`
    trait: every attempt gets a fresh `PgConnectOptions` clone with the
    attempt's token as the password (`options_for` is the single boundary
    where a token leaves `RdsToken`); password credentials keep the base
    options byte-identical; the token never enters a URL, error, log, or
    the factory's `Debug`.
  - `RefreshingConnectionConnector` gained `connect_with_credentials_at`
    and a `factory()` accessor (pool.rs is this lane's file; the aws_iam
    domain module is untouched).
  - `connect_refreshing(config, connector)`: the AWS-mode pool builder.
    It refuses non-AWS connectors, calls `validate()` on the connector and
    `validate_bounds()` on the config (never the stock `validate`, which
    intentionally returns `AwsIamRdsRequiresConnector` — that stock refusal
    is still asserted by tests), probes through
    `RefreshingConnectionConnector::connect_with_credentials_at` under the
    identical retry policy as stock `connect` (fresh token generated per
    attempt, permanent SQLSTATE = one attempt, credential errors return
    immediately), builds the pool with the probe token's options, spawns
    the existing idle-bound reaper unchanged, and spawns a rotation task.
  - Token rotation uses the one sanctioned dynamic-options seam in SQLx
    0.9.1 (`Pool::set_connect_options`): before the current token enters
    its refresh window (`CredentialConnector::refresh_if_needed_at`, window
    read via `support_bundle_metadata().refresh_before_seconds`), the task
    swaps in fresh token-bearing options, so every later physical
    connection (lazy open, minimum-connection maintenance, post-lifetime
    reconnect) authenticates outside the refresh window. `max_lifetime` is
    clamped inside the probe token's usable window (one-second floor) so
    connections retire while rotation is active. The task exits on
    `close_event` (same seam as the idle reaper) and signer failures keep
    the previous options with a 1 s tick — never a password fallback,
    never a token in the warning text.
  - In-module tests (written, never compiled): stock refusal intact,
    adapter refusals before I/O, one-fresh-token-per-attempt against the
    socket harness, permanent-28P01 one-attempt parity with stock,
    signer-failure fast refusal with no socket and no token in the error,
    factory base-immutability, `clamped_max_lifetime` and `rotation_wait`
    window arithmetic, credential-free support projection.
- `crates/libredev-db/src/lib.rs` — re-exports `SqlxPgConnectionFactory`
  and `connect_refreshing`.

Server (`libredev-server`):

- `src/boot.rs`:
  - `BootError::Csp(#[from] CspError)` and `BootError::PostgresAuth(String)`
    (message always credential-free).
  - `assemble_with` parses `AdditiveCspPolicy::new(deployment.http.
    additional_csp_policy)` right after `deployment.validate()?` and, when
    non-empty, pre-validates both request-time compositions
    (`compose_csp(CSP, …, Dashboard)` and
    `embedded::csp_with_inline_hashes_and_additions`). Any refusal aborts
    boot — never logged-and-continued. The validated projection lands in
    `AppState::csp_additions`; empty stays `None` so the emitted header is
    byte-identical.
  - SMTP registration at both call sites: `boot` (dispatcher channel) and
    `users/email_change.rs` (challenge channel) now build
    `SmtpClientCertificatePair::from_optional_files(cert, key)?` +
    `pair.validate()?` and choose `SmtpChannel::new_with_client_identity`
    vs `new`. `transports.rs` needed no change. `MtlsError` (static,
    credential-free) maps into `BootError::Notification` / `ApiError`.
  - `connect_pool` branches on `PostgresAuthMode::from_str(authentication_
    mode or "password")`: password mode keeps the untouched
    `pool_config()` + `connect()` path; AWS mode derives
    `RdsTokenRequest(region, hostname, port, username)` from the
    credential-free URL + region (defensive re-check with honest,
    credential-free errors), sets `validate_bounds`, and calls
    `connect_refreshing`.
  - `AwsCliRdsTokenSigner` (composition-layer production signer): shells out
    to `aws rds generate-db-auth-token` via `spawn_blocking`, wraps stdout
    into `RdsToken` with expiry read from the token's own `X-Amz-Date` +
    `X-Amz-Expires` claims, and maps every failure to
    `RdsTokenError::SignerFailed` without ever logging/echoing CLI output
    (it can contain the signed token). The binary is fixed to `aws` on
    `PATH`: an unregistered `LIBREDEV_*` env override would itself refuse
    the boot, and the CLI's own configuration rides its standard `AWS_*`
    environment.
  - Boot tests (written, never compiled): AWS setup refusals/bounds, the
    password path unchanged, presigned-token expiry parsing, and the exact
    boot CSP sequence (empty ⇒ byte-identical baseline, origin widening
    accepted on both classes, `frame-src 'none'` composition refused,
    keywords/directives refused by the parser).
- `src/lib.rs` — `AppState.csp_additions: Option<AdditiveCspPolicy>` field
  (`None` in `with_options`, installed by boot).
- `src/router.rs` — `base_router` installs `Extension(AdditiveCspPolicy)`
  exactly like the existing conditional `Extension(HstsPolicy)` layer: only
  when the boot-validated projection is present. `request_csp` (frozen)
  already consumes it.
- `src/oidc/handlers.rs` — constructor registration at the single
  `OidcService::new` site: PEM files read once at route assembly, mapped
  through `pki::resolve_client_credential` (single matrix), routing to
  `OidcService::new_with_client_assertions` vs `new`; defensive guards for
  the assertion-mode flow-cookie requirement and the `assertion_x5t`
  closed set; all refusals mount no routes with static error logs (config
  `validate` refuses the boot first on the durable path). No PEM bytes are
  ever logged.
- `tests/deployment_security_registration.rs` (new) — router gate: empty
  additions ⇒ header byte-identical to `security_headers::CSP`; an
  installed projection widens `script-src` while keeping the baseline, per
  state.
- `src/middleware/timeouts.rs` — the only incidental edit: two existing
  `HttpConfig { … }` test literals gained `..HttpConfig::default()`
  because the new `additional_csp_policy` field made them non-exhaustive.

## Invariants held

- The gate-86 middleware-synced policy latch, gate-82/84 boot wiring, the
  stock `connect()` password path, and the idle reaper are untouched.
- PEM/key material and RDS tokens exist only as paths in configuration and
  as opaque wrapped types at runtime; nothing token- or PEM-shaped enters
  `Debug`, TOML rendering, provenance, logs, errors, or support output.
- The additive CSP empty list is byte-identical at both the config default
  and the router projection level; malformed input refuses boot.
- `PoolConfig::validate()`'s AWS refusal (`AwsIamRdsRequiresConnector`) is
  preserved as a deliberate tripwire; the adapter is the only sanctioned
  AWS path and is pinned by tests to still fail the stock validate.

## Blockers / deferred (exact)

1. **Compilation and tests were not run** (lane rule). Every file above
   must pass `cargo check`/`cargo test` (notably the `ConnectorError`
   derive relaxation, `connect_refreshing`'s borrow patterns, and the new
   test files) and clippy before merge.
2. **CLI flag registration (gate 94/85)** still owns exposing the new flag
   names in the CLI help surface; `flag_names()` already includes them and
   `cli/cli.rs` builds from that inventory, so no code blocker is expected.
3. **Signer choice**: the workspace has no AWS SDK dependency; the
   composition-layer signer shells out to the official AWS CLI (documented
   above). If a first-party SigV4 signer is later preferred, replace only
   `AwsCliRdsTokenSigner`; everything downstream consumes the frozen
   `RdsTokenSigner` seam. Deployments using it need the AWS CLI plus a
   resolvable `AWS_*` credential chain on the server host.
4. **Pool adapter mechanics**: the handoff's "drive the connector for every
   physical connect" is implemented through its sanctioned alternative —
   the SQLx 0.9.1 dynamic connect-options seam (`Pool::set_connect_options`
   rotation before each refresh window) plus probe-via-connector and the
   clamped `max_lifetime`. SQLx 0.9.1 offers no hook to intercept
   pool-internal physical connects; a hook-capable SQLx or deadpool adapter
   would tighten this further.
5. **Surface review**: the public API delta is additive
   (`SqlxPgConnectionFactory`, `connect_refreshing`, two `PoolError`
   variants, one `ConnectorError` variant that removes trait impls,
   `AppState::csp_additions`, new config fields) — exact schema/doc surface
   deferred to the surface review, as with prior lanes.
