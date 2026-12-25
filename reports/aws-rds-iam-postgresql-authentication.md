# AWS RDS IAM PostgreSQL authentication domain workflow

## Scope and status

This lane implements the database-domain and connector seams only. It does not
register configuration or CLI flags, construct the server's AWS signer, or
replace the existing SQLx `PgPool` constructor.

Changed files:

- `crates/libredev-db/src/aws_iam.rs` (new): closed authentication mode, RDS
  request/token types, signer and generator abstractions, credential selection,
  expiry handling, and redacted support metadata.
- `crates/libredev-db/src/pool.rs`: password-default `auth_mode`, URL-redacted
  `Debug`, an explicit stock-pool AWS-mode refusal, and the generic
  `ConnectionFactory` / `RefreshingConnectionConnector` lifecycle seam.
- `crates/libredev-db/src/lib.rs`: public module and type exports.
- `crates/libredev-db/tests/aws_iam.rs` (new): mock-only signer/factory tests.
- `reports/aws-rds-iam-postgresql-authentication.md` (this report).

`crates/libredev-db/Cargo.toml` is unchanged. The implementation uses the
standard library, the crate's existing `thiserror` dependency, and the existing
Tokio dev dependency for tests. No AWS SDK or live AWS dependency was added.

No files owned by Gate 86 or Gate 85 were edited. In particular,
`crates/libredev-config/src/lib.rs`, `crates/libredev-server/src/boot.rs`, and
the CLI registration files were left untouched.

## Domain behavior

### Closed mode and compatibility

`PostgresAuthMode` has exactly two variants:

- `Password`, with string representation `password` and used by `Default`.
- `AwsIamRds`, with string representation `awsiamrds`.

`FromStr` accepts only those two exact strings. Its error does not echo the
rejected input, since an input can itself be credential-shaped. `PoolConfig::new`
sets `auth_mode` to `Password`, so existing callers and an unset configuration
retain the current URL/password path.

`CredentialConnector::from_mode` validates the configuration boundary. AWS mode
without a request or signer returns `MissingRequest` or `MissingSigner`; it does
not convert the failure into password mode. The stock `PoolConfig::validate`
also returns `AwsIamRdsRequiresConnector` for AWS mode rather than allowing the
existing SQLx constructor to authenticate with a URL password.

### Fresh tokens and lifecycle refresh

`RdsTokenSigner` is the AWS-facing pluggable abstraction. `RdsTokenGenerator`
is the independent pool-facing abstraction. `SignerTokenGenerator` adapts a
signer to the generator trait, and a blanket implementation also lets a signer
be used directly as a generator. Neither trait mentions an AWS SDK type.

A signer returns an `RdsToken` containing the secret and its expiry. The
connector has no token cache:

- `for_new_connection` / `for_new_connection_at` generate a token for every new
  connection.
- `for_reconnect` / `for_reconnect_at` generate another token for every
  reconnect, even when the previous token is still valid.
- `refresh_if_needed` / `refresh_if_needed_at` generate a replacement when the
  current token is expired or within the configured refresh window (30 seconds
  by default). Before that window it returns `Ok(None)` and does not call the
  signer.
- Empty, expired, or refresh-window tokens are rejected with `RdsTokenError`;
  they are not silently replaced with a URL password.

`RefreshingConnectionConnector<F>` applies those operations at the connection
factory boundary. Its `connect` and `reconnect` methods always invoke the
credential selector, and its `refresh_if_needed` method invokes the factory only
when a replacement is required. A factory receives `ConnectionCredentials` for
that attempt. The factory error is deliberately opaque (`ConnectionFailed`) so
provider or driver text cannot accidentally disclose a token.

### Credential disclosure controls

`RdsToken` and `ConnectionCredentials` implement redacted `Debug` and `Display`
output. `CredentialConnector` and `RefreshingConnectionConnector` have custom
`Debug` implementations that omit the signer, request, factory, and token. The
only secret accessor is the explicitly named `RdsToken::expose_secret`, intended
for the connection factory; the connector never puts the result in a URL.

`SupportBundleMetadata` contains only the mode string and refresh-window
seconds. It contains no URL, request, signer, token, or connection credential.
The CLI support-bundle implementation was not changed in this lane; the queued
integration must use this projection (and the existing whole-bundle redactor)
and must not serialize runtime token objects.

## Why the stock SQLx constructor is intentionally not wired

The repository uses SQLx 0.9.1. In `sqlx-core/src/pool/inner.rs`, the pool
clones its stored connect options and calls `connect_options.connect()` for each
new physical connection. `sqlx-postgres/src/options/mod.rs` stores the password
inside `PgConnectOptions`, and the existing `libredev-db::connect` passes one
parsed `PgConnectOptions` to `connect_lazy_with`. `after_connect` runs only after
authentication, so it cannot supply the RDS password needed for that connection.

Consequently, simply adding a token to the current `PoolConfig` or calling the
existing `connect` would cache one token for all reconnects, or fall back to the
URL password. This lane therefore refuses that incomplete path and provides the
factory lifecycle seam instead of pretending that the existing `PgPool` is
IAM-aware.

## Exact queued config/boot/pool registration handoff

The config-integration lane should complete the following handoff without
weakening the refusal behavior:

1. **Gate 86 configuration registration**
   - Add `postgres.authentication_mode: Option<String>` with Gate 86 validation
     accepting only the exact strings `password` and `awsiamrds`; an absent value
     maps to `password`. Boot maps it through `PostgresAuthMode::from_str`, so
     no config/db dependency cycle is needed.
   - Keep the configuration representation free of runtime tokens.
   - Add `postgres.aws_region: Option<String>` as explicit signer input. AWS mode
     requires it; password mode ignores it. Do not put an RDS token in
     `postgres.url`.
   - In AWS mode require a credential-free PostgreSQL URL from which boot can
     derive hostname, port, and username. In password mode retain the existing
     credential-bearing URL behavior.
   - Gate 85/CLI registration remains a separate handoff and is not part of this
     change.

2. **Server boot construction**
   - In `crates/libredev-server/src/boot.rs`, map the validated mode to
     `libredev_db::PostgresAuthMode` and construct `RdsTokenRequest` from the
     credential-free URL plus region.
   - Supply a concrete production `RdsTokenSigner` from the server composition
     layer. Map provider failures to `RdsTokenError::SignerFailed` rather than
     forwarding provider text that may contain credentials.
   - Construct `CredentialConnector::aws_iam` (or `from_mode`) and pass it to the
     SQLx adapter described below. Password mode must continue through the
     existing `PoolConfig`/`connect` path unchanged.
   - Do not merely set `PoolConfig.auth_mode` and call the current `connect`:
     that intentionally returns `AwsIamRdsRequiresConnector` until the adapter
     is registered. The existing `pool_config` also calls `validate`
     unconditionally; the AWS branch must use `validate_bounds` instead (or
     branch before that helper), while the password branch keeps its current
     validation and connection path.

3. **SQLx pool/connector registration**
   - Add a SQLx adapter/pool-construction API in the later `libredev-db` pool
     lane. `PgPoolOptions` itself cannot accept this `ConnectionFactory` trait;
     implementing the trait alone does not wire it into `PgPool`. The adapter
     must own the refreshing connector and drive it for every physical connect,
     or use a SQLx API/version that supports dynamic connect options.
   - Implement `ConnectionFactory` for that adapter. For AWS mode it must build
     fresh `PgConnectOptions` for that attempt with the supplied token as the
     password, while keeping the token out of the URL and all logs/errors. For
     password mode it must preserve the existing URL options.
   - The SQLx pool builder must invoke `RefreshingConnectionConnector::connect`
     for the initial probe and every physical pool connection, and
     `reconnect` for replacement connections. It must not reuse a single
     `PgConnectOptions` containing a token across reconnects.
   - Before checkout/reconnect, use the current token's expiry with
     `RefreshingConnectionConnector::refresh_if_needed`; retire the old
     connection when a replacement is returned. Configure connection lifetime
     so it cannot outlive the token refresh window. The initial probe and SQLx's
     minimum-connection maintenance must use the same path.
   - Preserve the existing idle-bound and retry policy around that adapter.
     Call `PoolConfig::validate_bounds` for the adapter (not the stock
     `validate`, which intentionally refuses AWS mode), and add focused
     integration tests with a mock factory before enabling AWS mode in
     deployment configuration.

4. **Diagnostics handoff**
   - Include only `SupportBundleMetadata` in support output; never include
     `RdsToken`, `ConnectionCredentials::AwsIamRds`, signer internals, or a
     token-bearing URL. Keep the existing redactor as a second layer.
   - Log only the authentication mode and safe connection lifecycle events.

## Tests and required later validation

The new tests use a mock `RdsTokenSigner` and mock `ConnectionFactory`; they do
not contact AWS or PostgreSQL. They cover:

- default password compatibility;
- closed-mode parsing and incomplete AWS configuration;
- fresh signer invocation for each new connection and reconnect;
- refresh inside the expiry window and no refresh outside it;
- signer failure propagation without factory invocation or password fallback;
- redaction of token, credential, connector, error, URL debug, and support
  metadata output;
- stock pool refusal of AWS mode without the refreshing connector.

**No compilation, tests, formatting, AWS calls, or live-system commands were run
for this write-only lane.** Required later validation is:

```text
cargo test -p libredev-db --test aws_iam
cargo test -p libredev-db pool
cargo check -p libredev-db
cargo clippy -p libredev-db --all-targets
cargo fmt --all -- --check
```

After the queued SQLx/config/boot integration lands, also run the focused
server boot/pool integration tests and the support-bundle redaction tests.
