# SMTP client-certificate authentication — domain lane

Date: 2026-12-24

## Scope and current state

This lane implements the SMTP client-certificate domain and the transport seam
without registering new deployment configuration. It was implemented
independently; the Coder SMTP/TLS behavior was used only as a behavioral
reference. No Coder/Enterprise source or generated file was copied or edited.

The existing `libredev-config::SmtpConfig` still has only host, port, AUTH,
from, STARTTLS, TLS hostname, and CA settings. In particular, this lane did
**not** edit `crates/libredev-config/src/lib.rs`, `boot.rs`, CLI registration,
client exports, OpenAPI files, migrations, or authorization code.

`SmtpChannelConfig` deliberately keeps its existing shape. Adding certificate
fields to that struct would require changing unrelated struct literals in
other lanes. Instead, `SmtpChannel` has an optional
`SmtpClientCertificatePair`, populated through `new_with_client_identity` or
`with_client_identity`. Existing `SmtpChannel::new` callers retain the original
no-client-auth behavior.

## Files changed

- `crates/libredev-notify/src/mtls.rs` (new)
  - `SmtpClientCertificate`, `SmtpClientPrivateKey`, and
    `SmtpClientCertificatePair` provide PEM/file construction, optional-pair
    representation, presence validation, strict PEM parsing, and
    certificate/private-key consistency validation.
  - `SmtpClientPrivateKey` overwrites its byte buffer on drop and redacts both
    Debug and Display. Certificate, pair, parsed identity, TLS config, and TLS
    transport Debug implementations do not dump key material.
  - `MtlsError` contains only static, non-secret messages. PEM parser, rustls,
    I/O, path, and key bytes are not interpolated into errors.
  - `smtp_tls_config` loads native roots first, adds the optional custom CA,
    retains normal rustls server/hostname verification, and installs a pair
    with `with_client_auth_cert`. `None` uses `with_no_client_auth` exactly as
    the old transport did.
  - `SmtpTlsConfig` is the configuration-crate-independent factory seam.
    `SmtpTlsTransport` is the focused verified STARTTLS connector seam; it
    retains the selected `ServerName` and has no plaintext fallback.
- `crates/libredev-notify/src/mtls/tests.rs` (new)
  - Loopback-only P-384 PKI and SMTP STARTTLS fixtures. No external SMTP
    provider and no database are used.
  - Covers successful mutual TLS and SMTP delivery; missing certificate;
    missing key; mismatched pair; malformed certificate/key PEM; untrusted
    server and client certificates; hostname mismatch; native/custom root
    preservation; mandatory STARTTLS (including refusal to ignore an identity
    on plaintext); existing no-pair compatibility; file-based pair adaptation;
    and password/private-key non-disclosure in Debug and errors.
- `crates/libredev-notify/src/transports.rs`
  - Carries the optional identity separately from `SmtpChannelConfig`.
  - Routes STARTTLS through `SmtpTlsTransport` and the shared TLS factory.
  - The existing network send routine is crate-visible as `send_smtp` so the
    loopback fixtures can test it without a database. `SmtpChannel::deliver`
    still calls `ensure_delivery_allowed` before any network I/O; `send_smtp`
    is not a public bypass.
- `crates/libredev-notify/src/lib.rs`
  - Exports the new mTLS module and its public domain/factory types.

No `Cargo.toml` change was needed: rustls, rustls-pemfile, tokio-rustls,
rcgen, tempfile, and the existing test dependencies were already present.

## Exact queued configuration/transport handoff

### Gate 86: configuration registration (not done here)

Add these exact optional path settings to `SmtpConfig` in
`crates/libredev-config/src/lib.rs`, both defaulting to `None`:

```rust
pub client_cert_file: Option<PathBuf>,
pub client_key_file: Option<PathBuf>,
```

Register their environment/config sources in that same gate using
`LIBREDEV_SMTP_CLIENT_CERT_FILE` and `LIBREDEV_SMTP_CLIENT_KEY_FILE`, and
validate that the pair is either both absent or both present and non-empty.
Do not put private-key PEM contents into config Debug, TOML/JSON rendering,
audit, or support output. Gate 85 owns any CLI flag/registration changes; this
lane did not touch those files.

At the composition boundary, adapt the paths without logging their contents:

```rust
let identity = libredev_notify::SmtpClientCertificatePair::from_optional_files(
    smtp.client_cert_file.as_deref(),
    smtp.client_key_file.as_deref(),
)
.map_err(|error| BootError::Notification(error.to_string()))?;
if let Some(pair) = &identity {
    pair.validate()
        .map_err(|error| BootError::Notification(error.to_string()))?;
}
```

The boot mappings above are safe because `MtlsError` displays only static
messages. The verified-email lane should use its existing secret-free API
error mapping rather than introducing a new error payload.

`from_optional_files(None, None)` returns `None`, preserving no-client-auth
mode. If only one path is present, it returns an incomplete pair and
`validate` reports `MissingCertificate` or `MissingPrivateKey` rather than
silently dropping client authentication. PEM-based callers can use
`from_optional_pem` instead.

### Boot and verified-email call sites (not done here)

1. In `crates/libredev-server/src/boot.rs`, at the existing SMTP channel
   construction around lines 625–642, build the existing
   `SmtpChannelConfig` unchanged. When the adapted identity is `Some(pair)`,
   use `SmtpChannel::new_with_client_identity(store, config, pair)`; when it is
   `None`, use the existing `SmtpChannel::new(store, config)`. Do not reveal
   the key while mapping configuration.
2. Apply the same choice in
   `crates/libredev-server/src/users/email_change.rs` at the existing
   `SmtpChannel::new` construction around lines 521–536, so verified-email
   challenges use the same identity. Lifecycle/template notifications use the
   boot-registered dispatcher channel and therefore need only the boot change.
3. Audit any other `SmtpChannel::new` construction before enabling the new
   config fields. The transport itself is already wired to present the
   optional pair during STARTTLS; no further `transports.rs` change is needed
   for that integration.
4. Keep `start_tls`, `tls_server_name`, and `ca_file` mapping unchanged. A
   missing STARTTLS advertisement remains a permanent refusal, and untrusted
   certificates/hostname mismatches remain handshake failures. Never add a
   plaintext fallback when a pair is configured.

## Verification status and required later validation

**Write-only lane:** no compilation, build, test, formatter, generator,
migration, commit, push, deploy, or external SMTP contact was performed.
Compilation and tests remain required.

Run the focused notify unit/TLS tests and existing SMTP/STARTTLS tests, then
check/clippy/format:

```text
cargo test -p libredev-notify --lib mtls::tests
cargo test -p libredev-notify --test notify starttls
cargo check -p libredev-notify
cargo clippy -p libredev-notify --all-targets
cargo fmt --all -- --check
```

After the queued config integration, also run the focused server boot and
verified-email tests. Any failure must be investigated without weakening
certificate verification, STARTTLS enforcement, or secret redaction.
