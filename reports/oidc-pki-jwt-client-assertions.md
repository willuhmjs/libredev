# OIDC PKI/JWT client-assertion authentication — domain lane

Date: 2026-12-24

## Scope and current state

This lane implements OIDC `private_key_jwt` client authentication — OAuth
client authentication with JWT bearer assertions (RFC 7521 §3, RFC 7523) over
an operator-enrolled RSA key, RS256-signed — as the domain module plus the
provider injection seams, **without registering new deployment
configuration**. It was implemented independently; Coder's
`--oidc-client-key`/`--oidc-client-cert` and `coderd/oauthpki` behavior was
used only as a behavioral reference. No Coder/Enterprise source or generated
file was copied or edited.

The existing OIDC `client_secret` flow is byte-compatible at every layer:
`ProviderSettings` keeps its exact field list (all existing struct literals
compile), `OidcProvider` gained only a defaulted trait method, and
`ProviderError` gained only an additive variant. Assertion mode is reachable
exclusively through the two new constructors
(`OpenidConnectProvider::new_with_client_assertion`,
`OidcService::new_with_client_assertions`), which refuse a non-empty
`client_secret` outright — the two client credentials are mutually exclusive
and pairing them would leak assertion-mode deployments back into Basic
authentication.

This lane did **not** edit `crates/libredev-config/src/lib.rs`, `boot.rs`,
`crates/libredev-cli/src/lib.rs` or `cli.rs`, `crates/libredev-client`
exports, generated files, the OpenAPI surface/inventory, migrations, or any
other lane's files. No `Cargo.toml` change was needed: the server crate
already declares `rsa = { version = "0.10", features = ["pkcs1v15"] }`,
`x509-parser = "0.18"`, `ring`, `sha2`, `base64`, `hex`, `getrandom`,
`url`, `chrono`, `serde_json`, and `libredev-crypto` (OS entropy chokepoint),
and `wiremock` is already a dev-dependency.

## Files changed

- `crates/libredev-server/src/oidc/pki.rs` (new)
  - `ClientAssertionKey::from_pem` parses the operator PEM credential:
    a strict, self-written armor parser (stray text, unterminated blocks,
    non-base64 bodies, mismatched labels, empty bodies, and multi-key
    documents all refuse with static reasons; `ENCRYPTED PRIVATE KEY` is
    refused as unsupported), decoding PKCS#8 (`PRIVATE KEY`) or PKCS#1
    (`RSA PRIVATE KEY`) RSA keys via the `rsa` crate.
  - `ClientCertificate::from_pem` parses the optional client certificate
    chain (leaf must be DER-exact and RSA-bound) and exposes a log-safe
    subject+serial `summary()` plus `x5t_header()` for the certificate
    thumbprint headers (`x5t` SHA-1 / `x5t#S256` SHA-256 over the full DER,
    RFC 7515 §4.1.7/§4.1.8; SHA-1 usage is the thumbprint idiom, never a
    signature).
  - Key/certificate pairing is enforced by comparing the private key's
    re-encoded PKCS#1 public key byte-for-byte against the certificate
    SPKI payload (`PkiError::KeyCertificateMismatch`), so a stale pairing
    can never boot. `X5tMode` without a certificate is a configuration
    error, not a silently dropped header.
  - `ClientAssertionKey::mint` produces one single-use assertion per call:
    `iss` = client id, `sub` = optional configured subject override else
    the client id, `aud` = the discovered token endpoint URL (RFC 7523 §3),
    `iat`/`exp` within a bounded lifetime (default 120 s, hard cap 300 s via
    `AssertionParams::validate`), `jti` = 128 OS-CSPRNG bits (hex) so
    captured assertions cannot be replayed inside their window, and an
    optional `kid` header for providers that enrolled the key by id.
  - `resolve_client_credential` is the single boot-time entry point and
    enforces the mutual-exclusion matrix: secret+key → conflict; secret only
    → existing flow; key (± certificate) → assertion credential; neither →
    honest refusal; certificate without key → `MissingPrivateKey`.
  - Non-disclosure: `PkiError` payloads are static prose only;
    `ClientAssertionKey`, `ClientCertificate`, and `SignedAssertion` redact
    their `Debug`/`Display`. Unit tests assert a distinctive slice of the
    private PEM never appears in any error or `Debug` rendering, and that
    the minted signature never appears in `Debug`.
- `crates/libredev-server/src/oidc/provider.rs`
  - New `ClientAuth` enum (`ClientSecret` | `ClientAssertion(Arc<pki::
    ClientAssertionKey>)`), stored on `OpenidConnectProvider`; `new` keeps
    `ClientSecret`, new `new_with_client_assertion` rejects a configured
    secret. `Debug` renders only the auth mode, never credential bytes.
  - In assertion mode the `oauth2` layer is built with `secret: None`, so
    token calls never send HTTP Basic or a `client_secret` parameter;
    `exchange` and the new `refresh` inject
    `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`
    plus a freshly minted `client_assertion` (audience = the discovered
    token endpoint) via `add_extra_param`.
  - New `OidcProvider::refresh(&self, refresh_token)` trait method with a
    default honest `Configuration` failure (all existing scripted mocks keep
    compiling); the full `OpenidConnectProvider` implementation performs the
    RFC 6749 §6 grant with the same dial-time `validated_dial` SSRF pinning
    and assertion injection as `exchange`.
  - `id_token` verification was factored into a shared `token_set_from`
    helper preserving the previous behavior exactly for exchange (nonce
    required, `iat` skew, multi-audience `azp` rule); refresh accepts any or
    absent nonce and maps a missing refresh `id_token` to
    `TokenSet::id_token_claims = Value::Null` instead of fabricating
    success.
  - Additive `ProviderError::Assertion(String)` variant; the existing
    catch-all in `handlers::provider_error` maps it to the 503 envelope
    without touching `handlers.rs`.
- `crates/libredev-server/src/oidc/mod.rs`
  - `pub mod pki;` plus `OidcService::new_with_client_assertions`
    (mirrors `new`, delegating to the assertion provider constructor).
    `OidcSettings::from_deployment` is untouched — config mapping is the
    gate-86 handoff below.
- `crates/libredev-server/tests/oidc_pki.rs` (new)
  - Scripted-IdP integration tests whose token endpoint is a real
    verification oracle: it rejects anything whose RS256 signature does not
    validate under the enrolled key, whose `iss`/`sub`/`aud` differ from the
    wiring, whose lifetime exceeds the bounded window, whose `iat` is
    outside skew, or whose `jti` was already spent — so an end-to-end
    success proves the seam minted a cryptographically valid assertion.
    RSA keygen, hand-built self-signed X.509 DER (rcgen cannot mint RSA),
    and JWKS served at `jwks_uri` are test-local fixtures. Everything runs
    offline against wiremock; kill-path issuers are numeric literals so no
    DNS is touched. No live provider is ever contacted.
  - Coverage: code exchange sends one verified assertion with `sub` =
    client id, bounded lifetime, unique 128-bit `jti`, and zero secret
    (no param, no Basic header); refresh mints a second assertion with a
    fresh `jti` and honors the subject override; refresh tolerates a
    provider omitting the refresh `id_token`; `x5t` and `x5t#S256` headers
    equal the thumbprint over the full certificate DER (mismatched headers
    fail the exchange outright); the existing `client_secret` flow is
    unchanged (Basic on both grants, no assertion); assertion construction
    refuses a configured secret; a mismatched key/certificate pairing fails
    `resolve_client_credential` before any dial; kill-path issuers
    (169.254.169.254, 169.254.36.36, fe80::, 0.0.0.0, 224.0.0.1) are
    refused with `ProviderError::Discovery` "blocked" on both `exchange`
    and `refresh` before any socket opens; and a mid-exchange provider 500
    surfaces as an exchange error whose text, the provider `Debug`, and the
    wire log stay free of key material while proving one assertion (and no
    secret) was dispatched.
  - In-crate unit tests in `pki.rs` additionally cover: signature
    verification under the key's own public key; unique `jti` across mints;
    subject/`kid` trimming; lifetime bounds (0, negative, > cap refused,
    cap boundary accepted); blank issuer/audience refusal; foreign and
    EC-bound certificate mismatches; cross-swapped key/certificate
    documents; garbage/empty/unterminated/non-base64/mismatched-label PEM;
    encrypted and multi-key documents; trailing bytes after the leaf DER;
    thumbprint-without-certificate refusal; and the full resolution matrix.

## Exact queued configuration/boot handoff

### Gate 86: configuration registration (not done here)

1. Relax the required-secret validation: the OIDC section check in
   `crates/libredev-config/src/lib.rs` (around lines 4795–4797) currently
   errors with `oidc.client_secret is required when the [oidc] section is
   set` whenever `client_secret` is empty. Accept an empty secret when
   `client_key` (below) is configured; keep refusing "neither configured"
   (the boot resolution below re-checks this, but failing at config
   validation gives operators the better message).
2. Add to `OidcConfig` (`crates/libredev-config/src/lib.rs:1044`;
   `client_secret: SecretString` at ~1050):

   ```rust
   /// PEM RSA private key file for `private_key_jwt` (RFC 7523). Mutually
   /// exclusive with `client_secret`. Keep as a path, not inline PEM, so
   /// private material never enters TOML/env/Debug surfaces (private-key
   /// content must never reach config `Debug`, TOML/JSON rendering, audit,
   /// or support bundles).
   pub client_key_file: Option<PathBuf>,
   /// PEM client certificate chain file enrolled with the provider
   /// (optional; required only for `assertion_x5t` thumbprints).
   pub client_cert_file: Option<PathBuf>,
   /// Assertion `sub` override (default: the client id).
   pub assertion_subject: Option<String>,
   /// Assertion `kid` header (default: none).
   pub assertion_kid: Option<String>,
   /// `none` | `sha1` | `sha256` certificate thumbprint header (default `none`).
   pub assertion_x5t: Option<String>,
   /// Assertion lifetime seconds, 1..=300 (default 120; bounded by
   /// `AssertionParams::validate`).
   pub assertion_lifetime_secs: Option<i64>,
   ```

   Register matching environment sources (e.g.
   `LIBREDEV_OIDC_CLIENT_KEY_FILE`, `LIBREDEV_OIDC_CLIENT_CERT_FILE`) in the
   same gate.
3. Assertion mode must also require an explicit `oidc.flow_cookie_key`:
   `OidcSettings::from_deployment`
   (`crates/libredev-server/src/oidc/mod.rs:168–169`) derives the flow HMAC
   key from the client secret, and `flow::derive_flow_key` falls back to an
   ephemeral random key for an empty secret — with no secret, flow cookies
   would break across restarts and never validate across replicas. Gate 86
   (or the boot lane) should refuse to start assertion mode without the
   explicit key.

### Boot wiring (not done here — `boot.rs` is owned by another lane)

At the existing `OidcSettings::from_deployment` → `OidcService::new`
construction site:

```rust
use libredev_server::oidc::pki::{self, AssertionParams, X5tMode};

let key_pem = oidc.client_key_file.as_deref().map(std::fs::read).transpose()?;
let cert_pem = oidc.client_cert_file.as_deref().map(std::fs::read).transpose()?;
let params = AssertionParams {
    subject: oidc.assertion_subject.clone(),
    kid: oidc.assertion_kid.clone(),
    thumbprint: match oidc.assertion_x5t.as_deref() {
        None | Some("") | Some("none") => X5tMode::None,
        Some("sha1") => X5tMode::Sha1,
        Some("sha256") => X5tMode::Sha256,
        Some(other) => /* honest configuration refusal naming the value */ (),
    },
    lifetime_secs: oidc.assertion_lifetime_secs
        .unwrap_or(pki::ASSERTION_LIFETIME_DEFAULT_SECS),
};
match pki::resolve_client_credential(
    oidc.client_secret.expose().as_str(),
    key_pem.as_deref(),
    cert_pem.as_deref(),
    params,
)? {
    pki::ResolvedCredential::ClientSecret => OidcService::new(settings, ..)?,
    pki::ResolvedCredential::ClientAssertion(assertion_key) => {
        // `settings.provider.client_secret` must be empty here;
        // the constructor re-checks and fails otherwise.
        OidcService::new_with_client_assertions(settings, assertion_key, ..)?
    }
}
```

`resolve_client_credential` returns only static, operator-safe messages —
they can be surfaced in boot errors directly. Never log or echo the PEM
bytes.

### Later follow-ups (not this lane)

- Session-refresh callers: `OidcProvider::refresh` is implemented on the
  production provider but no handler/service call site consumes it yet; the
  `offline_access` re-authentication lane should call it and persist the
  rotated `refresh_token`/`refresh_expires_at` from `TokenSet`.
- If the config lane ever prefers inline PEM (e.g. from a secret manager),
  `ClientAssertionKey::from_pem` already takes `&[u8]` directly and the
  boot example only changes how the bytes are obtained.

## Validation still required (not run here — write-only lane)

No build, test, clippy, or format tooling was executed. Before merge, the
tree-wide validation matrix must include at least:

- `cargo fmt --all`
- `cargo clippy -p libredev-server --all-targets`
- `cargo test -p libredev-server --lib oidc::pki` (domain unit tests)
- `cargo test -p libredev-server --test oidc_pki` (scripted-IdP suite)
- `cargo test -p libredev-server --test oidc --test security_ssrf`
  (existing OIDC/mocks must stay green: `ProviderSettings` and the
  `OidcProvider` trait were changed only additively)
- `cargo check --workspace` (confirm no other lane's mocks break on the
  additive enum variant / defaulted trait method)
