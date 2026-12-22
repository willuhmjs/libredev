//! Plugin entry point: validate the go-plugin handshake, bind gRPC on
//! loopback, announce `1|6|tcp|<addr>|grpc|<cert>` on stdout, and serve until
//! `StopProvider`, stdin EOF (pipe stdin only), or a termination signal.
//!
//! Transport follows go-plugin's auto-MTLS contract, which `OpenTofu` and
//! Terraform both enable: when the launcher exports `PLUGIN_CLIENT_CERT`,
//! the plugin generates a one-session self-signed leaf (CN/SAN `localhost`,
//! client+server EKUs, as in go-plugin's `mtls.go`), serves TLS under a
//! client verifier rooted at that PEM (presented certificates verified,
//! presence optional; see `auto_mtls`), and announces its leaf's base64 DER
//! for the client to pin. A launcher that exports no
//! client certificate (none of the current ones) keeps the plaintext
//! channel; the listener is bound to `127.0.0.1` either way, so no peer
//! other than the launching process can reach it.

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use std::io::Write as _;
use std::process::ExitCode;

#[cfg(unix)]
use tokio::io::AsyncReadExt as _;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};

use terraform_provider_libredev::handshake::{
    self, announce_line, negotiate_app_protocol, validate_cookie,
};
use terraform_provider_libredev::proto::provider_server::ProviderServer;
use terraform_provider_libredev::service::LibredevProvider;

#[tokio::main]
async fn main() -> ExitCode {
    match serve().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // stdout belongs to the go-plugin handshake; diagnostics go to stderr.
            eprintln!("terraform-provider-libredev: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn serve() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    validate_cookie(std::env::var_os(handshake::MAGIC_COOKIE_KEY).as_deref())?;
    let offered = std::env::var(handshake::PROTOCOL_VERSIONS_ENV).ok();
    negotiate_app_protocol(offered.as_deref())?;

    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let (stop, mut stop_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

    // go-plugin orphan guard: only a pipe the client holds open tells us
    // anything when it closes. Terraform and OpenTofu attach /dev/null to
    // the plugin's stdin instead (go-plugin sets `cmd.Stdin` that way),
    // where read reaches EOF immediately after the handshake, so the guard
    // is installed for FIFO stdin only; other platforms rely on
    // StopProvider and signals.
    #[cfg(unix)]
    if is_pipe_stdin() {
        let stdin_stop = stop.clone();
        tokio::spawn(async move {
            let mut sink = Vec::new();
            let _ = tokio::io::stdin().read_to_end(&mut sink).await;
            let _ = stdin_stop.send(());
        });
    }

    // Auto-MTLS: the launcher's leaf arrives via env; our answer leaf is
    // generated per session and announced for pinning.
    let client_cert_pem = std::env::var_os(handshake::CLIENT_CERT_ENV)
        .and_then(|pem| pem.into_string().ok())
        .filter(|pem| !pem.trim().is_empty());
    let (tls_config, announced_cert) = match client_cert_pem.as_deref() {
        Some(pem) => {
            let (config, announced) = auto_mtls(pem)?;
            (Some(config), announced)
        }
        None => (None, String::new()),
    };

    // Announce before serving; the client may dial immediately and the
    // backlog absorbs the connection until the accept loop starts.
    let mut stdout = std::io::stdout();
    writeln!(stdout, "{}", announce_line(addr, &announced_cert))?;
    stdout.flush()?;

    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let shutdown = async move {
        tokio::select! {
            _ = stop_rx.recv() => {}
            () = wait_termination_signal() => {}
        }
    };
    let mut builder = Server::builder();
    if let Some(config) = tls_config {
        builder = builder.tls_config(config)?;
    }
    builder
        .add_service(ProviderServer::new(LibredevProvider::new(stop)))
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await?;
    Ok(())
}

/// Build the auto-MTLS server configuration and its announcement field:
/// a one-session self-signed leaf mirroring go-plugin's `mtls.go` template
/// (`localhost` CN/SAN, client+server EKUs, self-signed CA), with client
/// certificates verified against the launcher's PEM when presented and not
/// required (decision C19 carve-out; see `client_auth_optional` below).
///
/// Returns the TLS config plus the unpadded standard-base64 DER the client
/// pins (go-plugin's `base64.RawStdEncoding`).
fn auto_mtls(
    client_cert_pem: &str,
) -> Result<(ServerTlsConfig, String), Box<dyn std::error::Error + Send + Sync>> {
    if !client_cert_pem.contains("BEGIN CERTIFICATE") {
        return Err("PLUGIN_CLIENT_CERT holds no PEM certificate".into());
    }
    // Decision C19: certificates we mint use a ring-verifiable ECDSA curve,
    // P-384 preferred. rcgen's default is P-384 today; select it explicitly
    // so an rcgen upgrade cannot silently move the announced leaf off it.
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    ];
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
        rcgen::KeyUsagePurpose::KeyAgreement,
        rcgen::KeyUsagePurpose::KeyCertSign,
    ];
    let cert = params.self_signed(&key_pair)?;
    let config = ServerTlsConfig::new()
        .identity(Identity::from_pem(cert.pem(), key_pair.serialize_pem()))
        .client_ca_root(Certificate::from_pem(client_cert_pem))
        // Decision C19 carve-out (the product's only one): the dialing client
        // here is the external OpenTofu/Terraform go-plugin host, not libredev
        // code. go-plugin's mtls.go signs its client certificate with ECDSA
        // P-521, which our rustls provider (ring) cannot verify and we cannot
        // re-mint; such a client finds no acceptable signature scheme and
        // presents nothing. Client certificates stay configured, and any
        // certificate presented IS verified against the pinned root, but auth
        // is not required, or every OpenTofu/Terraform dial would fail. The
        // loopback-only bind plus the client-pinned server leaf carry the
        // authentication weight. If this hop ever binds beyond loopback, C19
        // reopens and aws-lc-rs becomes the fallback discussion.
        .client_auth_optional(true);
    let announced = STANDARD_NO_PAD.encode(cert.der().as_ref());
    Ok((config, announced))
}

/// True when stdin is a pipe (FIFO): the launcher holds the other end open
/// and EOF therefore means the launcher exited. `/dev/null` and regular
/// files reach EOF immediately and carry no such signal.
#[allow(
    unsafe_code,
    reason = "fd 0 viewed as File via ManuallyDrop to fstat the \
                               launcher pipe; the fd is never owned or closed"
)]
#[cfg(unix)]
fn is_pipe_stdin() -> bool {
    use std::os::fd::FromRawFd as _;
    use std::os::unix::fs::FileTypeExt as _;
    // `BorrowedFd` has no `metadata`; view fd 0 as a File without ever
    // owning (and without ever closing) it.
    let stdin = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(0) });
    stdin
        .metadata()
        .is_ok_and(|metadata| metadata.file_type().is_fifo())
}

#[cfg(unix)]
async fn wait_termination_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut terminate) = signal(SignalKind::terminate()) else {
        std::future::pending::<()>().await;
        return;
    };
    terminate.recv().await;
}

#[cfg(not(unix))]
async fn wait_termination_signal() {
    std::future::pending::<()>().await;
}
