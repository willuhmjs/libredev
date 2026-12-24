//! `tls.client_auth` acceptor matrix (decision C19): every policy value is
//! pinned at the rustls handshake boundary with throwaway P-384 CAs, and the
//! validating policies fail closed when the client CA bundle is missing.

use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use libredev_config::{TlsClientAuth, TlsMinVersion};
use libredev_server::shutdown::{
    TlsAcceptor, TlsSetupError, load_tls_acceptor, load_tls_acceptor_with_client_auth,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(name: &str, contents: &str) -> Self {
        let sequence = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "libredev-tls-{name}-{}-{sequence}.pem",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("write temp PEM");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Throwaway PKI for one test: a trusting CA pair and a foreign CA, all
/// ECDSA P-384 (the C19 minted-certificate curve).
#[allow(clippy::struct_field_names)] // every field is PEM material by design
struct Material {
    ca_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    good_client_pem: String,
    good_client_key_pem: String,
    foreign_client_pem: String,
    foreign_client_key_pem: String,
    self_signed_pem: String,
    self_signed_key_pem: String,
}

fn p384_key() -> rcgen::KeyPair {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("p384 key")
}

/// (params, certificate, key); the params are reused via `Clone` to sign
/// leaves under the same identity as the self-signed CA.
fn mint_ca(cn: &str) -> (rcgen::CertificateParams, rcgen::Certificate, rcgen::KeyPair) {
    let key = p384_key();
    let mut params = rcgen::CertificateParams::new(vec![cn.to_owned()]).expect("ca params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let cert = params.self_signed(&key).expect("ca self-signed");
    (params, cert, key)
}

fn mint_leaf(
    cn: &str,
    issuer: &rcgen::CertificateParams,
    issuer_key: &rcgen::KeyPair,
    eku: rcgen::ExtendedKeyUsagePurpose,
) -> (rcgen::Certificate, rcgen::KeyPair) {
    let issuer_ref = rcgen::Issuer::from_params(issuer, issuer_key);
    let key = p384_key();
    let mut params = rcgen::CertificateParams::new(vec![cn.to_owned()]).expect("leaf params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.extended_key_usages = vec![eku];
    let cert = params.signed_by(&key, &issuer_ref).expect("leaf signed");
    (cert, key)
}

fn material() -> Material {
    let (ca_params, ca_cert, ca_key) = mint_ca("libredev-test-ca");
    let (server_cert, server_key) = mint_leaf(
        "localhost",
        &ca_params,
        &ca_key,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (good_client, good_key) = mint_leaf(
        "libredev-good-client",
        &ca_params,
        &ca_key,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    );
    let (foreign_params, _foreign_ca, foreign_ca_key) = mint_ca("libredev-foreign-ca");
    let (foreign_client, foreign_client_key) = mint_leaf(
        "libredev-foreign-client",
        &foreign_params,
        &foreign_ca_key,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    );
    let self_key = p384_key();
    let self_params =
        rcgen::CertificateParams::new(vec!["libredev-self-signed".to_owned()]).expect("params");
    let self_signed = self_params.self_signed(&self_key).expect("self-signed");
    Material {
        ca_pem: ca_cert.pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
        good_client_pem: good_client.pem(),
        good_client_key_pem: good_key.serialize_pem(),
        foreign_client_pem: foreign_client.pem(),
        foreign_client_key_pem: foreign_client_key.serialize_pem(),
        self_signed_pem: self_signed.pem(),
        self_signed_key_pem: self_key.serialize_pem(),
    }
}

/// Start an mTLS-aware echo server; returns its address plus the temp PEM
/// files backing it (kept alive by the caller).
struct TestServer {
    addr: SocketAddr,
    _files: Vec<TempFile>,
}

async fn serve(acceptor: TlsAcceptor) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = Arc::new(acceptor);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            let acceptor = Arc::clone(&acceptor);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 3];
                if tls.read_exact(&mut buf).await.is_ok() && &buf == b"pin" {
                    let _ = tls.write_all(b"pong").await;
                }
            });
        }
    });
    TestServer {
        addr,
        _files: Vec::new(),
    }
}

fn acceptor_for(
    material: &Material,
    policy: TlsClientAuth,
    with_ca: bool,
) -> Result<(TlsAcceptor, Vec<TempFile>), TlsSetupError> {
    let cert = TempFile::new("server-cert", &material.server_cert_pem);
    let key = TempFile::new("server-key", &material.server_key_pem);
    let ca = if with_ca {
        Some(TempFile::new("client-ca", &material.ca_pem))
    } else {
        None
    };
    let acceptor = load_tls_acceptor_with_client_auth(
        cert.path(),
        key.path(),
        // This matrix pins client auth, not the version floor; the default
        // floor keeps every handshake on the pre-lane TLS 1.2+ surface.
        TlsMinVersion::default(),
        policy,
        ca.as_ref().map(TempFile::path),
    )?;
    let mut files = vec![cert, key];
    files.extend(ca);
    Ok((acceptor, files))
}

fn pem_certs(pem: &str) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    rustls_pemfile::certs(&mut std::io::BufReader::new(Cursor::new(pem.as_bytes())))
        .map(Result::unwrap)
        .collect()
}

fn pem_key(pem: &str) -> rustls::pki_types::PrivateKeyDer<'static> {
    rustls_pemfile::private_key(&mut std::io::BufReader::new(Cursor::new(pem.as_bytes())))
        .unwrap()
        .expect("private key")
}

fn client_config(trust_pem: &str, identity: Option<(&str, &str)>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for cert in pem_certs(trust_pem) {
        roots.add(cert).expect("add root");
    }
    let provider: Arc<rustls::crypto::CryptoProvider> =
        rustls::crypto::aws_lc_rs::default_provider().into();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("versions");
    let mut config = match identity {
        Some((chain, key)) => builder
            .with_root_certificates(roots)
            .with_client_auth_cert(pem_certs(chain), pem_key(key))
            .expect("client identity"),
        None => builder.with_root_certificates(roots).with_no_client_auth(),
    };
    // The production acceptor advertises only h1 over ALPN.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

async fn handshake(
    config: rustls::ClientConfig,
    addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(addr).await?;
    let domain = ServerName::try_from("localhost")?.to_owned();
    let mut tls = timeout(Duration::from_secs(10), connector.connect(domain, tcp))
        .await
        .expect("handshake must not hang")?;
    tls.write_all(b"pin").await?;
    let mut buf = [0u8; 4];
    timeout(Duration::from_secs(10), tls.read_exact(&mut buf))
        .await
        .expect("echo must not hang")?;
    assert_eq!(&buf, b"pong");
    Ok(())
}

async fn accepted(material: &Material, policy: TlsClientAuth, identity: Option<(&str, &str)>) {
    let (acceptor, _files) = acceptor_for(material, policy, true).expect("acceptor");
    let server = serve(acceptor).await;
    handshake(client_config(&material.ca_pem, identity), server.addr)
        .await
        .expect("handshake must succeed");
}

async fn rejected(material: &Material, policy: TlsClientAuth, identity: Option<(&str, &str)>) {
    let (acceptor, _files) = acceptor_for(material, policy, true).expect("acceptor");
    let server = serve(acceptor).await;
    let result = handshake(client_config(&material.ca_pem, identity), server.addr).await;
    assert!(result.is_err(), "handshake must be rejected");
}

#[tokio::test]
async fn require_and_verify_rejects_no_cert_and_wrong_ca() {
    let m = material();
    rejected(&m, TlsClientAuth::RequireAndVerify, None).await;
    rejected(
        &m,
        TlsClientAuth::RequireAndVerify,
        Some((&m.foreign_client_pem, &m.foreign_client_key_pem)),
    )
    .await;
}

#[tokio::test]
async fn require_and_verify_accepts_right_ca() {
    let m = material();
    accepted(
        &m,
        TlsClientAuth::RequireAndVerify,
        Some((&m.good_client_pem, &m.good_client_key_pem)),
    )
    .await;
}

#[tokio::test]
async fn verify_if_given_accepts_no_cert_and_right_ca_and_rejects_wrong_ca() {
    let m = material();
    accepted(&m, TlsClientAuth::VerifyIfGiven, None).await;
    accepted(
        &m,
        TlsClientAuth::VerifyIfGiven,
        Some((&m.good_client_pem, &m.good_client_key_pem)),
    )
    .await;
    rejected(
        &m,
        TlsClientAuth::VerifyIfGiven,
        Some((&m.foreign_client_pem, &m.foreign_client_key_pem)),
    )
    .await;
    rejected(
        &m,
        TlsClientAuth::VerifyIfGiven,
        Some((&m.self_signed_pem, &m.self_signed_key_pem)),
    )
    .await;
}

#[tokio::test]
async fn request_accepts_clients_with_and_without_certs() {
    let m = material();
    accepted(&m, TlsClientAuth::Request, None).await;
    accepted(
        &m,
        TlsClientAuth::Request,
        Some((&m.self_signed_pem, &m.self_signed_key_pem)),
    )
    .await;
    accepted(
        &m,
        TlsClientAuth::Request,
        Some((&m.foreign_client_pem, &m.foreign_client_key_pem)),
    )
    .await;
}

#[tokio::test]
async fn require_any_requires_a_cert_but_accepts_any_issuer() {
    let m = material();
    rejected(&m, TlsClientAuth::RequireAny, None).await;
    accepted(
        &m,
        TlsClientAuth::RequireAny,
        Some((&m.self_signed_pem, &m.self_signed_key_pem)),
    )
    .await;
    accepted(
        &m,
        TlsClientAuth::RequireAny,
        Some((&m.foreign_client_pem, &m.foreign_client_key_pem)),
    )
    .await;
}

#[tokio::test]
async fn none_never_requests_a_client_cert() {
    let m = material();
    accepted(&m, TlsClientAuth::None, None).await;
    // Presenting a certificate changes nothing under `none`.
    accepted(
        &m,
        TlsClientAuth::None,
        Some((&m.good_client_pem, &m.good_client_key_pem)),
    )
    .await;
    // The legacy entry point is exactly the `none` posture.
    let cert = TempFile::new("legacy-cert", &m.server_cert_pem);
    let key = TempFile::new("legacy-key", &m.server_key_pem);
    let legacy = load_tls_acceptor(cert.path(), key.path()).expect("legacy acceptor");
    let server = serve(legacy).await;
    handshake(client_config(&m.ca_pem, None), server.addr)
        .await
        .expect("legacy handshake");
}

#[tokio::test]
async fn verifying_policies_fail_closed_without_a_client_ca() {
    let m = material();
    for policy in [
        TlsClientAuth::VerifyIfGiven,
        TlsClientAuth::RequireAndVerify,
    ] {
        let Err(error) = acceptor_for(&m, policy, false) else {
            panic!("missing CA must fail");
        };
        assert!(
            matches!(&error, TlsSetupError::MissingClientCa { policy: p } if p == policy.as_str()),
            "{error}"
        );
        // An empty CA bundle path is equally refused.
        let empty = TempFile::new("empty-ca", "");
        let cert = TempFile::new("cert", &m.server_cert_pem);
        let key = TempFile::new("key", &m.server_key_pem);
        let Err(error) = load_tls_acceptor_with_client_auth(
            cert.path(),
            key.path(),
            TlsMinVersion::default(),
            policy,
            Some(empty.path()),
        ) else {
            panic!("empty CA bundle must fail");
        };
        assert!(
            matches!(&error, TlsSetupError::NoClientCas { path } if path == empty.path()),
            "{error}"
        );
    }
}
