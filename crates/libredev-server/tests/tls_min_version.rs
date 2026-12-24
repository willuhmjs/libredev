//! `tls.min_version` acceptor floor: `tls12` negotiates TLS 1.2 or 1.3 and
//! `tls13` negotiates TLS 1.3 only, with the certificate verifier and the
//! `http/1.1` ALPN advertisement preserved across both floors. Negotiation
//! is pinned at the rustls handshake boundary with throwaway P-384 PKI, in
//! the same style as the `tls.client_auth` matrix.

use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use libredev_config::{TlsClientAuth, TlsMinVersion};
use libredev_server::shutdown::{
    TlsAcceptor, load_tls_acceptor, load_tls_acceptor_with_client_auth,
};
use rustls::ProtocolVersion;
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
            "libredev-tlsmin-{name}-{}-{sequence}.pem",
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

/// Throwaway PKI for one test (ECDSA P-384, like the client-auth matrix).
#[allow(clippy::struct_field_names)] // every field is PEM material by design
struct Material {
    ca_pem: String,
    foreign_ca_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    good_client_pem: String,
    good_client_key_pem: String,
}

fn p384_key() -> rcgen::KeyPair {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("p384 key")
}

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
    let (ca_params, ca_cert, ca_key) = mint_ca("libredev-minver-ca");
    let (server_cert, server_key) = mint_leaf(
        "localhost",
        &ca_params,
        &ca_key,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (good_client, good_key) = mint_leaf(
        "libredev-minver-client",
        &ca_params,
        &ca_key,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    );
    let (_foreign_params, foreign_ca, _foreign_key) = mint_ca("libredev-minver-foreign-ca");
    Material {
        ca_pem: ca_cert.pem(),
        foreign_ca_pem: foreign_ca.pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
        good_client_pem: good_client.pem(),
        good_client_key_pem: good_key.serialize_pem(),
    }
}

/// Echo server over the given acceptor; returns its address.
struct TestServer {
    addr: SocketAddr,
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
    TestServer { addr }
}

fn acceptor_with(
    material: &Material,
    min_version: TlsMinVersion,
    policy: TlsClientAuth,
    client_ca: Option<&str>,
) -> (TlsAcceptor, Vec<TempFile>) {
    let cert = TempFile::new("server-cert", &material.server_cert_pem);
    let key = TempFile::new("server-key", &material.server_key_pem);
    let ca = client_ca.map(|pem| TempFile::new("client-ca", pem));
    let acceptor = load_tls_acceptor_with_client_auth(
        cert.path(),
        key.path(),
        min_version,
        policy,
        ca.as_ref().map(TempFile::path),
    )
    .expect("acceptor");
    let mut files = vec![cert, key];
    files.extend(ca);
    (acceptor, files)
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

const ONLY_TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
const ONLY_TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Client pinned to exactly the given protocol versions (a pinned range is
/// how these tests observe what the server floor allows).
fn client_config(
    trust_pem: &str,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    identity: Option<(&str, &str)>,
) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for cert in pem_certs(trust_pem) {
        roots.add(cert).expect("add root");
    }
    let provider: Arc<rustls::crypto::CryptoProvider> =
        rustls::crypto::aws_lc_rs::default_provider().into();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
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

/// One handshake; returns what rustls negotiated (version + ALPN) on the
/// client side.
async fn handshake(
    config: rustls::ClientConfig,
    addr: SocketAddr,
) -> Result<(Option<ProtocolVersion>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(addr).await?;
    let domain = ServerName::try_from("localhost")?.to_owned();
    let mut tls = timeout(Duration::from_secs(10), connector.connect(domain, tcp))
        .await
        .expect("handshake must not hang")?;
    let negotiated = (
        tls.get_ref().1.protocol_version(),
        tls.get_ref().1.alpn_protocol().unwrap_or(&[]).to_vec(),
    );
    tls.write_all(b"pin").await?;
    let mut buf = [0u8; 4];
    timeout(Duration::from_secs(10), tls.read_exact(&mut buf))
        .await
        .expect("echo must not hang")?;
    assert_eq!(&buf, b"pong");
    Ok(negotiated)
}

async fn accepted(
    material: &Material,
    min_version: TlsMinVersion,
    client_versions: &'static [&'static rustls::SupportedProtocolVersion],
    expect: ProtocolVersion,
) {
    let (acceptor, _files) = acceptor_with(material, min_version, TlsClientAuth::None, None);
    let server = serve(acceptor).await;
    let (version, alpn) = handshake(
        client_config(&material.ca_pem, client_versions, None),
        server.addr,
    )
    .await
    .expect("handshake must succeed");
    assert_eq!(version, Some(expect), "negotiated protocol version");
    // The ALPN advertisement rides every floor unchanged.
    assert_eq!(alpn, b"http/1.1", "negotiated ALPN");
}

async fn rejected(
    material: &Material,
    min_version: TlsMinVersion,
    client_versions: &'static [&'static rustls::SupportedProtocolVersion],
) {
    let (acceptor, _files) = acceptor_with(material, min_version, TlsClientAuth::None, None);
    let server = serve(acceptor).await;
    let result = handshake(
        client_config(&material.ca_pem, client_versions, None),
        server.addr,
    )
    .await;
    assert!(result.is_err(), "handshake below the floor must fail");
}

#[tokio::test]
async fn tls12_min_negotiates_12_and_13() {
    let m = material();
    accepted(
        &m,
        TlsMinVersion::Tls12,
        ONLY_TLS13,
        ProtocolVersion::TLSv1_3,
    )
    .await;
    accepted(
        &m,
        TlsMinVersion::Tls12,
        ONLY_TLS12,
        ProtocolVersion::TLSv1_2,
    )
    .await;
}

#[tokio::test]
async fn tls13_min_negotiates_13_only() {
    let m = material();
    accepted(
        &m,
        TlsMinVersion::Tls13,
        ONLY_TLS13,
        ProtocolVersion::TLSv1_3,
    )
    .await;
    rejected(&m, TlsMinVersion::Tls13, ONLY_TLS12).await;
}

#[tokio::test]
async fn legacy_entry_point_defaults_to_tls12() {
    // Default compatibility: `load_tls_acceptor` keeps the pre-lane TLS 1.2+
    // surface (`tls.min_version` default `tls12`).
    let m = material();
    let cert = TempFile::new("legacy-cert", &m.server_cert_pem);
    let key = TempFile::new("legacy-key", &m.server_key_pem);
    let acceptor = load_tls_acceptor(cert.path(), key.path()).expect("legacy acceptor");
    let server = serve(acceptor).await;
    let (version, alpn) = handshake(client_config(&m.ca_pem, ONLY_TLS12, None), server.addr)
        .await
        .expect("legacy acceptor must serve TLS 1.2");
    assert_eq!(version, Some(ProtocolVersion::TLSv1_2));
    assert_eq!(alpn, b"http/1.1");
}

#[tokio::test]
async fn floor_preserves_server_cert_trust() {
    // Raising the floor must not weaken certificate verification: a client
    // that does not trust the minting CA is refused on every floor.
    let m = material();
    let (acceptor, _files) = acceptor_with(&m, TlsMinVersion::Tls13, TlsClientAuth::None, None);
    let server = serve(acceptor).await;
    let untrusting = client_config(&m.foreign_ca_pem, ONLY_TLS13, None);
    assert!(
        handshake(untrusting, server.addr).await.is_err(),
        "an untrusted server certificate must still be rejected at tls13"
    );
}

#[tokio::test]
async fn floor_preserves_client_certificate_verifier() {
    // The client-auth verifier is independent of the version floor: under
    // `tls13` + `require-and-verify`, the right CA chains and passes, and a
    // client presenting nothing is still refused.
    let m = material();
    let identity = Some((m.good_client_pem.as_str(), m.good_client_key_pem.as_str()));

    let (acceptor, _files) = acceptor_with(
        &m,
        TlsMinVersion::Tls13,
        TlsClientAuth::RequireAndVerify,
        Some(&m.ca_pem),
    );
    let server = serve(acceptor).await;
    handshake(client_config(&m.ca_pem, ONLY_TLS13, identity), server.addr)
        .await
        .expect("verified client at the tls13 floor");

    let (acceptor, _files) = acceptor_with(
        &m,
        TlsMinVersion::Tls13,
        TlsClientAuth::RequireAndVerify,
        Some(&m.ca_pem),
    );
    let server = serve(acceptor).await;
    let result = handshake(client_config(&m.ca_pem, ONLY_TLS13, None), server.addr).await;
    assert!(
        result.is_err(),
        "require-and-verify at the tls13 floor must reject a certless client"
    );
}
