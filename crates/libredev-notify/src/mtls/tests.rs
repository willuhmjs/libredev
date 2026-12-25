//! Loopback-only SMTP/TLS fixtures for the client-certificate workflow.
//!
//! These tests never contact an external SMTP provider and never require a
//! database. The server exercises the same plaintext EHLO -> STARTTLS -> TLS
//! EHLO sequence as the production transport.

use std::{
    io::Write as _,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
};

use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use super::{
    MtlsError, SmtpClientCertificatePair, SmtpTlsConfig, load_roots, smtp_tls_config,
};
use crate::{
    DeliverError, Delivered, Method,
    transports::{SmtpChannelConfig, send_smtp},
};

const PASSWORD_MARKER: &str = "smtp-password-must-not-appear";

#[allow(clippy::struct_field_names)] // every field is intentionally PEM material
struct Material {
    ca_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
    foreign_ca_pem: String,
    foreign_client_cert_pem: String,
    foreign_client_key_pem: String,
}

fn p384_key() -> rcgen::KeyPair {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("P-384 key")
}

fn mint_ca(
    common_name: &str,
) -> (rcgen::CertificateParams, rcgen::Certificate, rcgen::KeyPair) {
    let key = p384_key();
    let mut params =
        rcgen::CertificateParams::new(vec![common_name.to_owned()]).expect("CA params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let certificate = params.self_signed(&key).expect("self-signed CA");
    (params, certificate, key)
}

fn mint_leaf(
    common_name: &str,
    issuer: &rcgen::CertificateParams,
    issuer_key: &rcgen::KeyPair,
    usage: rcgen::ExtendedKeyUsagePurpose,
) -> (rcgen::Certificate, rcgen::KeyPair) {
    let issuer = rcgen::Issuer::from_params(issuer, issuer_key);
    let key = p384_key();
    let mut params =
        rcgen::CertificateParams::new(vec![common_name.to_owned()]).expect("leaf params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params.extended_key_usages = vec![usage];
    let certificate = params.signed_by(&key, &issuer).expect("signed leaf");
    (certificate, key)
}

fn material() -> Material {
    let (ca_params, ca, ca_key) = mint_ca("libredev-smtp-test-ca");
    let (server_cert, server_key) = mint_leaf(
        "localhost",
        &ca_params,
        &ca_key,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (client_cert, client_key) = mint_leaf(
        "libredev-smtp-client",
        &ca_params,
        &ca_key,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    );
    let (foreign_params, foreign_ca, foreign_ca_key) = mint_ca("libredev-smtp-foreign-ca");
    let (foreign_client_cert, foreign_client_key) = mint_leaf(
        "libredev-smtp-foreign-client",
        &foreign_params,
        &foreign_ca_key,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    );
    Material {
        ca_pem: ca.pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
        foreign_ca_pem: foreign_ca.pem(),
        foreign_client_cert_pem: foreign_client_cert.pem(),
        foreign_client_key_pem: foreign_client_key.serialize_pem(),
    }
}

fn pem_certs(pem: &str) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_bytes()))
        .map(|certificate| certificate.expect("test certificate"))
        .collect()
}

fn pem_key(pem: &str) -> rustls::pki_types::PrivateKeyDer<'static> {
    rustls_pemfile::private_key(&mut std::io::BufReader::new(pem.as_bytes()))
        .expect("test private key")
        .expect("test private key section")
}

fn pem_file(pem: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().expect("PEM temp file");
    file.write_all(pem.as_bytes()).expect("write PEM");
    file
}

fn acceptor(material: &Material, require_client: bool) -> TlsAcceptor {
    let certificates = pem_certs(&material.server_cert_pem);
    let key = pem_key(&material.server_key_pem);
    let provider: Arc<rustls::crypto::CryptoProvider> =
        Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("TLS versions");
    let config = (if require_client {
        let mut roots = rustls::RootCertStore::empty();
        for certificate in pem_certs(&material.ca_pem) {
            roots.add(certificate).expect("client CA root");
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .expect("client certificate verifier");
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certificates, key)
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certificates, key)
    })
    .expect("SMTP server identity");
    TlsAcceptor::from(Arc::new(config))
}

async fn write_test_smtp<S>(stream: &mut S, text: &str) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(text.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    stream.flush().await.map_err(|error| error.to_string())
}

async fn read_test_smtp<S>(reader: &mut BufReader<S>) -> Result<String, String>
where
    S: AsyncRead + Unpin,
{
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .await
        .map_err(|error| error.to_string())?;
    if read == 0 {
        return Err("SMTP test connection closed".to_owned());
    }
    Ok(line)
}

async fn starttls_session<S>(
    mut reader: BufReader<S>,
    commands: Arc<Mutex<Vec<String>>>,
    greet: bool,
    offer_starttls: bool,
) -> Result<Option<S>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if greet {
        write_test_smtp(reader.get_mut(), "220 localhost ESMTP\r\n").await?;
    }
    let ehlo = read_test_smtp(&mut reader).await?;
    commands.lock().expect("commands").push(ehlo);
    if offer_starttls {
        write_test_smtp(
            reader.get_mut(),
            "250-localhost\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n",
        )
        .await?;
        let command = read_test_smtp(&mut reader).await?;
        commands.lock().expect("commands").push(command.clone());
        if !command.starts_with("STARTTLS") {
            return Err("expected STARTTLS".to_owned());
        }
        write_test_smtp(reader.get_mut(), "220 ready for TLS\r\n").await?;
        return Ok(Some(reader.into_inner()));
    }
    write_test_smtp(
        reader.get_mut(),
        "250-localhost\r\n250 AUTH PLAIN\r\n",
    )
    .await?;
    loop {
        let command = read_test_smtp(&mut reader).await?;
        if command.starts_with("QUIT") {
            commands.lock().expect("commands").push(command);
            write_test_smtp(reader.get_mut(), "221 bye\r\n").await?;
            break;
        }
        if command.starts_with("DATA") {
            commands.lock().expect("commands").push(command);
            write_test_smtp(reader.get_mut(), "354 send data\r\n").await?;
            let mut data = String::new();
            loop {
                let line = read_test_smtp(&mut reader).await?;
                if line == ".\r\n" {
                    break;
                }
                data.push_str(&line);
            }
            commands.lock().expect("commands").push(data);
            write_test_smtp(reader.get_mut(), "250 queued\r\n").await?;
            continue;
        }
        let response = if command.starts_with("AUTH") {
            "235 authenticated\r\n"
        } else {
            "250 ok\r\n"
        };
        commands.lock().expect("commands").push(command);
        write_test_smtp(reader.get_mut(), response).await?;
    }
    Ok(None)
}

async fn starttls_server(
    material: &Material,
    require_client: bool,
    offer_starttls: bool,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Receiver<Vec<String>>,
    JoinHandle<Result<(), String>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("SMTP listener");
    let address = listener.local_addr().expect("SMTP address");
    let acceptor = acceptor(material, require_client);
    let (commands_tx, commands_rx) = tokio::sync::oneshot::channel();
    let commands = Arc::new(Mutex::new(Vec::new()));
    let task_commands = Arc::clone(&commands);
    let task = tokio::spawn(async move {
        let result = async {
            let (stream, _) = listener.accept().await.map_err(|error| error.to_string())?;
            let inner = starttls_session(
                BufReader::new(stream),
                Arc::clone(&task_commands),
                true,
                offer_starttls,
            )
            .await?;
            let Some(inner) = inner else {
                return Ok(());
            };
            let tls = acceptor
                .accept(inner)
                .await
                .map_err(|error| error.to_string())?;
            starttls_session(
                BufReader::new(tls),
                Arc::clone(&task_commands),
                false,
                false,
            )
            .await?;
            Ok::<(), String>(())
        }
        .await;
        let _ = commands_tx.send(commands.lock().expect("commands").clone());
        result
    });
    (address, commands_rx, task)
}

fn smtp_config(address: SocketAddr, ca_file: &Path) -> SmtpChannelConfig {
    SmtpChannelConfig {
        host: "127.0.0.1".to_owned(),
        port: address.port(),
        username: Some("mailer".to_owned()),
        password: Some(PASSWORD_MARKER.to_owned()),
        from: Some("notifications@example.invalid".to_owned()),
        start_tls: true,
        tls_server_name: Some("localhost".to_owned()),
        ca_file: Some(ca_file.to_path_buf()),
    }
}

fn message() -> Delivered {
    Delivered {
        id: Uuid::now_v7(),
        user_id: Uuid::now_v7(),
        method: Method::Smtp,
        targets: Vec::new(),
        payload: json!({
            "notification": { "name": "smtp-mtls-test" },
            "user": { "email": "recipient@example.invalid" },
            "title": "SMTP mTLS test",
            "body": "loopback only",
            "actions": []
        }),
    }
}

fn assert_factory_error(
    ca_file: &Path,
    pair: &SmtpClientCertificatePair,
    expected: MtlsError,
) {
    let error = smtp_tls_config(Some(ca_file), Some(pair))
        .err()
        .expect("TLS factory must reject the pair");
    assert_eq!(error, expected);
}

fn assert_no_secrets(text: &str, material: &Material) {
    assert!(!text.contains(PASSWORD_MARKER), "password disclosed");
    assert!(
        !text.contains(material.client_key_pem.as_str()),
        "private key disclosed"
    );
    assert!(
        !text.contains(material.foreign_client_key_pem.as_str()),
        "foreign private key disclosed"
    );
}

#[test]
fn missing_mismatched_and_malformed_pairs_are_rejected_without_secrets() {
    let material = material();
    let ca = pem_file(&material.ca_pem);
    let missing_certificate = SmtpClientCertificatePair::from_optional_pem(
        None,
        Some(material.client_key_pem.clone()),
    )
    .expect("incomplete pair remains representable");
    let error = missing_certificate.validate().expect_err("missing certificate");
    assert_eq!(error, MtlsError::MissingCertificate);
    assert_no_secrets(&error.to_string(), &material);
    assert_factory_error(ca.path(), &missing_certificate, MtlsError::MissingCertificate);

    let missing_key = SmtpClientCertificatePair::from_optional_pem(
        Some(material.client_cert_pem.clone()),
        None,
    )
    .expect("incomplete pair remains representable");
    let error = missing_key.validate().expect_err("missing private key");
    assert_eq!(error, MtlsError::MissingPrivateKey);
    assert_no_secrets(&error.to_string(), &material);
    assert_factory_error(ca.path(), &missing_key, MtlsError::MissingPrivateKey);

    let mismatched = SmtpClientCertificatePair::from_pem(
        material.client_cert_pem.clone(),
        material.foreign_client_key_pem.clone(),
    );
    let error = mismatched.validate().expect_err("mismatched pair");
    assert_eq!(error, MtlsError::MismatchedPair);
    assert_no_secrets(&error.to_string(), &material);
    assert_factory_error(ca.path(), &mismatched, MtlsError::MismatchedPair);

    let malformed_certificate = SmtpClientCertificatePair::from_pem(
        "-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----",
        material.client_key_pem.clone(),
    );
    let error = malformed_certificate
        .validate()
        .expect_err("malformed certificate");
    assert_eq!(error, MtlsError::InvalidCertificate);
    assert!(!error.to_string().contains("not-base64"));
    assert_no_secrets(&error.to_string(), &material);
    assert_factory_error(ca.path(), &malformed_certificate, MtlsError::InvalidCertificate);

    let malformed_key = SmtpClientCertificatePair::from_pem(
        material.client_cert_pem.clone(),
        "-----BEGIN PRIVATE KEY-----\nnot-base64\n-----END PRIVATE KEY-----",
    );
    let error = malformed_key.validate().expect_err("malformed key");
    assert_eq!(error, MtlsError::InvalidPrivateKey);
    assert!(!error.to_string().contains("not-base64"));
    assert_no_secrets(&error.to_string(), &material);
    assert_factory_error(ca.path(), &malformed_key, MtlsError::InvalidPrivateKey);

    let invalid_der_key = SmtpClientCertificatePair::from_pem(
        material.client_cert_pem.clone(),
        "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----",
    );
    let error = invalid_der_key.validate().expect_err("invalid key DER");
    assert_eq!(error, MtlsError::InvalidPrivateKey);
    assert_no_secrets(&error.to_string(), &material);
    assert_factory_error(ca.path(), &invalid_der_key, MtlsError::InvalidPrivateKey);
}

#[test]
fn file_pair_and_optional_presence_are_validated() {
    let material = material();
    let certificate = pem_file(&material.client_cert_pem);
    let private_key = pem_file(&material.client_key_pem);
    let pair = SmtpClientCertificatePair::from_files(certificate.path(), private_key.path())
        .expect("read file pair");
    pair.validate().expect("valid file pair");

    let no_pair = SmtpClientCertificatePair::from_optional_files(None, None)
        .expect("optional file adaptation");
    assert!(no_pair.is_none());

    let missing_certificate = SmtpClientCertificatePair::from_optional_files(
        Some(certificate.path()),
        None,
    )
    .expect("incomplete file pair")
    .expect("incomplete pair remains present");
    assert_eq!(
        missing_certificate.validate().expect_err("missing certificate"),
        MtlsError::MissingCertificate
    );

    let missing_key = SmtpClientCertificatePair::from_optional_files(
        None,
        Some(private_key.path()),
    )
    .expect("incomplete file pair")
    .expect("incomplete pair remains present");
    assert_eq!(
        missing_key.validate().expect_err("missing private key"),
        MtlsError::MissingPrivateKey
    );
}

#[test]
fn custom_roots_are_added_without_discarding_native_roots() {
    let material = material();
    let file = pem_file(&material.ca_pem);
    let native = rustls_native_certs::load_native_certs();
    let mut native_roots = rustls::RootCertStore::empty();
    for certificate in native.certs {
        native_roots.add(certificate).expect("native test root");
    }
    let native_len = native_roots.len();
    let roots = load_roots(Some(file.path())).expect("combined roots");
    assert!(roots.len() >= native_len + 1);

    // The public factory also retains the no-pair configuration path.
    smtp_tls_config(Some(file.path()), None).expect("no-pair TLS config");
}

#[tokio::test]
async fn mutual_tls_starttls_delivers_smtp_and_redacts_secrets() {
    let material = material();
    let ca = pem_file(&material.ca_pem);
    let pair = SmtpClientCertificatePair::from_pem(
        material.client_cert_pem.clone(),
        material.client_key_pem.clone(),
    );
    let parsed = pair.parse().expect("parse client identity");
    assert_no_secrets(&format!("{parsed:?}"), &material);
    let tls_config = SmtpTlsConfig::new(Some(ca.path().to_path_buf()), Some(pair.clone()));
    assert_no_secrets(&format!("{tls_config:?}"), &material);
    let rustls_config = smtp_tls_config(Some(ca.path()), Some(&pair))
        .expect("mutual TLS client config");
    assert_no_secrets(&format!("{rustls_config:?}"), &material);

    let (address, commands, server) = starttls_server(&material, true, true).await;
    let config = smtp_config(address, ca.path());
    assert_no_secrets(&format!("{config:?}"), &material);
    let result = send_smtp(&config, Some(&pair), &message()).await;
    assert_no_secrets(&format!("{result:?}"), &material);
    result.expect("mutual TLS SMTP delivery");

    let commands = commands.await.expect("captured commands").join("\n");
    server.await.expect("server task").expect("SMTP server");
    assert!(commands.contains("STARTTLS"));
    assert!(commands.contains("AUTH PLAIN"));
    assert!(commands.contains("MAIL FROM"));
}

#[tokio::test]
async fn untrusted_server_and_client_certificates_fail_closed() {
    let material = material();
    let trusted_ca = pem_file(&material.ca_pem);
    let foreign_ca = pem_file(&material.foreign_ca_pem);
    let good_pair = SmtpClientCertificatePair::from_pem(
        material.client_cert_pem.clone(),
        material.client_key_pem.clone(),
    );

    // The server certificate is signed by a CA the client did not trust.
    let (address, commands, server) = starttls_server(&material, true, true).await;
    let config = smtp_config(address, foreign_ca.path());
    let error = send_smtp(&config, Some(&good_pair), &message())
        .await
        .expect_err("untrusted server certificate");
    assert!(matches!(error, DeliverError::Temporary(_)));
    assert!(error.to_string().contains("certificate or hostname verification failed"));
    assert_no_secrets(&error.to_string(), &material);
    let commands = commands.await.expect("captured commands").join("\n");
    assert!(!commands.contains("MAIL FROM"));
    let _ = server.await;

    // The client identity itself is valid but signed by an untrusted CA.
    let foreign_pair = SmtpClientCertificatePair::from_pem(
        material.foreign_client_cert_pem.clone(),
        material.foreign_client_key_pem.clone(),
    );
    let (address, commands, server) = starttls_server(&material, true, true).await;
    let config = smtp_config(address, trusted_ca.path());
    let error = send_smtp(&config, Some(&foreign_pair), &message())
        .await
        .expect_err("untrusted client certificate");
    assert!(matches!(error, DeliverError::Temporary(_)));
    assert_no_secrets(&error.to_string(), &material);
    let commands = commands.await.expect("captured commands").join("\n");
    assert!(!commands.contains("MAIL FROM"));
    let _ = server.await;
}

#[tokio::test]
async fn hostname_mismatch_fails_closed() {
    let material = material();
    let ca = pem_file(&material.ca_pem);
    let pair = SmtpClientCertificatePair::from_pem(
        material.client_cert_pem.clone(),
        material.client_key_pem.clone(),
    );
    let (address, commands, server) = starttls_server(&material, true, true).await;
    let mut config = smtp_config(address, ca.path());
    config.tls_server_name = Some("wrong.example".to_owned());
    let error = send_smtp(&config, Some(&pair), &message())
        .await
        .expect_err("hostname mismatch");
    assert!(matches!(error, DeliverError::Temporary(_)));
    assert!(error.to_string().contains("certificate or hostname verification failed"));
    assert_no_secrets(&error.to_string(), &material);
    let commands = commands.await.expect("captured commands").join("\n");
    assert!(!commands.contains("MAIL FROM"));
    let _ = server.await;
}

#[tokio::test]
async fn starttls_is_enforced_and_no_pair_mode_remains_compatible() {
    let material = material();
    let ca = pem_file(&material.ca_pem);

    // An identity can never be silently ignored on a plaintext connection.
    let pair = SmtpClientCertificatePair::from_pem(
        material.client_cert_pem.clone(),
        material.client_key_pem.clone(),
    );
    let mut plaintext_config = smtp_config(SocketAddr::from(([127, 0, 0, 1], 9)), ca.path());
    plaintext_config.start_tls = false;
    let error = send_smtp(&plaintext_config, Some(&pair), &message())
        .await
        .expect_err("client identity requires STARTTLS");
    assert!(matches!(error, DeliverError::Permanent(_)));
    assert!(error.to_string().contains("requires STARTTLS"));

    // A server without STARTTLS must never receive AUTH or message commands.
    let (address, commands, server) = starttls_server(&material, false, false).await;
    let config = smtp_config(address, ca.path());
    let error = send_smtp(&config, None, &message())
        .await
        .expect_err("STARTTLS must be mandatory");
    assert!(error.to_string().contains("refusing plaintext fallback"));
    let commands = commands.await.expect("captured commands").join("\n");
    assert!(!commands.contains("AUTH PLAIN"));
    assert!(!commands.contains("MAIL FROM"));
    let _ = server.await;

    // With no pair, the original no-client-auth TLS mode still delivers.
    let (address, commands, server) = starttls_server(&material, false, true).await;
    let config = smtp_config(address, ca.path());
    send_smtp(&config, None, &message())
        .await
        .expect("existing no-pair SMTP compatibility");
    let commands = commands.await.expect("captured commands").join("\n");
    server.await.expect("server task").expect("SMTP server");
    assert!(commands.contains("STARTTLS"));
    assert!(commands.contains("MAIL FROM"));
}
