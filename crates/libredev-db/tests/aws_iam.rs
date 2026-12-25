//! Mock-only AWS RDS IAM domain and connector tests.
//!
//! These tests never create an AWS client or open a network connection. The
//! signer and connection factory are both independent test doubles.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use libredev_db::{
    ConnectionCredentials, ConnectionFactory, ConnectorError, ConnectorFuture, CredentialConnector,
    CredentialError, PoolConfig, PoolError, PostgresAuthMode, RefreshingConnectionConnector,
    RdsToken, RdsTokenError, RdsTokenRequest, RdsTokenSigner, TokenFuture,
};

const SECRET_TOKEN: &str = "rds-secret-token-that-must-never-be-printed";

fn request() -> RdsTokenRequest {
    RdsTokenRequest::new("us-east-1", "database.example.com", 5432, "libredev")
}

struct MockSigner {
    calls: AtomicUsize,
    fail: bool,
    expires_at: SystemTime,
}

impl MockSigner {
    fn new(fail: bool) -> Self {
        Self::at(fail, SystemTime::now() + Duration::from_secs(3_600))
    }

    fn at(fail: bool, expires_at: SystemTime) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            fail,
            expires_at,
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl RdsTokenSigner for MockSigner {
    fn sign<'a>(&'a self, _request: &'a RdsTokenRequest) -> TokenFuture<'a> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let fail = self.fail;
        let expires_at = self.expires_at;
        Box::pin(async move {
            if fail {
                Err(RdsTokenError::SignerFailed)
            } else {
                Ok(RdsToken::new(
                    format!("rds-token-{call}"),
                    expires_at,
                ))
            }
        })
    }
}

#[derive(Debug)]
struct MockConnection {
    id: usize,
}

#[derive(Clone, Default)]
struct MockFactory {
    calls: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl MockFactory {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("mock factory lock").clone()
    }
}

impl ConnectionFactory for MockFactory {
    type Connection = MockConnection;

    fn connect<'a>(
        &'a self,
        credentials: ConnectionCredentials,
    ) -> ConnectorFuture<'a, Self::Connection> {
        Box::pin(async move {
            let id = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let credential = match credentials {
                ConnectionCredentials::Password => "password".to_owned(),
                ConnectionCredentials::AwsIamRds(token) => {
                    token.expose_secret().to_owned()
                }
            };
            self.seen
                .lock()
                .expect("mock factory lock")
                .push(credential);
            Ok(MockConnection { id })
        })
    }
}

#[tokio::test]
async fn password_mode_is_default_and_preserves_password_credentials() {
    let config = PoolConfig::new("postgres://user:password@localhost/database");
    assert_eq!(config.auth_mode, PostgresAuthMode::Password);
    config.validate().expect("password defaults remain valid");

    let factory = MockFactory::default();
    let connector = RefreshingConnectionConnector::new(
        CredentialConnector::default(),
        factory.clone(),
    );
    let connection = connector.connect().await.expect("password connection");

    assert_eq!(connection.id, 1);
    assert_eq!(factory.seen(), vec!["password".to_owned()]);
}

#[test]
fn authentication_mode_is_closed_and_does_not_echo_invalid_input() {
    assert_eq!(
        "password".parse::<PostgresAuthMode>().unwrap(),
        PostgresAuthMode::Password
    );
    assert_eq!(
        "awsiamrds".parse::<PostgresAuthMode>().unwrap(),
        PostgresAuthMode::AwsIamRds
    );

    for invalid in ["", "AWSIAMRDS", "password ", "rds-secret-token"] {
        let error = invalid.parse::<PostgresAuthMode>().unwrap_err();
        if !invalid.is_empty() {
            assert!(!error.to_string().contains(invalid));
            assert!(!format!("{error:?}").contains(invalid));
        }
    }
}

#[test]
fn aws_mode_requires_complete_configuration_and_stock_pool_refuses_fallback() {
    let missing_request =
        CredentialConnector::from_mode(PostgresAuthMode::AwsIamRds, None, None).unwrap_err();
    assert_eq!(missing_request, CredentialError::MissingRequest);

    let missing_signer = CredentialConnector::from_mode(
        PostgresAuthMode::AwsIamRds,
        Some(request()),
        None,
    )
    .unwrap_err();
    assert_eq!(missing_signer, CredentialError::MissingSigner);

    let mut config = PoolConfig::new("postgres://user@localhost/database");
    config.auth_mode = PostgresAuthMode::AwsIamRds;
    assert!(matches!(
        config.validate(),
        Err(PoolError::AwsIamRdsRequiresConnector)
    ));
    config
        .validate_bounds()
        .expect("the refreshing adapter can still validate pool bounds");
}

#[tokio::test]
async fn every_new_connection_and_reconnect_invokes_the_signer() {
    let signer = Arc::new(MockSigner::new(false));
    let factory = MockFactory::default();
    let connector = RefreshingConnectionConnector::new(
        CredentialConnector::aws_iam(request(), Arc::clone(&signer)),
        factory.clone(),
    );

    let first = connector.connect().await.expect("first connection");
    let second = connector.connect().await.expect("second connection");
    let reconnected = connector.reconnect().await.expect("reconnect");

    assert_eq!([first.id, second.id, reconnected.id], [1, 2, 3]);
    assert_eq!(signer.calls(), 3);
    assert_eq!(factory.calls(), 3);
    assert_eq!(
        factory.seen(),
        vec![
            "rds-token-1".to_owned(),
            "rds-token-2".to_owned(),
            "rds-token-3".to_owned(),
        ]
    );
}

#[tokio::test]
async fn expiry_refreshes_before_reconnect_without_caching() {
    let now = SystemTime::now();
    let signer = Arc::new(MockSigner::at(
        false,
        now + Duration::from_secs(3_600),
    ));
    let factory = MockFactory::default();
    let credentials = CredentialConnector::aws_iam(request(), Arc::clone(&signer))
        .with_refresh_before(Duration::from_secs(30));
    let connector = RefreshingConnectionConnector::new(credentials, factory.clone());
    let current = RdsToken::new("current-token", now + Duration::from_secs(60));

    // Outside the refresh window, retain the existing connection and do not
    // invoke the signer.
    assert!(
        connector
            .refresh_if_needed(&current, now)
            .await
            .expect("valid current token")
            .is_none()
    );
    assert_eq!(signer.calls(), 0);
    assert_eq!(factory.calls(), 0);

    // Inside the refresh window, replace the connection with a fresh token.
    let replacement = connector
        .refresh_if_needed(&current, now + Duration::from_secs(31))
        .await
        .expect("refresh inside expiry window")
        .expect("a replacement connection");
    assert_eq!(replacement.id, 1);
    assert_eq!(signer.calls(), 1);
    assert_eq!(factory.seen(), vec!["rds-token-1".to_owned()]);

    // A reconnect is a new connection even if the previous token was valid.
    connector.reconnect().await.expect("fresh reconnect");
    assert_eq!(signer.calls(), 2);
    assert_eq!(
        factory.seen(),
        vec!["rds-token-1".to_owned(), "rds-token-2".to_owned()]
    );
}

#[tokio::test]
async fn signer_failure_is_honest_and_never_falls_back_to_password() {
    let signer = Arc::new(MockSigner::new(true));
    let factory = MockFactory::default();
    let connector = RefreshingConnectionConnector::new(
        CredentialConnector::aws_iam(request(), Arc::clone(&signer)),
        factory.clone(),
    );

    let error = connector.connect().await.unwrap_err();
    assert!(matches!(
        error,
        ConnectorError::Credentials(CredentialError::Token(RdsTokenError::SignerFailed))
    ));
    assert_eq!(signer.calls(), 1);
    assert_eq!(factory.calls(), 0, "the factory must not be called");
    assert!(!error.to_string().contains(SECRET_TOKEN));
    assert!(!format!("{error:?}").contains(SECRET_TOKEN));
}

#[test]
fn tokens_are_redacted_from_diagnostics_and_support_projection() {
    let token = RdsToken::new(SECRET_TOKEN, SystemTime::now() + Duration::from_secs(3_600));
    let credentials = ConnectionCredentials::AwsIamRds(token.clone());
    let signer = Arc::new(MockSigner::new(false));
    let connector = CredentialConnector::aws_iam(request(), signer);
    let metadata = connector.support_bundle_metadata();
    // Even an accidentally token-bearing URL is redacted from diagnostics;
    // this test performs no parsing or network connection.
    let config = PoolConfig::new(format!("postgres://user:{SECRET_TOKEN}@localhost/database"));
    let error = CredentialError::from(RdsTokenError::NotUsable);

    let outputs = vec![
        format!("{token:?}"),
        token.to_string(),
        format!("{credentials:?}"),
        credentials.to_string(),
        format!("{connector:?}"),
        format!("{metadata:?}"),
        format!("support_bundle={metadata:?}"),
        format!("{config:?}"),
        format!("{error:?}"),
        error.to_string(),
    ];

    for output in outputs {
        assert!(!output.contains(SECRET_TOKEN), "leaked token: {output}");
    }
    assert!(format!("{token:?}").contains("[redacted]"));
    assert!(format!("{credentials:?}").contains("[redacted]"));
    assert!(format!("{config:?}").contains("[redacted]"));
}
