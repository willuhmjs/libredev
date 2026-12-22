use std::fmt::Debug;

use libredev_types::apps::AppHostToken;
use libredev_types::auth::{
    BootstrapRequest, BootstrapResponse, CreateTokenResponse, DeviceFlow, LoginRequest,
    LoginResponse, MfaEnrollment, RecoveryCodes, VerifyCode,
};
use libredev_types::jobs::ExternalAgentCredentials;
use libredev_types::provisioners::{CreatedProvisionerKey, ProvisionerKey, ProvisionerToken};
use libredev_types::users::{UserRole, UserStatus, UserView};
use serde::{Serialize, de::DeserializeOwned};

fn assert_wire_and_redacted<T>(value: &T, secrets: &[&str])
where
    T: Debug + Serialize + DeserializeOwned + PartialEq,
{
    let wire = serde_json::to_string(value).expect("serialize credential DTO");
    for secret in secrets {
        assert!(wire.contains(secret), "plaintext missing from serde output");
    }
    let decoded: T = serde_json::from_str(&wire).expect("deserialize credential DTO");
    assert_eq!(&decoded, value, "serde changed the runtime value");

    let debug = format!("{value:?}");
    assert!(
        debug.contains("<redacted>"),
        "missing redaction marker: {debug}"
    );
    for secret in secrets {
        assert!(
            !debug.contains(secret),
            "Debug leaked a credential: {debug}"
        );
    }
}

fn timestamp() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(1_768_000_000, 0).expect("timestamp")
}

fn user_view() -> UserView {
    UserView {
        id: uuid::Uuid::nil(),
        email: "owner@example.com".to_owned(),
        username: "owner".to_owned(),
        role: UserRole::Owner,
        status: UserStatus::Active,
        created_at: timestamp(),
    }
}

fn provisioner_key() -> ProvisionerKey {
    ProvisionerKey {
        id: uuid::Uuid::nil(),
        organization_id: uuid::Uuid::nil(),
        name: "automation".to_owned(),
        tags: std::collections::BTreeMap::new(),
        created_at: timestamp(),
    }
}

#[test]
fn auth_dtos_redact_credentials_and_preserve_serde() {
    assert_wire_and_redacted(
        &CreateTokenResponse {
            token: "create-token-marker".to_owned(),
        },
        &["create-token-marker"],
    );
    assert_wire_and_redacted(
        &LoginRequest {
            email: "dev@example.com".to_owned(),
            password: "login-password-marker".to_owned(),
            otp: Some("login-otp-marker".to_owned()),
        },
        &["login-password-marker", "login-otp-marker"],
    );
    assert_wire_and_redacted(
        &LoginResponse {
            session_token: "login-session-marker".to_owned(),
            mfa_required: None,
        },
        &["login-session-marker"],
    );
    assert_wire_and_redacted(
        &BootstrapRequest {
            email: "owner@example.com".to_owned(),
            username: "owner".to_owned(),
            password: "bootstrap-password-marker".to_owned(),
            setup_token: Some("bootstrap-setup-marker".to_owned()),
        },
        &["bootstrap-password-marker", "bootstrap-setup-marker"],
    );
    assert_wire_and_redacted(
        &BootstrapResponse {
            user: user_view(),
            session_token: "bootstrap-session-marker".to_owned(),
        },
        &["bootstrap-session-marker"],
    );
    assert_wire_and_redacted(
        &MfaEnrollment {
            secret: "mfa-secret-marker".to_owned(),
            otpauth_url: "otpauth://totp/example?secret=mfa-url-marker".to_owned(),
            requires_verification: true,
        },
        &["mfa-secret-marker", "mfa-url-marker"],
    );
    assert_wire_and_redacted(
        &VerifyCode {
            code: "verify-code-marker".to_owned(),
        },
        &["verify-code-marker"],
    );
    assert_wire_and_redacted(
        &RecoveryCodes {
            recovery_codes: vec![
                "recovery-one-marker".to_owned(),
                "recovery-two-marker".to_owned(),
            ],
        },
        &["recovery-one-marker", "recovery-two-marker"],
    );
    assert_wire_and_redacted(
        &DeviceFlow {
            device_code: "device-code-marker".to_owned(),
            user_code: "user-code-marker".to_owned(),
            verification_uri: "https://example.com/device".to_owned(),
            verification_uri_complete: "https://example.com/device?code=user-code-marker"
                .to_owned(),
            expires_in_ms: 900_000,
            interval_ms: 5_000,
        },
        &[
            "device-code-marker",
            "user-code-marker",
            "https://example.com/device?code=user-code-marker",
        ],
    );
}

#[test]
fn provisioner_and_app_tokens_redact_credentials_and_preserve_serde() {
    assert_wire_and_redacted(
        &CreatedProvisionerKey {
            key: provisioner_key(),
            token: "created-provisioner-marker".to_owned(),
        },
        &["created-provisioner-marker"],
    );
    assert_wire_and_redacted(
        &ProvisionerToken {
            token: "provisioner-token-marker".to_owned(),
        },
        &["provisioner-token-marker"],
    );
    assert_wire_and_redacted(
        &AppHostToken {
            host_token: "app-host-token-marker".to_owned(),
        },
        &["app-host-token-marker"],
    );
}

#[test]
fn external_agent_command_and_token_are_both_redacted() {
    const TOKEN: &str = "external-agent-token-marker";
    assert_wire_and_redacted(
        &ExternalAgentCredentials {
            command: format!("agent install --token {TOKEN}"),
            agent_token: TOKEN.to_owned(),
        },
        &[TOKEN, "agent install --token"],
    );
}
