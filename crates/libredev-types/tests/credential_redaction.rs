use std::fmt::Debug;

use libredev_types::apps::AppHostToken;
use libredev_types::auth::{
    BootstrapRequest, BootstrapResponse, CreateTokenResponse, DeviceFlow, LoginRequest,
    LoginResponse, MfaEnrollment, RecoveryCodes, VerifyCode,
};
use libredev_types::builds::{CreateBuildRequest, Transition};
use libredev_types::jobs::ExternalAgentCredentials;
use libredev_types::provisioners::{CreatedProvisionerKey, ProvisionerKey, ProvisionerToken};
use libredev_types::templates::BuildParameter;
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
            agent_token: Some(TOKEN.to_owned()),
            identity_provider: None,
        },
        &[TOKEN, "agent install --token"],
    );
}

#[test]
fn external_agent_identity_answer_omits_the_token_key_and_stays_redacted() {
    const COMMAND: &str = "agent install --identity-provider aws-instance-identity";
    let identity = ExternalAgentCredentials {
        command: COMMAND.to_owned(),
        agent_token: None,
        identity_provider: Some("aws-instance-identity".to_owned()),
    };
    // Wire contract: the identity answer is exactly {command, identity_provider};
    // an absent agent_token must not appear even as null.
    let wire = serde_json::to_value(&identity).expect("serialize identity answer");
    let keys: Vec<&str> = wire
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["command", "identity_provider"]);
    // The legacy answer is exactly {command, agent_token}: no identity key.
    let legacy = serde_json::to_value(ExternalAgentCredentials {
        command: "agent install --token ldv_ag_marker".to_owned(),
        agent_token: Some("ldv_ag_marker".to_owned()),
        identity_provider: None,
    })
    .expect("serialize legacy answer");
    let keys: Vec<&str> = legacy
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["agent_token", "command"]);
    // Decoding each shape leaves the other credential field absent (`default`).
    let decoded: ExternalAgentCredentials =
        serde_json::from_value(serde_json::json!({"command": COMMAND})).expect("decode");
    assert_eq!(decoded.agent_token, None);
    assert_eq!(decoded.identity_provider, None);
    // Debug keeps command/token redaction on both shapes.
    let debug = format!("{identity:?}");
    assert!(debug.contains("<redacted>"), "missing redaction: {debug}");
    assert!(!debug.contains(COMMAND), "Debug leaked the command: {debug}");
}

#[test]
fn build_overrides_are_wire_compatible_but_redacted_in_debug() {
    const RICH: &str = "rich-override-marker";
    const CLASSIC: &str = "classic-override-marker";
    const SECRET: &str = "build-secret-marker";
    assert_wire_and_redacted(
        &BuildParameter {
            name: "token".to_owned(),
            value: RICH.to_owned(),
        },
        &[RICH],
    );
    assert_wire_and_redacted(
        &CreateBuildRequest {
            transition: Transition::Start,
            template_version_id: None,
            rich_parameter_values: vec![BuildParameter {
                name: "token".to_owned(),
                value: RICH.to_owned(),
            }],
            variable_values: Some(std::collections::BTreeMap::from([(
                "classic_token".to_owned(),
                CLASSIC.to_owned(),
            )])),
            preset_id: None,
            dry_run: false,
            state: None,
            orphan: false,
            secrets: vec![libredev_types::builds::WorkspaceSecretInput {
                name: "TOKEN".to_owned(),
                value: Some(SECRET.to_owned()),
                env_name: "TOKEN".to_owned(),
                file_path: String::new(),
                ephemeral: false,
            }],
        },
        &[RICH, CLASSIC, SECRET],
    );
}

#[test]
fn secret_input_debug_and_wire_roundtrip_keep_value_write_only() {
    const SECRET: &str = "workspace-secret-marker";
    let input = libredev_types::builds::WorkspaceSecretInput {
        name: "TOKEN".to_owned(),
        value: Some(SECRET.to_owned()),
        env_name: "TOKEN".to_owned(),
        file_path: String::new(),
        ephemeral: true,
    };
    let wire = serde_json::to_string(&input).expect("serialize");
    assert!(wire.contains(SECRET), "value must ride the request wire");
    let decoded: libredev_types::builds::WorkspaceSecretInput =
        serde_json::from_str(&wire).expect("deserialize");
    assert_eq!(decoded, input);
    assert!(
        !format!("{input:?}").contains(SECRET),
        "Debug leaked the value"
    );

    // A null (or omitted) value decodes as a removal, and the compact
    // shape omits empty targets.
    let removal: libredev_types::builds::WorkspaceSecretInput =
        serde_json::from_str(r#"{"name":"TOKEN","value":null}"#).expect("removal decodes");
    assert!(removal.is_removal());
    let omitted: libredev_types::builds::WorkspaceSecretInput =
        serde_json::from_str(r#"{"name":"TOKEN","value":""}"#).expect("empty set decodes");
    assert!(!omitted.is_removal());
    assert_eq!(
        serde_json::to_string(&omitted).expect("serialize"),
        r#"{"name":"TOKEN","value":""}"#
    );
}
