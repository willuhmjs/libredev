//! Golden tests for the shared enum wire contract.

use libredev_types::ErrorCode;
use libredev_types::agents::*;
use libredev_types::apps::*;
use libredev_types::audit::*;
use libredev_types::auth::*;
use libredev_types::builds::*;
use libredev_types::groups::*;
use libredev_types::health::*;
use libredev_types::jobs::*;
use libredev_types::provisioners::*;
use libredev_types::templates::*;
use libredev_types::users::{UserRole, UserStatus};
use libredev_types::workspaces::AutomaticUpdates;
use serde::de::DeserializeOwned;
use std::fmt::Debug;

fn wire<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .expect("wire")
        .as_str()
        .expect("string")
        .to_owned()
}

fn check_wire<T>(value: &T, expected: &str)
where
    T: serde::Serialize + DeserializeOwned + PartialEq + Debug,
{
    assert_eq!(wire(value), expected, "wire value for {value:?}");
    let decoded: T = serde_json::from_value(serde_json::Value::String(expected.to_owned()))
        .expect("decode known wire value");
    assert_eq!(&decoded, value, "decoded wire value for {expected}");
}

macro_rules! table {
    ($($variant:expr => $expected:literal),+ $(,)?) => {
        $(check_wire(&$variant, $expected);)+
    };
}

macro_rules! unknown_table {
    ($($ty:ty => $unknown:expr),+ $(,)?) => {
        $(
            let decoded: $ty = serde_json::from_str("\"future_wire_value\"")
                .expect("unknown wire value fallback");
            assert_eq!(decoded, $unknown, "unknown fallback for {}", stringify!($ty));
        )+
    };
}

#[test]
fn workspace_status_table() {
    table! {
        WorkspaceStatus::Pending => "pending",
        WorkspaceStatus::Starting => "starting",
        WorkspaceStatus::Running => "running",
        WorkspaceStatus::Stopping => "stopping",
        WorkspaceStatus::Stopped => "stopped",
        WorkspaceStatus::Deleting => "deleting",
        WorkspaceStatus::Deleted => "deleted",
        WorkspaceStatus::Failed => "failed",
        WorkspaceStatus::Canceling => "canceling",
        WorkspaceStatus::Canceled => "canceled",
        WorkspaceStatus::Unknown => "unknown",
    }
}

#[test]
fn build_state_tables() {
    table! {
        Transition::Start => "start",
        Transition::Stop => "stop",
        Transition::Delete => "delete",
        Transition::Unknown => "unknown",
        BuildReason::Initiator => "initiator",
        BuildReason::Autostart => "autostart",
        BuildReason::Autostop => "autostop",
        BuildReason::Dormancy => "dormancy",
        BuildReason::FailedStop => "failed_stop",
        BuildReason::Autodelete => "autodelete",
        BuildReason::Dashboard => "dashboard",
        BuildReason::Cli => "cli",
        BuildReason::SshConnection => "ssh_connection",
        BuildReason::AppConnection => "app_connection",
        BuildReason::Unknown => "unknown",
        AutomaticUpdates::Always => "always",
        AutomaticUpdates::Never => "never",
        AutomaticUpdates::Unknown => "unknown",
    }
}

#[test]
fn agent_tables() {
    table! {
        AgentConnectionStatus::Connecting => "connecting",
        AgentConnectionStatus::Connected => "connected",
        AgentConnectionStatus::Disconnected => "disconnected",
        AgentConnectionStatus::Timeout => "timeout",
        AgentConnectionStatus::Unknown => "unknown",
        AgentLifecycle::Created => "created",
        AgentLifecycle::Starting => "starting",
        AgentLifecycle::StartTimeout => "start_timeout",
        AgentLifecycle::StartError => "start_error",
        AgentLifecycle::Ready => "ready",
        AgentLifecycle::ShuttingDown => "shutting_down",
        AgentLifecycle::ShutdownTimeout => "shutdown_timeout",
        AgentLifecycle::ShutdownError => "shutdown_error",
        AgentLifecycle::Off => "off",
        AgentLifecycle::Unknown => "unknown",
        AgentSubsystem::Envbox => "envbox",
        AgentSubsystem::Envbuilder => "envbuilder",
        AgentSubsystem::Exectrace => "exectrace",
        AgentSubsystem::Unknown => "unknown",
        DisplayApp::Vscode => "vscode",
        DisplayApp::VscodeInsiders => "vscode_insiders",
        DisplayApp::WebTerminal => "web_terminal",
        DisplayApp::PortForwardingHelper => "port_forwarding_helper",
        DisplayApp::SshHelper => "ssh_helper",
        DisplayApp::Unknown => "unknown",
        ScriptStatus::Ok => "ok",
        ScriptStatus::ExitFailure => "exit_failure",
        ScriptStatus::TimedOut => "timed_out",
        ScriptStatus::PipesLeftOpen => "pipes_left_open",
        ScriptStatus::Skipped => "skipped",
        ScriptStatus::Canceled => "canceled",
        ScriptStatus::Unknown => "unknown",
        ScriptDependencyRequirement::Success => "success",
        ScriptDependencyRequirement::Completion => "completion",
        ScriptDependencyRequirement::Unknown => "unknown",
    }
}

#[test]
fn app_tables() {
    table! {
        AppHealth::Disabled => "disabled",
        AppHealth::Initializing => "initializing",
        AppHealth::Healthy => "healthy",
        AppHealth::Unhealthy => "unhealthy",
        AppHealth::Unknown => "unknown",
        AppStatusState::Working => "working",
        AppStatusState::Idle => "idle",
        AppStatusState::Complete => "complete",
        AppStatusState::Failure => "failure",
        AppStatusState::Unknown => "unknown",
        AppSharingLevel::Owner => "owner",
        AppSharingLevel::Authenticated => "authenticated",
        AppSharingLevel::Organization => "organization",
        AppSharingLevel::Public => "public",
        AppSharingLevel::Unknown => "unknown",
        AppOpenIn::SlimWindow => "slim_window",
        AppOpenIn::Tab => "tab",
        AppOpenIn::Unknown => "unknown",
    }
}

#[test]
fn job_tables() {
    table! {
        JobStatus::Pending => "pending",
        JobStatus::Running => "running",
        JobStatus::Succeeded => "succeeded",
        JobStatus::Canceling => "canceling",
        JobStatus::Canceled => "canceled",
        JobStatus::Failed => "failed",
        JobStatus::Unknown => "unknown",
        JobKind::WorkspaceBuild => "workspace_build",
        JobKind::TemplateVersionImport => "template_version_import",
        JobKind::TemplateVersionDryRun => "template_version_dry_run",
        JobKind::Unknown => "unknown",
        LogSourceKind::ProvisionerDaemon => "provisioner_daemon",
        LogSourceKind::Provisioner => "provisioner",
        LogSourceKind::Unknown => "unknown",
        LogLevel::Trace => "trace",
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
        LogLevel::Unknown => "unknown",
    }
}

#[test]
fn provisioner_and_identity_tables() {
    table! {
        ProvisionerStatus::Offline => "offline",
        ProvisionerStatus::Idle => "idle",
        ProvisionerStatus::Busy => "busy",
        ProvisionerStatus::Unknown => "unknown",
        ProvisionerType::Terraform => "terraform",
        ProvisionerType::Unknown => "unknown",
        UserStatus::Active => "active",
        UserStatus::Dormant => "dormant",
        UserStatus::Suspended => "suspended",
        UserStatus::Unknown => "unknown",
        UserRole::Member => "member",
        UserRole::Owner => "owner",
        UserRole::Unknown => "unknown",
        LoginType::Password => "password",
        LoginType::Oidc => "oidc",
        LoginType::Token => "token",
        LoginType::Oauth2App => "oauth2_app",
        LoginType::None => "none",
        LoginType::Unknown => "unknown",
        TokenKind::Session => "session",
        TokenKind::Pat => "pat",
        TokenKind::Provisioner => "provisioner",
        TokenKind::OauthApp => "oauth_app",
        TokenKind::Unknown => "unknown",
        GroupSource::User => "user",
        GroupSource::Oidc => "oidc",
        GroupSource::Unknown => "unknown",
    }
}

#[test]
fn audit_and_health_tables() {
    table! {
        AuditAction::Create => "create",
        AuditAction::Write => "write",
        AuditAction::Delete => "delete",
        AuditAction::Start => "start",
        AuditAction::Stop => "stop",
        AuditAction::Login => "login",
        AuditAction::Logout => "logout",
        AuditAction::Register => "register",
        AuditAction::RequestPasswordReset => "request_password_reset",
        AuditAction::Unknown => "unknown",
        HealthSeverity::Ok => "ok",
        HealthSeverity::Warning => "warning",
        HealthSeverity::Error => "error",
        HealthSeverity::Unknown => "unknown",
        HealthSection::Database => "database",
        HealthSection::Provisioners => "provisioners",
        HealthSection::Websocket => "websocket",
        HealthSection::AccessUrl => "access_url",
        HealthSection::Wireguard => "wireguard",
        HealthSection::Realtime => "realtime",
        HealthSection::Unknown => "unknown",
    }
}

#[test]
fn template_and_rbac_tables() {
    table! {
        PrebuildInstanceState::Building => "building",
        PrebuildInstanceState::Ready => "ready",
        PrebuildInstanceState::Claimed => "claimed",
        PrebuildInstanceState::Discarded => "discarded",
        PrebuildInstanceState::Unknown => "unknown",
        TemplateVersionWarning::UnsupportedWorkspaces => "UNSUPPORTED_WORKSPACES",
        TemplateVersionWarning::Unknown => "UNKNOWN",
        RbacAction::Create => "create",
        RbacAction::Read => "read",
        RbacAction::ReadPersonal => "read_personal",
        RbacAction::ReadSecret => "read_secret",
        RbacAction::Update => "update",
        RbacAction::UpdatePersonal => "update_personal",
        RbacAction::Delete => "delete",
        RbacAction::Run => "run",
        RbacAction::Ssh => "ssh",
        RbacAction::Share => "share",
        RbacAction::Assign => "assign",
        RbacAction::Unassign => "unassign",
        RbacAction::Use => "use",
        RbacAction::Start => "start",
        RbacAction::Stop => "stop",
        RbacAction::ApplicationConnect => "application_connect",
        RbacAction::ViewInsights => "view_insights",
        RbacAction::CreateAgent => "create_agent",
        RbacAction::UpdateAgent => "update_agent",
        RbacAction::DeleteAgent => "delete_agent",
        RbacAction::Unknown => "unknown",
    }
}

#[test]
fn error_code_table() {
    table! {
        ErrorCode::ValidationFailed => "VALIDATION_FAILED",
        ErrorCode::Unauthenticated => "UNAUTHENTICATED",
        ErrorCode::NotFound => "NOT_FOUND",
        ErrorCode::Forbidden => "FORBIDDEN",
        ErrorCode::Conflict => "CONFLICT",
        ErrorCode::QuotaExceeded => "QUOTA_EXCEEDED",
        ErrorCode::RateLimited => "RATE_LIMITED",
        ErrorCode::EntityTooLarge => "ENTITY_TOO_LARGE",
        ErrorCode::Unavailable => "UNAVAILABLE",
        ErrorCode::Internal => "INTERNAL",
        ErrorCode::Unknown => "UNKNOWN",
    }
    assert_eq!(ErrorCode::Unknown.as_str(), "UNKNOWN");
}

#[test]
fn every_wire_enum_falls_back_on_unknown_values() {
    unknown_table! {
        WorkspaceStatus => WorkspaceStatus::Unknown,
        Transition => Transition::Unknown,
        BuildReason => BuildReason::Unknown,
        AutomaticUpdates => AutomaticUpdates::Unknown,
        AgentConnectionStatus => AgentConnectionStatus::Unknown,
        AgentLifecycle => AgentLifecycle::Unknown,
        AgentSubsystem => AgentSubsystem::Unknown,
        DisplayApp => DisplayApp::Unknown,
        ScriptStatus => ScriptStatus::Unknown,
        ScriptDependencyRequirement => ScriptDependencyRequirement::Unknown,
        AppHealth => AppHealth::Unknown,
        AppStatusState => AppStatusState::Unknown,
        AppSharingLevel => AppSharingLevel::Unknown,
        AppOpenIn => AppOpenIn::Unknown,
        JobStatus => JobStatus::Unknown,
        JobKind => JobKind::Unknown,
        LogSourceKind => LogSourceKind::Unknown,
        LogLevel => LogLevel::Unknown,
        ProvisionerStatus => ProvisionerStatus::Unknown,
        ProvisionerType => ProvisionerType::Unknown,
        UserStatus => UserStatus::Unknown,
        UserRole => UserRole::Unknown,
        LoginType => LoginType::Unknown,
        TokenKind => TokenKind::Unknown,
        GroupSource => GroupSource::Unknown,
        AuditAction => AuditAction::Unknown,
        HealthSeverity => HealthSeverity::Unknown,
        HealthSection => HealthSection::Unknown,
        PrebuildInstanceState => PrebuildInstanceState::Unknown,
        TemplateVersionWarning => TemplateVersionWarning::Unknown,
        RbacAction => RbacAction::Unknown,
        ErrorCode => ErrorCode::Unknown,
    }
}

#[test]
fn display_renders_wire_values() {
    assert_eq!(WorkspaceStatus::Canceling.to_string(), "canceling");
    assert_eq!(BuildReason::FailedStop.to_string(), "failed_stop");
    assert_eq!(WorkspaceStatus::Unknown.to_string(), "unknown");
}
