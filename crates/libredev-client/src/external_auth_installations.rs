//! Typed SDK for external-auth status with app-installation discovery.
//!
//! Thin wrappers over the existing owner-scoped routes
//! (`GET /external-auth/{provider}`); no new server surface is introduced
//! here. The DTOs come from `libredev-types`, where every installation field
//! carries `serde(default)`, so these calls keep working against servers
//! predating the installation lane.
//!
//! The installation view is metadata-only: it lists the accounts an app is
//! installed onto so callers can warn about private-repository access gaps
//! before a build fails. Raw tokens are released solely by the host-checked
//! access-token endpoint, which this module deliberately does not wrap; the
//! install link helper refuses anything that is not a plain http(s) URL.

use crate::types::{ExternalAuthAppInstallation, ExternalAuthStatus};
use crate::{Client, Result};

/// Defensive client-side cap on a returned installation page. The server
/// bounds its own view; this cap protects SDK consumers from a hostile or
/// buggy upstream that ignores its own limit. Excess entries are dropped and
/// the report reports `truncated`.
pub const MAX_CLIENT_INSTALLATIONS: usize = 50;

/// A consumer-ready installation summary for one provider, derived from the
/// provider's status response. `Debug` renders only account labels — the
/// input DTO carries no credentials in the first place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalAuthInstallationsReport {
    /// The provider the status was read for.
    pub provider_id: String,
    /// Whether the provider models private-repository access through app
    /// installations at all.
    pub app_installable: bool,
    /// Sanitized install/configure landing page (empty when unavailable).
    pub app_install_url: String,
    /// Installations reachable with the caller's linked token.
    pub installations: Vec<ExternalAuthAppInstallation>,
    /// True when either side bounded the page below the provider's answer.
    pub truncated: bool,
    /// Static, credential-free reason when discovery failed; empty when the
    /// view is complete (an empty list with no error is a real empty state).
    pub error: String,
}

impl ExternalAuthInstallationsReport {
    /// Project one status response onto the report, applying the client-side
    /// cap and re-validating the install link. Kept as an associated function
    /// so offline decoding of captured responses is directly testable.
    #[must_use]
    pub fn from_status(provider_id: &str, status: &ExternalAuthStatus) -> Self {
        let capped = status.installations.len() > MAX_CLIENT_INSTALLATIONS;
        let installations: Vec<ExternalAuthAppInstallation> = status
            .installations
            .iter()
            .take(MAX_CLIENT_INSTALLATIONS)
            .cloned()
            .collect();
        Self {
            provider_id: provider_id.to_owned(),
            app_installable: status.app_installable,
            app_install_url: safe_app_install_url(&status.app_install_url)
                .unwrap_or_default()
                .to_owned(),
            installations,
            truncated: status.installations_truncated || capped,
            error: status.installations_error.clone(),
        }
    }

    /// Whether private-repository clones could silently fail on this
    /// provider right now: the provider is install-gated, the status read
    /// completed, and no configured installation is visible.
    #[must_use]
    pub fn private_repository_risk(&self) -> bool {
        self.app_installable
            && self.error.is_empty()
            && !self.installations.iter().any(|entry| entry.configured)
    }
}

/// Accept only a plain http(s) URL without userinfo as an install link.
/// Server-provided links are already endpoint-validated; this guard keeps
/// hand-assembled payloads (or a confused proxy) from turning a rendered
/// "Install app" link into a `javascript:` or credential-bearing target.
#[must_use]
pub fn safe_app_install_url(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let url = reqwest::Url::parse(trimmed).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    Some(trimmed)
}

impl Client {
    /// Read the full provider status, including the installation view
    /// (`GET /external-auth/{provider}`).
    pub async fn external_auth_provider_status(
        &self,
        provider_id: &str,
    ) -> Result<ExternalAuthStatus> {
        self.get(
            format!("/external-auth/{}", encode_segment(provider_id)),
            None::<serde_json::Value>,
        )
        .await
    }

    /// List the app installations reachable with the caller's linked token.
    /// An empty list is a real state (no installations or a non-gated
    /// provider); discovery failures surface through
    /// [`Client::external_auth_installations_report`], which keeps the error
    /// text next to the (empty) list.
    pub async fn external_auth_app_installations(
        &self,
        provider_id: &str,
    ) -> Result<Vec<ExternalAuthAppInstallation>> {
        let report = self.external_auth_installations_report(provider_id).await?;
        Ok(report.installations)
    }

    /// Installation summary with the truncation flag, discovery error text,
    /// and the validated install/configure link together.
    pub async fn external_auth_installations_report(
        &self,
        provider_id: &str,
    ) -> Result<ExternalAuthInstallationsReport> {
        let status = self.external_auth_provider_status(provider_id).await?;
        Ok(ExternalAuthInstallationsReport::from_status(provider_id, &status))
    }
}

fn encode_segment(raw: &str) -> String {
    // Same escaping shape the site API layer uses: percent-encode anything
    // outside the RFC 3986 unreserved set so ids can never add path or
    // query structure.
    let mut encoded = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => {
                encoded.push('%');
                encoded.push_str(&format!("{byte:02X}"));
            }
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(installations: serde_json::Value) -> ExternalAuthStatus {
        serde_json::from_value(serde_json::json!({
            "authenticated": true,
            "display_name": "GitHub",
            "has_refresh_token": false,
            "app_installable": true,
            "app_install_url": "https://github.com/settings/installations",
            "installations": installations,
            "installations_truncated": false,
            "installations_error": "",
        }))
        .expect("status fixture")
    }

    #[test]
    fn report_projection_keeps_labels_and_flags_configured_risk() {
        let value = status(serde_json::json!([
            { "id": "1", "slug": "acme", "display_name": "Acme", "configured": false },
            { "id": "2", "slug": "other", "display_name": "Other", "configured": true },
        ]));
        let report = ExternalAuthInstallationsReport::from_status("github", &value);
        assert_eq!(report.provider_id, "github");
        assert_eq!(report.installations.len(), 2);
        assert_eq!(
            report.app_install_url,
            "https://github.com/settings/installations"
        );
        assert!(!report.truncated);
        // At least one configured installation clears the risk flag.
        assert!(!report.private_repository_risk());

        let none_configured = status(serde_json::json!([]));
        let report = ExternalAuthInstallationsReport::from_status("github", &none_configured);
        assert!(report.private_repository_risk(), "empty gated view is a risk");

        let errored = {
            let mut value = status(serde_json::json!([]));
            value.installations_error = "The Git provider returned HTTP 503. Try again.".to_owned();
            value
        };
        let report = ExternalAuthInstallationsReport::from_status("github", &errored);
        assert!(
            !report.private_repository_risk(),
            "an unknown discovery state must not be reported as risk"
        );
        assert_eq!(report.error, "The Git provider returned HTTP 503. Try again.");
    }

    #[test]
    fn client_side_cap_marks_truncation_without_dropping_the_flag() {
        let many: Vec<serde_json::Value> = (0..MAX_CLIENT_INSTALLATIONS + 10)
            .map(|index| {
                serde_json::json!({
                    "id": index.to_string(),
                    "slug": format!("acct-{index}"),
                    "display_name": format!("Acct {index}"),
                    "configured": true,
                })
            })
            .collect();
        let report =
            ExternalAuthInstallationsReport::from_status("github", &status(serde_json::Value::Array(many)));
        assert_eq!(report.installations.len(), MAX_CLIENT_INSTALLATIONS);
        assert!(report.truncated);
    }

    #[test]
    fn legacy_status_payloads_project_to_the_safe_empty_view() {
        // Pre-installation servers: every new field is absent.
        let legacy: ExternalAuthStatus = serde_json::from_value(serde_json::json!({
            "authenticated": false,
            "display_name": "Gitea",
            "has_refresh_token": false,
            "validate_error": "",
        }))
        .expect("legacy status");
        let report = ExternalAuthInstallationsReport::from_status("gitea", &legacy);
        assert!(!report.app_installable);
        assert!(report.app_install_url.is_empty());
        assert!(report.installations.is_empty());
        assert!(!report.truncated);
        assert!(!report.private_repository_risk());
    }

    #[test]
    fn install_url_guard_refuses_scripting_and_credentials() {
        assert_eq!(
            safe_app_install_url("https://github.com/apps/acme/installations/new"),
            Some("https://github.com/apps/acme/installations/new")
        );
        for hostile in [
            "",
            "   ",
            "javascript:alert(1)",
            "data:text/html;base64,AAAA",
            "https://user:pass@install.example/new",
            "//install.example/new",
            "ftp://install.example/new",
        ] {
            assert_eq!(safe_app_install_url(hostile), None, "accepted {hostile:?}");
        }
    }

    #[test]
    fn provider_ids_are_encoded_to_single_path_segments() {
        assert_eq!(encode_segment("github"), "github");
        assert_eq!(encode_segment("team git"), "team%20git");
        assert_eq!(encode_segment("a/b?c"), "a%2Fb%3Fc");
    }

    #[test]
    fn report_debug_never_carries_credential_shapes() {
        // The DTO boundary is metadata-only; this pins the shape so a future
        // field cannot silently smuggle a token through the SDK report.
        let report = ExternalAuthInstallationsReport::from_status(
            "github",
            &status(serde_json::json!([{ "id": "1", "slug": "acme", "display_name": "Acme", "configured": true }])),
        );
        let debug = format!("{report:?}");
        for forbidden in ["access_token", "refresh_token", "client_secret"] {
            assert!(!debug.contains(forbidden), "report Debug leaked {forbidden}");
        }
    }
}
