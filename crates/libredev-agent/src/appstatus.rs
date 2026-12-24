//! First-party app-status producer: bounded local intake plus credentialed
//! forwarding to `POST /api/v1/agent/app-status` (spec 16 `AppStatus`).
//!
//! In-workspace apps report lifecycle transitions over the agent's unix
//! socket (`POST /api/v0/app-status`, see [`crate::localapi`]). This module
//! owns the trust boundary between that unauthenticated local surface and
//! the control plane:
//!
//! - **Identity resolution.** The app submits only its slug. The slug is
//!   resolved against *this agent's own manifest*, which lists exactly the
//!   apps the server owns for this agent, so a workspace app can never
//!   report a status for an app it does not belong to. The server
//!   independently re-checks ownership before insertion; this resolution is
//!   producer-side hygiene, not the authority.
//! - **Validation.** State must be in the server's exact vocabulary
//!   ([`AppStatusState::from_wire`], no coercion), and message/uri are
//!   bounded at the server's stored limits so a forwarded transition is
//!   never silently truncated. The completed server-side ingestion
//!   sanitization stays the authority on content.
//! - **Credential non-disclosure.** The reporter holds the `AgentApi`
//!   (and through it the agent credential); the local API only ever holds
//!   this handle and a [`std::sync::mpsc`]-style bounded queue. The socket
//!   answer is one of a few static strings, so neither the credential nor
//!   control-plane error material can reach a workspace app.
//!
//! The forward queue is bounded ([`INTAKE_QUEUE_DEPTH`]): a workspace app
//! that floods the socket gets `503`-style refusals at the socket, never
//! unbounded agent memory. Statuses are advisory (spec 16), so transient
//! forward failures are logged and dropped, and the forwarder task keeps
//! draining — it survives control-plane flaps within the epoch. Across a
//! redial the supervisor builds a fresh reporter from the fresh manifest
//! and rebinds the socket, which is the reconnect contract: an app status
//! never travels under a stale slug map.
//!
//! This channel is deliberately independent of [`crate::apphealth`]: health
//! is the agent's probe verdict on a declared healthcheck; a status
//! transition is the app's own lifecycle report. Neither path reads or
//! drives the other, and a workspace without healthchecks still produces
//! statuses (and vice versa).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use libredev_agent_api::{
    AppSpec, AppStatusRequest, AppStatusState, MAX_APP_STATUS_MESSAGE_BYTES,
    MAX_APP_STATUS_URI_BYTES, Manifest,
};
use tokio::sync::{Mutex, mpsc, watch};

use crate::api::AgentApi;

/// Transitions the intake queue holds for the credentialed forwarder. The
/// queue is deliberately shallow: statuses are advisory snapshots, so
/// dropping a refusal-era submission is honest backpressure, and a deep
/// queue would only let a misbehaving app bank stale states.
pub const INTAKE_QUEUE_DEPTH: usize = 32;

/// Why the local intake refused one submitted transition. Every variant
/// maps to a static socket answer in [`crate::localapi`] — no variant ever
/// carries control-plane detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntakeError {
    /// The slug is not in this agent's manifest. Reported identically to a
    /// nonexistent app: the manifest is the only name→app map the socket
    /// exposes, and a slug from another agent's workspace is simply absent.
    UnknownApp,
    /// The manifest lists the slug but its app id is not a UUID, so no
    /// honest transition can be built. Refused loudly rather than dropped.
    ManifestMismatch,
    /// The state is outside the server's exact vocabulary.
    InvalidState,
    /// The message exceeds [`MAX_APP_STATUS_MESSAGE_BYTES`].
    MessageTooLarge,
    /// The uri exceeds [`MAX_APP_STATUS_URI_BYTES`].
    UriTooLarge,
    /// The uri is not an absolute `http`, `https`, or `file` URL, or
    /// contains whitespace or control characters.
    InvalidUri,
    /// The forward queue is full: the submission is refused rather than
    /// buffered without bound (the drain task is behind, or the epoch is
    /// closing and nothing will forward what is queued now).
    QueueFull,
}

/// One epoch's app-status producer: the slug map resolved from the manifest,
/// the bounded queue, and the credential-holding forwarder. Cheap to hand
/// to the local API as a submission handle; the credential stays behind
/// [`Self::submit`].
pub struct AppStatusReporter {
    api: Arc<dyn AgentApi>,
    queue: mpsc::Sender<AppStatusRequest>,
    drain: Mutex<mpsc::Receiver<AppStatusRequest>>,
    /// manifest slug -> validated app UUID text.
    apps: BTreeMap<String, String>,
    /// Slugs the manifest lists with a non-UUID app id.
    unusable: BTreeSet<String>,
}

impl std::fmt::Debug for AppStatusReporter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The api half holds the agent credential: never named, never shown.
        formatter
            .debug_struct("AppStatusReporter")
            .field("apps", &self.apps.keys().collect::<Vec<_>>())
            .field("unusable", &self.unusable)
            .field("queue_depth", &INTAKE_QUEUE_DEPTH)
            .finish_non_exhaustive()
    }
}

impl AppStatusReporter {
    /// Resolve the manifest's apps once per epoch: only slugs whose app id
    /// parses as a UUID become resolvable; the rest are remembered so the
    /// socket can refuse them as a manifest mismatch instead of silently
    /// answering "unknown app".
    #[must_use]
    pub fn new(api: Arc<dyn AgentApi>, manifest: &Manifest) -> Arc<Self> {
        let (queue, drain) = mpsc::channel(INTAKE_QUEUE_DEPTH);
        let (apps, unusable) = resolve_manifest_apps(&manifest.apps);
        Arc::new(Self {
            api,
            queue,
            drain: Mutex::new(drain),
            apps,
            unusable,
        })
    }

    /// Validate one local submission against the manifest and the wire
    /// bounds, then queue the resolved transition. Never blocks: a full
    /// queue is a refusal ([`IntakeError::QueueFull`]). The socket-facing
    /// intake in [`crate::localapi`] maps the outcome to a static answer,
    /// so success here means "accepted and queued", not yet "inserted".
    ///
    /// Check order is deliberate: app resolution first (a status for an
    /// app of this workspace is the primary fact), then state, then sizes.
    pub fn submit(
        &self,
        slug: &str,
        state: &str,
        message: &str,
        uri: Option<&str>,
    ) -> Result<(), IntakeError> {
        let Some(app_id) = self.apps.get(slug) else {
            return Err(if self.unusable.contains(slug) {
                IntakeError::ManifestMismatch
            } else {
                IntakeError::UnknownApp
            });
        };
        let state = AppStatusState::from_wire(state).ok_or(IntakeError::InvalidState)?;
        if message.len() > MAX_APP_STATUS_MESSAGE_BYTES {
            return Err(IntakeError::MessageTooLarge);
        }
        if let Some(uri) = uri {
            if uri.len() > MAX_APP_STATUS_URI_BYTES {
                return Err(IntakeError::UriTooLarge);
            }
            if !uri_allowed(uri) {
                return Err(IntakeError::InvalidUri);
            }
        }
        let request = AppStatusRequest {
            app_id: app_id.clone(),
            state,
            message: message.to_owned(),
            uri: uri.map(str::to_owned),
        };
        // `try_send` fails only on a full or closed queue; both mean the
        // transition cannot be honestly forwarded right now.
        self.queue
            .try_send(request)
            .map_err(|_| IntakeError::QueueFull)
    }

    /// Drain the queue to the control plane until `stop` fires or every
    /// submission handle is dropped. Forward failures (transport, stale
    /// epoch, rejection) are logged and the loop continues: one unreachable
    /// control plane must not end the epoch, and the per-epoch supervisor
    /// rebuilds this reporter after a redial. Queued transitions left at
    /// stop belong to the ended epoch and are dropped with it — statuses
    /// are advisory, and the next epoch's apps re-report their current
    /// state through the rebound socket.
    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        if *stop.borrow() {
            return;
        }
        let mut drain = self.drain.lock().await;
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    // True flip or dropped sender: both end the epoch.
                    let _ = changed;
                    return;
                }
                next = drain.recv() => {
                    let Some(request) = next else {
                        return;
                    };
                    if let Err(error) = self.api.app_status(request).await {
                        tracing::debug!(
                            %error,
                            "app status forward failed; intake queue keeps draining"
                        );
                    }
                }
            }
        }
    }
}

/// Split manifest apps into resolvable slugs (valid-UUID app id) and
/// unusable ones. Duplicate slugs cannot occur (server-minted per agent);
/// the first entry wins defensively.
fn resolve_manifest_apps(apps: &[AppSpec]) -> (BTreeMap<String, String>, BTreeSet<String>) {
    let mut resolved = BTreeMap::new();
    let mut unusable = BTreeSet::new();
    for app in apps {
        if app.slug.is_empty() {
            continue;
        }
        if uuid::Uuid::parse_str(&app.id).is_ok() {
            resolved
                .entry(app.slug.clone())
                .or_insert_with(|| app.id.clone());
        } else {
            unusable.insert(app.slug.clone());
        }
    }
    (resolved, unusable)
}

/// Producer-side uri pre-check mirroring the server's retained schemes:
/// absolute `http`, `https`, or `file` URL (scheme case-insensitive), a
/// non-empty remainder, and no whitespace or control characters anywhere.
/// The server re-validates with its full URL parser; this only refuses the
/// clearly-invalid shapes at the socket so an app gets its error where it
/// submitted.
#[must_use]
pub fn uri_allowed(uri: &str) -> bool {
    if uri.is_empty() || uri.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let lowered = uri.to_ascii_lowercase();
    ["http://", "https://", "file://"]
        .iter()
        .any(|scheme| lowered.starts_with(scheme) && uri.len() > scheme.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::MockApi;
    use std::time::Duration;
    use tokio::time::sleep;

    const DASHBOARD_ID: &str = "0a9ebe6a-466d-4d6e-a9f8-3f0f2a6d1f2a";
    const TOKEN_CANARY: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";

    fn manifest() -> Manifest {
        Manifest {
            apps: vec![
                AppSpec {
                    id: DASHBOARD_ID.to_owned(),
                    slug: "dashboard".to_owned(),
                    display_name: "Dashboard".to_owned(),
                    ..Default::default()
                },
                AppSpec {
                    id: "not-a-uuid".to_owned(),
                    slug: "broken".to_owned(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    }

    fn reporter(mock: &Arc<MockApi>) -> Arc<AppStatusReporter> {
        // Argument-position coercion: the reporter holds the credential half
        // as a trait object, exactly like the supervisor wiring.
        AppStatusReporter::new(Arc::clone(mock), &manifest())
    }

    async fn wait_for_app_status(mock: &MockApi, count: usize) {
        for _ in 0..200 {
            if mock.app_status_calls().len() >= count {
                return;
            }
            sleep(Duration::from_millis(5)).await;
        }
        panic!(
            "only {} of {count} app statuses arrived",
            mock.app_status_calls().len()
        );
    }

    #[tokio::test]
    async fn submit_resolves_slug_to_the_manifest_app_uuid() {
        let mock = Arc::new(MockApi::default());
        let reporter = reporter(&mock);
        let (stop_tx, stop_rx) = watch::channel(false);
        let drain = tokio::spawn(Arc::clone(&reporter).run(stop_rx));
        reporter
            .submit(
                "dashboard",
                "working",
                "starting up",
                Some("http://localhost:3000"),
            )
            .expect("accepted");
        wait_for_app_status(&mock, 1).await;
        let forwarded = mock.app_status_calls().remove(0);
        assert_eq!(forwarded.app_id, DASHBOARD_ID);
        assert_eq!(forwarded.state, AppStatusState::Working);
        assert_eq!(forwarded.message, "starting up");
        assert_eq!(forwarded.uri.as_deref(), Some("http://localhost:3000"));
        stop_tx.send(true).ok();
        drain.await.expect("forwarder ends cleanly");
    }

    #[tokio::test]
    async fn unknown_and_mismatched_slugs_are_refused_without_forwarding() {
        let mock = Arc::new(MockApi::default());
        let reporter = reporter(&mock);
        // Another app's slug (or any name not in this agent's manifest) is
        // unknown; the ownership check on the server could never even be
        // reached with it.
        assert_eq!(
            reporter.submit("foreign", "idle", "", None),
            Err(IntakeError::UnknownApp)
        );
        // A manifest entry whose id is not a UUID is a producer bug, not an
        // "unknown app": it is refused loudly.
        assert_eq!(
            reporter.submit("broken", "idle", "", None),
            Err(IntakeError::ManifestMismatch)
        );
        // Empty slug never resolves either.
        assert_eq!(
            reporter.submit("", "idle", "", None),
            Err(IntakeError::UnknownApp)
        );
        assert!(mock.app_status_calls().is_empty());
    }

    #[test]
    fn only_the_servers_state_vocabulary_is_accepted() {
        let mock = Arc::new(MockApi::default());
        let reporter = reporter(&mock);
        for state in ["working", "idle", "complete", "failure"] {
            assert_eq!(reporter.submit("dashboard", state, "", None), Ok(()));
        }
        for state in ["", "running", "Working", "COMPLETE", "unknown"] {
            assert_eq!(
                reporter.submit("dashboard", state, "", None),
                Err(IntakeError::InvalidState),
                "{state} must be refused"
            );
        }
    }

    #[test]
    fn message_boundaries_follow_the_server_stored_cap() {
        let mock = Arc::new(MockApi::default());
        let reporter = reporter(&mock);
        let at_limit = "x".repeat(MAX_APP_STATUS_MESSAGE_BYTES);
        assert_eq!(
            reporter.submit("dashboard", "idle", &at_limit, None),
            Ok(())
        );
        assert_eq!(
            reporter.submit("dashboard", "idle", &format!("{at_limit}x"), None),
            Err(IntakeError::MessageTooLarge)
        );
        // The bound is UTF-8 bytes, not chars: the server clips bytes too.
        let multibyte = "€".repeat(MAX_APP_STATUS_MESSAGE_BYTES / 2);
        assert_eq!(
            reporter.submit("dashboard", "idle", &multibyte, None),
            Ok(())
        );
        assert_eq!(
            reporter.submit("dashboard", "idle", &format!("{multibyte}€"), None),
            Err(IntakeError::MessageTooLarge)
        );
    }

    #[test]
    fn uri_rules_accept_retained_schemes_and_refuse_the_rest() {
        let mock = Arc::new(MockApi::default());
        let reporter = reporter(&mock);
        for uri in [
            "http://localhost:8080",
            "HTTPS://example.com/build/7",
            "file:///workspace/report.html",
        ] {
            assert!(uri_allowed(uri), "{uri} must be accepted");
            assert_eq!(
                reporter.submit("dashboard", "complete", "", Some(uri)),
                Ok(())
            );
        }
        for uri in [
            "",
            "ftp://example.com",
            "javascript:alert(1)",
            "http://",
            "localhost:8080",
            "http://example.com/a b",
            "http://example.com/\u{7}",
        ] {
            assert!(!uri_allowed(uri), "{uri} must be refused");
            assert_eq!(
                reporter.submit("dashboard", "complete", "", Some(uri)),
                Err(IntakeError::InvalidUri),
                "{uri} must be refused"
            );
        }
        let oversized = format!(
            "http://example.com/{}",
            "p".repeat(MAX_APP_STATUS_URI_BYTES)
        );
        assert_eq!(
            reporter.submit("dashboard", "complete", "", Some(&oversized)),
            Err(IntakeError::UriTooLarge)
        );
    }

    #[test]
    fn intake_queue_is_bounded_and_refuses_overflow() {
        // No drain task: the queue fills and the next submission is refused
        // at the socket instead of buffering without end.
        let mock = Arc::new(MockApi::default());
        let reporter = reporter(&mock);
        for _ in 0..INTAKE_QUEUE_DEPTH {
            assert_eq!(reporter.submit("dashboard", "working", "", None), Ok(()));
        }
        assert_eq!(
            reporter.submit("dashboard", "working", "", None),
            Err(IntakeError::QueueFull)
        );
    }

    #[tokio::test]
    async fn forward_failures_never_stop_the_forwarder() {
        // Control-plane flakiness inside an epoch must not end the drain
        // loop: the first two reports fail, everything is still attempted
        // and the third lands. After a full redial the supervisor replaces
        // the reporter wholesale.
        let mock = Arc::new(MockApi::default());
        mock.fail_app_status(2);
        let reporter = reporter(&mock);
        let (stop_tx, stop_rx) = watch::channel(false);
        let drain = tokio::spawn(Arc::clone(&reporter).run(stop_rx));
        for state in ["working", "idle", "complete"] {
            reporter
                .submit("dashboard", state, "", None)
                .expect("queued");
        }
        wait_for_app_status(&mock, 3).await;
        let calls = mock.app_status_calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[2].state, AppStatusState::Complete);
        stop_tx.send(true).ok();
        drain.await.expect("forwarder ends cleanly");
    }

    #[tokio::test]
    async fn stop_ends_the_forwarder_promptly() {
        // Reconnect precondition: the epoch's forwarder task must end when
        // the stop watch flips, so the supervisor can build the next
        // epoch's reporter from the fresh manifest without stragglers.
        let mock = Arc::new(MockApi::default());
        let reporter = reporter(&mock);
        let (stop_tx, stop_rx) = watch::channel(false);
        let drain = tokio::spawn(Arc::clone(&reporter).run(stop_rx));
        stop_tx.send(true).expect("stop delivered");
        tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .expect("forwarder ends on stop")
            .expect("forwarder task unwinds cleanly");
    }

    #[tokio::test]
    async fn status_reporting_never_touches_app_health() {
        // Independence from `apphealth.rs`: driving the whole status path
        // must produce zero health reports (and the mock's health counter
        // proves no shared call site sneaked in).
        let mock = Arc::new(MockApi::default());
        let reporter = reporter(&mock);
        let (stop_tx, stop_rx) = watch::channel(false);
        let drain = tokio::spawn(Arc::clone(&reporter).run(stop_rx));
        reporter
            .submit("dashboard", "working", "", None)
            .expect("accepted");
        wait_for_app_status(&mock, 1).await;
        assert_eq!(mock.app_health_calls(), 0);
        stop_tx.send(true).ok();
        drain.await.expect("forwarder ends cleanly");
    }

    #[test]
    fn reporter_debug_never_names_the_credential() {
        // Debug output is a disclosure channel the intake must not open:
        // a printed reporter shows slug bookkeeping only, never anything
        // credential-shaped from the held `AgentApi` half.
        let mock = Arc::new(MockApi::default());
        let api: Arc<dyn AgentApi> = mock;
        let reporter = AppStatusReporter::new(api, &manifest());
        let rendered = format!("{reporter:?}");
        for forbidden in [TOKEN_CANARY, "ldv_ag", "bearer", "token"] {
            assert!(
                !rendered.contains(forbidden),
                "{forbidden} leaked: {rendered}"
            );
        }
        assert!(rendered.contains("dashboard"));
    }
}
