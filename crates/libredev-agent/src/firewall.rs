//! Agent-side firewall enforcement and decision reporting.
//!
//! [`DecisionEngine`] is the synchronous enforcement primitive. It consumes
//! only published policy snapshots from [`libredev_agent_api`], delegates all
//! matching to the shared first-match-wins evaluator, and fails open only
//! while enforcement is disabled (or no policy has been published).
//!
//! [`FirewallReporter`] owns the other half of the contract: it can refresh
//! the shared engine, assigns stable per-session sequence numbers, redacts
//! destinations before they enter its queue, and retains every unacknowledged
//! decision for a later replay. A send is never considered successful without
//! an explicit acknowledgement. Batches are split at the shared wire cap and
//! sends are serialized so concurrent producers cannot duplicate a batch.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::Utc;
use libredev_agent_api::{
    ConnectionAttempt, FirewallAction, FirewallDecisionLog, FirewallDirection, FirewallLogsRequest,
    FirewallProtocol, FirewallRulesResponse, FirewallVerdict, MAX_FIREWALL_LOGS_PER_BATCH,
    evaluate_firewall,
};

use crate::api::{AgentApi, ApiError};

/// How often the epoch worker pulls a newly published policy. The supervisor
/// also refreshes once before opening this epoch's enforcement sockets.
pub(crate) const POLICY_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// How often the epoch worker makes one bounded reporting pass. A failed pass
/// leaves the exact batch queued and retries on the next pass, rather than
/// spinning or dropping decisions while the control plane is unavailable.
pub(crate) const DECISION_REPORT_INTERVAL: Duration = Duration::from_secs(2);
/// Maximum number of wire batches one reporting pass may acknowledge.
pub(crate) const MAX_DECISION_BATCHES_PER_CYCLE: usize = 4;

/// Maximum stored/reported destination size, in bytes. This mirrors the
/// ingestion boundary's bound; clipping happens after credential removal.
pub const MAX_DESTINATION_BYTES: usize = 512;

/// The agent's current view of an immutable published firewall policy.
///
/// Updates are monotonic by version. A stale or duplicate response is ignored,
/// so a delayed request cannot roll enforcement back to an older rule set.
#[derive(Clone, Debug, Default)]
pub struct DecisionEngine {
    policy: FirewallRulesResponse,
}

impl DecisionEngine {
    /// Construct an engine with enforcement disabled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an engine from a policy snapshot. As with an update, a
    /// version-zero/enabled response is treated as no enforceable policy.
    #[must_use]
    pub fn from_policy(policy: FirewallRulesResponse) -> Self {
        Self { policy }
    }

    /// Return a snapshot of the currently installed policy.
    #[must_use]
    pub fn policy(&self) -> FirewallRulesResponse {
        self.policy.clone()
    }

    /// Return the installed published version.
    #[must_use]
    pub fn version(&self) -> i64 {
        self.policy.version
    }

    /// Install a newer published policy, returning whether it was applied.
    ///
    /// Published versions are immutable and monotonically increasing. Equal
    /// and older versions are deliberately ignored rather than allowing a
    /// delayed HTTP response to overwrite a newer enforcement decision.
    pub fn update_policy(&mut self, published: FirewallRulesResponse) -> bool {
        if published.version <= self.policy.version {
            return false;
        }
        self.policy = published;
        true
    }

    /// Evaluate one connection attempt using the shared first-match-wins
    /// policy. Disabled enforcement and the unpublished version-zero state
    /// allow the connection without inventing rule attribution.
    #[must_use]
    pub fn decide(&self, flow: &ConnectionAttempt) -> FirewallVerdict {
        if !self.policy.enabled || self.policy.version <= 0 {
            return FirewallVerdict {
                action: FirewallAction::Allow,
                matched_rule: None,
            };
        }
        evaluate_firewall(&self.policy.rules, self.policy.default_action, flow)
    }

    /// Alias for [`DecisionEngine::decide`] for enforcement call sites that
    /// prefer evaluator terminology.
    #[must_use]
    pub fn evaluate(&self, flow: &ConnectionAttempt) -> FirewallVerdict {
        self.decide(flow)
    }
}

/// Failures produced while refreshing policy or retaining/reporting decisions.
#[derive(Debug, thiserror::Error)]
pub enum ReporterError {
    /// The control-plane API returned a transport, HTTP, or decode error.
    #[error("firewall agent API request failed: {0}")]
    Api(#[from] ApiError),
    /// The server returned a negative acknowledgement. The batch remains
    /// queued and must be replayed.
    #[error("firewall decision batch was not acknowledged")]
    NotAcknowledged,
    /// A caller supplied a negative per-session sequence.
    #[error("firewall decision sequence numbers must be non-negative")]
    InvalidSequence,
    /// A sequence older than the reporter's monotonic high-water mark was
    /// submitted as new work rather than as a replay.
    #[error("firewall decision sequence is not monotone")]
    NonMonotonicSequence,
    /// The per-session i64 sequence space was exhausted; no new sequence was
    /// fabricated or reused.
    #[error("firewall decision sequence space exhausted")]
    SequenceExhausted,
    /// A reported flow must identify a concrete transport protocol.
    #[error("firewall decisions require a concrete TCP or UDP protocol")]
    InvalidFlow,
}

#[derive(Debug)]
struct ReporterState {
    /// Next sequence for a newly created decision. External callers can move
    /// this forward through [`FirewallReporter::queue_decision`].
    next_sequence: i64,
    /// Decisions not yet explicitly acknowledged, including an in-flight
    /// batch. They stay here on every error path.
    pending: VecDeque<FirewallDecisionLog>,
    /// Highest sequence acknowledged by the server. Reporter-generated and
    /// externally queued sequences are monotone, so this also deduplicates
    /// late replays without an unbounded acknowledgement set.
    acknowledged_through: i64,
}

impl Default for ReporterState {
    fn default() -> Self {
        Self {
            next_sequence: 0,
            pending: VecDeque::new(),
            acknowledged_through: -1,
        }
    }
}

/// Queues and reports decisions for one agent-controlled network session.
///
/// The reporter deliberately does not claim durability across process
/// restarts. Its replay guarantee is for reconnects/retries within this
/// reporter instance; the server's `(session_id, sequence_number)` uniqueness
/// constraint deduplicates a retry if the server committed before a response
/// was lost. Callers that need restart durability must persist the session and
/// queue before constructing a new reporter.
pub struct FirewallReporter {
    api: Arc<dyn AgentApi>,
    engine: Arc<RwLock<DecisionEngine>>,
    session_id: String,
    confined_process_name: String,
    state: Mutex<ReporterState>,
    send_lock: tokio::sync::Mutex<()>,
}

impl FirewallReporter {
    /// Create a reporter with a fresh, disabled [`DecisionEngine`].
    #[must_use]
    pub fn new(
        api: Arc<dyn AgentApi>,
        session_id: impl Into<String>,
        confined_process_name: impl Into<String>,
    ) -> Self {
        Self::with_shared_engine(
            api,
            session_id,
            confined_process_name,
            Arc::new(RwLock::new(DecisionEngine::new())),
        )
    }

    /// Create a reporter around an owned engine. Use [`Self::engine`] to share
    /// it with the enforcement point.
    #[must_use]
    pub fn with_engine(
        api: Arc<dyn AgentApi>,
        session_id: impl Into<String>,
        confined_process_name: impl Into<String>,
        engine: DecisionEngine,
    ) -> Self {
        Self::with_shared_engine(
            api,
            session_id,
            confined_process_name,
            Arc::new(RwLock::new(engine)),
        )
    }

    /// Create a reporter around an engine shared with an enforcement point.
    #[must_use]
    pub fn with_shared_engine(
        api: Arc<dyn AgentApi>,
        session_id: impl Into<String>,
        confined_process_name: impl Into<String>,
        engine: Arc<RwLock<DecisionEngine>>,
    ) -> Self {
        Self {
            api,
            engine,
            session_id: session_id.into(),
            confined_process_name: confined_process_name.into(),
            state: Mutex::new(ReporterState::default()),
            send_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Access the shared engine for synchronous allow/deny enforcement.
    #[must_use]
    pub fn engine(&self) -> Arc<RwLock<DecisionEngine>> {
        Arc::clone(&self.engine)
    }

    /// The stable session identity sent with every batch.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Number of decisions not yet acknowledged, including an in-flight batch.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.state
            .lock()
            .expect("firewall reporter lock poisoned")
            .pending
            .len()
    }

    /// Whether there are no unacknowledged decisions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending_len() == 0
    }

    /// Pull the current published policy and install it only if it is newer
    /// than the engine's current version. Returns the resulting installed
    /// version; a stale response therefore cannot rewind enforcement.
    ///
    /// # Errors
    ///
    /// Returns the API error unchanged through [`ReporterError::Api`]. The
    /// previous policy remains installed when the pull fails.
    pub async fn refresh_policy(&self) -> Result<i64, ReporterError> {
        let published = self.api.firewall_rules().await?;
        let mut engine = self.engine.write().expect("firewall engine lock poisoned");
        engine.update_policy(published);
        Ok(engine.version())
    }

    /// Run the epoch-owned policy refresher and decision reporter.
    ///
    /// The supervisor performs the initial policy pull before opening the
    /// epoch's sockets, so the first policy tick is deliberately delayed. The
    /// first reporting tick is immediate to replay decisions retained from a
    /// prior epoch. Every pass is bounded, and both API waits race the same
    /// stop signal as the ticker loop: teardown cannot leave a detached
    /// refresher or reporter behind. Failures are intentionally logged without
    /// their error text because transport/HTTP errors can reflect request
    /// material; the queued decision itself has already been redacted.
    pub async fn run(self: Arc<Self>, mut stop: tokio::sync::watch::Receiver<bool>) {
        use tokio::time::{Instant, MissedTickBehavior, interval, interval_at};

        enum Tick {
            Policy,
            Report,
        }

        if *stop.borrow() {
            return;
        }
        let mut policy = interval_at(
            Instant::now() + POLICY_REFRESH_INTERVAL,
            POLICY_REFRESH_INTERVAL,
        );
        policy.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut report = interval(DECISION_REPORT_INTERVAL);
        report.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            let tick = tokio::select! {
                () = wait_for_stop(&mut stop) => return,
                () = policy.tick() => Tick::Policy,
                () = report.tick() => Tick::Report,
            };
            match tick {
                Tick::Policy => {
                    tokio::select! {
                        () = wait_for_stop(&mut stop) => return,
                        result = self.refresh_policy() => {
                            if result.is_err() {
                                tracing::warn!(
                                    "firewall policy refresh failed; retaining the last published policy"
                                );
                            }
                        }
                    }
                }
                Tick::Report => {
                    tokio::select! {
                        () = wait_for_stop(&mut stop) => return,
                        result = self.flush_bounded(MAX_DECISION_BATCHES_PER_CYCLE) => {
                            if result.is_err() {
                                tracing::warn!(
                                    "firewall decision report failed; retaining the batch for a bounded later retry"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Evaluate and enqueue one concrete flow. The returned log is the exact
    /// redacted decision retained for delivery. Denies never carry rule
    /// attribution, even when a deny rule matched.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-concrete flow or sequence exhaustion. No
    /// decision is queued on either error path.
    pub fn decide(
        &self,
        flow: &ConnectionAttempt,
        destination: impl Into<String>,
    ) -> Result<FirewallDecisionLog, ReporterError> {
        if flow.direction == FirewallDirection::Any || flow.protocol == FirewallProtocol::Any {
            return Err(ReporterError::InvalidFlow);
        }
        let verdict = self
            .engine
            .read()
            .expect("firewall engine lock poisoned")
            .decide(flow);
        let destination = destination.into();
        let mut state = self.state.lock().expect("firewall reporter lock poisoned");
        let sequence_number = state.next_sequence;
        let log = FirewallDecisionLog {
            sequence_number,
            captured_at: Utc::now(),
            action: verdict.action,
            protocol: flow.protocol,
            direction: flow.direction,
            destination: sanitize_destination(&destination),
            port: flow.port,
            matched_rule: if verdict.action == FirewallAction::Allow {
                verdict.matched_rule
            } else {
                None
            },
        };
        Self::push_new(&mut state, log.clone())?;
        Ok(log)
    }

    /// Queue an already evaluated decision. This is useful for enforcement
    /// points that need to attach their own capture timestamp or destination.
    /// URL userinfo is removed and deny-side rule attribution is stripped
    /// before the decision enters the queue.
    ///
    /// Replaying a sequence that is already pending or acknowledged is a
    /// no-op and returns the sanitized log. New sequences must be monotone;
    /// this prevents an old, unacknowledged sequence from being inserted ahead
    /// of newer work.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid sequence/protocol values or sequence
    /// exhaustion. A replay is not an error.
    pub fn queue_decision(
        &self,
        mut log: FirewallDecisionLog,
    ) -> Result<FirewallDecisionLog, ReporterError> {
        if log.sequence_number < 0 {
            return Err(ReporterError::InvalidSequence);
        }
        if log.protocol == FirewallProtocol::Any {
            return Err(ReporterError::InvalidFlow);
        }
        // A decision is a concrete observation, not a rule wildcard. The
        // agent's reporting vantage is outbound unless it observed inbound.
        if log.direction == FirewallDirection::Any {
            log.direction = FirewallDirection::Outbound;
        }
        log.destination = sanitize_destination(&log.destination);
        if log.action == FirewallAction::Deny {
            log.matched_rule = None;
        }

        let mut state = self.state.lock().expect("firewall reporter lock poisoned");
        if log.sequence_number <= state.acknowledged_through
            || state
                .pending
                .iter()
                .any(|pending| pending.sequence_number == log.sequence_number)
        {
            return Ok(log);
        }
        Self::push_new(&mut state, log.clone())?;
        Ok(log)
    }

    /// Send all currently pending decisions in bounded batches.
    ///
    /// The first failed or negative-acknowledged batch is left at the head of
    /// the queue, along with everything behind it, and the error is returned.
    /// A later call replays those exact sequence numbers. Successful batches
    /// are removed only after an explicit `ack.ok == true` response.
    ///
    /// # Errors
    ///
    /// Returns the first API error or [`ReporterError::NotAcknowledged`]. No
    /// error is converted into a successful/empty report.
    pub async fn flush(&self) -> Result<(), ReporterError> {
        self.flush_bounded(usize::MAX).await.map(|_| ())
    }

    /// Send at most `max_batches` wire batches, returning the number explicitly
    /// acknowledged. This is the epoch worker's bounded retry primitive; the
    /// unrestricted [`Self::flush`] remains available for callers draining a
    /// finite queue. Every request still respects
    /// [`MAX_FIREWALL_LOGS_PER_BATCH`], and the first failure leaves its exact
    /// batch at the head of the queue for the next pass.
    pub(crate) async fn flush_bounded(
        &self,
        max_batches: usize,
    ) -> Result<usize, ReporterError> {
        // Only one flush may remove or acknowledge queue entries at a time.
        // Producers may still append while a request is in flight.
        let _send_guard = self.send_lock.lock().await;
        let mut acknowledged = 0usize;
        while acknowledged < max_batches {
            let batch = {
                let state = self.state.lock().expect("firewall reporter lock poisoned");
                if state.pending.is_empty() {
                    return Ok(acknowledged);
                }
                state
                    .pending
                    .iter()
                    .take(MAX_FIREWALL_LOGS_PER_BATCH)
                    .cloned()
                    .collect::<Vec<_>>()
            };
            let request = FirewallLogsRequest {
                session_id: self.session_id.clone(),
                confined_process_name: self.confined_process_name.clone(),
                logs: batch.clone(),
            };
            match self.api.report_firewall_logs(request).await {
                Ok(ack) if ack.ok => {
                    let mut state = self.state.lock().expect("firewall reporter lock poisoned");
                    // No other flush can run, and producers only append, so
                    // the acknowledged batch is still the queue prefix.
                    state.pending.drain(..batch.len());
                    if let Some(last) = batch.last() {
                        state.acknowledged_through =
                            state.acknowledged_through.max(last.sequence_number);
                    }
                    acknowledged += 1;
                }
                Ok(_) => return Err(ReporterError::NotAcknowledged),
                Err(error) => return Err(ReporterError::Api(error)),
            }
        }
        Ok(acknowledged)
    }

    fn push_new(state: &mut ReporterState, log: FirewallDecisionLog) -> Result<(), ReporterError> {
        if log.sequence_number < state.next_sequence {
            return Err(ReporterError::NonMonotonicSequence);
        }
        state.next_sequence = log
            .sequence_number
            .checked_add(1)
            .ok_or(ReporterError::SequenceExhausted)?;
        state.pending.push_back(log);
        Ok(())
    }
}

/// Resolve only for a true stop value or a dropped sender. Spurious `false`
/// watch changes do not tear down an otherwise live epoch.
async fn wait_for_stop(stop: &mut tokio::sync::watch::Receiver<bool>) {
    if *stop.borrow_and_update() {
        return;
    }
    loop {
        match stop.changed().await {
            Ok(()) => {
                if *stop.borrow_and_update() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

/// Remove URL authority userinfo and bound a destination before reporting.
/// This intentionally mirrors the server's defense-in-depth sanitizer: only
/// authority credentials are removed; query strings and ordinary host:port
/// destinations are preserved.
fn sanitize_destination(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return clip(trimmed, MAX_DESTINATION_BYTES);
    };
    let rest = &trimmed[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, remainder) = rest.split_at(authority_end);
    match authority.rfind('@') {
        Some(at) => {
            let mut redacted = String::with_capacity(trimmed.len());
            redacted.push_str(&trimmed[..scheme_end + 3]);
            redacted.push_str(&authority[at + 1..]);
            redacted.push_str(remainder);
            clip(&redacted, MAX_DESTINATION_BYTES)
        }
        None => clip(trimmed, MAX_DESTINATION_BYTES),
    }
}

/// Clip to at most `max` bytes without splitting a UTF-8 sequence.
fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use libredev_agent_api::{
        Ack, FirewallRule, HelloRequest, HelloResponse, LifecycleRequest, LifecycleResponse,
        LogBatchRequest, LogBatchResponse, LogSource, LogSourcesResponse, Manifest,
        MetadataRequest, ScriptTimingsRequest, SecretsAckRequest, StartupRequest, StatsRequest,
        StatsResponse,
    };

    use super::*;
    use crate::api::Result as ApiResult;

    #[derive(Default)]
    struct MockApi {
        rules: Mutex<VecDeque<Result<FirewallRulesResponse, ApiError>>>,
        report_results: Mutex<VecDeque<Result<Ack, ApiError>>>,
        requests: Mutex<Vec<FirewallLogsRequest>>,
    }

    impl MockApi {
        fn push_rules(&self, result: Result<FirewallRulesResponse, ApiError>) {
            self.rules
                .lock()
                .expect("mock rules lock poisoned")
                .push_back(result);
        }

        fn push_report_result(&self, result: Result<Ack, ApiError>) {
            self.report_results
                .lock()
                .expect("mock report lock poisoned")
                .push_back(result);
        }

        fn requests(&self) -> Vec<FirewallLogsRequest> {
            self.requests
                .lock()
                .expect("mock requests lock poisoned")
                .clone()
        }
    }

    #[async_trait::async_trait]
    impl AgentApi for MockApi {
        async fn hello(&self, _req: HelloRequest) -> ApiResult<HelloResponse> {
            unimplemented!()
        }
        async fn manifest(&self) -> ApiResult<Manifest> {
            unimplemented!()
        }
        async fn startup(&self, _req: StartupRequest) -> ApiResult<Ack> {
            unimplemented!()
        }
        async fn heartbeat(
            &self,
            _req: libredev_agent_api::HeartbeatRequest,
        ) -> ApiResult<libredev_agent_api::HeartbeatResponse> {
            unimplemented!()
        }
        async fn lifecycle(&self, _req: LifecycleRequest) -> ApiResult<LifecycleResponse> {
            unimplemented!()
        }
        async fn log_sources(&self) -> ApiResult<LogSourcesResponse> {
            unimplemented!()
        }
        async fn create_log_source(&self, _source: LogSource) -> ApiResult<LogSource> {
            unimplemented!()
        }
        async fn send_logs(
            &self,
            _source_id: &str,
            _req: LogBatchRequest,
        ) -> ApiResult<LogBatchResponse> {
            unimplemented!()
        }
        async fn script_timings(&self, _req: ScriptTimingsRequest) -> ApiResult<Ack> {
            unimplemented!()
        }
        async fn metadata(&self, _req: MetadataRequest) -> ApiResult<Ack> {
            unimplemented!()
        }
        async fn app_health(&self, _req: libredev_agent_api::AppHealthRequest) -> ApiResult<Ack> {
            unimplemented!()
        }
        async fn stats(&self, _req: StatsRequest) -> ApiResult<StatsResponse> {
            unimplemented!()
        }
        async fn connections(
            &self,
            _req: libredev_agent_api::ConnectionEventsRequest,
        ) -> ApiResult<Ack> {
            unimplemented!()
        }
        async fn secrets_ack(&self, _req: SecretsAckRequest) -> ApiResult<Ack> {
            unimplemented!()
        }
        async fn close(&self, _req: libredev_agent_api::CloseRequest) -> ApiResult<Ack> {
            unimplemented!()
        }

        async fn firewall_rules(&self) -> ApiResult<FirewallRulesResponse> {
            self.rules
                .lock()
                .expect("mock rules lock poisoned")
                .pop_front()
                .unwrap_or_else(|| Ok(FirewallRulesResponse::default()))
        }

        async fn report_firewall_logs(&self, req: FirewallLogsRequest) -> ApiResult<Ack> {
            self.requests
                .lock()
                .expect("mock requests lock poisoned")
                .push(req);
            self.report_results
                .lock()
                .expect("mock report lock poisoned")
                .pop_front()
                .unwrap_or_else(|| Ok(Ack::ok()))
        }
    }

    fn rule(id: &str, priority: i32, action: FirewallAction, port: u16) -> FirewallRule {
        FirewallRule {
            id: id.to_owned(),
            priority,
            action,
            direction: FirewallDirection::Outbound,
            protocol: FirewallProtocol::Tcp,
            network: None,
            port_min: Some(port),
            port_max: Some(port),
        }
    }

    fn policy(
        version: i64,
        default_action: FirewallAction,
        rules: Vec<FirewallRule>,
    ) -> FirewallRulesResponse {
        FirewallRulesResponse {
            enabled: true,
            default_action,
            version,
            rules,
        }
    }

    fn attempt(port: u16) -> ConnectionAttempt {
        ConnectionAttempt {
            direction: FirewallDirection::Outbound,
            protocol: FirewallProtocol::Tcp,
            address: Some("93.184.216.34".parse().expect("IP address")),
            port: Some(port),
        }
    }

    fn decision(sequence_number: i64, action: FirewallAction) -> FirewallDecisionLog {
        FirewallDecisionLog {
            sequence_number,
            captured_at: Utc::now(),
            action,
            protocol: FirewallProtocol::Tcp,
            direction: FirewallDirection::Outbound,
            destination: "93.184.216.34:443".to_owned(),
            port: Some(443),
            matched_rule: Some("rule-attribution".to_owned()),
        }
    }

    #[test]
    fn engine_uses_first_match_allow_deny_and_default() {
        let rules = vec![
            rule("allow-web", 100, FirewallAction::Allow, 443),
            rule("deny-mail", 10, FirewallAction::Deny, 25),
        ];
        let mut engine = DecisionEngine::new();
        assert!(engine.update_policy(policy(7, FirewallAction::Deny, rules)));

        let denied = engine.decide(&attempt(25));
        assert_eq!(denied.action, FirewallAction::Deny);
        assert_eq!(denied.matched_rule.as_deref(), Some("deny-mail"));

        let allowed = engine.decide(&attempt(443));
        assert_eq!(allowed.action, FirewallAction::Allow);
        assert_eq!(allowed.matched_rule.as_deref(), Some("allow-web"));

        let default = engine.decide(&attempt(80));
        assert_eq!(default.action, FirewallAction::Deny);
        assert_eq!(default.matched_rule, None);

        // Equal priorities retain publication order, just as the shared
        // evaluator does for every other enforcement point.
        let mut tied = DecisionEngine::from_policy(policy(
            8,
            FirewallAction::Deny,
            vec![
                rule("first", 10, FirewallAction::Allow, 443),
                rule("second", 10, FirewallAction::Deny, 443),
            ],
        ));
        assert_eq!(tied.decide(&attempt(443)).action, FirewallAction::Allow);
        tied.update_policy(policy(9, FirewallAction::Deny, Vec::new()));
        assert_eq!(tied.decide(&attempt(443)).action, FirewallAction::Deny);
    }

    #[test]
    fn policy_versions_never_rewind_and_disabled_enforcement_allows() {
        let mut engine = DecisionEngine::new();
        assert!(engine.update_policy(policy(
            2,
            FirewallAction::Deny,
            vec![rule("allow", 1, FirewallAction::Allow, 443)],
        )));
        assert_eq!(engine.version(), 2);
        assert!(!engine.update_policy(policy(1, FirewallAction::Allow, Vec::new())));
        assert!(!engine.update_policy(policy(2, FirewallAction::Allow, Vec::new())));
        assert_eq!(engine.version(), 2);
        assert_eq!(engine.decide(&attempt(443)).action, FirewallAction::Allow);

        let mut disabled = policy(3, FirewallAction::Deny, Vec::new());
        disabled.enabled = false;
        assert!(engine.update_policy(disabled));
        let verdict = engine.decide(&attempt(443));
        assert_eq!(verdict.action, FirewallAction::Allow);
        assert_eq!(verdict.matched_rule, None);
    }

    #[tokio::test]
    async fn reporter_pulls_versions_and_reports_allow_deny_without_credentials() {
        let api = Arc::new(MockApi::default());
        api.push_rules(Ok(policy(
            4,
            FirewallAction::Deny,
            vec![
                rule("allow-web", 100, FirewallAction::Allow, 443),
                rule("deny-mail", 10, FirewallAction::Deny, 25),
            ],
        )));
        let reporter = FirewallReporter::new(api, "session-1", "confined-process");
        assert_eq!(reporter.refresh_policy().await.expect("policy pull"), 4);

        let allowed = reporter
            .decide(&attempt(443), "https://admin:hunter2@api.internal/v1/x?q=1")
            .expect("allow decision");
        assert_eq!(allowed.action, FirewallAction::Allow);
        assert_eq!(allowed.matched_rule.as_deref(), Some("allow-web"));
        assert_eq!(allowed.destination, "https://api.internal/v1/x?q=1");
        assert!(!allowed.destination.contains("hunter2"));

        let denied = reporter
            .decide(&attempt(25), "93.184.216.34:25")
            .expect("deny decision");
        assert_eq!(denied.action, FirewallAction::Deny);
        assert_eq!(denied.matched_rule, None);
        assert_eq!(denied.sequence_number, allowed.sequence_number + 1);
    }

    #[tokio::test]
    async fn failed_send_replays_same_sequences_without_duplicate_queue_entries() {
        let api = Arc::new(MockApi::default());
        api.push_report_result(Err(ApiError::Transport("offline".to_owned())));
        api.push_report_result(Ok(Ack::ok()));
        let reporter = FirewallReporter::new(api.clone(), "session-replay", "process");
        reporter
            .queue_decision(decision(0, FirewallAction::Allow))
            .expect("first decision");
        reporter
            .queue_decision(decision(1, FirewallAction::Deny))
            .expect("second decision");
        // A replay while the original is pending is not appended again.
        reporter
            .queue_decision(decision(0, FirewallAction::Allow))
            .expect("pending replay");
        assert_eq!(reporter.pending_len(), 2);

        assert!(matches!(
            reporter.flush().await,
            Err(ReporterError::Api(ApiError::Transport(_)))
        ));
        assert_eq!(reporter.pending_len(), 2);
        reporter
            .queue_decision(decision(0, FirewallAction::Allow))
            .expect("replay while offline");
        assert_eq!(reporter.pending_len(), 2);

        reporter.flush().await.expect("online replay");
        assert!(reporter.is_empty());
        reporter.flush().await.expect("empty flush");
        let requests = api.requests();
        assert_eq!(requests.len(), 2, "empty flush must not send a request");
        assert_eq!(requests[0].logs, requests[1].logs);
        assert_eq!(
            requests[0]
                .logs
                .iter()
                .map(|log| log.sequence_number)
                .collect::<Vec<_>>(),
            vec![0, 1]
        );

        // Once acknowledged, a late replay is deduplicated locally too.
        reporter
            .queue_decision(decision(0, FirewallAction::Allow))
            .expect("acknowledged replay");
        assert!(reporter.is_empty());
        reporter.flush().await.expect("no new work");
        assert_eq!(api.requests().len(), 2);
    }

    #[tokio::test]
    async fn reporter_splits_batches_at_the_shared_cap() {
        let api = Arc::new(MockApi::default());
        let reporter = FirewallReporter::new(api.clone(), "session-cap", "process");
        let last_sequence = i64::try_from(MAX_FIREWALL_LOGS_PER_BATCH)
            .expect("shared batch cap fits in a decision sequence");
        for sequence in 0..=last_sequence {
            reporter
                .queue_decision(decision(sequence, FirewallAction::Allow))
                .expect("queue bounded test decision");
        }
        reporter.flush().await.expect("flush capped queue");
        let requests = api.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].logs.len(), MAX_FIREWALL_LOGS_PER_BATCH);
        assert_eq!(requests[1].logs.len(), 1);
        assert!(
            requests
                .iter()
                .all(|request| { request.logs.len() <= MAX_FIREWALL_LOGS_PER_BATCH })
        );
        assert_eq!(requests[0].logs[0].sequence_number, 0);
        assert_eq!(requests[1].logs[0].sequence_number, last_sequence);
        assert!(reporter.is_empty());
    }

    #[tokio::test]
    async fn reporter_redacts_and_clips_before_ingest() {
        let api = Arc::new(MockApi::default());
        let reporter = FirewallReporter::new(api.clone(), "session-redact", "process");
        let mut short = decision(0, FirewallAction::Deny);
        short.destination = "  https://admin:hunter2@api.internal/v1/x?q=1  ".to_owned();
        reporter.queue_decision(short).expect("short decision");
        let mut long = decision(1, FirewallAction::Deny);
        long.destination = format!(
            "https://user:password@host.example/{}",
            "é".repeat(MAX_DESTINATION_BYTES)
        );
        reporter.queue_decision(long).expect("long decision");
        reporter.flush().await.expect("redacted report");

        let requests = api.requests();
        let logs = &requests[0].logs;
        assert_eq!(logs[0].destination, "https://api.internal/v1/x?q=1");
        assert!(logs[0].destination.contains("?q=1"));
        assert!(logs[1].destination.len() <= MAX_DESTINATION_BYTES);
        assert!(
            logs[1]
                .destination
                .is_char_boundary(logs[1].destination.len())
        );
        for log in logs {
            assert!(!log.destination.contains("hunter2"));
            assert!(!log.destination.contains("password"));
            assert!(!log.destination.contains("user:"));
            assert_eq!(log.matched_rule, None, "denies lose rule attribution");
        }
    }

    #[tokio::test]
    async fn offline_refresh_and_send_are_honest_and_retryable() {
        let api = Arc::new(MockApi::default());
        api.push_rules(Err(ApiError::Transport("offline".to_owned())));
        api.push_report_result(Err(ApiError::Transport("offline".to_owned())));
        let reporter = FirewallReporter::new(api.clone(), "session-offline", "process");
        assert!(reporter.refresh_policy().await.is_err());
        assert_eq!(reporter.engine().read().unwrap().version(), 0);

        reporter
            .decide(&attempt(443), "example.com:443")
            .expect("decision");
        assert!(reporter.flush().await.is_err());
        assert_eq!(reporter.pending_len(), 1);

        api.push_rules(Ok(policy(6, FirewallAction::Deny, Vec::new())));
        api.push_report_result(Ok(Ack::ok()));
        assert_eq!(reporter.refresh_policy().await.expect("online policy"), 6);
        reporter.flush().await.expect("online retry");
        assert!(reporter.is_empty());
        assert_eq!(api.requests().len(), 2);
        assert_eq!(api.requests()[0].logs, api.requests()[1].logs);
    }

    #[tokio::test]
    async fn negative_ack_is_an_error_and_keeps_the_batch_for_replay() {
        let api = Arc::new(MockApi::default());
        api.push_report_result(Ok(Ack { ok: false }));
        api.push_report_result(Ok(Ack::ok()));
        let reporter = FirewallReporter::new(api.clone(), "session-ack", "process");
        reporter
            .queue_decision(decision(0, FirewallAction::Allow))
            .expect("decision");
        assert!(matches!(
            reporter.flush().await,
            Err(ReporterError::NotAcknowledged)
        ));
        assert_eq!(reporter.pending_len(), 1);
        reporter.flush().await.expect("acknowledged retry");
        assert!(reporter.is_empty());
        assert_eq!(api.requests().len(), 2);
        assert_eq!(api.requests()[0].logs, api.requests()[1].logs);
    }
}
