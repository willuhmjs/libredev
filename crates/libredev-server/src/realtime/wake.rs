//! Producer-side wake seam (spec 21 section 2.1 rule 3): the one place
//! mutation code calls to announce a state change on the pubsub spine.
//!
//! Transports, and which path uses which:
//!
//! - **Postgres `NOTIFY` (durable, cross-replica, commit-atomic).**
//!   [`publish_in_tx`] wraps [`super::pubsub::publish_in_tx`]: the
//!   `SELECT pg_notify($1, $2)` rides the caller's transaction, so the
//!   wake becomes visible exactly when the row mutation commits and no
//!   watcher can read pre-commit state.
//! - **In-process hub fanout (immediate, local).** Every
//!   [`RealtimeHub`](super::RealtimeHub) constructor registers its backend
//!   in a process-wide list; [`publish_local`] delivers through each
//!   backend's [`Publisher::publish_local`], which never issues a `NOTIFY`.
//!   This is what keeps a single-process deployment (default in-memory
//!   hub, no `LISTEN` loop) emitting wakes at all, and it makes the
//!   post-commit re-wake at commit-owning call sites race-free.
//!
//! Ordering caveat: inside a transaction that a *caller* commits, the
//! local fanout fires before the commit. A woken watcher then re-queries
//! and sees nothing (wakes are idempotent hints, so this is harmless);
//! the authoritative local delivery for that case is the commit-atomic
//! `NOTIFY`, which needs the durable `PgListenPubsub` backend (one boot
//! line, see `RealtimeHub::connect_pg`). Mutation sites that own their
//! commit ([`crate::notify::store::insert_inbox_deduped`], the build
//! projector, the scheduler tick) additionally call [`publish_local`]
//! *after* the commit, which removes the race for them entirely.
//!
//! Topic vocabulary (spec 21 section 2.1 table): workspace build/status
//! wakes publish to the per-owner `workspace_owner:<uuid>` channel (the
//! UI-watch topic; owner-scoping bounds `LISTEN` cardinality) *and* the
//! global `workspace_updates:all` channel (dashboards/watch-all), when the
//! closed fleet-build-updates experiment is enabled. The owner channel is
//! independent of that experiment. Notifications publish to
//! `notification:<user_id>` and carry the row
//! JSON (the one topic allowed to carry data, rule 1). Prebuild reinit wakes
//! use `prebuild_reinit:<workspace_id>` and carry only workspace/build identity
//! plus a fixed change marker. Wakes carry no state a watcher may trust; every
//! consumer refetches (rule 1).

use std::sync::{
    Arc, RwLock, Weak,
    atomic::{AtomicBool, Ordering},
};

use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::pubsub::{MAX_PAYLOAD_BYTES, Pubsub};
use super::stream::NotificationStreamEvent;
use super::topic::Topic;

/// Process-wide pubsub backends, one entry per constructed
/// [`RealtimeHub`](super::RealtimeHub) (kept as `Weak`: backends that are
/// dropped stop receiving local wakes and are pruned on the next
/// delivery). Production constructs exactly one hub; test binaries
/// construct many, and local wakes are idempotent hints, so delivering to
/// every live hub is correct without any registration bookkeeping at the
/// call sites (none of which hold a hub handle).
static HUBS: RwLock<Vec<Weak<dyn Pubsub>>> = RwLock::new(Vec::new());

/// Process-local effective fleet-build policy. Production has one serving
/// assembly per replica process; boot adopts the resolved config. The atomic
/// keeps the existing mutation call sites config-free while still making a
/// reload/restart adoption visible to subsequent publishes.
static FLEET_BUILD_UPDATES_ENABLED: AtomicBool = AtomicBool::new(true);

/// Adopt the effective static experiment policy for this replica process.
/// Callers adopting a reloaded configuration must call this again; normal
/// server boot assembly does so automatically.
pub fn configure_experiments(experiments: &libredev_config::ExperimentsConfig) {
    FLEET_BUILD_UPDATES_ENABLED.store(
        experiments.fleet_build_updates,
        Ordering::Relaxed,
    );
}

/// Whether this replica currently publishes the global fleet build topic.
#[must_use]
pub fn fleet_build_updates_enabled() -> bool {
    FLEET_BUILD_UPDATES_ENABLED.load(Ordering::Relaxed)
}

/// Register a freshly constructed backend. Called by every
/// [`RealtimeHub`](super::RealtimeHub) constructor; prunes entries whose
/// hub has been dropped.
pub(crate) fn register_backend(pubsub: &Arc<dyn Pubsub>) {
    let mut hubs = HUBS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    hubs.retain(|weak| weak.strong_count() > 0);
    hubs.push(Arc::downgrade(pubsub));
}

/// Wake vocabulary for a new or updated workspace build: a routing signal
/// carrying the row identity only (spec 21 section 2.1 rule 1: watchers
/// refetch; the event cursor and payload come from the re-queried row).
#[must_use]
pub fn workspace_build(workspace_id: Uuid, build_id: Uuid, build_number: i32) -> Vec<u8> {
    json!({
        "workspace_id": workspace_id,
        "build_id": build_id,
        "build_number": build_number,
    })
    .to_string()
    .into_bytes()
}

/// Fixed upper bound for the prebuild-reinit identity wake. Both variable
/// values are canonical UUIDs and `change` is a fixed literal, so no secret,
/// owner profile, provisioner state, or caller-sized data can enter it.
pub const PREBUILD_REINIT_PAYLOAD_MAX_BYTES: usize = 256;

/// Wake vocabulary for a durable prebuild-claim reinit transition. This is a
/// hint only: the stream slice must re-read `prebuild_claim_reinits` to obtain
/// the new owner and reason and to derive success, failure, or supersede.
#[must_use]
pub fn prebuild_reinit(workspace_id: Uuid, build_id: Uuid) -> Vec<u8> {
    let payload = json!({
        "workspace_id": workspace_id,
        "build_id": build_id,
        "change": "prebuild-reinit",
    })
    .to_string()
    .into_bytes();
    debug_assert!(payload.len() <= PREBUILD_REINIT_PAYLOAD_MAX_BYTES);
    payload
}

/// Wake vocabulary for a workspace-row (status/lifecycle) change: the
/// pump cannot express a status-only change as a `WorkspaceEvent`, so the
/// wake drives a refetch, and streams that cannot re-emit answer with a
/// terminal `resync` (see [`super::stream`]).
#[must_use]
pub fn workspace_status(workspace_id: Uuid) -> Vec<u8> {
    json!({
        "workspace_id": workspace_id,
        "change": "workspace-status",
    })
    .to_string()
    .into_bytes()
}

/// Wake payload for one inbox row: the notification JSON (rule 1's
/// data-carrying exception). Falls back to the row id alone if a future
/// template rendered content overruns the NOTIFY cap, so a notification
/// can never fail its own wake.
#[must_use]
pub fn notification(event: &NotificationStreamEvent) -> Vec<u8> {
    match serde_json::to_vec(event) {
        Ok(payload) if payload.len() <= MAX_PAYLOAD_BYTES => payload,
        _ => json!({ "id": event.id }).to_string().into_bytes(),
    }
}

/// The owner topic is always preserved. Only the deployment-wide build-update
/// topic belongs to the fleet experiment; disabling it must not suppress
/// owner-scoped workspace lifecycle wakes.
fn workspace_topics_with_policy(owner_id: Uuid, fleet_build_updates: bool) -> Vec<Topic> {
    let mut topics = vec![Topic::workspace_owner(owner_id)];
    if fleet_build_updates {
        topics.push(Topic::workspace_updates_all());
    }
    topics
}

fn workspace_topics(owner_id: Uuid) -> Vec<Topic> {
    workspace_topics_with_policy(owner_id, fleet_build_updates_enabled())
}

/// Publish a workspace wake on the caller's mutation transaction:
/// `NOTIFY` rides the commit (durable transport) and the process hubs get
/// the local fanout immediately (in-process transport). The owner channel is
/// always emitted; `workspace_updates:all` is emitted only while the fleet
/// build-updates experiment is enabled.
pub async fn workspace_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    payload: &[u8],
) -> Result<(), libredev_common::Error> {
    for topic in workspace_topics(owner_id) {
        publish_in_tx(tx, &topic, payload).await?;
    }
    Ok(())
}

/// Post-commit local re-wake for a workspace topic pair (memory
/// transport). See the module docs: commit-owning mutation sites call
/// this so single-process watchers never wait on the backup poll. As in the
/// transactional form, only the global fleet topic is experiment-gated.
pub async fn workspace_local(owner_id: Uuid, payload: &[u8]) {
    workspace_local_with_policy(owner_id, payload, fleet_build_updates_enabled()).await;
}

async fn workspace_local_with_policy(owner_id: Uuid, payload: &[u8], fleet_build_updates: bool) {
    for topic in workspace_topics_with_policy(owner_id, fleet_build_updates) {
        publish_local(&topic, payload).await;
    }
}

/// Dual-transport publish inside a mutation transaction. Errors from the
/// in-tx `NOTIFY` propagate (a failed publish statement fails the
/// mutation; there is no half-wake); the local fanout is best-effort
/// (a dead queue cannot fail a committed mutation).
pub async fn publish_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    topic: &Topic,
    payload: &[u8],
) -> Result<(), libredev_common::Error> {
    if topic == &Topic::workspace_updates_all() && !fleet_build_updates_enabled() {
        return Ok(());
    }
    super::pubsub::publish_in_tx(tx, topic, payload).await?;
    publish_local(topic, payload).await;
    Ok(())
}

/// Deliver a wake to every live in-process backend without touching
/// Postgres. A no-op when no hub has been constructed (state-only tests
/// and binaries that never build an [`AppState`](crate::AppState)).
pub async fn publish_local(topic: &Topic, payload: &[u8]) {
    if topic == &Topic::workspace_updates_all() && !fleet_build_updates_enabled() {
        return;
    }
    let hubs: Vec<Arc<dyn Pubsub>> = HUBS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    for hub in hubs {
        if let Err(error) = hub.publish_local(topic, payload).await {
            tracing::debug!(%error, topic = %topic, "local wake delivery failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realtime::pubsub::{Event, handler};
    use chrono::Utc;
    use tokio::sync::mpsc;

    #[test]
    fn workspace_wake_payloads_carry_identity_only() {
        let workspace_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        let build: serde_json::Value =
            serde_json::from_slice(&workspace_build(workspace_id, build_id, 7)).expect("json");
        assert_eq!(build["workspace_id"], workspace_id.to_string());
        assert_eq!(build["build_id"], build_id.to_string());
        assert_eq!(build["build_number"], serde_json::json!(7));
        let status: serde_json::Value =
            serde_json::from_slice(&workspace_status(workspace_id)).expect("json");
        assert_eq!(status["change"], serde_json::json!("workspace-status"));
    }

    #[test]
    fn prebuild_reinit_wake_is_bounded_and_contains_only_approved_identity() {
        let workspace_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        let payload = prebuild_reinit(workspace_id, build_id);
        assert!(payload.len() <= PREBUILD_REINIT_PAYLOAD_MAX_BYTES);
        assert!(payload.len() <= MAX_PAYLOAD_BYTES);
        let value: serde_json::Value = serde_json::from_slice(&payload).expect("json");
        let object = value.as_object().expect("payload object");
        assert_eq!(object.len(), 3, "no extension fields are allowed");
        assert_eq!(value["workspace_id"], workspace_id.to_string());
        assert_eq!(value["build_id"], build_id.to_string());
        assert_eq!(value["change"], "prebuild-reinit");
        let wire = String::from_utf8(payload).expect("UTF-8 wake");
        for forbidden in [
            "owner_id",
            "reason",
            "status",
            "error",
            "token",
            "secret",
            "plaintext",
            "ciphertext",
        ] {
            assert!(!wire.contains(forbidden), "leaked {forbidden}: {wire}");
        }
    }

    #[tokio::test]
    async fn prebuild_reinit_wake_routes_by_workspace_and_preserves_ordinary_wakes() {
        let hub = super::super::RealtimeHub::in_memory(super::super::RealtimeOptions::default());
        let workspace_a = Uuid::now_v7();
        let workspace_b = Uuid::now_v7();
        let owner_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        let reinit_a = Topic::prebuild_reinit(workspace_a);
        let reinit_b = Topic::prebuild_reinit(workspace_b);
        let ordinary = Topic::workspace_owner(owner_id);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut subscriptions = Vec::new();
        for topic in [reinit_a.clone(), reinit_b, ordinary.clone()] {
            let tx = tx.clone();
            subscriptions.push(
                hub.pubsub()
                    .subscribe(
                        &topic,
                        handler(move |event: Event| {
                            let tx = tx.clone();
                            async move {
                                tx.send(event).ok();
                            }
                        }),
                    )
                    .await
                    .expect("subscribe"),
            );
        }
        let _subscriptions = subscriptions;

        let payload = prebuild_reinit(workspace_a, build_id);
        publish_local(&reinit_a, &payload).await;
        let event = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("matching reinit subscriber wakes")
            .expect("channel open");
        assert_eq!(event.topic(), &reinit_a);
        let Event::Payload { payload, .. } = event else {
            panic!("reinit wake must be a payload hint");
        };
        assert_eq!(payload.to_vec(), prebuild_reinit(workspace_a, build_id));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv())
                .await
                .is_err(),
            "another workspace and the ordinary owner topic stay silent"
        );

        workspace_local(
            owner_id,
            &workspace_build(workspace_a, build_id, 2),
        )
        .await;
        let event = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("ordinary owner subscriber still wakes")
            .expect("channel open");
        assert_eq!(event.topic(), &ordinary);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv())
                .await
                .is_err(),
            "ordinary workspace wakes do not leak onto reinit topics"
        );
    }

    #[test]
    fn notification_wake_carries_the_row_and_degrades_at_the_cap() {
        let row = NotificationStreamEvent {
            id: Uuid::now_v7(),
            template_name: "workspace-created".to_owned(),
            title: "Workspace dev created".to_owned(),
            content: "from template dev".to_owned(),
            read_at: None,
            archived_at: None,
            created_at: Utc::now(),
        };
        let payload = notification(&row);
        let value: serde_json::Value = serde_json::from_slice(&payload).expect("json");
        assert_eq!(
            value["template_name"],
            serde_json::json!("workspace-created")
        );
        let huge = NotificationStreamEvent {
            content: "x".repeat(MAX_PAYLOAD_BYTES),
            ..row.clone()
        };
        let payload = notification(&huge);
        let value: serde_json::Value = serde_json::from_slice(&payload).expect("json");
        assert_eq!(payload.len(), json!({ "id": row.id }).to_string().len());
        assert_eq!(value["id"], row.id.to_string());
    }

    #[test]
    fn fleet_gate_removes_only_the_global_build_topic() {
        let owner = Uuid::now_v7();
        let disabled = workspace_topics_with_policy(owner, false);
        assert_eq!(disabled, [Topic::workspace_owner(owner)]);
        let enabled = workspace_topics_with_policy(owner, true);
        assert_eq!(
            enabled,
            [Topic::workspace_owner(owner), Topic::workspace_updates_all()]
        );
    }

    #[tokio::test]
    async fn disabled_fleet_policy_preserves_owner_wakes_and_suppresses_global_wakes() {
        let hub = super::super::RealtimeHub::in_memory(super::super::RealtimeOptions::default());
        let owner = Uuid::now_v7();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut subscriptions = Vec::new();
        for topic in [Topic::workspace_owner(owner), Topic::workspace_updates_all()] {
            let tx = tx.clone();
            let subscription = hub
                .pubsub()
                .subscribe(
                    &topic,
                    handler(move |event: Event| {
                        let tx = tx.clone();
                        async move {
                            tx.send(event.topic().as_str().to_owned()).ok();
                        }
                    }),
                )
                .await
                .expect("subscribe");
            subscriptions.push(subscription);
        }
        // Keep both subscriptions alive until the assertions below.
        let _subscriptions = subscriptions;
        workspace_local_with_policy(owner, b"wake", false).await;
        let owner_wake = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("owner wake")
            .expect("channel open");
        assert_eq!(owner_wake, Topic::workspace_owner(owner).as_str());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv())
                .await
                .is_err(),
            "the global build topic must be suppressed"
        );
        workspace_local_with_policy(owner, b"wake", true).await;
        let mut topics = vec![
            tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
                .await
                .expect("enabled owner wake")
                .expect("channel open"),
            tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
                .await
                .expect("enabled global wake")
                .expect("channel open"),
        ];
        topics.sort_unstable();
        let mut expected = vec![
            Topic::workspace_owner(owner).as_str().to_owned(),
            Topic::workspace_updates_all().as_str().to_owned(),
        ];
        expected.sort_unstable();
        assert_eq!(topics, expected);
    }

    #[tokio::test]
    async fn publish_local_reaches_registered_hub_subscribers() {
        // Constructing a hub registers its backend; a wake published
        // through this module reaches that hub's subscribers with no
        // transaction and no Postgres.
        let hub = super::super::RealtimeHub::in_memory(super::super::RealtimeOptions::default());
        let user_id = Uuid::now_v7();
        let topic = Topic::notification(user_id);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let _sub = hub
            .pubsub()
            .subscribe(
                &topic,
                handler(move |event: Event| {
                    let tx = tx.clone();
                    async move {
                        let dropped = matches!(event, Event::Dropped { .. });
                        tx.send(dropped).ok();
                    }
                }),
            )
            .await
            .expect("subscribe");
        publish_local(&topic, b"wake").await;
        let dropped = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("wake delivered via the process registry")
            .expect("channel open");
        assert!(!dropped, "the wake arrives as a payload event");
    }
}
