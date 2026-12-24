//! Background maintenance: daemon staleness, the crash reaper, the
//! hung/daemonless job timeout detector, and the offline daemon-row
//! retention pass.
//!
//! Spec 06: daemons with no contact for `stale_after` report `offline`;
//! a job whose lease expired while its owning daemon is offline becomes
//! terminally failed ("provisioner daemon <name> died while running this
//! job"). The timeout detector closes the two gaps the crash reaper
//! cannot see: an *online-but-stuck* worker (daemon connection alive, job
//! progress dead past `hung_after`) and a *daemonless pending* job (queued
//! past `pending_after` with no online daemon that could claim it). Both
//! arms deliberately fail, never requeue: applies are not idempotent and
//! a user re-triggers. Each store pass is bounded by
//! [`JobTimeouts::batch_limit`], and on Postgres the detector is
//! HA-elected — every replica ticks, exactly one works per interval
//! (spec 21 section 2.6 clean-skip election inside
//! [`DbStore::reap_timed_out_jobs`]).
//!
//! The retention pass then reclaims the daemon *rows* the staleness sweep
//! produced: a daemon that stayed offline past [`DaemonRetention::window`]
//! (seven days by default) and holds no incomplete job is deleted, bounded
//! by [`DaemonRetention::batch_limit`] and HA-elected under its own
//! section. It runs last on every tick, so the crash reaper and the
//! timeout detector have already terminalized anything open the row
//! could still own. Historical `provisioner_jobs` rows are never touched,
//! and reclaiming a row frees its (organization, name) pair for a
//! replacement daemon — under a different key too. See
//! `reports/provisioner-daemon-retention.md`.

use std::sync::Arc;

use chrono::TimeDelta;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::store::{DaemonRetention, DbStore, JobTimeouts};

/// Metric names for the daemon-row retention pass. Pinned here so the
/// runbook and the metrics lane scrape the same strings (mirrors
/// `libredev_server::agents::log_retention`). The pass is count-only:
/// neither name ever sees a daemon name, organization id, key, or
/// timestamp. Attaching these counters to the server's Prometheus
/// registry is the metrics registry attachment handoff (see
/// `reports/provisioner-daemon-retention.md`).
pub const METRIC_DAEMON_ROWS_PURGED: &str = "libredev_provisioner_daemon_rows_purged_total";
pub const METRIC_DAEMON_RETENTION_CANDIDATES: &str =
    "libredev_provisioner_daemon_retention_candidates_total";

/// Runs [`DbStore::mark_stale_daemons_offline`], then
/// [`DbStore::reap_expired_leases`], then — when `timeouts` enables any
/// arm — [`DbStore::reap_timed_out_jobs`], and finally — when `retention`
/// is enabled — [`DbStore::prune_offline_daemons`] every `interval` until
/// `cancel`. Retention runs last so the reapers have terminalized a
/// candidate's open jobs before its row can be reclaimed.
pub fn spawn_reaper<S: DbStore>(
    store: Arc<S>,
    interval: std::time::Duration,
    stale_after: TimeDelta,
    timeouts: JobTimeouts,
    retention: DaemonRetention,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                _ = tick.tick() => {}
            }
            if let Err(e) = store
                .mark_stale_daemons_offline(chrono::Utc::now(), stale_after)
                .await
            {
                tracing::warn!(error = %e, "daemon staleness sweep failed");
            }
            match store.reap_expired_leases(chrono::Utc::now()).await {
                Ok(ids) => {
                    for id in ids {
                        info!(job_id = %id, "failed job with expired lease and offline daemon");
                    }
                }
                Err(e) => tracing::warn!(error = %e, "lease reaper pass failed"),
            }
            if timeouts.enabled() {
                match store
                    .reap_timed_out_jobs(chrono::Utc::now(), &timeouts)
                    .await
                {
                    Ok(failures) => {
                        for failure in failures {
                            warn!(
                                job_id = %failure.job_id,
                                reason = %failure.reason,
                                error = %failure.error,
                                "failed timed-out provisioner job; never requeued",
                            );
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "job timeout detector pass failed"),
                }
            }
            if retention.enabled() {
                // Counts only — the retention log line carries no daemon
                // name, organization id, key, or timestamp (the same
                // discipline as the metric names above).
                match store
                    .prune_offline_daemons(chrono::Utc::now(), &retention)
                    .await
                {
                    Ok(report) if report.scanned > 0 => {
                        info!(
                            scanned = report.scanned,
                            purged = report.purged,
                            "reclaimed offline provisioner daemon rows past the retention window",
                        );
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "daemon row retention pass failed"),
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{DaemonRegistration, DaemonStatus, InMemoryStore};
    use chrono::{TimeDelta, Utc};

    fn reg(name: &str) -> DaemonRegistration {
        DaemonRegistration {
            organization_id: "org-1".into(),
            key_id: "key-1".into(),
            name: name.into(),
            provisioners: vec!["terraform".into()],
            tags: crate::tags::Tags::new(),
            api_version: "1.0".into(),
            build_version: "test".into(),
        }
    }

    /// Move a daemon's liveness clock (and force offline) by hand: the
    /// reaper calls the store with the real clock, so tests age rows into
    /// the past instead of sleeping for days.
    fn age_offline(store: &InMemoryStore, id: &str, age: TimeDelta) {
        store.age_daemon(id, DaemonStatus::Offline, Utc::now() - age);
    }

    #[tokio::test]
    async fn spawned_reaper_reclaims_aged_offline_rows_only() {
        let store = Arc::new(InMemoryStore::new());
        let ancient = store.register_daemon(&reg("ancient")).await.unwrap();
        let recent = store.register_daemon(&reg("recent")).await.unwrap();
        let online = store.register_daemon(&reg("online")).await.unwrap();
        age_offline(&store, &ancient.id, TimeDelta::days(30));
        age_offline(&store, &recent.id, TimeDelta::days(1));

        let cancel = CancellationToken::new();
        let handle = spawn_reaper(
            Arc::clone(&store),
            std::time::Duration::from_millis(5),
            TimeDelta::seconds(90),
            JobTimeouts::DISABLED,
            DaemonRetention {
                window: TimeDelta::days(7),
                batch_limit: 8,
            },
            cancel.clone(),
        );
        for _ in 0..200 {
            if store.daemons().iter().all(|d| d.id != ancient.id) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        cancel.cancel();
        handle.await.expect("reaper task");

        let names: Vec<String> = store.daemons().into_iter().map(|d| d.name).collect();
        assert!(
            !names.contains(&"ancient".to_string()),
            "the 30-day offline row was reclaimed"
        );
        assert!(
            names.contains(&"recent".to_string()),
            "a recent offline row keeps its row and its name"
        );
        assert!(names.contains(&"online".to_string()));
        assert_eq!(
            store.daemon_status(&recent.id).await.unwrap(),
            DaemonStatus::Offline,
            "retention never mutates surviving rows"
        );
        assert!(
            store.daemon_status(&online.id).await.is_ok(),
            "the surviving online row is untouched"
        );
    }

    #[tokio::test]
    async fn spawned_reaper_never_runs_a_disabled_retention() {
        let store = Arc::new(InMemoryStore::new());
        let ancient = store.register_daemon(&reg("ancient")).await.unwrap();
        age_offline(&store, &ancient.id, TimeDelta::days(365));

        let cancel = CancellationToken::new();
        let handle = spawn_reaper(
            Arc::clone(&store),
            std::time::Duration::from_millis(5),
            TimeDelta::seconds(90),
            JobTimeouts::DISABLED,
            DaemonRetention::DISABLED,
            cancel.clone(),
        );
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        cancel.cancel();
        handle.await.expect("reaper task");

        assert!(
            store.daemons().iter().any(|d| d.id == ancient.id),
            "a disabled retention pass never deletes, however ancient the row"
        );
    }

    #[test]
    fn retention_metric_names_are_stable_scrape_strings() {
        // Durable operational material: runbooks scrape these literals.
        assert_eq!(
            METRIC_DAEMON_ROWS_PURGED,
            "libredev_provisioner_daemon_rows_purged_total"
        );
        assert_eq!(
            METRIC_DAEMON_RETENTION_CANDIDATES,
            "libredev_provisioner_daemon_retention_candidates_total"
        );
    }

    #[test]
    fn retention_pass_defaults_to_seven_days_and_is_enabled() {
        let retention = DaemonRetention::default();
        assert!(retention.enabled());
        assert_eq!(retention.window, TimeDelta::days(7));
        assert!(retention.batch_limit > 0);
        assert!(!DaemonRetention::DISABLED.enabled());
        assert!(!DaemonRetention::ELECTION_DAEMONS.is_empty());
        assert_ne!(
            DaemonRetention::ELECTION_DAEMONS,
            crate::store::JobTimeouts::ELECTION_JOB,
            "the reclaimer and the detector elect under distinct sections"
        );
    }

    #[test]
    fn retention_report_is_counts_only() {
        // The sweep's projection surface must stay non-sensitive: the
        // report has exactly two u64 fields and its Debug form can only
        // ever carry counts.
        let report = crate::store::DaemonRetentionReport {
            scanned: 3,
            purged: 2,
        };
        let debug = format!("{report:?}");
        assert_eq!(debug, "DaemonRetentionReport { scanned: 3, purged: 2 }");
    }
}
