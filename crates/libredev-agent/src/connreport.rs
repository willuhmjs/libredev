//! Connection audit events fed by the spec 09 hosts; batched to
//! `POST /connections`. `remain` class: shutdown must flush pending events.

use std::sync::{Arc, Mutex};

use libredev_agent_api::{ConnectionEvent, ConnectionEventsRequest};
use tokio::sync::watch;

use crate::api::AgentApi;

/// Queue shared with the SSH/PTY/port-forward hosts.
#[derive(Default)]
pub struct ConnReporter {
    pending: Mutex<Vec<ConnectionEvent>>,
    send_lock: tokio::sync::Mutex<()>,
}

impl ConnReporter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Hand off one event (non-blocking).
    pub fn report(&self, event: ConnectionEvent) {
        self.pending
            .lock()
            .expect("connreport lock poisoned")
            .push(event);
    }

    fn take(&self) -> Vec<ConnectionEvent> {
        std::mem::take(&mut *self.pending.lock().expect("connreport lock poisoned"))
    }

    fn restore(&self, events: Vec<ConnectionEvent>) {
        let mut pending = self.pending.lock().expect("connreport lock poisoned");
        let mut restored = events;
        restored.append(&mut pending);
        *pending = restored;
    }

    /// True when nothing is queued (shutdown gate). Failed sends remain
    /// pending, so this also reports whether the last drain needs a retry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending
            .lock()
            .expect("connreport lock poisoned")
            .is_empty()
    }

    /// Flush loop; each pass drains the queue and posts one batch. A true stop
    /// value or a dropped stop sender performs a final drain and ends the task.
    /// Send failures are logged and restored ahead of newer events for a later
    /// pass rather than ending the shared connection epoch.
    pub async fn run(self: Arc<Self>, api: Arc<dyn AgentApi>, mut stop: watch::Receiver<bool>) {
        loop {
            tokio::select! {
                () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                    let _ = self.flush_once(&api).await;
                }
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow_and_update() {
                        self.drain(&api).await;
                        return;
                    }
                }
            }
        }
    }

    /// Drain pending batches in order until the queue is empty or a send
    /// fails. The first failure stops the drain and leaves that batch queued.
    pub async fn drain(&self, api: &Arc<dyn AgentApi>) {
        while !self.is_empty() {
            if !self.flush_once(api).await {
                return;
            }
        }
    }

    async fn flush_once(&self, api: &Arc<dyn AgentApi>) -> bool {
        let _send_guard = self.send_lock.lock().await;
        let events = self.take();
        if events.is_empty() {
            return true;
        }
        match api
            .connections(ConnectionEventsRequest {
                events: events.clone(),
            })
            .await
        {
            Ok(ack) if ack.ok => true,
            Ok(_) => {
                tracing::debug!("connection report was not acknowledged; restoring batch");
                self.restore(events);
                false
            }
            Err(e) => {
                tracing::debug!(error = %e, "connection report failed; restoring batch");
                self.restore(events);
                false
            }
        }
    }
}
