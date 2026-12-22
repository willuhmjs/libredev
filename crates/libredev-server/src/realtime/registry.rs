//! Live stream accounting (spec 21 section 2.4): every SSE stream and
//! WebSocket upgrade holds a [`StreamPermit`] for its lifetime, which backs
//! three things: the drain contract ([`crate::shutdown::ConnectionRegistry`]
//! close/force/wait-idle), the per-replica and per-user connection caps, and
//! the realtime health counters.
//!
//! Caps reject *new* connections with 503 + `Retry-After`; established
//! streams are never cap-evicted (spec 2.4: shed admission, then drain).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::{Notify, watch};
use uuid::Uuid;

use super::RealtimeOptions;

/// Which transport a permit accounts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// Server-sent event stream.
    Sse,
    /// WebSocket connection.
    Websocket,
}

/// A stream was refused because its cap is full. Handlers render this as
/// 503 with a `Retry-After` header (the shared 503 shape; the terminal
/// lane's `Retry-After: 5` convention).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtCapacity;

/// Broadcast receiver for the registry's close flags. Cheap to clone; each
/// stream task holds one and treats `true` as "finish with a resync hint".
#[derive(Clone)]
pub struct CloseSignal {
    close: watch::Receiver<bool>,
    force: watch::Receiver<bool>,
}

impl CloseSignal {
    /// Whether graceful closing (`close_all`) has been requested.
    #[must_use]
    pub fn is_closing(&self) -> bool {
        *self.close.borrow()
    }

    /// Whether force-closing (`force_close`) has been requested: stop
    /// writing and drop the transport now, mid-write included.
    #[must_use]
    pub fn is_forced(&self) -> bool {
        *self.force.borrow()
    }

    /// Resolves when graceful closing starts. A dropped registry counts as
    /// closed (its streams have nothing left to drain for).
    pub async fn wait_closing(&mut self) {
        loop {
            if *self.close.borrow_and_update() {
                return;
            }
            if self.close.changed().await.is_err() {
                return;
            }
        }
    }

    /// Resolves when force-closing starts (see [`CloseSignal::wait_closing`]
    /// for the dropped-sender rule).
    pub async fn wait_forced(&mut self) {
        loop {
            if *self.force.borrow_and_update() {
                return;
            }
            if self.force.changed().await.is_err() {
                return;
            }
        }
    }
}

/// The live-stream registry. One per [`super::RealtimeHub`] (one hub per
/// process); clones of the hub share it.
pub struct StreamRegistry {
    inner: Arc<Inner>,
}

struct Inner {
    ws_global_cap: usize,
    ws_per_user_cap: usize,
    sse_per_user_cap: usize,
    state: Mutex<LiveState>,
    /// Woken whenever the live count reaches zero ([`StreamRegistry::wait_idle`]).
    idle: Notify,
    close_tx: watch::Sender<bool>,
    force_tx: watch::Sender<bool>,
}

#[derive(Default)]
struct LiveState {
    ws: usize,
    sse: usize,
    ws_by_user: HashMap<Uuid, usize>,
    sse_by_user: HashMap<Uuid, usize>,
}

impl StreamRegistry {
    /// A registry enforcing `options`' caps, not yet closing.
    #[must_use]
    pub fn new(options: &RealtimeOptions) -> Self {
        let (close_tx, _) = watch::channel(false);
        let (force_tx, _) = watch::channel(false);
        Self {
            inner: Arc::new(Inner {
                ws_global_cap: options.ws_max_connections,
                ws_per_user_cap: options.ws_max_connections_per_user,
                sse_per_user_cap: options.sse_max_streams_per_user,
                state: Mutex::new(LiveState::default()),
                idle: Notify::new(),
                close_tx,
                force_tx,
            }),
        }
    }

    /// Admit one stream for `user`, returning its lifetime permit.
    ///
    /// # Errors
    ///
    /// Returns [`AtCapacity`] when the kind's per-user cap (or the global
    /// WebSocket cap) is full; the caller answers 503 + `Retry-After`
    /// before any other resource is touched.
    pub fn register(&self, kind: StreamKind, user: Uuid) -> Result<StreamPermit, AtCapacity> {
        let mut live = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match kind {
            StreamKind::Websocket => {
                if live.ws >= self.inner.ws_global_cap {
                    return Err(AtCapacity);
                }
                if live.ws_by_user.get(&user).copied().unwrap_or_default()
                    >= self.inner.ws_per_user_cap
                {
                    return Err(AtCapacity);
                }
                live.ws += 1;
                *live.ws_by_user.entry(user).or_default() += 1;
            }
            StreamKind::Sse => {
                if live.sse_by_user.get(&user).copied().unwrap_or_default()
                    >= self.inner.sse_per_user_cap
                {
                    return Err(AtCapacity);
                }
                live.sse += 1;
                *live.sse_by_user.entry(user).or_default() += 1;
            }
        }
        Ok(StreamPermit {
            inner: Arc::clone(&self.inner),
            kind,
            user,
        })
    }

    /// The registry's close flags (see [`CloseSignal`]).
    #[must_use]
    pub fn close_signal(&self) -> CloseSignal {
        CloseSignal {
            close: self.inner.close_tx.subscribe(),
            force: self.inner.force_tx.subscribe(),
        }
    }

    /// Live WebSocket connections.
    #[must_use]
    pub fn live_ws(&self) -> u64 {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ws
            .try_into()
            .unwrap_or(u64::MAX)
    }

    /// Live SSE streams.
    #[must_use]
    pub fn live_sse(&self) -> u64 {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sse
            .try_into()
            .unwrap_or(u64::MAX)
    }

    /// Total live streams (drain accounting).
    #[must_use]
    pub fn live(&self) -> usize {
        let live = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        live.ws + live.sse
    }

    /// Ask every live stream to finish with its resync hint. Streams stay
    /// counted until they actually exit (they may be mid-write).
    pub fn close_all(&self) {
        self.inner.close_tx.send_replace(true);
    }

    /// Tell live streams to drop their transports immediately.
    pub fn force_close(&self) {
        self.inner.force_tx.send_replace(true);
        self.inner.close_tx.send_replace(true);
    }

    /// Resolve once every permit has been dropped (drain's wait step).
    pub async fn wait_idle(&self) {
        loop {
            let mut notified = std::pin::pin!(self.inner.idle.notified());
            notified.as_mut().enable();
            if self.live() == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl std::fmt::Debug for StreamRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamRegistry")
            .field("ws", &self.live_ws())
            .field("sse", &self.live_sse())
            .finish()
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        let mut live = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut remove_user = false;
        match self.kind {
            StreamKind::Websocket => {
                live.ws = live.ws.saturating_sub(1);
                if let Some(count) = live.ws_by_user.get_mut(&self.user) {
                    *count = count.saturating_sub(1);
                    remove_user = *count == 0;
                }
            }
            StreamKind::Sse => {
                live.sse = live.sse.saturating_sub(1);
                if let Some(count) = live.sse_by_user.get_mut(&self.user) {
                    *count = count.saturating_sub(1);
                    remove_user = *count == 0;
                }
            }
        }
        if remove_user {
            match self.kind {
                StreamKind::Websocket => {
                    live.ws_by_user.remove(&self.user);
                }
                StreamKind::Sse => {
                    live.sse_by_user.remove(&self.user);
                }
            }
        }
        if live.ws == 0 && live.sse == 0 {
            drop(live);
            self.inner.idle.notify_waiters();
        }
    }
}

/// One admitted stream's slot. Held for the stream's whole lifetime (the
/// socket task or the SSE pump task owns it); dropping frees the cap slot
/// and feeds drain's idle accounting.
pub struct StreamPermit {
    inner: Arc<Inner>,
    kind: StreamKind,
    user: Uuid,
}

impl StreamPermit {
    /// The transport this permit accounts for.
    #[must_use]
    pub fn kind(&self) -> StreamKind {
        self.kind
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry(ws_global: usize, ws_user: usize, sse_user: usize) -> StreamRegistry {
        StreamRegistry::new(&RealtimeOptions {
            ws_max_connections: ws_global,
            ws_max_connections_per_user: ws_user,
            sse_max_streams_per_user: sse_user,
            ..RealtimeOptions::default()
        })
    }

    #[test]
    fn caps_are_enforced_per_kind_and_user() {
        let registry = registry(2, 1, 1);
        let user_a = Uuid::now_v7();
        let user_b = Uuid::now_v7();

        let ws_a = registry
            .register(StreamKind::Websocket, user_a)
            .expect("first ws");
        assert!(
            matches!(
                registry.register(StreamKind::Websocket, user_a),
                Err(AtCapacity)
            ),
            "per-user ws cap"
        );
        let ws_b = registry
            .register(StreamKind::Websocket, user_b)
            .expect("other user's ws");
        assert!(
            matches!(
                registry.register(StreamKind::Websocket, Uuid::now_v7()),
                Err(AtCapacity)
            ),
            "global ws cap"
        );

        let _sse_a = registry.register(StreamKind::Sse, user_a).expect("sse");
        assert!(
            matches!(registry.register(StreamKind::Sse, user_a), Err(AtCapacity)),
            "per-user sse cap"
        );
        assert!(
            registry.register(StreamKind::Sse, user_b).is_ok(),
            "sse is not ws"
        );

        drop(ws_a);
        assert!(
            registry.register(StreamKind::Websocket, user_a).is_ok(),
            "dropping a permit frees the slot"
        );
        drop(ws_b);
    }

    #[test]
    fn counters_report_live_streams() {
        let registry = registry(10, 10, 10);
        let user = Uuid::now_v7();
        let _ws = registry.register(StreamKind::Websocket, user).expect("ws");
        let sse = registry.register(StreamKind::Sse, user).expect("sse");
        assert_eq!(registry.live_ws(), 1);
        assert_eq!(registry.live_sse(), 1);
        assert_eq!(registry.live(), 2);
        drop(sse);
        assert_eq!(registry.live(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn close_signal_reaches_subscribers_once_set() {
        let registry = registry(1, 1, 1);
        let mut signal = registry.close_signal();
        assert!(!signal.is_closing());
        registry.close_all();
        signal.wait_closing().await;
        assert!(signal.is_closing());
        assert!(!signal.is_forced());
        registry.force_close();
        signal.wait_forced().await;
        assert!(signal.is_forced());
    }

    #[tokio::test(start_paused = true)]
    async fn wait_idle_resolves_when_permits_release() {
        let registry = registry(4, 4, 4);
        let permit = registry
            .register(StreamKind::Sse, Uuid::now_v7())
            .expect("sse");
        let waiter = {
            let idle_registry = registry.clone_handle();
            tokio::spawn(async move { idle_registry.wait_idle().await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert!(!waiter.is_finished());
        drop(permit);
        tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("wait_idle resolves")
            .expect("task joins");
    }

    impl StreamRegistry {
        fn clone_handle(&self) -> Self {
            Self {
                inner: Arc::clone(&self.inner),
            }
        }
    }
}
