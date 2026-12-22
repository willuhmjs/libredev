//! Per-caller rate limit (spec 17 section 1.9): one budget per caller per
//! minute, path-insensitive, default 512/min, `0` disables. Keyed on the
//! resolved client IP ([`super::real_ip`]). Authenticated user-ID keying can
//! be added at this policy point so shared NATs do not pool budgets. Answers
//! 429 `RATE_LIMITED` with `Retry-After`.
//!
//! A global backstop (`tower`'s concurrency cap) belongs on the service
//! stack, not here; this limiter is the per-caller policy point.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{extract::Request, middleware::Next, response::Response};

use crate::{ApiError, middleware::ClientIp};

type Clock = fn() -> tokio::time::Instant;

fn monotonic_now() -> tokio::time::Instant {
    tokio::time::Instant::now()
}

/// Fixed one-minute windows keyed by caller.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<Mutex<HashMap<String, Window>>>,
    limit: u32,
    now: Clock,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    opened_at: tokio::time::Instant,
    used: u32,
}

impl RateLimiter {
    /// Limiter allowing `limit` requests per minute per caller; `0` disables
    /// rate limiting entirely (mirrors `--dangerous-disable-rate-limits`).
    #[must_use]
    pub fn per_minute(limit: u32) -> Self {
        Self {
            inner: Arc::default(),
            limit,
            now: monotonic_now,
        }
    }

    /// Test constructor using tokio's pausable clock.
    #[must_use]
    pub fn per_minute_with_clock(limit: u32, now: Clock) -> Self {
        Self {
            inner: Arc::default(),
            limit,
            now,
        }
    }

    #[must_use]
    pub const fn limit(&self) -> u32 {
        self.limit
    }

    /// Consume one unit for `key`. `Err(retry_after)` when over budget.
    ///
    /// # Errors
    ///
    /// `Err` carries the remaining window length as the retry delay once the
    /// caller's per-minute budget is spent.
    ///
    /// # Panics
    ///
    /// Panics only if the limiter's internal lock is poisoned (a previous
    /// panic held it).
    pub fn check(&self, key: &str) -> Result<(), std::time::Duration> {
        if self.limit == 0 {
            return Ok(());
        }
        let now = (self.now)();
        let window_len = std::time::Duration::from_secs(60);
        let mut state = self.inner.lock().expect("rate limiter lock");
        let window = state.entry(key.to_owned()).or_insert(Window {
            opened_at: now,
            used: 0,
        });
        if now.duration_since(window.opened_at) >= window_len {
            *window = Window {
                opened_at: now,
                used: 0,
            };
        }
        if window.used >= self.limit {
            return Err(window_len.saturating_sub(now.duration_since(window.opened_at)));
        }
        window.used += 1;
        // Bound memory: drop stale windows when the table grows large.
        if state.len() > 4096 {
            state.retain(|_, w| now.duration_since(w.opened_at) < window_len);
        }
        Ok(())
    }
}

/// Middleware: 429 + `Retry-After` when the caller is over budget.
///
/// # Errors
///
/// [`ApiError`] with `RATE_LIMITED` (and `retry_after`) when the caller's
/// resolved client IP has spent its per-minute budget.
pub async fn rate_limit(
    limiter: RateLimiter,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let key = request
        .extensions()
        .get::<ClientIp>()
        .map_or_else(|| "unknown".to_owned(), |ClientIp(ip)| ip.to_string());
    match limiter.check(&key) {
        Ok(()) => Ok(next.run(request).await),
        Err(retry_after) => Err(ApiError::from(libredev_common::Error::rate_limited(
            "Too many requests.",
            Some(retry_after),
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokio_clock() -> Clock {
        || tokio::time::Instant::now()
    }

    #[tokio::test(start_paused = true)]
    async fn budget_resets_after_the_window() {
        let limiter = RateLimiter::per_minute_with_clock(2, tokio_clock());
        assert!(limiter.check("1.2.3.4").is_ok());
        assert!(limiter.check("1.2.3.4").is_ok());
        let err = limiter.check("1.2.3.4").unwrap_err();
        assert!(err > std::time::Duration::ZERO && err <= std::time::Duration::from_secs(60));
        tokio::time::advance(std::time::Duration::from_secs(61)).await;
        assert!(limiter.check("1.2.3.4").is_ok());
    }

    #[tokio::test]
    async fn callers_have_separate_budgets() {
        let limiter = RateLimiter::per_minute_with_clock(1, tokio_clock());
        assert!(limiter.check("a").is_ok());
        assert!(limiter.check("b").is_ok());
        assert!(limiter.check("a").is_err());
    }

    #[tokio::test]
    async fn zero_limit_disables_the_limiter() {
        let limiter = RateLimiter::per_minute(0);
        for _ in 0..1000 {
            assert!(limiter.check("x").is_ok());
        }
    }
}
