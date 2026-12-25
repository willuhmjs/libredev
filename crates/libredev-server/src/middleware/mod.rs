//! Middleware chain components (spec 17 section 2.7).
//!
//! Layer order and rationale live in [`crate::router::base_router`]. Each
//! module is self-contained and unit-tested on its own decision logic.

pub mod canonicalization;
pub mod csp;
pub mod cors;
pub mod csrf;
pub mod metrics;
pub mod proxy_trust;
pub mod rate_limit;
pub mod real_ip;
pub mod request_id;
pub mod security_headers;
pub mod timeouts;

pub use metrics::{Metrics, MetricsHandle, metrics_listener};
pub use rate_limit::RateLimiter;
pub use real_ip::ClientIp;
pub use request_id::RequestIdExt;
