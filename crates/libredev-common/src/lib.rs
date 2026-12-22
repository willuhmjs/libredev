//! Shared identifiers, errors, API envelope, request ids, logging, and shutdown helpers.
//!
//! This crate is the cross-crate foundation for libredev: `UUIDv7` [`Id`], the
//! single HTTP error type [`Error`] and its spec-17 wire [`Envelope`],
//! [`RequestId`] generation, logging/tracing initialization, secret redaction,
//! duration/timestamp serde helpers, and bounded shutdown.
//!
//! It deliberately has no web-framework dependency: the server crate maps
//! [`Envelope`] and [`Error::status`] onto response types.

pub mod buildinfo;
pub mod envelope;
pub mod error;
pub mod ids;
pub mod logging;
pub mod numbers;
pub mod redact;
pub mod request;
pub mod serde_util;
pub mod shutdown;
#[cfg(feature = "otel")]
pub mod tracing_setup;

pub use envelope::{Envelope, Validation};
pub use error::{Code, Error, code};
pub use ids::Id;
pub use logging::{LogFormat, LogOptions};
pub use redact::SecretString;
pub use request::{REQUEST_ID_HEADER, RequestId, SPAN_ID_HEADER, TRACE_ID_HEADER};
