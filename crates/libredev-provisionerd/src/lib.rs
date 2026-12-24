#![allow(clippy::pedantic)]

//! libredev provisioner daemon: control-plane gRPC service, job queue
//! acquirer, lease/reaper maintenance, and the daemon-side client with the
//! `Provisioner`/`ProvisionerSession` traits the Terraform bridge
//! implements.
//!
//! Protocol: spec 06. The daemon dials the control plane over tonic gRPC
//! (plain HTTP/2 in tests, TLS in production); it is not mesh-attached
//! (decision F2) and `ldv_pr_` is the only daemon token prefix.

/// Generated protocol types re-exported so consumers need no direct dep.
pub use libredev_proto as proto;

pub mod acquirer;
pub mod auth;
pub mod embedded;
pub mod reaper;
pub mod serve;
pub mod service;
pub mod session;
pub mod store;
pub mod tags;
pub mod tls;

pub use acquirer::{Acquirer, DomainKey, ExternalAuthResolver};
pub use embedded::{EmbeddedConfig, EmbeddedDaemon};
pub use serve::{DaemonConfig, DaemonError, run_daemon};
pub use service::{DaemonService, ServiceConfig, run_server, serve_ephemeral};
pub use session::{LogSink, Provisioner, ProvisionerError, ProvisionerResult, ProvisionerSession};
pub use store::{
    DEFAULT_LEASE_TTL, DEFAULT_STALE_INTERVAL, DaemonRetention, DaemonRetentionReport,
    DaemonStatus, DbStore, InMemoryStore, Initiator, JobClaim, JobKind, JobStatus, JobTimeouts,
    JobView, NewJob, PgStore, StoreError, StoreError as DbError, TimeoutFailure, TimeoutReason,
    error_codes,
};
pub use tags::Tags;
pub use tls::{DaemonTlsConfig, ServerTlsConfig};
