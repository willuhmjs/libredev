//! Error types for the OpenTofu/Terraform bridge.

/// Bridge error surface.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No usable `OpenTofu` or Terraform binary was found, or an explicit
    /// binary failed its version floor check.
    #[error("no usable terraform-compatible binary: {0}")]
    NoBinary(String),
    /// The configured binary is below the supported version floor.
    #[error("unsupported {product} version {version}, need >= {floor}")]
    VersionTooOld {
        /// Product name ("opentofu" or "terraform").
        product: String,
        /// Parsed version that was found.
        version: String,
        /// Minimum accepted version.
        floor: String,
    },
    /// The CLI exited non-zero.
    #[error("{cmd} exited with {status}: {tail}")]
    Exit {
        /// Stage name for context.
        cmd: String,
        /// Exit status rendering.
        status: String,
        /// Trailing stderr for diagnosis.
        tail: String,
    },
    /// The CLI exceeded its wall-clock timeout.
    #[error("{cmd} timed out after {secs}s")]
    Timeout {
        /// Stage name for context.
        cmd: String,
        /// Configured timeout in whole seconds.
        secs: u64,
    },
    /// The in-flight command was cancelled (SIGINT, then SIGKILL).
    #[error("{cmd} cancelled")]
    Cancelled {
        /// Stage name for context.
        cmd: String,
    },
    /// Bridge or template configuration problem.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// Template validation failure (spec 20 5.8: agent naming, duplicate
    /// parameters, preset shape).
    #[error("invalid template: {0}")]
    Validation(String),
    /// State or plan JSON could not be interpreted.
    #[error("invalid terraform json: {0}")]
    TfJson(String),
    /// The daemon's log stream closed while a stage was running.
    #[error("daemon update stream closed")]
    UpdateStreamClosed,
    /// Filesystem failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// JSON failure.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// HCL parse failure.
    #[error("hcl parse: {0}")]
    Hcl(#[from] hcl::Error),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;
