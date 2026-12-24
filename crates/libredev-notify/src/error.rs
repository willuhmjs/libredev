//! Crate error vocabulary.

/// Failure surfaced by the notification store or dispatcher.
#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    /// A database round trip failed.
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),

    /// A required row (template or user) does not exist.
    #[error("{entity} `{id}` was not found")]
    NotFound {
        /// What was looked up, e.g. `notification template`.
        entity: &'static str,
        /// The identifier that was looked up.
        id: String,
    },

    /// The request is internally inconsistent (unknown method for a template,
    /// a method string outside the canonical vocabulary, or an outcome the
    /// schema should not produce).
    #[error("invalid notification request: {0}")]
    Invalid(String),

    /// `title_template`/`body_template` rendering failed.
    #[error("failed to render notification template: {0}")]
    Render(String),

    /// The deployment paused notification delivery.
    #[error("notification delivery is paused by the deployment")]
    Paused,

    /// The recipient opted out of this notification template.
    #[error("the recipient disabled this notification template")]
    Disabled,
}

impl NotifyError {
    pub(crate) fn not_found(entity: &'static str, id: impl Into<String>) -> Self {
        Self::NotFound {
            entity,
            id: id.into(),
        }
    }
}
