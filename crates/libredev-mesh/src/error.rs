//! Crate-wide error types.

/// Errors surfaced by mesh subsystems.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("identity: {0}")]
    Identity(String),
    #[error("addressing: {0}")]
    Addressing(String),
    #[error("store: {0}")]
    Store(String),
    #[error("transport: {0}")]
    Transport(String),
    #[error("coordination: {0}")]
    Coordination(String),
    #[error("relay token: {0}")]
    Token(String),
    #[error("resume token: {0}")]
    Resume(String),
    #[error("device: {0}")]
    Device(String),
    #[error("dial: {0}")]
    Dial(#[from] crate::dial::DialError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("proto decode: {0}")]
    Proto(#[from] prost::DecodeError),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;
