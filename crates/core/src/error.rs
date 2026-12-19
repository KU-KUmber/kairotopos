//! Shared error type for the Kairotopos crates.

/// Top-level error type shared across the Kairotopos crates.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid challenge: {0}")]
    InvalidChallenge(String),
    #[error("provider '{0}' failed: {1}")]
    Provider(String, String),
    #[error("signing error: {0}")]
    Signing(String),
    #[error("verification failed: {0}")]
    Verification(String),
    #[error("invalid confidence {0}: expected a value within [0.0, 1.0]")]
    InvalidConfidence(f64),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("system clock error: {0}")]
    Clock(String),
    #[error("totp error: {0}")]
    Totp(String),
}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, Error>;
