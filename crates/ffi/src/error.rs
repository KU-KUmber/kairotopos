//! The single error type thrown across the FFI boundary.

use kairotopos_core::Error as CoreError;

/// Error returned across the Swift/Kotlin boundary instead of panicking.
///
/// The two variants that existed in the original scaffold (`InvalidSecret` and
/// `InvalidTotp`) are unchanged. All other variants are additive, so callers
/// that switched exhaustively on the old variants only need to add a wildcard
/// arm. Each variant carries a human-readable detail message; the variant
/// itself is the machine-readable error kind (uniffi maps it to a typed
/// exception / sealed class in Swift/Kotlin).
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    // ---- original TOTP exports (kept verbatim) ----
    #[error("invalid base32 secret: {0}")]
    InvalidSecret(String),
    #[error("invalid TOTP parameters: {0}")]
    InvalidTotp(String),

    // ---- domain validation ----
    #[error("invalid challenge: {0}")]
    InvalidChallenge(String),
    #[error("invalid geography: {0}")]
    InvalidGeo(String),
    #[error("invalid metadata JSON: {0}")]
    InvalidMetadata(String),
    #[error("invalid evidence: {0}")]
    InvalidEvidence(String),
    #[error("invalid policy: {0}")]
    InvalidPolicy(String),
    #[error("invalid evaluation result: {0}")]
    InvalidEvaluation(String),
    #[error("invalid payload: {0}")]
    InvalidPayload(String),
    #[error("invalid key material: {0}")]
    InvalidKey(String),

    // ---- core operation failures ----
    #[error("signing error: {0}")]
    Signing(String),
    #[error("verification error: {0}")]
    Verification(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("provider error: {0}")]
    Provider(String),
    #[error("core error: {0}")]
    Core(String),
}

impl From<CoreError> for FfiError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::InvalidChallenge(message) => Self::InvalidChallenge(message),
            CoreError::Provider(provider_id, message) => {
                Self::Provider(format!("{provider_id}: {message}"))
            }
            CoreError::Signing(message) => Self::Signing(message),
            CoreError::Verification(message) => Self::Verification(message),
            CoreError::InvalidConfidence(value) => {
                Self::InvalidEvidence(format!("confidence {value} is outside [0.0, 1.0]"))
            }
            CoreError::Serialization(message) => Self::Serialization(message),
            CoreError::Clock(message) => Self::Core(format!("system clock error: {message}")),
            CoreError::Totp(message) => Self::InvalidTotp(message),
        }
    }
}
