//! # kairotopos-core
//!
//! Platform-agnostic kernel of Kairotopos: the `PresenceProvider` contract,
//! the `PolicyEngine`, the `PresenceVerifier` orchestrator, and Ed25519 payload
//! signing. No hardware, OS, or runtime-specific code lives here.

pub mod challenge;
pub mod error;
pub mod evidence;
pub mod payload;
pub mod policy;
pub mod privacy;
pub mod provider;
pub mod signer;
pub mod types;
pub mod util;
pub mod verifier;

pub use challenge::{create_challenge_id, validate_challenge, ChallengeBuilder};
pub use error::{Error, Result};
pub use evidence::{CorroborationSource, EvidenceStatus, EvidenceVerdict, EvidenceVerifier};
pub use payload::canonicalize_payload;
pub use policy::{policy_hash, Policy, PolicyEngine, ProviderRule, Rule, WeightedEntry};
pub use privacy::{
    field_action, redact_contributions, redact_evidence, resolve_profile, FieldAction,
    PrivacyProfile,
};
pub use provider::{AvailabilityReport, PermissionReport, PresenceProvider, ProviderRegistry};
pub use signer::{Ed25519Signer, Ed25519Verifier, ED25519_ALGORITHM};
pub use types::*;
pub use verifier::{PresenceVerifier, DEFAULT_ATTESTATION_TTL_MS};
