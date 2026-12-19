//! Ed25519 signing and verification of presence payloads.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;

use crate::error::{Error, Result};
use crate::payload::canonicalize_payload;
use crate::types::{PresencePayload, SignedPresencePayload};
use crate::util::{base64url_decode, base64url_encode};

/// Algorithm identifier emitted into signed payloads.
pub const ED25519_ALGORITHM: &str = "Ed25519";

/// Signs presence payloads with an Ed25519 private key.
#[derive(Clone)]
pub struct Ed25519Signer {
    signing_key: SigningKey,
    key_id: Option<String>,
}

impl Ed25519Signer {
    /// Generate a fresh random keypair.
    pub fn generate(key_id: Option<String>) -> Self {
        let mut rng = OsRng;
        let signing_key = SigningKey::generate(&mut rng);
        Self {
            signing_key,
            key_id,
        }
    }

    /// Build a signer from a 32-byte secret key.
    pub fn from_secret(secret: &[u8; 32], key_id: Option<String>) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
            key_id,
        }
    }

    /// The public key bytes for this signer.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Sign a payload and wrap it into a `SignedPresencePayload` envelope.
    pub fn sign_payload(&self, payload: &PresencePayload) -> Result<SignedPresencePayload> {
        let message = canonicalize_payload(payload)?;
        let signature = self.signing_key.sign(message.as_bytes());
        Ok(SignedPresencePayload {
            payload: payload.clone(),
            algorithm: ED25519_ALGORITHM.to_string(),
            key_id: self.key_id.clone(),
            signature: base64url_encode(&signature.to_bytes()),
        })
    }
}

/// Verifies presence payloads against an Ed25519 public key.
#[derive(Clone)]
pub struct Ed25519Verifier {
    verifying_key: VerifyingKey,
}

impl Ed25519Verifier {
    /// Build a verifier from a 32-byte public key.
    pub fn from_public(public: &[u8; 32]) -> Result<Self> {
        let verifying_key =
            VerifyingKey::from_bytes(public).map_err(|e| Error::Signing(e.to_string()))?;
        Ok(Self { verifying_key })
    }

    /// Verify the signature of a signed payload against its canonical bytes.
    pub fn verify_payload(&self, envelope: &SignedPresencePayload) -> Result<bool> {
        let message = canonicalize_payload(&envelope.payload)?;
        let signature_bytes = base64url_decode(&envelope.signature)?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|e| Error::Verification(e.to_string()))?;
        Ok(self
            .verifying_key
            .verify(message.as_bytes(), &signature)
            .is_ok())
    }
}
