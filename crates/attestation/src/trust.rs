//! Pluggable trust anchors for attestation verification.
//!
//! Full certificate / key chain verification hangs off this seam: an operator
//! pins the Apple root CA certificate(s) and the Google Play Integrity public
//! keys (ES256 and RS256), and passes them to the verifiers. The App Attest
//! chain is walked up to a pinned root (ECDSA and RSA-SHA256 signatures).
//!
//! These are the **static/offline** anchors. For Google's rotating Play
//! Integrity keys, supply a [`crate::JwksProvider`] as well (via
//! [`crate::PlayIntegrityVerifier::with_jwks`]): pinned keys remain the offline
//! fallback while the JWKS snapshot supplies rotated keys.

/// A source of operator-pinned trust anchors.
pub trait TrustAnchorProvider: Send + Sync {
    /// Pinned Apple root CA certificates (DER), for App Attest chain trust.
    fn apple_root_certs(&self) -> Vec<Vec<u8>>;

    /// Pinned Google Play Integrity public keys: `(kid, SEC1 uncompressed P-256
    /// point)` for ES256 keys.
    fn google_p256_keys(&self) -> Vec<(String, Vec<u8>)>;

    /// Pinned Google Play Integrity public keys: `(kid, RSA PKCS#1 DER)` for
    /// RS256 keys.
    fn google_rsa_keys(&self) -> Vec<(String, Vec<u8>)>;
}

/// A static, in-memory [`TrustAnchorProvider`] with no anchors by default.
#[derive(Debug, Clone, Default)]
pub struct StaticTrustAnchors {
    apple_roots: Vec<Vec<u8>>,
    google_p256: Vec<(String, Vec<u8>)>,
    google_rsa: Vec<(String, Vec<u8>)>,
}

impl StaticTrustAnchors {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin an Apple root CA certificate (DER).
    pub fn with_apple_root(mut self, der: Vec<u8>) -> Self {
        self.apple_roots.push(der);
        self
    }

    /// Pin a Google Play Integrity ES256 public key (`kid`, SEC1 point).
    pub fn with_google_key(mut self, kid: impl Into<String>, public_key: Vec<u8>) -> Self {
        self.google_p256.push((kid.into(), public_key));
        self
    }

    /// Pin a Google Play Integrity RS256 public key (`kid`, RSA PKCS#1 DER).
    pub fn with_google_rsa_key(mut self, kid: impl Into<String>, public_key: Vec<u8>) -> Self {
        self.google_rsa.push((kid.into(), public_key));
        self
    }
}

impl TrustAnchorProvider for StaticTrustAnchors {
    fn apple_root_certs(&self) -> Vec<Vec<u8>> {
        self.apple_roots.clone()
    }

    fn google_p256_keys(&self) -> Vec<(String, Vec<u8>)> {
        self.google_p256.clone()
    }

    fn google_rsa_keys(&self) -> Vec<(String, Vec<u8>)> {
        self.google_rsa.clone()
    }
}
