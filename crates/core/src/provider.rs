//! The `PresenceProvider` abstraction and a registry of providers.

use std::collections::HashMap;
use std::sync::Arc;

use crate::error::Result;
use crate::types::{PresenceChallenge, PresenceEvidence, ProviderId};

/// Result of `PresenceProvider::check_availability`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailabilityReport {
    pub available: bool,
    pub reason: Option<String>,
    pub requires_permissions: bool,
}

impl AvailabilityReport {
    pub fn available() -> Self {
        Self {
            available: true,
            reason: None,
            requires_permissions: false,
        }
    }

    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            available: false,
            reason: Some(reason.into()),
            requires_permissions: false,
        }
    }
}

/// Result of `PresenceProvider::request_permissions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionReport {
    pub granted: bool,
    pub missing: Vec<String>,
    pub permanently_denied: bool,
}

impl PermissionReport {
    pub fn granted() -> Self {
        Self {
            granted: true,
            missing: Vec::new(),
            permanently_denied: false,
        }
    }
}

/// The single abstraction every presence provider implements.
///
/// Implementations live in separate crates (e.g. `kairotopos-provider-qr-dynamic`)
/// and are registered with a [`ProviderRegistry`] by their id. The trait is
/// intentionally small and hardware-agnostic so the core can be unit-tested
/// without any real sensors.
pub trait PresenceProvider: Send + Sync {
    /// Stable, unique identifier (e.g. `"qr-dynamic"`, `"gnss"`).
    fn id(&self) -> ProviderId;

    /// Report whether the underlying sensor is usable right now.
    fn check_availability(&self) -> AvailabilityReport;

    /// Request the OS permissions required by this provider.
    fn request_permissions(&self) -> PermissionReport;

    /// Collect and return presence evidence for the given challenge.
    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence>;
}

/// A registry of providers, keyed by provider id.
#[derive(Default)]
pub struct ProviderRegistry {
    providers: HashMap<ProviderId, Arc<dyn PresenceProvider>>,
}

impl ProviderRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a provider and return the registry for fluent chaining.
    pub fn register<P: PresenceProvider + 'static>(&mut self, provider: P) -> &mut Self {
        let id = provider.id();
        self.providers.insert(id, Arc::new(provider));
        self
    }

    /// Look up a provider by id.
    pub fn get(&self, id: &str) -> Option<&Arc<dyn PresenceProvider>> {
        self.providers.get(id)
    }

    /// Whether a provider with this id is registered.
    pub fn has(&self, id: &str) -> bool {
        self.providers.contains_key(id)
    }

    /// All registered providers.
    pub fn list(&self) -> Vec<&Arc<dyn PresenceProvider>> {
        self.providers.values().collect()
    }
}
