//! Server-side policy allowlist and canonical policy hashing.

use std::collections::HashMap;

use kairotopos_core::policy::{policy_hash, Policy};

/// The server's allowlist of policies, keyed by `policy.id`.
///
/// The server only ever evaluates a policy that is **registered** here. The
/// canonical `policy_hash` is computed from the registered policy, so a
/// challenge issued under `policy_id` is bound to the exact policy bytes the
/// server will later re-evaluate.
#[derive(Debug, Clone, Default)]
pub struct PolicyRegistry {
    policies: HashMap<String, Policy>,
}

impl PolicyRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or overwrite) a policy under its id, returning `self` for
    /// chaining.
    pub fn register(&mut self, policy: Policy) -> &mut Self {
        self.policies.insert(policy.id.clone(), policy);
        self
    }

    /// Look up a policy by id.
    pub fn get(&self, id: &str) -> Option<&Policy> {
        self.policies.get(id)
    }

    /// The canonical [`policy_hash`] of the registered policy, when present and
    /// hashable.
    pub fn hash(&self, id: &str) -> Option<[u8; 32]> {
        self.policies
            .get(id)
            .and_then(|policy| policy_hash(policy).ok())
    }
}
