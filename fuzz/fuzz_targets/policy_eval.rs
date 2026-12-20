#![no_main]

use std::collections::HashMap;

use libfuzzer_sys::fuzz_target;

use kairotopos_core::policy::{Policy, PolicyEngine};
use kairotopos_core::types::{EvidenceKind, PresenceEvidence};

/// Fuzz the policy engine: arbitrary policy + arbitrary confidence values must
/// always produce a confidence within `[0, 1]` and never panic.
fuzz_target!(|data: &[u8]| {
    if let Ok((policy, confidences)) =
        serde_json::from_slice::<(Policy, HashMap<String, f64>)>(data)
    {
        let mut evidence = HashMap::new();
        for (provider_id, confidence) in confidences {
            evidence.insert(
                provider_id.clone(),
                PresenceEvidence {
                    provider_id,
                    kind: EvidenceKind::Custom,
                    challenge_id: "c".to_string(),
                    nonce: "nonce-0123456789".to_string(),
                    collected_at: 0,
                    confidence,
                    raw: None,
                    anti_spoof: None,
                },
            );
        }
        let result = PolicyEngine::new().evaluate(&policy, &evidence, false);
        assert!(result.confidence.is_finite() && (0.0..=1.0).contains(&result.confidence));
    }
});
