//! # kairotopos-camara
//!
//! CAMARA / GSMA Open Gateway **Device Location Verification (DLV)** adapter.
//!
//! CAMARA is a **server-side corroborating factor**: the server queries the
//! operator ("is this MSISDN inside this area right now?") and gets back a
//! coarse, coordinate-free verdict. It is *not* an [`EvidenceVerifier`] — it
//! *produces* evidence the client never saw, via the
//! [`kairotopos_core::evidence::CorroborationSource`] trait.
//!
//! # Privacy / consent
//!
//! The operator only returns a boolean-ish verdict, never coordinates. The
//! check is **consent-gated**: the adapter relies on the operator's consent
//! ledger or a three-legged OIDC token, and must not be called for a subject
//! that has not consented. `client_id`/`client_secret` are server-to-server
//! credentials and never ship to the device.
//!
//! # Fail-closed
//!
//! Any transport / auth / parse / unknown-verdict error yields `Err`, which the
//! server treats as "corroboration unavailable" (never a fabricated `TRUE`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::evidence::CorroborationSource;
use kairotopos_core::types::{
    EvidenceKind, GeoHint, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::{Error, Result};
use serde::Deserialize;
use serde_json::{json, Value};

/// A minimal HTTP response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Runtime-agnostic HTTP transport. The operator supplies an implementation
/// (reqwest+tokio, a blocking client, or a test mock); this crate never touches
/// the network directly.
pub trait HttpTransport: Send + Sync {
    fn post_json(&self, url: &str, headers: &[(&str, &str)], body: &str) -> Result<HttpResponse>;
}

/// OAuth2 client-credentials and verdict-mapping configuration.
#[derive(Debug, Clone)]
pub struct CamaraDlvConfig {
    /// Operator / Open Gateway aggregator endpoint, e.g. `https://.../location-verification/v0`.
    pub base_url: String,
    /// OAuth2 token endpoint.
    pub token_url: String,
    /// Server-to-server client id (NOT on device).
    pub client_id: String,
    /// Server-to-server client secret (NOT on device).
    pub client_secret: String,
    /// Freshness bound (`maxAge`), in minutes.
    pub max_age_minutes: u32,
    /// Request timeout hint (enforced by the transport, not this crate).
    pub timeout_ms: u64,
    /// Confidence for a `TRUE` verdict.
    pub true_confidence: f64,
    /// Confidence for a `PARTIAL` verdict.
    pub partial_confidence: f64,
}

impl Default for CamaraDlvConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            token_url: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            max_age_minutes: 120,
            timeout_ms: 5_000,
            true_confidence: 0.75,
            partial_confidence: 0.40,
        }
    }
}

/// A cached OAuth access token.
#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    expires_at_ms: u64,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
}

#[derive(Debug, Deserialize)]
struct VerifyResponse {
    #[serde(rename = "verificationResult")]
    verification_result: String,
    #[serde(rename = "lastLocationTime")]
    last_location_time: Option<String>,
}

/// OAuth token refresh safety margin (ms).
const TOKEN_SKEW_MS: u64 = 30_000;

/// Upper bound on a cached token lifetime (seconds). A `expires_in` above this
/// (or `0`) is treated as "no stated lifetime" and never cached.
const MAX_TOKEN_TTL_SECONDS: u64 = 24 * 3600;

/// Percent-encode a value for an `application/x-www-form-urlencoded` body
/// (RFC 3986 unreserved characters are left as-is).
fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => {
                out.push('%');
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
    }
    out
}

/// Resolves a subject id to a phone number (MSISDN), or `None` when the number
/// is unknown or the subject has not consented.
pub type PhoneNumberResolver = dyn Fn(&str) -> Option<String> + Send + Sync;

/// The CAMARA DLV server-side corroboration source.
pub struct CamaraDlvSource {
    transport: Arc<dyn HttpTransport>,
    config: CamaraDlvConfig,
    phone_number_resolver: Arc<PhoneNumberResolver>,
    token_cache: Mutex<Option<CachedToken>>,
    now_ms: Mutex<Option<u64>>,
}

impl CamaraDlvSource {
    pub fn new(
        transport: Arc<dyn HttpTransport>,
        config: CamaraDlvConfig,
        phone_number_resolver: Arc<PhoneNumberResolver>,
    ) -> Self {
        Self {
            transport,
            config,
            phone_number_resolver,
            token_cache: Mutex::new(None),
            now_ms: Mutex::new(None),
        }
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(self, now_ms: u64) -> Self {
        *self.now_ms.lock().unwrap_or_else(|p| p.into_inner()) = Some(now_ms);
        self
    }

    /// Set the current time (for deterministic tests, e.g. advancing past token
    /// expiry without a live clock).
    pub fn set_now_ms(&self, now_ms: u64) {
        *self.now_ms.lock().unwrap_or_else(|p| p.into_inner()) = Some(now_ms);
    }

    fn now(&self) -> Result<u64> {
        match *self.now_ms.lock().unwrap_or_else(|p| p.into_inner()) {
            Some(ms) => Ok(ms),
            None => system_time_ms(),
        }
    }

    /// Acquire an OAuth access token, caching it until `expires_at - skew`.
    ///
    /// Single-flight: the cache lock is held across the fetch, so concurrent
    /// `collect` calls share one token fetch instead of racing refreshes.
    fn access_token(&self) -> Result<String> {
        let now = self.now()?;
        let mut guard = self.token_cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(cached) = guard.as_ref() {
            if now.saturating_add(TOKEN_SKEW_MS) < cached.expires_at_ms {
                return Ok(cached.access_token.clone());
            }
        }
        let token = self.fetch_token()?;
        // `expires_in == 0` (or an absurd/overflowing lifetime) is never cached:
        // a token with no stated lifetime is treated as single-use, so we never
        // store a "never expires" entry.
        if token.expires_in > 0 && token.expires_in <= MAX_TOKEN_TTL_SECONDS {
            let expires_at_ms = now.saturating_add(token.expires_in * 1000);
            *guard = Some(CachedToken {
                access_token: token.access_token.clone(),
                expires_at_ms,
            });
        } else {
            *guard = None;
        }
        Ok(token.access_token)
    }

    fn fetch_token(&self) -> Result<TokenResponse> {
        let body = format!(
            "grant_type=client_credentials&client_id={}&client_secret={}",
            percent_encode(&self.config.client_id),
            percent_encode(&self.config.client_secret)
        );
        let response = self.transport.post_json(
            &self.config.token_url,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &body,
        )?;
        if response.status != 200 {
            return Err(Error::Verification(format!(
                "CAMARA token HTTP {}",
                response.status
            )));
        }
        serde_json::from_slice(&response.body)
            .map_err(|e| Error::Verification(format!("CAMARA token JSON: {e}")))
    }

    /// Build the `area` object from the challenge geofence, or `None` when the
    /// challenge carries no usable geofence.
    fn area_value(&self, geo: &GeoHint) -> Option<Value> {
        if let (Some(center), Some(radius_meters)) = (&geo.center, geo.radius_meters) {
            Some(json!({
                "areaType": "CIRCLE",
                "center": { "latitude": center.latitude, "longitude": center.longitude },
                "radius": radius_meters,
            }))
        } else if let Some(polygon) = &geo.polygon {
            let boundary: Vec<Value> = polygon
                .iter()
                .map(|p| json!({ "latitude": p.latitude, "longitude": p.longitude }))
                .collect();
            Some(json!({
                "areaType": "POLYGON",
                "boundary": boundary,
            }))
        } else {
            None
        }
    }

    fn evidence(
        &self,
        challenge: &PresenceChallenge,
        collected_at: u64,
        confidence: f64,
        verdict: &str,
        last_location_time: Option<String>,
    ) -> PresenceEvidence {
        let mut raw = BTreeMap::new();
        raw.insert(
            "verification_result".to_string(),
            Value::String(verdict.to_string()),
        );
        if let Some(time) = last_location_time {
            raw.insert("last_location_time".to_string(), Value::String(time));
        }
        PresenceEvidence {
            provider_id: self.provider_id(),
            kind: EvidenceKind::NetworkLocation,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw: Some(raw),
            anti_spoof: None,
        }
    }
}

impl CorroborationSource for CamaraDlvSource {
    fn provider_id(&self) -> ProviderId {
        "camara-dlv".to_string()
    }

    fn collect(
        &self,
        subject: &str,
        _action: &str,
        _audience: &str,
        challenge: &PresenceChallenge,
    ) -> Result<Option<PresenceEvidence>> {
        // 1. Resolve subject → MSISDN; no number ⇒ no corroboration.
        let Some(phone_number) = (self.phone_number_resolver)(subject) else {
            return Ok(None);
        };
        // 2. Build the area; no usable geofence ⇒ no corroboration.
        let Some(area) = challenge.geo.as_ref().and_then(|geo| self.area_value(geo)) else {
            return Ok(None);
        };

        let now = self.now()?;
        let token = self.access_token()?;
        let url = format!("{}/verify", self.config.base_url.trim_end_matches('/'));
        let body = json!({
            "device": { "phoneNumber": phone_number },
            "area": area,
            "maxAge": self.config.max_age_minutes,
        })
        .to_string();
        let response = self.transport.post_json(
            &url,
            &[
                ("Authorization", &format!("Bearer {token}")),
                ("Content-Type", "application/json"),
            ],
            &body,
        )?;
        if response.status != 200 {
            return Err(Error::Verification(format!(
                "CAMARA DLV HTTP {}",
                response.status
            )));
        }
        let parsed: VerifyResponse = serde_json::from_slice(&response.body)
            .map_err(|e| Error::Verification(format!("CAMARA DLV JSON: {e}")))?;

        match parsed.verification_result.as_str() {
            "TRUE" => Ok(Some(self.evidence(
                challenge,
                now,
                self.config.true_confidence,
                "TRUE",
                parsed.last_location_time,
            ))),
            "PARTIAL" => Ok(Some(self.evidence(
                challenge,
                now,
                self.config.partial_confidence,
                "PARTIAL",
                parsed.last_location_time,
            ))),
            // FALSE is a strong-but-coarse negative: confidence 0.0, still
            // surfaced so a policy that requires `camara-dlv` fails.
            "FALSE" => Ok(Some(self.evidence(
                challenge,
                now,
                0.0,
                "FALSE",
                parsed.last_location_time,
            ))),
            // UNKNOWN = insufficient data → no signal.
            "UNKNOWN" => Ok(None),
            other => Err(Error::Verification(format!(
                "unknown CAMARA verdict {other:?}"
            ))),
        }
    }
}
