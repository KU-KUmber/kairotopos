//! Apple DeviceCheck / App Attest **receipt exchange** seam (P1-5 §3.2).
//!
//! Apple recommends validating an App Attest receipt online: the server POSTs
//! the Base64-encoded `attStmt.receipt` from the attestation object to the App
//! Attest `attestationData` endpoint (`https://data.appattest.apple.com`, or
//! the `data-development` host for sandbox receipts), with an APNs-style JWT in
//! the `Authorization` header. Apple responds with a new, Base64-encoded receipt
//! whose **risk metric** (field 17) is an approximate count of unique attested
//! keys for the app on that device over the past 30 days — a server-side
//! anti-abuse signal for reinstall/key-registration farming.
//!
//! # What lives here (and what does not)
//!
//! This crate contains **no network code and no PKCS#7/ASN.1 receipt parser**.
//! The online half is behind [`DeviceCheckTransport`]: an operator implements
//! it against Apple (performing the HTTP POST and verifying the returned
//! receipt's signature up to the pinned Apple root before decoding its fields),
//! or supplies a mock in tests. Everything else is offline, fail-closed logic:
//!
//! * [`DisabledDeviceCheckTransport`] is the default stub: it always errors, so
//!   a verifier configured with it can never accept a receipt.
//! * [`DeviceCheckReceiptVerifier`] calls the transport and then checks the
//!   receipt's binding — App ID (`<teamID>.<bundleID>`), `clientDataHash`
//!   (field 4) and the attested P-256 public key (field 3) — plus, when a cap is
//!   configured, the risk metric (field 17). Any failure rejects.
//! * [`crate::AppAttestVerifier::with_devicecheck`] wires the verifier into the
//!   attestation registration path: when configured, a registration without a
//!   receipt, or whose receipt fails these checks, is rejected and the key is
//!   not registered. Without it, `AppAttestVerifier` stays in its offline mode
//!   and the receipt is not checked.
//!
//! **Honest boundary:** this is a seam plus fail-closed policy, not an Apple
//! client. A transport that lies (returns fabricated receipt facts) defeats it;
//! the operator's transport must verify Apple's receipt signature to the pinned
//! root and authenticate to Apple. No live Apple calls are made in this crate or
//! its tests.

use std::sync::Arc;

use kairotopos_core::evidence::EvidenceVerdict;

/// The type of an App Attest receipt (Apple receipt field 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceCheckReceiptType {
    /// `ATTEST` — the receipt that accompanies an attestation object.
    Attest,
    /// `RECEIPT` — a receipt returned by Apple's `attestationData` exchange.
    /// Only this type carries the risk metric.
    Receipt,
}

/// Receipt facts decoded from the receipt Apple returns from the online
/// exchange.
///
/// The transport is responsible for verifying the returned receipt's PKCS#7
/// signature up to the pinned Apple root **before** constructing this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCheckReceipt {
    /// App ID (receipt field 2): the 10-digit team ID, a period, and the
    /// bundle ID, e.g. `A1B2C3D4E5.com.example.app`.
    pub app_id: String,
    /// Attested P-256 public key (receipt field 3), normalized to the same SEC1
    /// uncompressed form returned by [`crate::extract_public_key`].
    pub public_key: Vec<u8>,
    /// Client hash (receipt field 4): the `clientDataHash` the attestation was
    /// bound to.
    pub client_hash: [u8; 32],
    /// Receipt type (receipt field 6). An exchange result must be
    /// [`DeviceCheckReceiptType::Receipt`].
    pub receipt_type: DeviceCheckReceiptType,
    /// Fraud-risk metric (receipt field 17): approximate number of unique
    /// attested keys for this app on this device over the past 30 days.
    /// Present on [`DeviceCheckReceiptType::Receipt`] receipts.
    pub risk_metric: Option<u64>,
}

/// The online Apple receipt exchange — the network seam.
///
/// Implementations perform the server-to-server POST to Apple's App Attest
/// `attestationData` endpoint (Base64-encoded raw receipt as the body, an
/// APNs-style JWT in `Authorization`) and return the facts of the receipt Apple
/// sent back. Implementations must verify that returned receipt's signature up
/// to the pinned Apple root before returning anything, and must map every
/// network, HTTP, parse or signature-verification failure to `Err` — never to a
/// synthesized receipt.
///
/// The trait is synchronous because it sits behind the synchronous
/// [`kairotopos_core::evidence::EvidenceVerifier`] contract; the implementation
/// owns its timeouts.
pub trait DeviceCheckTransport: Send + Sync {
    /// Submit the raw `attStmt.receipt` bytes from an App Attest attestation and
    /// return the receipt facts from Apple's response.
    fn exchange_receipt(&self, receipt: &[u8]) -> Result<DeviceCheckReceipt, String>;
}

/// Fail-closed default transport: no online receipt exchange is configured.
///
/// Every call returns `Err`, so a verifier backed by it rejects every receipt.
#[derive(Debug, Clone, Copy, Default)]
pub struct DisabledDeviceCheckTransport;

impl DeviceCheckTransport for DisabledDeviceCheckTransport {
    fn exchange_receipt(&self, _receipt: &[u8]) -> Result<DeviceCheckReceipt, String> {
        Err("DeviceCheck receipt exchange is disabled (fail-closed)".to_string())
    }
}

/// Offline, fail-closed verifier for the online DeviceCheck receipt exchange.
///
/// It checks, in order: non-empty receipt → transport exchange → receipt type
/// `RECEIPT` → App ID → `clientDataHash` → attested public key → (optional)
/// risk-metric cap. The transport is the only place Apple is contacted.
pub struct DeviceCheckReceiptVerifier {
    transport: Arc<dyn DeviceCheckTransport>,
    expected_app_id: String,
    max_risk_metric: Option<u64>,
}

impl DeviceCheckReceiptVerifier {
    /// Build a verifier over `transport` for `expected_app_id`
    /// (`<teamID>.<bundleID>`, the same value as the App Attest `rpId`).
    pub fn new(
        transport: Arc<dyn DeviceCheckTransport>,
        expected_app_id: impl Into<String>,
    ) -> Self {
        Self {
            transport,
            expected_app_id: expected_app_id.into(),
            max_risk_metric: None,
        }
    }

    /// A verifier backed by [`DisabledDeviceCheckTransport`]: every receipt
    /// check fails until the operator supplies a real transport.
    pub fn fail_closed(expected_app_id: impl Into<String>) -> Self {
        Self::new(Arc::new(DisabledDeviceCheckTransport), expected_app_id)
    }

    /// Cap the accepted risk metric.
    ///
    /// When set, a receipt must carry a metric (field 17) **and** the metric
    /// must be `<= max`; a missing metric is rejected because the cap cannot be
    /// enforced. Without a cap, a missing metric is accepted.
    pub fn with_max_risk_metric(mut self, max: u64) -> Self {
        self.max_risk_metric = Some(max);
        self
    }

    /// The App ID this verifier expects in the receipt.
    pub fn expected_app_id(&self) -> &str {
        &self.expected_app_id
    }

    /// Verify an App Attest attestation receipt through the online exchange.
    ///
    /// `receipt` is the raw `attStmt.receipt` bytes, `client_data_hash` the
    /// server-recomputed binding, and `attested_public_key` the SEC1
    /// uncompressed P-256 key from the verified credential certificate. On
    /// success the receipt facts (including the risk metric, when present) are
    /// returned.
    pub fn verify_receipt(
        &self,
        receipt: &[u8],
        client_data_hash: &[u8; 32],
        attested_public_key: &[u8],
    ) -> Result<DeviceCheckReceipt, String> {
        if receipt.is_empty() {
            return Err("App Attest receipt is empty".to_string());
        }
        let exchanged = self.transport.exchange_receipt(receipt)?;
        if exchanged.receipt_type != DeviceCheckReceiptType::Receipt {
            return Err(format!(
                "DeviceCheck exchange returned an {:?} receipt, expected RECEIPT",
                exchanged.receipt_type
            ));
        }
        if exchanged.app_id != self.expected_app_id {
            return Err(format!(
                "DeviceCheck receipt app_id mismatch: {:?} != {:?}",
                exchanged.app_id, self.expected_app_id
            ));
        }
        if exchanged.client_hash != *client_data_hash {
            return Err("DeviceCheck receipt client hash mismatch".to_string());
        }
        if exchanged.public_key != attested_public_key {
            return Err("DeviceCheck receipt public key mismatch".to_string());
        }
        if let Some(max) = self.max_risk_metric {
            match exchanged.risk_metric {
                Some(metric) if metric <= max => {}
                Some(metric) => {
                    return Err(format!(
                        "DeviceCheck risk metric {metric} exceeds the maximum {max}"
                    ));
                }
                None => {
                    return Err(
                        "DeviceCheck receipt carries no risk metric to enforce the cap".to_string(),
                    );
                }
            }
        }
        Ok(exchanged)
    }

    /// [`EvidenceVerdict`]-shaped wrapper around [`Self::verify_receipt`]:
    /// `Pass` iff the receipt exchange and all binding/policy checks succeed.
    pub fn verify_receipt_verdict(
        &self,
        receipt: &[u8],
        client_data_hash: &[u8; 32],
        attested_public_key: &[u8],
    ) -> EvidenceVerdict {
        match self.verify_receipt(receipt, client_data_hash, attested_public_key) {
            Ok(_) => EvidenceVerdict::Pass,
            Err(reason) => EvidenceVerdict::Fail(reason),
        }
    }
}
