//! DeviceCheck receipt-seam tests: mock transport, fail-closed default stub,
//! binding/risk-metric policy, and the App Attest registration/appraisal wiring.
//! All keys and Apple receipts are self-generated fixtures; no live Apple calls.

use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use const_oid::AssociatedOid;
use kairotopos_attestation::{
    AppAttestKeyStore, AppAttestVerifier, AppIntegrity, DeviceCheckReceipt, DeviceCheckReceiptType,
    DeviceCheckReceiptVerifier, DeviceCheckTransport, DeviceIntegrity,
    DisabledDeviceCheckTransport, HardwareAuthenticity, InMemoryAppAttestKeyStore,
    StaticTrustAnchors, TrustworthinessVector,
};
use kairotopos_core::evidence::EvidenceVerdict;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use p256::SecretKey;
use rand::rngs::OsRng;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::Keypair;
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::der::asn1::{ObjectIdentifier, OctetString};
use x509_cert::der::{Encode, Length, Writer};
use x509_cert::ext::{AsExtension, Extension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{EncodePublicKey, SubjectPublicKeyInfoOwned};
use x509_cert::time::Validity;

/// App ID == App Attest `rpId`: `<teamID>.<bundleID>`.
const APP_ID: &str = "TEAM123456.com.kairotopos.app";
const KEY_ID: &str = "key-0001";
const CLIENT_DATA_HASH: [u8; 32] = [0x5a; 32];
/// Stand-in attested P-256 point for the standalone verifier tests (the
/// verifier only compares bytes; curve validation happened earlier).
const ATTESTED_PUBLIC_KEY: [u8; 65] = [4u8; 65];

// ---------------------------------------------------------------------------
// Mock transport + receipt fixtures
// ---------------------------------------------------------------------------

/// A scriptable in-memory [`DeviceCheckTransport`]: records the receipts handed
/// to it and returns a fixed response. No network.
struct MockTransport {
    calls: Mutex<Vec<Vec<u8>>>,
    response: Mutex<Result<DeviceCheckReceipt, String>>,
}

impl MockTransport {
    fn new(response: Result<DeviceCheckReceipt, String>) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            response: Mutex::new(response),
        })
    }

    fn calls(&self) -> Vec<Vec<u8>> {
        self.calls
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn set_response(&self, response: Result<DeviceCheckReceipt, String>) {
        *self
            .response
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = response;
    }
}

impl DeviceCheckTransport for MockTransport {
    fn exchange_receipt(&self, receipt: &[u8]) -> Result<DeviceCheckReceipt, String> {
        self.calls
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(receipt.to_vec());
        self.response
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

fn good_receipt() -> DeviceCheckReceipt {
    DeviceCheckReceipt {
        app_id: APP_ID.to_string(),
        public_key: ATTESTED_PUBLIC_KEY.to_vec(),
        client_hash: CLIENT_DATA_HASH,
        receipt_type: DeviceCheckReceiptType::Receipt,
        risk_metric: Some(2),
    }
}

fn receipt_bytes() -> &'static [u8] {
    b"raw-app-attest-receipt-from-attStmt"
}

// ---------------------------------------------------------------------------
// DeviceCheckReceiptVerifier: mock transport + fail-closed behaviour
// ---------------------------------------------------------------------------

#[test]
fn devicecheck_receipt_verifies_with_mock_transport() {
    let mock = MockTransport::new(Ok(good_receipt()));
    let verifier = DeviceCheckReceiptVerifier::new(mock.clone(), APP_ID);
    assert_eq!(verifier.expected_app_id(), APP_ID);

    let checked = verifier
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap();
    assert_eq!(checked.app_id, APP_ID);
    assert_eq!(checked.client_hash, CLIENT_DATA_HASH);
    assert_eq!(checked.public_key, ATTESTED_PUBLIC_KEY);
    assert_eq!(checked.risk_metric, Some(2));
    assert_eq!(checked.receipt_type, DeviceCheckReceiptType::Receipt);
    // The exact receipt bytes from the attestation were forwarded to the seam.
    assert_eq!(mock.calls(), vec![receipt_bytes().to_vec()]);

    // The `EvidenceVerdict`-shaped wrapper returns Pass on the same checks.
    assert_eq!(
        verifier.verify_receipt_verdict(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY),
        EvidenceVerdict::Pass
    );
    assert_eq!(mock.calls().len(), 2);
}

#[test]
fn devicecheck_unconfigured_transport_fails_closed() {
    // The default/stub transport never accepts a receipt.
    assert!(DisabledDeviceCheckTransport
        .exchange_receipt(receipt_bytes())
        .is_err());
    let verifier = DeviceCheckReceiptVerifier::fail_closed(APP_ID);
    let error = verifier
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap_err();
    assert!(error.contains("disabled"), "{error}");
    assert!(matches!(
        verifier.verify_receipt_verdict(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn devicecheck_transport_error_fails_closed() {
    let mock = MockTransport::new(Err("503 Service Unavailable".to_string()));
    let verifier = DeviceCheckReceiptVerifier::new(mock.clone(), APP_ID);
    let error = verifier
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap_err();
    assert!(error.contains("503"), "{error}");
    assert!(matches!(
        verifier.verify_receipt_verdict(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY),
        EvidenceVerdict::Fail(_)
    ));
    // The transport was consulted (twice, one per call) and its error surfaced.
    assert_eq!(mock.calls().len(), 2);
}

#[test]
fn devicecheck_binding_mismatches_are_rejected() {
    // Wrong App ID.
    let mock = MockTransport::new(Ok(DeviceCheckReceipt {
        app_id: "OTHER12345.com.kairotopos.app".to_string(),
        ..good_receipt()
    }));
    let verifier = DeviceCheckReceiptVerifier::new(mock, APP_ID);
    let error = verifier
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap_err();
    assert!(error.contains("app_id mismatch"), "{error}");

    // Wrong client hash (payload swap).
    let mock = MockTransport::new(Ok(DeviceCheckReceipt {
        client_hash: [0u8; 32],
        ..good_receipt()
    }));
    let verifier = DeviceCheckReceiptVerifier::new(mock, APP_ID);
    let error = verifier
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap_err();
    assert!(error.contains("client hash mismatch"), "{error}");

    // Wrong attested public key (key substitution).
    let mock = MockTransport::new(Ok(DeviceCheckReceipt {
        public_key: vec![9u8; 65],
        ..good_receipt()
    }));
    let verifier = DeviceCheckReceiptVerifier::new(mock, APP_ID);
    let error = verifier
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap_err();
    assert!(error.contains("public key mismatch"), "{error}");
}

#[test]
fn devicecheck_attest_type_receipt_is_rejected() {
    // The receipt that accompanies an attestation is ATTEST; only the receipt
    // Apple returns from the exchange (RECEIPT) carries the risk metric.
    let mock = MockTransport::new(Ok(DeviceCheckReceipt {
        receipt_type: DeviceCheckReceiptType::Attest,
        ..good_receipt()
    }));
    let verifier = DeviceCheckReceiptVerifier::new(mock, APP_ID);
    let error = verifier
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap_err();
    assert!(error.contains("RECEIPT"), "{error}");
}

#[test]
fn devicecheck_empty_receipt_never_reaches_transport() {
    let mock = MockTransport::new(Ok(good_receipt()));
    let verifier = DeviceCheckReceiptVerifier::new(mock.clone(), APP_ID);
    let error = verifier
        .verify_receipt(&[], &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap_err();
    assert!(error.contains("empty"), "{error}");
    assert!(mock.calls().is_empty());
}

#[test]
fn devicecheck_risk_metric_caps_reregistration() {
    let mock = MockTransport::new(Ok(DeviceCheckReceipt {
        risk_metric: Some(3),
        ..good_receipt()
    }));
    let verifier = DeviceCheckReceiptVerifier::new(mock.clone(), APP_ID).with_max_risk_metric(3);

    // At the cap: accepted.
    assert_eq!(
        verifier.verify_receipt_verdict(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY),
        EvidenceVerdict::Pass
    );

    // Over the cap: rejected.
    mock.set_response(Ok(DeviceCheckReceipt {
        risk_metric: Some(4),
        ..good_receipt()
    }));
    let error = verifier
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap_err();
    assert!(error.contains("exceeds"), "{error}");

    // Missing metric with a configured cap: rejected (the cap cannot be enforced).
    mock.set_response(Ok(DeviceCheckReceipt {
        risk_metric: None,
        ..good_receipt()
    }));
    let error = verifier
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap_err();
    assert!(error.contains("no risk metric"), "{error}");

    // Without a configured cap the metric is reported but not limited.
    let uncapped = DeviceCheckReceiptVerifier::new(mock.clone(), APP_ID);
    mock.set_response(Ok(DeviceCheckReceipt {
        risk_metric: Some(99),
        ..good_receipt()
    }));
    let checked = uncapped
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap();
    assert_eq!(checked.risk_metric, Some(99));
}

#[test]
fn devicecheck_receipt_without_metric_succeeds_when_uncapped() {
    let mock = MockTransport::new(Ok(DeviceCheckReceipt {
        risk_metric: None,
        ..good_receipt()
    }));
    let verifier = DeviceCheckReceiptVerifier::new(mock, APP_ID);
    let checked = verifier
        .verify_receipt(receipt_bytes(), &CLIENT_DATA_HASH, &ATTESTED_PUBLIC_KEY)
        .unwrap();
    assert_eq!(checked.risk_metric, None);
}

// ---------------------------------------------------------------------------
// App Attest attestation fixture: RSA root + P-256 credential cert carrying
// the App Attest nonce extension, and an authData bound to APP_ID.
// ---------------------------------------------------------------------------

fn rp_hash() -> [u8; 32] {
    Sha256::digest(APP_ID.as_bytes()).into()
}

fn authenticator_data(counter: u32) -> Vec<u8> {
    let mut data = rp_hash().to_vec();
    data.push(0x01); // user-presence flag
    data.extend_from_slice(&counter.to_be_bytes());
    data
}

fn root_name() -> Name {
    Name::from_str("CN=Test Root CA,O=Test,C=US").unwrap()
}

fn spki_of_rsa(signer: &RsaSigningKey<Sha256>) -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfoOwned::try_from(
        signer
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes(),
    )
    .unwrap()
}

fn build_rsa_root() -> (Vec<u8>, RsaSigningKey<Sha256>) {
    let signer = RsaSigningKey::<Sha256>::new(RsaPrivateKey::new(&mut OsRng, 2048).unwrap());
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
    let builder = CertificateBuilder::new(
        Profile::Root,
        serial,
        validity,
        root_name(),
        spki_of_rsa(&signer),
        &signer,
    )
    .unwrap();
    let cert = builder.build::<rsa::pkcs1v15::Signature>().unwrap();
    (cert.to_der().unwrap(), signer)
}

/// Custom X.509 extension carrying the App Attest nonce (`clientDataHash`).
/// `extract_nonce_extension` expects the extension value to be an OCTET STRING
/// wrapping the 32-byte nonce.
struct AppleNonceExtension(OctetString);

impl AssociatedOid for AppleNonceExtension {
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113635.100.8.2");
}

impl Encode for AppleNonceExtension {
    fn encoded_len(&self) -> x509_cert::der::Result<Length> {
        self.0.encoded_len()
    }

    fn encode(&self, writer: &mut impl Writer) -> x509_cert::der::Result<()> {
        self.0.encode(writer)
    }
}

impl AsExtension for AppleNonceExtension {
    fn critical(&self, _subject: &Name, _extensions: &[Extension]) -> bool {
        false
    }
}

fn build_leaf_cert(
    root: &RsaSigningKey<Sha256>,
    leaf_signer: &SigningKey,
    client_data_hash: &[u8; 32],
) -> Vec<u8> {
    let serial = SerialNumber::from(2u32);
    let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
    let subject = Name::from_str("CN=credential,O=Test,C=US").unwrap();
    let public_key = SubjectPublicKeyInfoOwned::try_from(
        leaf_signer
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let profile = Profile::Leaf {
        issuer: root_name(),
        enable_key_agreement: false,
        enable_key_encipherment: false,
    };
    let mut builder =
        CertificateBuilder::new(profile, serial, validity, subject, public_key, root).unwrap();
    let nonce = OctetString::new(client_data_hash.to_vec()).unwrap();
    builder.add_extension(&AppleNonceExtension(nonce)).unwrap();
    let cert = builder.build::<rsa::pkcs1v15::Signature>().unwrap();
    cert.to_der().unwrap()
}

fn attestation_cbor(x5c: Vec<Vec<u8>>, auth_data: Vec<u8>, receipt: Option<Vec<u8>>) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Stmt {
        x5c: Vec<Vec<u8>>,
        receipt: Option<Vec<u8>>,
    }
    #[derive(serde::Serialize)]
    struct Attestation {
        fmt: String,
        #[serde(rename = "attStmt")]
        att_stmt: Stmt,
        #[serde(rename = "authData")]
        auth_data: Vec<u8>,
    }
    let mut buf = Vec::new();
    ciborium::ser::into_writer(
        &Attestation {
            fmt: "apple-appattest".to_string(),
            att_stmt: Stmt { x5c, receipt },
            auth_data,
        },
        &mut buf,
    )
    .unwrap();
    buf
}

fn assertion_cbor(signature: &[u8], auth_data: &[u8]) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Assertion<'a> {
        signature: &'a [u8],
        #[serde(rename = "authenticatorData")]
        authenticator_data: &'a [u8],
    }
    let mut buf = Vec::new();
    ciborium::ser::into_writer(
        &Assertion {
            signature,
            authenticator_data: auth_data,
        },
        &mut buf,
    )
    .unwrap();
    buf
}

struct AttestationFixture {
    root_der: Vec<u8>,
    leaf_signer: SigningKey,
    leaf_public_key: Vec<u8>,
    leaf_der: Vec<u8>,
}

/// One shared RSA root + credential leaf for all App Attest wiring tests (RSA
/// key generation is the slow part).
fn fixture() -> &'static AttestationFixture {
    static FIXTURE: OnceLock<AttestationFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let (root_der, root_signer) = build_rsa_root();
        let leaf_signer = SigningKey::from(SecretKey::random(&mut OsRng));
        let leaf_public_key = leaf_signer.verifying_key().to_sec1_bytes().to_vec();
        let leaf_der = build_leaf_cert(&root_signer, &leaf_signer, &CLIENT_DATA_HASH);
        AttestationFixture {
            root_der,
            leaf_signer,
            leaf_public_key,
            leaf_der,
        }
    })
}

fn store_with_key(fixture: &AttestationFixture) -> Arc<InMemoryAppAttestKeyStore> {
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    store
        .register(KEY_ID.to_string(), fixture.leaf_public_key.clone(), 0)
        .unwrap();
    store
}

fn attestation_for(fixture: &AttestationFixture, receipt: Option<Vec<u8>>) -> Vec<u8> {
    attestation_cbor(
        vec![fixture.leaf_der.clone()],
        authenticator_data(0),
        receipt,
    )
}

// ---------------------------------------------------------------------------
// AppAttestVerifier + DeviceCheck wiring
// ---------------------------------------------------------------------------

#[test]
fn appattest_attestation_with_devicecheck_receipt_verifies() {
    let fixture = fixture();
    let receipt = receipt_bytes().to_vec();
    let mock = MockTransport::new(Ok(DeviceCheckReceipt {
        app_id: APP_ID.to_string(),
        public_key: fixture.leaf_public_key.clone(),
        client_hash: CLIENT_DATA_HASH,
        receipt_type: DeviceCheckReceiptType::Receipt,
        risk_metric: Some(1),
    }));
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let anchors = Arc::new(StaticTrustAnchors::new().with_apple_root(fixture.root_der.clone()));
    let verifier = AppAttestVerifier::new(store.clone(), anchors, APP_ID).with_devicecheck(
        Arc::new(DeviceCheckReceiptVerifier::new(mock.clone(), APP_ID).with_max_risk_metric(3)),
    );

    let attestation = attestation_for(fixture, Some(receipt.clone()));
    assert_eq!(
        verifier.verify_attestation(KEY_ID, &CLIENT_DATA_HASH, &attestation),
        EvidenceVerdict::Pass
    );
    // The receipt from the attestation object went through the online seam.
    assert_eq!(mock.calls(), vec![receipt]);
    // Registration happened, so a subsequent assertion verifies.
    assert!(store.get(KEY_ID).is_some());

    let auth = authenticator_data(1);
    let mut message = auth.clone();
    message.extend_from_slice(&CLIENT_DATA_HASH);
    let signature: p256::ecdsa::Signature = fixture.leaf_signer.sign(&message);
    let assertion = assertion_cbor(signature.to_der().as_bytes(), &auth);
    assert_eq!(
        verifier.verify_assertion(KEY_ID, &CLIENT_DATA_HASH, &assertion),
        EvidenceVerdict::Pass
    );
}

#[test]
fn appattest_attestation_with_disabled_devicecheck_fails_closed() {
    let fixture = fixture();
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let anchors = Arc::new(StaticTrustAnchors::new().with_apple_root(fixture.root_der.clone()));
    // Default/fail-closed stub: no transport configured.
    let verifier = AppAttestVerifier::new(store.clone(), anchors, APP_ID)
        .with_devicecheck(Arc::new(DeviceCheckReceiptVerifier::fail_closed(APP_ID)));

    let attestation = attestation_for(fixture, Some(receipt_bytes().to_vec()));
    let verdict = verifier.verify_attestation(KEY_ID, &CLIENT_DATA_HASH, &attestation);
    match verdict {
        EvidenceVerdict::Fail(reason) => {
            assert!(reason.contains("DeviceCheck"), "{reason}");
            assert!(reason.contains("disabled"), "{reason}");
        }
        other => panic!("expected Fail, got {other:?}"),
    }
    // A failed receipt check must not leave the key registered.
    assert!(store.get(KEY_ID).is_none());
}

#[test]
fn appattest_attestation_without_receipt_fails_when_devicecheck_required() {
    let fixture = fixture();
    let mock = MockTransport::new(Ok(good_receipt()));
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let anchors = Arc::new(StaticTrustAnchors::new().with_apple_root(fixture.root_der.clone()));
    let verifier = AppAttestVerifier::new(store.clone(), anchors, APP_ID).with_devicecheck(
        Arc::new(DeviceCheckReceiptVerifier::new(mock.clone(), APP_ID)),
    );

    let attestation = attestation_for(fixture, None);
    let verdict = verifier.verify_attestation(KEY_ID, &CLIENT_DATA_HASH, &attestation);
    assert!(matches!(verdict, EvidenceVerdict::Fail(_)));
    assert!(store.get(KEY_ID).is_none());
    // A missing receipt never reaches the transport.
    assert!(mock.calls().is_empty());
}

#[test]
fn appattest_attestation_with_unbound_receipt_is_rejected() {
    let fixture = fixture();
    // Receipt bound to a different public key (the AppAttestVerifier must pass
    // the key extracted from the credential certificate to the receipt check).
    let mock = MockTransport::new(Ok(DeviceCheckReceipt {
        public_key: vec![7u8; 65],
        ..good_receipt()
    }));
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let anchors = Arc::new(StaticTrustAnchors::new().with_apple_root(fixture.root_der.clone()));
    let verifier = AppAttestVerifier::new(store.clone(), anchors, APP_ID).with_devicecheck(
        Arc::new(DeviceCheckReceiptVerifier::new(mock.clone(), APP_ID)),
    );

    let attestation = attestation_for(fixture, Some(receipt_bytes().to_vec()));
    let verdict = verifier.verify_attestation(KEY_ID, &CLIENT_DATA_HASH, &attestation);
    match verdict {
        EvidenceVerdict::Fail(reason) => {
            assert!(reason.contains("public key mismatch"), "{reason}")
        }
        other => panic!("expected Fail, got {other:?}"),
    }
    assert!(store.get(KEY_ID).is_none());
    assert_eq!(mock.calls().len(), 1);
}

#[test]
fn appattest_attestation_without_devicecheck_keeps_offline_behaviour() {
    let fixture = fixture();
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let anchors = Arc::new(StaticTrustAnchors::new().with_apple_root(fixture.root_der.clone()));
    // No DeviceCheck verifier configured: the receipt is not inspected (offline
    // mode, unchanged from before the seam existed).
    let verifier = AppAttestVerifier::new(store.clone(), anchors, APP_ID);

    let attestation = attestation_for(fixture, Some(b"not-checked-offline".to_vec()));
    assert_eq!(
        verifier.verify_attestation(KEY_ID, &CLIENT_DATA_HASH, &attestation),
        EvidenceVerdict::Pass
    );
    assert!(store.get(KEY_ID).is_some());
}

// ---------------------------------------------------------------------------
// App Attest appraisal integration (EAT/EAR from a real assertion verification)
// ---------------------------------------------------------------------------

#[test]
fn appattest_assertion_appraisal_reports_claims_and_failure() {
    let fixture = fixture();
    let store = store_with_key(fixture);
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), APP_ID);

    let auth = authenticator_data(1);
    let mut message = auth.clone();
    message.extend_from_slice(&CLIENT_DATA_HASH);
    let signature: p256::ecdsa::Signature = fixture.leaf_signer.sign(&message);
    let assertion = assertion_cbor(signature.to_der().as_bytes(), &auth);

    // Passing assertion: recognized app integrity, App Attest root, no device
    // verdict (App Attest does not expose one), EAT claims from the binding.
    let appraisal = verifier.verify_assertion_appraisal(KEY_ID, &CLIENT_DATA_HASH, &assertion);
    let result = &appraisal.attestation_result;
    assert!(result.verified);
    assert_eq!(result.reason, None);
    assert_eq!(
        result.trustworthiness.app_integrity,
        AppIntegrity::Recognized
    );
    assert_eq!(
        result.trustworthiness.device_integrity,
        DeviceIntegrity::Unknown
    );
    assert_eq!(
        result.trustworthiness.hardware_authentic,
        HardwareAuthenticity::AppAttest
    );
    let claims = result.claims.as_ref().unwrap();
    assert_eq!(claims.ueid.as_deref(), Some(KEY_ID));
    let nonce = claims.nonce.clone().unwrap();
    assert_eq!(nonce.len(), 64);
    assert_eq!(claims.dbgstat, None);
    assert_eq!(claims.secboot, None);

    // Replaying the same assertion (stale counter) fails and never claims trust.
    let replayed = verifier.verify_assertion_appraisal(KEY_ID, &CLIENT_DATA_HASH, &assertion);
    let result = &replayed.attestation_result;
    assert!(!result.verified);
    assert!(result
        .reason
        .as_deref()
        .unwrap_or_default()
        .contains("counter"));
    assert_eq!(result.trustworthiness, TrustworthinessVector::unknown());
}
