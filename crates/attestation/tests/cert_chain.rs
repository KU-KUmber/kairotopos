//! X.509 chain verification tests with a self-generated RSA root and an ECDSA
//! leaf (the shape of Apple's credential cert chain: RSA intermediate/root,
//! ECDSA leaf). No real Apple data.

use std::str::FromStr;
use std::time::Duration;

use rand::rngs::OsRng;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::Keypair;
use rsa::RsaPrivateKey;
use sha2::Sha256;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::der::Encode;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{EncodePublicKey, SubjectPublicKeyInfoOwned};
use x509_cert::time::Validity;

use kairotopos_attestation::verify_cert_chain;

fn rsa_signer() -> SigningKey<Sha256> {
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    SigningKey::<Sha256>::new(private_key)
}

fn root_name() -> Name {
    Name::from_str("CN=Test Root CA,O=Test,C=US").unwrap()
}

fn spki_of_rsa(signer: &SigningKey<Sha256>) -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfoOwned::try_from(
        signer
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes(),
    )
    .unwrap()
}

fn build_rsa_root() -> (Vec<u8>, SigningKey<Sha256>) {
    let signer = rsa_signer();
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
    let subject = root_name();
    let public_key = spki_of_rsa(&signer);
    let builder = CertificateBuilder::new(
        Profile::Root,
        serial,
        validity,
        subject,
        public_key,
        &signer,
    )
    .unwrap();
    let cert = builder.build::<rsa::pkcs1v15::Signature>().unwrap();
    (cert.to_der().unwrap(), signer)
}

fn build_ecdsa_leaf(root: &SigningKey<Sha256>) -> Vec<u8> {
    let secret = p256::SecretKey::random(&mut OsRng);
    let leaf_signer = p256::ecdsa::SigningKey::from(secret);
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
    let builder =
        CertificateBuilder::new(profile, serial, validity, subject, public_key, root).unwrap();
    let cert = builder.build::<rsa::pkcs1v15::Signature>().unwrap();
    cert.to_der().unwrap()
}

#[test]
fn appattest_chain_with_rsa_intermediate_verifies() {
    let (root_der, root_signer) = build_rsa_root();
    let leaf_der = build_ecdsa_leaf(&root_signer);
    // The ECDSA leaf is signed by the RSA root → chain [leaf] anchored to [root].
    verify_cert_chain(&[leaf_der], &[root_der]).unwrap();
}

#[test]
fn appattest_chain_forged_rsa_signature_rejected() {
    let (_, root_signer) = build_rsa_root();
    let leaf_der = build_ecdsa_leaf(&root_signer);
    // A different root must not anchor the chain.
    let (other_root_der, _) = build_rsa_root();
    assert!(verify_cert_chain(std::slice::from_ref(&leaf_der), &[other_root_der]).is_err());
    // No pinned root → fail closed.
    assert!(verify_cert_chain(std::slice::from_ref(&leaf_der), &[]).is_err());
}
