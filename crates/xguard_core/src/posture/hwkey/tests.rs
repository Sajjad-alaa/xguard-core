use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use p256::ecdsa::{SigningKey, signature::Signer};
use rand::rngs::OsRng;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, Issuer, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use xguard_common::db::models::device_hardware_key::{
    HardwareKeyAttestationStatus, HardwareKeyBacking,
};
use xguard_proto::client_types::HardwareKeyAttestation;

use super::{
    CHALLENGE_TTL, HwKeyChallengeStore, HwKeyError, attestation::verify_attestation_with_roots,
    connect_message, mfa_start_message, parse_spki_p256, register_message, report_message,
    spki_fingerprint, verify_signature,
};

#[test]
fn spki_sign_and_verify_roundtrip() {
    let sk = SigningKey::random(&mut OsRng);
    let spki_der = p256::pkcs8::EncodePublicKey::to_public_key_der(sk.verifying_key())
        .unwrap()
        .as_bytes()
        .to_vec();
    let spki_b64 = BASE64.encode(&spki_der);

    let (parsed_der, _, fp) = parse_spki_p256(&spki_b64).unwrap();
    assert_eq!(parsed_der, spki_der);
    assert_eq!(fp.len(), 64);

    let msg = report_message(3, "wg-pub", &"a".repeat(64), 7, &"b".repeat(64));
    let sig: p256::ecdsa::DerSignature = sk.sign(&msg);
    let sig_b64 = BASE64.encode(sig.as_bytes());
    verify_signature(&parsed_der, &msg, &sig_b64).unwrap();

    // Tampered message fails.
    let bad_msg = report_message(3, "wg-pub", &"a".repeat(64), 8, &"b".repeat(64));
    assert!(verify_signature(&parsed_der, &bad_msg, &sig_b64).is_err());

    // Register / connect / MFA messages remain domain separated.
    assert_ne!(
        connect_message(1, "pk", 100, "nonce-1234567890", "dig"),
        mfa_start_message(1, "pk", 100, "nonce-1234567890", "dig")
    );
    let reg = register_message("pk", &"n".repeat(64), HardwareKeyBacking::Tpm, &fp);
    let reg_sig: p256::ecdsa::DerSignature = sk.sign(&reg);
    verify_signature(&parsed_der, &reg, &BASE64.encode(reg_sig.as_bytes())).unwrap();
}

#[test]
fn challenge_store_enforces_single_use_ttl_and_connect_replay() {
    let store = HwKeyChallengeStore::new();
    let t0 = Instant::now();
    let nonce = store.issue_challenge(10, t0).unwrap();
    // Rate limited within cooldown.
    assert_eq!(
        store.issue_challenge(10, t0 + Duration::from_secs(1)),
        Err(HwKeyError::RateLimited)
    );
    // Expired challenge refused & consumed.
    assert_eq!(
        store.consume_challenge(10, &nonce, t0 + CHALLENGE_TTL + Duration::from_secs(1)),
        Err(HwKeyError::InvalidNonce("challenge expired"))
    );
    assert_eq!(
        store.consume_challenge(10, &nonce, t0),
        Err(HwKeyError::InvalidNonce("no pending challenge"))
    );

    let t1 = t0 + Duration::from_secs(5);
    let n2 = store.issue_challenge(10, t1).unwrap();
    store.consume_challenge(10, &n2, t1 + Duration::from_secs(10)).unwrap();
    // Second use fails.
    assert_eq!(
        store.consume_challenge(10, &n2, t1 + Duration::from_secs(11)),
        Err(HwKeyError::InvalidNonce("no pending challenge"))
    );

    // Connect/MFA replay cache.
    let unix = 1_790_000_000;
    store
        .check_and_record_connect_nonce(10, "client-nonce-123456", unix, unix, t1)
        .unwrap();
    assert_eq!(
        store.check_and_record_connect_nonce(10, "client-nonce-123456", unix, unix + 5, t1),
        Err(HwKeyError::Replay)
    );
    assert_eq!(
        store.check_and_record_connect_nonce(10, "fresh-nonce-123456", unix - 200, unix, t1),
        Err(HwKeyError::TimestampSkew)
    );
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(u8::try_from(content.len()).unwrap());
    } else {
        let len_bytes = (content.len() as u32).to_be_bytes();
        let trimmed: Vec<u8> = len_bytes.into_iter().skip_while(|&b| b == 0).collect();
        out.push(0x80 | u8::try_from(trimmed.len()).unwrap());
        out.extend_from_slice(&trimmed);
    }
    out.extend_from_slice(content);
    out
}

fn android_key_description_der(security_level: u8, challenge: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(der_tlv(0x02, &[4])); // attestationVersion
    body.extend(der_tlv(0x0a, &[security_level])); // attestationSecurityLevel
    body.extend(der_tlv(0x02, &[41])); // keymasterVersion
    body.extend(der_tlv(0x0a, &[security_level])); // keymasterSecurityLevel
    body.extend(der_tlv(0x04, challenge)); // attestationChallenge
    body.extend(der_tlv(0x04, &[])); // uniqueId
    body.extend(der_tlv(0x30, &[])); // softwareEnforced
    body.extend(der_tlv(0x30, &[])); // teeEnforced
    der_tlv(0x30, &body)
}

#[test]
fn android_attestation_verifies_chain_challenge_and_security_level() {
    let root_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut root_params = CertificateParams::new(vec!["Google Test Root".into()]).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_cert = root_params.self_signed(&root_kp).unwrap();
    let root_issuer = Issuer::new(root_params, &root_kp);

    let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params = CertificateParams::new(vec!["Device Key".into()]).unwrap();
    let challenge = "a".repeat(64);
    leaf_params.custom_extensions.push(CustomExtension::from_oid_content(
        &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17],
        android_key_description_der(2, challenge.as_bytes()),
    ));
    let leaf_cert = leaf_params.signed_by(&leaf_kp, &root_issuer).unwrap();

    let (_, parsed_leaf) = x509_parser::parse_x509_certificate(leaf_cert.der()).unwrap();
    let spki_der = parsed_leaf.public_key().raw.to_vec();
    let (_, parsed_root) = x509_parser::parse_x509_certificate(root_cert.der()).unwrap();
    let root_fp = spki_fingerprint(parsed_root.public_key().raw);

    let att = HardwareKeyAttestation {
        format: "android_key_attestation".into(),
        certificate_chain_b64: vec![
            BASE64.encode(leaf_cert.der()),
            BASE64.encode(root_cert.der()),
        ],
        attestation_object_b64: None,
    };

    let res = verify_attestation_with_roots(
        &spki_der,
        &challenge,
        HardwareKeyBacking::Strongbox,
        Some(&att),
        &[root_fp.as_str()],
    )
    .unwrap();
    assert_eq!(res.status, HardwareKeyAttestationStatus::Verified);

    // Wrong challenge fails.
    assert!(
        verify_attestation_with_roots(
            &spki_der,
            &"b".repeat(64),
            HardwareKeyBacking::Strongbox,
            Some(&att),
            &[root_fp.as_str()],
        )
        .is_err()
    );

    // Unpinned root fails.
    assert!(
        verify_attestation_with_roots(
            &spki_der,
            &challenge,
            HardwareKeyBacking::Strongbox,
            Some(&att),
            &["0".repeat(64).as_str()],
        )
        .is_err()
    );
}
