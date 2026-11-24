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
    CHALLENGE_TTL, HwKeyChallengeStore, HwKeyError, MAX_SIGN_CHALLENGES_PER_DEVICE,
    SIGN_CHALLENGE_TTL, SIGN_CHALLENGE_WINDOW, SIGN_CHALLENGES_PER_WINDOW,
    SIGNATURE_FAILURE_LOG_INTERVAL, SignPurpose, attestation::verify_attestation_with_roots,
    connect_message, mfa_start_message, parse_spki_p256, register_message, report_message,
    rotate_message, spki_fingerprint, verify_signature,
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
    let n = "c".repeat(64);
    assert_ne!(
        connect_message(1, "pk", &n, "dig"),
        mfa_start_message(1, "pk", &n, "dig")
    );
    assert_eq!(
        String::from_utf8(connect_message(1, "pk", &n, "dig")).unwrap(),
        format!("xguard-posture-connect-v2\n1\npk\n{n}\ndig")
    );
    assert_eq!(
        String::from_utf8(mfa_start_message(5, "wg", &n, "")).unwrap(),
        format!("xguard-mfa-start-v2\n5\nwg\n{n}\n")
    );
    assert_eq!(
        String::from_utf8(rotate_message("wg", &n, "old", "new", HardwareKeyBacking::Tpm))
            .unwrap(),
        format!("xguard-hwkey-rotate-v1\nwg\n{n}\nold\nnew\ntpm")
    );
    let reg = register_message("pk", &"n".repeat(64), HardwareKeyBacking::Tpm, &fp);
    let reg_sig: p256::ecdsa::DerSignature = sk.sign(&reg);
    verify_signature(&parsed_der, &reg, &BASE64.encode(reg_sig.as_bytes())).unwrap();
}

#[test]
fn registration_challenge_store_enforces_single_use_and_ttl() {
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

}

#[test]
fn sign_challenge_is_single_use_and_bound_to_device_purpose_and_location() {
    let store = HwKeyChallengeStore::new();
    let t0 = Instant::now();
    let nonce = store
        .issue_sign_challenge(10, SignPurpose::PostureConnect, 3, t0)
        .unwrap();
    assert_eq!(nonce.len(), 64);
    store
        .consume_sign_challenge(10, SignPurpose::PostureConnect, 3, &nonce, t0)
        .unwrap();
    // Single use.
    assert_eq!(
        store.consume_sign_challenge(10, SignPurpose::PostureConnect, 3, &nonce, t0),
        Err(HwKeyError::InvalidNonce("unknown challenge"))
    );

    // Wrong purpose, wrong location: refused and burnt.
    for (purpose, location) in [(SignPurpose::MfaStart, 3), (SignPurpose::PostureConnect, 4)] {
        let nonce = store
            .issue_sign_challenge(10, SignPurpose::PostureConnect, 3, t0)
            .unwrap();
        assert_eq!(
            store.consume_sign_challenge(10, purpose, location, &nonce, t0),
            Err(HwKeyError::InvalidNonce(
                "challenge issued for another purpose or location"
            ))
        );
        assert_eq!(
            store.consume_sign_challenge(10, SignPurpose::PostureConnect, 3, &nonce, t0),
            Err(HwKeyError::InvalidNonce("unknown challenge"))
        );
    }

    // Another device cannot use it, and it stays valid for its owner.
    let nonce = store
        .issue_sign_challenge(10, SignPurpose::MfaStart, 3, t0)
        .unwrap();
    assert_eq!(
        store.consume_sign_challenge(11, SignPurpose::MfaStart, 3, &nonce, t0),
        Err(HwKeyError::InvalidNonce("unknown challenge"))
    );
    store
        .consume_sign_challenge(10, SignPurpose::MfaStart, 3, &nonce, t0)
        .unwrap();

    // Malformed nonces (uppercase, short, non-hex) are refused before any lookup.
    let upper = store
        .issue_sign_challenge(10, SignPurpose::KeyRotate, 0, t0)
        .unwrap()
        .to_ascii_uppercase();
    for bad in [upper.as_str(), "abc", &"g".repeat(64), ""] {
        assert_eq!(
            store.consume_sign_challenge(10, SignPurpose::KeyRotate, 0, bad, t0),
            Err(HwKeyError::InvalidNonce("malformed challenge nonce"))
        );
    }
}

#[test]
fn sign_challenge_expires_and_time_math_is_overflow_safe() {
    let store = HwKeyChallengeStore::new();
    let t0 = Instant::now() + Duration::from_secs(3600);
    let nonce = store
        .issue_sign_challenge(1, SignPurpose::MfaStart, 2, t0)
        .unwrap();
    assert_eq!(
        store.consume_sign_challenge(
            1,
            SignPurpose::MfaStart,
            2,
            &nonce,
            t0 + SIGN_CHALLENGE_TTL + Duration::from_secs(1)
        ),
        Err(HwKeyError::InvalidNonce("challenge expired"))
    );
    // A clock that went backwards (now before issue) neither panics nor wraps.
    let nonce = store
        .issue_sign_challenge(1, SignPurpose::MfaStart, 2, t0)
        .unwrap();
    store
        .consume_sign_challenge(
            1,
            SignPurpose::MfaStart,
            2,
            &nonce,
            t0 - Duration::from_secs(3000),
        )
        .unwrap();
    // Exactly at the TTL is still valid.
    let nonce = store
        .issue_sign_challenge(1, SignPurpose::MfaStart, 2, t0)
        .unwrap();
    store
        .consume_sign_challenge(1, SignPurpose::MfaStart, 2, &nonce, t0 + SIGN_CHALLENGE_TTL)
        .unwrap();
}

#[test]
fn sign_challenges_are_capped_per_device() {
    let store = HwKeyChallengeStore::new();
    let t0 = Instant::now();
    let nonces: Vec<String> = (0..=MAX_SIGN_CHALLENGES_PER_DEVICE)
        .map(|_| {
            store
                .issue_sign_challenge(7, SignPurpose::PostureConnect, 1, t0)
                .unwrap()
        })
        .collect();
    // The oldest was evicted; the newest ones remain.
    assert_eq!(
        store.consume_sign_challenge(7, SignPurpose::PostureConnect, 1, &nonces[0], t0),
        Err(HwKeyError::InvalidNonce("unknown challenge"))
    );
    store
        .consume_sign_challenge(7, SignPurpose::PostureConnect, 1, &nonces[1], t0)
        .unwrap();

    // Issuance rate per device: the window's budget, then refused, other devices unaffected.
    let issued = u32::try_from(MAX_SIGN_CHALLENGES_PER_DEVICE).unwrap() + 1;
    for _ in issued..SIGN_CHALLENGES_PER_WINDOW {
        store
            .issue_sign_challenge(7, SignPurpose::PostureConnect, 1, t0)
            .unwrap();
    }
    assert_eq!(
        store.issue_sign_challenge(7, SignPurpose::PostureConnect, 1, t0),
        Err(HwKeyError::RateLimited)
    );
    store
        .issue_sign_challenge(8, SignPurpose::PostureConnect, 1, t0)
        .unwrap();
    // The budget comes back with the next window.
    store
        .issue_sign_challenge(7, SignPurpose::PostureConnect, 1, t0 + SIGN_CHALLENGE_WINDOW)
        .unwrap();
    // Tests may lift the limit.
    store.set_rate_limit(false);
    for _ in 0..SIGN_CHALLENGES_PER_WINDOW * 2 {
        store
            .issue_sign_challenge(9, SignPurpose::MfaStart, 1, t0)
            .unwrap();
    }
    // Revocation clears the device's nonces.
    let nonce = store
        .issue_sign_challenge(9, SignPurpose::MfaStart, 1, t0)
        .unwrap();
    store.clear_device(9);
    assert!(
        store
            .consume_sign_challenge(9, SignPurpose::MfaStart, 1, &nonce, t0)
            .is_err()
    );
}

#[test]
fn signature_failures_are_logged_on_change_only() {
    let store = HwKeyChallengeStore::new();
    let t0 = Instant::now();
    assert_eq!(store.should_log_signature_failure(1, "missing", t0), Some(0));
    assert_eq!(store.should_log_signature_failure(1, "missing", t0), None);
    // Alternating reasons does not get more events through.
    assert_eq!(store.should_log_signature_failure(1, "bad", t0), None);
    assert_eq!(store.should_log_signature_failure(1, "missing", t0), None);
    // Another device is independent.
    assert_eq!(store.should_log_signature_failure(2, "missing", t0), Some(0));
    // Logged again after the interval, with the count of failures not logged.
    assert_eq!(
        store.should_log_signature_failure(1, "bad", t0 + SIGNATURE_FAILURE_LOG_INTERVAL),
        Some(3)
    );
    // A valid signature ends the failing state: the next failure is a change again.
    store.signature_succeeded(1);
    assert_eq!(store.should_log_signature_failure(1, "bad", t0), Some(0));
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
