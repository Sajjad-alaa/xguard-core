use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use p256::ecdsa::{SigningKey, signature::Signer};
use rand::rngs::OsRng;
use xguard_common::db::models::device_hardware_key::HardwareKeyBacking;

use super::{
    CHALLENGE_TTL, HwKeyChallengeStore, HwKeyError, connect_message, mfa_start_message, parse_spki_p256, register_message, report_message,
    verify_signature,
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
