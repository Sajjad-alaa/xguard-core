use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use p256::ecdsa::{SigningKey, signature::Signer};
use rand::rngs::OsRng;
use xguard_common::db::models::device_hardware_key::HardwareKeyBacking;

use super::{
    CHALLENGE_TTL, HwKeyChallengeStore, HwKeyError, MAX_SIGN_CHALLENGES_PER_DEVICE,
    SIGN_CHALLENGE_TTL, SIGN_CHALLENGE_WINDOW, SIGN_CHALLENGES_PER_WINDOW,
    SIGNATURE_FAILURE_LOG_INTERVAL, SignPurpose, connect_message, mfa_start_message,
    parse_spki_p256, register_message, report_message, rotate_message,
    verify_apple_app_attest_assertion, verify_device_signature, verify_signature,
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

#[test]
fn apple_app_attest_cbor_assertion_verifies_and_rejects_mismatches() {
    use sha2::{Digest, Sha256};

    let sk = SigningKey::random(&mut OsRng);
    let spki_der = p256::pkcs8::EncodePublicKey::to_public_key_der(sk.verifying_key())
        .unwrap()
        .as_bytes()
        .to_vec();
    let app_id = "82GZ7KN29J.local.xguard.mobile";
    let rp_id_hash = Sha256::digest(app_id.as_bytes());
    let rp_id_hash_hex = super::hex_lower(rp_id_hash.as_slice());
    let msg = report_message(5, "wg-pub", &"a".repeat(64), 3, &"b".repeat(64));

    let make_assertion = |rp_hash: &[u8], counter: u32, payload: &[u8]| {
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(rp_hash);
        auth_data.push(0x01); // UP flag
        auth_data.extend_from_slice(&counter.to_be_bytes());
        let client_data_hash = Sha256::digest(payload);
        let mut signed = Vec::with_capacity(auth_data.len() + 32);
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(&client_data_hash);
        let sig: p256::ecdsa::DerSignature = sk.sign(&signed);
        let mut map = std::collections::BTreeMap::new();
        map.insert(
            serde_cbor::Value::Text("authenticatorData".into()),
            serde_cbor::Value::Bytes(auth_data),
        );
        map.insert(
            serde_cbor::Value::Text("signature".into()),
            serde_cbor::Value::Bytes(sig.as_bytes().to_vec()),
        );
        BASE64.encode(serde_cbor::to_vec(&serde_cbor::Value::Map(map)).unwrap())
    };

    let good_b64 = make_assertion(rp_id_hash.as_slice(), 1, &msg);
    verify_apple_app_attest_assertion(&spki_der, &rp_id_hash_hex, &msg, &good_b64).unwrap();
    let details = serde_json::json!({ "rp_id_hash": rp_id_hash_hex });
    verify_device_signature(
        &spki_der,
        Some("apple_app_attest"),
        Some(&details),
        &msg,
        &good_b64,
    )
    .unwrap();

    // Non-AppAttest key must refuse CBOR assertions.
    assert!(
        verify_device_signature(&spki_der, Some("tpm2_certify"), Some(&details), &msg, &good_b64)
            .is_err()
    );

    // Wrong rpIdHash fails.
    let bad_rp = make_assertion(&[0x99; 32], 1, &msg);
    assert!(
        verify_device_signature(
            &spki_der,
            Some("apple_app_attest"),
            Some(&details),
            &msg,
            &bad_rp,
        )
        .is_err()
    );

    // Zero counter fails for assertions.
    let zero_ctr = make_assertion(rp_id_hash.as_slice(), 0, &msg);
    assert!(
        verify_device_signature(
            &spki_der,
            Some("apple_app_attest"),
            Some(&details),
            &msg,
            &zero_ctr,
        )
        .is_err()
    );

    // The counter is handed to the caller, which must check that it increases.
    let counter = super::verify_device_signature_counted(
        &spki_der,
        Some("apple_app_attest"),
        Some(&details),
        &msg,
        &make_assertion(rp_id_hash.as_slice(), 7, &msg),
    )
    .unwrap();
    assert_eq!(counter, Some(7));
    // An App Attest key never signs plainly, so a plain signature can't skip the counter.
    let plain: p256::ecdsa::DerSignature = sk.sign(&msg);
    assert!(
        verify_device_signature(
            &spki_der,
            Some("apple_app_attest"),
            Some(&details),
            &msg,
            &BASE64.encode(plain.as_bytes()),
        )
        .is_err()
    );

    // Tampered message fails.
    let tampered = report_message(5, "wg-pub", &"a".repeat(64), 4, &"b".repeat(64));
    assert!(
        verify_device_signature(
            &spki_der,
            Some("apple_app_attest"),
            Some(&details),
            &tampered,
            &good_b64,
        )
        .is_err()
    );
}

/// Attack: a captured App Attest assertion (or one from a cloned key) is presented again. Its
/// counter does not increase, so it is refused; a new key starts from zero again.
#[sqlx::test]
async fn app_attest_counter_must_increase(
    _: sqlx::postgres::PgPoolOptions,
    options: sqlx::postgres::PgConnectOptions,
) {
    use xguard_common::db::{
        models::{
            Device, DeviceType, User,
            device_hardware_key::{DeviceHardwareKey, HardwareKeyAttestationStatus},
        },
        setup_pool,
    };

    use super::advance_assertion_counter;

    let pool = setup_pool(options).await;
    let user = User::new("ios", None, "User", "Ios", "ios@example.org", None)
        .save(&pool)
        .await
        .unwrap();
    let device = Device::new(
        "iphone".into(),
        "key-iphone".into(),
        user.id,
        DeviceType::User,
        None,
        true,
    )
    .save(&pool)
    .await
    .unwrap();
    let spki = vec![0x30; 91];
    let fingerprint = "a".repeat(64);
    assert!(
        DeviceHardwareKey::insert_if_absent(
            &pool,
            device.id,
            &spki,
            &fingerprint,
            HardwareKeyBacking::SecureEnclave,
            HardwareKeyAttestationStatus::Verified,
            Some("apple_app_attest"),
            None,
        )
        .await
        .unwrap()
    );

    advance_assertion_counter(&pool, device.id, &fingerprint, Some(5))
        .await
        .unwrap();
    // Replayed (same counter) and older counters are refused.
    assert!(
        advance_assertion_counter(&pool, device.id, &fingerprint, Some(5))
            .await
            .unwrap_err()
            .contains("did not increase")
    );
    assert!(
        advance_assertion_counter(&pool, device.id, &fingerprint, Some(4))
            .await
            .is_err()
    );
    advance_assertion_counter(&pool, device.id, &fingerprint, Some(6))
        .await
        .unwrap();
    // Keys without a counter (not App Attest) are unaffected.
    advance_assertion_counter(&pool, device.id, &fingerprint, None)
        .await
        .unwrap();

    // A rotated key starts over.
    let new_fingerprint = "b".repeat(64);
    assert!(
        DeviceHardwareKey::rotate(
            &pool,
            device.id,
            &fingerprint,
            &spki,
            &new_fingerprint,
            HardwareKeyBacking::SecureEnclave,
            HardwareKeyAttestationStatus::Verified,
            Some("apple_app_attest"),
            None,
        )
        .await
        .unwrap()
    );
    advance_assertion_counter(&pool, device.id, &new_fingerprint, Some(1))
        .await
        .unwrap();
}
