//! Continuous posture enforcement edge cases through the proxy bidi stream: a failed
//! enforcement (injected database error) is retried, a forbidden process disconnects even on
//! an `alert` location, digest-only reports reload a missing hardware key, and challenges are
//! throttled before their database lookup.

use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use p256::{
    ecdsa::{DerSignature, SigningKey, signature::Signer},
    pkcs8::EncodePublicKey,
};
use rand::rngs::OsRng;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tonic::Code;
use xguard_common::db::models::{
    device_hardware_key::{DeviceHardwareKey, HardwareKeyAttestationStatus, HardwareKeyBacking},
    device_posture::{PostureAction, PostureQuarantine},
};
use xguard_core::posture::{
    continuous::{digest::facts_digest, state::Compliance},
    hwkey,
    probes::watchlist_digest,
};
use xguard_proto::{
    client_types::{
        DevicePostureFacts, PostureEnforcementAction, PostureProcessMatch, PostureReportStatus,
    },
    proxy::{CoreErrorCode, core_response},
};

use super::{
    posture_continuous::{Connected, facts, status},
    support::assert_error_response_full,
};
use xguard_core::events::DesktopClientMfaEvent;

/// Makes the next writes to `table` fail (and undoes it), to inject a database error into
/// enforcement.
async fn break_table(pool: &PgPool, table: &str, broken: bool) {
    let statement = match (table, broken) {
        ("device_posture_quarantine", true) => {
            "ALTER TABLE device_posture_quarantine RENAME TO device_posture_quarantine_broken"
        }
        ("device_posture_quarantine", false) => {
            "ALTER TABLE device_posture_quarantine_broken RENAME TO device_posture_quarantine"
        }
        ("vpn_client_session", true) => {
            "ALTER TABLE vpn_client_session RENAME TO vpn_client_session_broken"
        }
        ("vpn_client_session", false) => {
            "ALTER TABLE vpn_client_session_broken RENAME TO vpn_client_session"
        }
        _ => unreachable!("unknown table {table}"),
    };
    sqlx::query(statement).execute(pool).await.unwrap();
}

fn lost_events(events: &[DesktopClientMfaEvent]) -> usize {
    events
        .iter()
        .filter(|event| matches!(event, DesktopClientMfaEvent::PostureComplianceLost { .. }))
        .count()
}

#[sqlx::test]
async fn test_failed_report_enforcement_is_retried(_: PgPoolOptions, options: PgConnectOptions) {
    let mut device = Connected::new(options, PostureAction::Quarantine).await;
    let pool = device.context.pool.clone();
    let channels = device.context.channels.clone();
    let challenge = device.challenge().await;

    // The quarantine cannot be written: the enforcement fails, the device stays connected and
    // the change is not committed.
    break_table(&pool, "device_posture_quarantine", true).await;
    device.sequence += 1;
    let response = device
        .report_raw(&challenge.nonce, device.sequence, Some(facts(false)), "")
        .await;
    let (code, _, _) = assert_error_response_full(&response);
    assert_eq!(code, Code::Internal);
    assert!(device.active_session().await.is_some());
    assert_eq!(
        device
            .context
            .continuous
            .compliance(device.device.id, device.network.id),
        Some(Compliance::Compliant)
    );
    assert_eq!(lost_events(&device.drain_events()), 0);

    // Still broken at the first retry: retried again later (backoff), nothing changes.
    let now = Instant::now();
    let enforced = device
        .context
        .continuous
        .enforce_expired(&pool, &channels, now + Duration::from_secs(6))
        .await;
    assert_eq!(enforced, 0);
    assert!(device.active_session().await.is_some());

    // The database is back: the retry quarantines the device and logs the change once.
    break_table(&pool, "device_posture_quarantine", false).await;
    let enforced = device
        .context
        .continuous
        .enforce_expired(&pool, &channels, now + Duration::from_secs(20))
        .await;
    assert_eq!(enforced, 1);
    assert!(device.active_session().await.is_none());
    assert!(
        PostureQuarantine::find(&pool, device.device.id, device.network.id)
            .await
            .unwrap()
            .is_some()
    );
    let events = device.drain_events();
    assert_eq!(lost_events(&events), 1, "{events:?}");
    assert!(matches!(
        device
            .context
            .continuous
            .compliance(device.device.id, device.network.id),
        Some(Compliance::Failing { .. })
    ));
    // Nothing is enforced twice.
    let enforced = device
        .context
        .continuous
        .enforce_expired(&pool, &channels, now + Duration::from_hours(1))
        .await;
    assert_eq!(enforced, 0);

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_failed_deadline_enforcement_is_retried(_: PgPoolOptions, options: PgConnectOptions) {
    let mut device = Connected::new(options, PostureAction::Disconnect).await;
    let pool = device.context.pool.clone();
    let channels = device.context.channels.clone();
    device.context.continuous.reconcile(&pool).await.unwrap();
    let due = Instant::now() + Duration::from_mins(12);

    // Reports stopped, but the session lookup fails: not enforced, retried.
    break_table(&pool, "vpn_client_session", true).await;
    let enforced = device
        .context
        .continuous
        .enforce_expired(&pool, &channels, due)
        .await;
    assert_eq!(enforced, 0);
    break_table(&pool, "vpn_client_session", false).await;
    assert!(device.active_session().await.is_some());
    assert_eq!(lost_events(&device.drain_events()), 0);

    // The reconciliation keeps the pending failure (and its retry).
    device.context.continuous.reconcile(&pool).await.unwrap();
    assert_eq!(device.context.continuous.session_count(), 1);

    let enforced = device
        .context
        .continuous
        .enforce_expired(&pool, &channels, due + Duration::from_secs(6))
        .await;
    assert_eq!(enforced, 1);
    assert!(device.active_session().await.is_none());
    let events = device.drain_events();
    let lost: Vec<&DesktopClientMfaEvent> = events
        .iter()
        .filter(|event| matches!(event, DesktopClientMfaEvent::PostureComplianceLost { .. }))
        .collect();
    assert!(
        matches!(
            lost.as_slice(),
            [DesktopClientMfaEvent::PostureComplianceLost {
                reports_stopped: true,
                action: PostureAction::Disconnect,
                ..
            }]
        ),
        "{events:?}"
    );

    device.context.finish().await.expect_server_finished().await;
}

fn forbidden_facts() -> DevicePostureFacts {
    DevicePostureFacts {
        facts_revision: 3,
        process_watchlist_checked: Some(true),
        process_watchlist_digest: Some(watchlist_digest(&["ngrok".to_owned()])),
        forbidden_processes: vec![PostureProcessMatch {
            name: "ngrok".into(),
            path: Some("/usr/local/bin/ngrok".into()),
            signer: None,
        }],
        ..facts(true)
    }
}

#[sqlx::test]
async fn test_forbidden_process_disconnects_on_alert_location(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let mut device = Connected::new(options, PostureAction::Alert).await;
    sqlx::query("UPDATE device_posture SET forbidden_processes = '{ngrok}'")
        .execute(&device.context.pool)
        .await
        .unwrap();
    let challenge = device.challenge().await;
    let response = device
        .report(&challenge.nonce, Some(forbidden_facts()), "")
        .await;
    assert_eq!(status(&response), PostureReportStatus::NonCompliant);
    assert!(
        response.session_ended,
        "a forbidden process is at least a disconnect"
    );
    assert_eq!(
        PostureEnforcementAction::try_from(response.action).unwrap(),
        PostureEnforcementAction::Disconnect
    );
    assert!(device.active_session().await.is_none());
    let events = device.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            DesktopClientMfaEvent::PostureForbiddenProcessDisconnect {
                processes,
                configured_action: PostureAction::Alert,
                ..
            } if processes == &["ngrok (/usr/local/bin/ngrok)".to_owned()]
        )),
        "{events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            DesktopClientMfaEvent::PostureComplianceLost {
                action: PostureAction::Disconnect,
                ..
            }
        )),
        "{events:?}"
    );

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_alert_location_without_forbidden_process_keeps_alerting(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let mut device = Connected::new(options, PostureAction::Alert).await;
    sqlx::query("UPDATE device_posture SET forbidden_processes = '{ngrok}'")
        .execute(&device.context.pool)
        .await
        .unwrap();
    let challenge = device.challenge().await;
    // Failing for another reason: alert only.
    let other = DevicePostureFacts {
        disk_encrypted: Some(false),
        forbidden_processes: Vec::new(),
        ..forbidden_facts()
    };
    let response = device.report(&challenge.nonce, Some(other), "").await;
    assert_eq!(status(&response), PostureReportStatus::NonCompliant);
    assert!(!response.session_ended);
    assert!(device.active_session().await.is_some());
    // Then the forbidden process starts while still failing: disconnected.
    let response = device
        .report(&response.next.unwrap().nonce, Some(forbidden_facts()), "")
        .await;
    assert!(response.session_ended);
    assert!(device.active_session().await.is_none());
    assert!(device.drain_events().iter().any(|event| matches!(
        event,
        DesktopClientMfaEvent::PostureForbiddenProcessDisconnect { .. }
    )));

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_digest_report_reloads_a_key_missing_from_the_cache(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let mut device = Connected::new(options, PostureAction::Disconnect).await;
    let pool = device.context.pool.clone();
    let challenge = device.challenge().await;
    let response = device.report(&challenge.nonce, Some(facts(true)), "").await;
    assert_eq!(status(&response), PostureReportStatus::Compliant);
    let digest = response.digest.clone();

    // The device registers a hardware key; the cache still says it has none.
    let sk = SigningKey::random(&mut OsRng);
    let spki = sk
        .verifying_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec();
    let fingerprint = hwkey::spki_fingerprint(&spki);
    assert!(
        DeviceHardwareKey::insert_if_absent(
            &pool,
            device.device.id,
            &spki,
            &fingerprint,
            HardwareKeyBacking::Tpm,
            HardwareKeyAttestationStatus::Reported,
            None,
            None,
        )
        .await
        .unwrap()
    );

    // An unsigned digest-only report is refused...
    let next = response.next.unwrap();
    device.sequence += 1;
    let refused = device
        .report_raw(&next.nonce, device.sequence, None, &digest)
        .await;
    let (_, _, code) = assert_error_response_full(&refused);
    assert_eq!(code, CoreErrorCode::PostureSignatureInvalid);

    // ...and a signed one with the same nonce is accepted.
    let sequence = device.sequence;
    let message = hwkey::report_message(
        device.network.id,
        &device.device.wireguard_pubkey,
        &next.nonce,
        sequence,
        &digest,
    );
    let signature: DerSignature = sk.sign(&message);
    let request = xguard_proto::client_types::PostureReportRequest {
        location_id: device.network.id,
        pubkey: device.device.wireguard_pubkey.clone(),
        token: device.token.clone(),
        nonce: next.nonce.clone(),
        sequence,
        client_version: "2.4.0".into(),
        facts: None,
        digest: digest.clone(),
        hardware_key_signature: Some(BASE64.encode(signature.as_bytes())),
        hardware_key_fingerprint: Some(fingerprint),
    };
    let response = device
        .send(xguard_proto::proxy::core_request::Payload::PostureReport(
            request,
        ))
        .await;
    let Some(core_response::Payload::PostureReport(report)) = response.payload else {
        panic!("expected a report response");
    };
    assert_eq!(status(&report), PostureReportStatus::Compliant);
    assert_eq!(facts_digest(&facts(true)), digest);

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_challenges_are_throttled_before_the_database(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let mut device = Connected::new(options, PostureAction::Disconnect).await;
    device.context.continuous.set_rate_limit(true);
    // Wrong tokens: each one is checked against the database, at most 5 in a burst.
    for _ in 0..5 {
        let response = device.challenge_raw("wrong-token").await;
        let (code, _, _) = assert_error_response_full(&response);
        assert_eq!(code, Code::Unauthenticated);
    }
    let response = device.challenge_raw("wrong-token").await;
    let (code, _, error_code) = assert_error_response_full(&response);
    assert_eq!(code, Code::ResourceExhausted);
    assert_eq!(error_code, CoreErrorCode::PostureRateLimited);
    // The budget is per device key: the device itself waits too, another key does not.
    let token = device.token.clone();
    let (_, _, error_code) = assert_error_response_full(&device.challenge_raw(&token).await);
    assert_eq!(error_code, CoreErrorCode::PostureRateLimited);

    device.context.finish().await.expect_server_finished().await;
}
