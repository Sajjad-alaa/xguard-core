//! Continuous posture through the proxy bidi stream: challenges, digest and full reports,
//! replay and rollback refusal, rate limiting, every enforcement action, the deadline task and
//! the quarantine refusing new connections.

use std::time::{Duration, Instant};

use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tonic::Code;
use xguard_common::db::{
    Id, NoId,
    models::{
        Device, WireguardNetwork,
        device_posture::{
            DevicePosture, DevicePostureOsRule, LocationPostures, OsType, PostureAction,
            PostureQuarantine, PostureSnapshot,
        },
        polling_token::PollingToken,
        vpn_client_session::VpnClientSession,
    },
};
use xguard_core::{
    events::{BidiStreamEventType, DesktopClientMfaEvent},
    grpc::GatewayCommand,
    posture::continuous::digest::facts_digest,
};
use xguard_proto::{
    client_types::{
        DevicePostureFacts, PostureChallenge, PostureChallengeRequest, PostureConnectRequest,
        PostureEnforcementAction, PostureOs, PostureReportRequest, PostureReportResponse,
        PostureReportStatus,
    },
    proxy::{CoreErrorCode, CoreRequest, CoreResponse, core_request, core_response},
};

use super::support::{
    assert_error_response_full, assert_vpn_session_exists, complete_proxy_handshake,
    create_network, create_user_with_device, make_device_info,
};
use crate::tests::common::HandlerTestContext;

async fn attach_policy(pool: &PgPool, location_id: Id, action: PostureAction) {
    let mut conn = pool.acquire().await.unwrap();
    let posture = DevicePosture {
        id: NoId,
        name: "Encrypted".into(),
        description: None,
        min_desktop_client_version: None,
        min_mobile_client_version: None,
        allow_prerelease_client: false,
        forbidden_processes: Vec::new(),
        trusted_root_sha256: Vec::new(),
        scan_interval: 5,
        grace_reports: 2,
        action,
    }
    .save(&mut conn)
    .await
    .unwrap();
    posture
        .replace_rules(
            &mut conn,
            &[DevicePostureOsRule {
                posture_id: posture.id,
                os_type: OsType::Linux,
                disk_encryption_required: Some(true),
                ..Default::default()
            }],
        )
        .await
        .unwrap();
    LocationPostures::set(&mut conn, location_id, &[posture.id])
        .await
        .unwrap();
}

fn facts(disk_encrypted: bool) -> DevicePostureFacts {
    DevicePostureFacts {
        os: PostureOs::Linux as i32,
        client_version: "2.4.0".into(),
        disk_encrypted: Some(disk_encrypted),
        collected_at: 1_790_000_000,
        facts_revision: 2,
        ..Default::default()
    }
}

/// A connected device in a posture-checked location.
struct Connected {
    context: HandlerTestContext,
    network: WireguardNetwork<Id>,
    device: Device<Id>,
    token: String,
    next_id: u64,
    sequence: u64,
}

impl Connected {
    async fn new(options: PgConnectOptions, action: PostureAction) -> Self {
        let mut context = HandlerTestContext::new(options).await;
        complete_proxy_handshake(&mut context).await;
        let network = create_network(&context.pool).await;
        let (_, device) = create_user_with_device(&context.pool).await;
        let token = {
            let (token, secret) = PollingToken::new(device.id);
            token.save(&context.pool).await.unwrap();
            secret
        };
        attach_policy(&context.pool, network.id, action).await;
        // Tests send many requests at once; the rate limit has its own test.
        context.continuous.set_rate_limit(false);
        let mut connected = Self {
            context,
            network,
            device,
            token,
            next_id: 1,
            sequence: 0,
        };
        let response = connected.posture_connect(true).await;
        assert!(
            matches!(
                response.payload,
                Some(core_response::Payload::PostureConnect(_))
            ),
            "the device connects"
        );
        connected.drain_events();
        connected
    }

    async fn send(&mut self, payload: core_request::Payload) -> CoreResponse {
        let id = self.next_id;
        self.next_id += 1;
        self.context.mock_proxy().send_request(CoreRequest {
            id,
            device_info: Some(make_device_info()),
            payload: Some(payload),
        });
        let response = self.context.mock_proxy_mut().recv_outbound().await;
        assert_eq!(response.id, id);
        response
    }

    async fn posture_connect(&mut self, disk_encrypted: bool) -> CoreResponse {
        let payload = core_request::Payload::PostureConnect(PostureConnectRequest {
            location_id: self.network.id,
            pubkey: self.device.wireguard_pubkey.clone(),
            token: self.token.clone(),
            posture: Some(facts(disk_encrypted)),
        });
        self.send(payload).await
    }

    async fn challenge_raw(&mut self, token: &str) -> CoreResponse {
        let payload = core_request::Payload::PostureChallenge(PostureChallengeRequest {
            location_id: self.network.id,
            pubkey: self.device.wireguard_pubkey.clone(),
            token: token.to_owned(),
        });
        self.send(payload).await
    }

    async fn challenge(&mut self) -> PostureChallenge {
        let token = self.token.clone();
        match self.challenge_raw(&token).await.payload {
            Some(core_response::Payload::PostureChallenge(challenge)) => challenge,
            other => panic!(
                "expected a challenge, got {:?}",
                other.map(|p| std::mem::discriminant(&p))
            ),
        }
    }

    async fn report_raw(
        &mut self,
        nonce: &str,
        sequence: u64,
        facts: Option<DevicePostureFacts>,
        digest: &str,
    ) -> CoreResponse {
        let payload = core_request::Payload::PostureReport(PostureReportRequest {
            location_id: self.network.id,
            pubkey: self.device.wireguard_pubkey.clone(),
            token: self.token.clone(),
            nonce: nonce.to_owned(),
            sequence,
            client_version: "2.4.0".into(),
            facts,
            digest: digest.to_owned(),
        });
        self.send(payload).await
    }

    /// Sends a report with the next sequence number and expects an accepted response.
    async fn report(
        &mut self,
        nonce: &str,
        facts: Option<DevicePostureFacts>,
        digest: &str,
    ) -> PostureReportResponse {
        self.sequence += 1;
        let sequence = self.sequence;
        match self
            .report_raw(nonce, sequence, facts, digest)
            .await
            .payload
        {
            Some(core_response::Payload::PostureReport(response)) => response,
            Some(core_response::Payload::CoreError(err)) => panic!("report refused: {err:?}"),
            _ => panic!("expected a report response"),
        }
    }

    fn drain_events(&mut self) -> Vec<DesktopClientMfaEvent> {
        let mut events = Vec::new();
        while let Ok(event) = self.context.bidi_events_rx.try_recv() {
            if let BidiStreamEventType::DesktopClientMfa(event) = event.event {
                events.push(*event);
            }
        }
        events
    }

    fn compliance_events(&mut self) -> Vec<DesktopClientMfaEvent> {
        self.drain_events()
            .into_iter()
            .filter(|event| {
                matches!(
                    event,
                    DesktopClientMfaEvent::PostureComplianceLost { .. }
                        | DesktopClientMfaEvent::PostureComplianceRestored { .. }
                )
            })
            .collect()
    }

    async fn active_session(&self) -> Option<VpnClientSession<Id>> {
        VpnClientSession::try_get_active_session(
            &self.context.pool,
            self.network.id,
            self.device.id,
        )
        .await
        .unwrap()
    }
}

fn status(response: &PostureReportResponse) -> PostureReportStatus {
    PostureReportStatus::try_from(response.status).unwrap()
}

#[sqlx::test]
async fn test_continuous_reports_digest_and_disconnect(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let mut device = Connected::new(options, PostureAction::Disconnect).await;
    let challenge = device.challenge().await;
    assert_eq!(challenge.interval_secs, 300);
    assert_eq!(challenge.jitter_percent, 10);
    assert_eq!(challenge.full_report_period_secs, 900);
    assert_eq!(challenge.expires_in_secs, 600);
    assert!(challenge.full_report_required);
    assert_eq!(challenge.last_sequence, 0);
    assert_eq!(challenge.nonce.len(), 64);

    // A digest before any full report is not accepted.
    let digest = facts_digest(&facts(true));
    let response = device.report(&challenge.nonce, None, &digest).await;
    assert_eq!(status(&response), PostureReportStatus::FullReportRequired);
    let next = response.next.expect("a new nonce");
    assert!(next.full_report_required);

    // Full report: compliant, the snapshot is stored, the digest returned.
    let response = device.report(&next.nonce, Some(facts(true)), "").await;
    assert_eq!(status(&response), PostureReportStatus::Compliant);
    assert_eq!(response.digest, digest);
    assert!(!response.session_ended);
    assert_eq!(
        PostureEnforcementAction::try_from(response.action).unwrap(),
        PostureEnforcementAction::Disconnect
    );
    let snapshot = PostureSnapshot::find(&device.context.pool, device.device.id)
        .await
        .unwrap()
        .unwrap();
    assert!(snapshot.compliant);
    let next = response.next.unwrap();
    assert!(!next.full_report_required);

    // Digest-only heartbeat: accepted, no database write.
    let before = snapshot.reported_at;
    let response = device.report(&next.nonce, None, &digest).await;
    assert_eq!(status(&response), PostureReportStatus::Compliant);
    let snapshot = PostureSnapshot::find(&device.context.pool, device.device.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.reported_at, before, "a heartbeat writes nothing");
    // State unchanged: no events at all.
    assert!(device.compliance_events().is_empty());

    // The device stops complying: one event, the session ends, the gateway drops the peer.
    let mut gateway_rx = device.context.take_gateway_rx();
    let next = response.next.unwrap();
    let response = device.report(&next.nonce, Some(facts(false)), "").await;
    assert_eq!(status(&response), PostureReportStatus::NonCompliant);
    assert_eq!(response.failed_checks, ["disk encryption is required"]);
    assert!(response.session_ended);
    assert!(!response.quarantined);
    assert!(response.next.is_none());
    assert!(device.active_session().await.is_none());
    let events = device.compliance_events();
    assert_eq!(events.len(), 1, "{events:?}");
    let DesktopClientMfaEvent::PostureComplianceLost {
        action,
        reports_stopped,
        failed_checks,
        ..
    } = &events[0]
    else {
        panic!("expected PostureComplianceLost");
    };
    assert_eq!(*action, PostureAction::Disconnect);
    assert!(!reports_stopped);
    assert_eq!(failed_checks, &["disk encryption is required"]);
    let command = gateway_rx.try_recv().expect("a gateway command");
    assert!(matches!(
        command,
        GatewayCommand::VpnSessionDeauthorized(location, _) if location == device.network.id
    ));
    assert!(
        !PostureSnapshot::find(&device.context.pool, device.device.id)
            .await
            .unwrap()
            .unwrap()
            .compliant
    );

    // The session is gone: a challenge is refused.
    let token = device.token.clone();
    let response = device.challenge_raw(&token).await;
    let (code, message, _) = assert_error_response_full(&response);
    assert_eq!(code, Code::FailedPrecondition);
    assert!(message.contains("no active session"), "{message}");

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_continuous_refuses_replay_and_rollback(_: PgPoolOptions, options: PgConnectOptions) {
    let mut device = Connected::new(options, PostureAction::Disconnect).await;
    let challenge = device.challenge().await;
    let response = device.report(&challenge.nonce, Some(facts(true)), "").await;
    assert_eq!(status(&response), PostureReportStatus::Compliant);

    // Replay of the same nonce.
    let sequence = device.sequence + 1;
    let response = device
        .report_raw(&challenge.nonce, sequence, Some(facts(true)), "")
        .await;
    let (code, _, error_code) = assert_error_response_full(&response);
    assert_eq!(code, Code::FailedPrecondition);
    assert_eq!(error_code, CoreErrorCode::PostureNonceInvalid);

    // A fresh nonce with a sequence number that went back.
    let challenge = device.challenge().await;
    assert_eq!(challenge.last_sequence, 1);
    let response = device
        .report_raw(&challenge.nonce, 1, Some(facts(true)), "")
        .await;
    let (_, message, error_code) = assert_error_response_full(&response);
    assert_eq!(error_code, CoreErrorCode::PostureNonceInvalid);
    assert!(message.contains("sequence"), "{message}");

    // A wrong token: the challenge is unauthenticated, the report is not accepted.
    let response = device.challenge_raw("not-the-token").await;
    let (code, _, _) = assert_error_response_full(&response);
    assert_eq!(code, Code::Unauthenticated);
    let challenge = device.challenge().await;
    let token = std::mem::replace(&mut device.token, "not-the-token".into());
    let response = device
        .report_raw(&challenge.nonce, 10, Some(facts(true)), "")
        .await;
    let (_, _, error_code) = assert_error_response_full(&response);
    assert_eq!(error_code, CoreErrorCode::PostureNonceInvalid);
    device.token = token;
    // Malformed reports.
    let response = device.report_raw("short", 11, Some(facts(true)), "").await;
    assert_eq!(
        assert_error_response_full(&response).0,
        Code::InvalidArgument
    );
    let response = device.report_raw(&"a".repeat(64), 11, None, "").await;
    assert_eq!(
        assert_error_response_full(&response).0,
        Code::InvalidArgument
    );
    // Nothing of this changed the state.
    assert!(device.compliance_events().is_empty());
    assert!(device.active_session().await.is_some());

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_continuous_rate_limit(_: PgPoolOptions, options: PgConnectOptions) {
    let mut device = Connected::new(options, PostureAction::Disconnect).await;
    device.context.continuous.set_rate_limit(true);
    // The first challenge and two more requests use the burst; the next one is refused.
    for _ in 0..3 {
        device.challenge().await;
    }
    let token = device.token.clone();
    let response = device.challenge_raw(&token).await;
    let (code, _, error_code) = assert_error_response_full(&response);
    assert_eq!(code, Code::ResourceExhausted);
    assert_eq!(error_code, CoreErrorCode::PostureRateLimited);
    // Requests without the token do not use up the device's budget, and are refused.
    let response = device.challenge_raw("wrong").await;
    assert_eq!(
        assert_error_response_full(&response).0,
        Code::Unauthenticated
    );

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_continuous_alert_only_logs(_: PgPoolOptions, options: PgConnectOptions) {
    let mut device = Connected::new(options, PostureAction::Alert).await;
    let challenge = device.challenge().await;
    let response = device
        .report(&challenge.nonce, Some(facts(false)), "")
        .await;
    assert_eq!(status(&response), PostureReportStatus::NonCompliant);
    assert!(!response.session_ended);
    assert_eq!(
        PostureEnforcementAction::try_from(response.action).unwrap(),
        PostureEnforcementAction::Alert
    );
    assert!(
        device.active_session().await.is_some(),
        "alert keeps the session"
    );
    assert_eq!(device.compliance_events().len(), 1);
    // Still failing: no new event.
    let next = response.next.unwrap();
    let response = device.report(&next.nonce, Some(facts(false)), "").await;
    assert_eq!(status(&response), PostureReportStatus::NonCompliant);
    assert!(device.compliance_events().is_empty());
    // Compliant again: one event.
    let next = response.next.unwrap();
    let response = device.report(&next.nonce, Some(facts(true)), "").await;
    assert_eq!(status(&response), PostureReportStatus::Compliant);
    let events = device.compliance_events();
    assert!(matches!(
        events.as_slice(),
        [DesktopClientMfaEvent::PostureComplianceRestored {
            quarantine_lifted: false,
            ..
        }]
    ));

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_continuous_quarantine(_: PgPoolOptions, options: PgConnectOptions) {
    let mut device = Connected::new(options, PostureAction::Quarantine).await;
    let challenge = device.challenge().await;
    let response = device
        .report(&challenge.nonce, Some(facts(false)), "")
        .await;
    assert_eq!(status(&response), PostureReportStatus::NonCompliant);
    assert!(response.session_ended);
    assert!(response.quarantined);
    let next = response.next.expect("a quarantined device keeps reporting");
    assert!(device.active_session().await.is_none());
    assert!(
        PostureQuarantine::find(&device.context.pool, device.device.id, device.network.id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(device.compliance_events().len(), 1);

    // New connections are refused, even with compliant facts.
    let response = device.posture_connect(true).await;
    let (code, message, error_code) = assert_error_response_full(&response);
    assert_eq!(code, Code::PermissionDenied);
    assert_eq!(error_code, CoreErrorCode::PostureQuarantined);
    assert!(message.contains("quarantined"), "{message}");
    device.drain_events();

    // A challenge still works without a session (after a restart of the client).
    let challenge = device.challenge().await;
    assert!(challenge.last_sequence >= 1);
    let _ = next;
    // A compliant report lifts the quarantine.
    let response = device.report(&challenge.nonce, Some(facts(true)), "").await;
    assert_eq!(status(&response), PostureReportStatus::Compliant);
    assert!(!response.quarantined);
    assert!(response.session_ended, "the client reconnects");
    assert!(
        PostureQuarantine::find(&device.context.pool, device.device.id, device.network.id)
            .await
            .unwrap()
            .is_none()
    );
    let events = device.compliance_events();
    assert!(matches!(
        events.as_slice(),
        [DesktopClientMfaEvent::PostureComplianceRestored {
            quarantine_lifted: true,
            ..
        }]
    ));
    let response = device.posture_connect(true).await;
    assert!(matches!(
        response.payload,
        Some(core_response::Payload::PostureConnect(_))
    ));
    assert_vpn_session_exists(&device.context.pool, device.network.id, device.device.id).await;

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_continuous_deadline_when_reports_stop(_: PgPoolOptions, options: PgConnectOptions) {
    let mut device = Connected::new(options, PostureAction::Disconnect).await;
    let pool = device.context.pool.clone();
    // The deadline task's reconciliation tracks the session without any report.
    device.context.continuous.reconcile(&pool).await.unwrap();
    assert_eq!(device.context.continuous.session_count(), 1);
    let channels = device.context.channels.clone();
    // Not yet due.
    let enforced = device
        .context
        .continuous
        .enforce_expired(&pool, &channels, Instant::now() + Duration::from_mins(5))
        .await;
    assert_eq!(enforced, 0);
    assert!(device.active_session().await.is_some());
    // Two missed reports (plus allowance): the device is disconnected.
    let enforced = device
        .context
        .continuous
        .enforce_expired(&pool, &channels, Instant::now() + Duration::from_mins(12))
        .await;
    assert_eq!(enforced, 1);
    assert!(device.active_session().await.is_none());
    let events = device.compliance_events();
    let [
        DesktopClientMfaEvent::PostureComplianceLost {
            failed_checks,
            reports_stopped: true,
            action: PostureAction::Disconnect,
            ..
        },
    ] = events.as_slice()
    else {
        panic!("expected one PostureComplianceLost, got {events:?}");
    };
    assert_eq!(failed_checks, &["posture reports stopped"]);
    assert_eq!(device.context.continuous.session_count(), 0);
    // Nothing more to do.
    let enforced = device
        .context
        .continuous
        .enforce_expired(&pool, &channels, Instant::now() + Duration::from_hours(2))
        .await;
    assert_eq!(enforced, 0);

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_continuous_deadline_alert_only(_: PgPoolOptions, options: PgConnectOptions) {
    // (Policy changes requiring full facts are covered by the unit tests: the generation
    // counter is process-wide and would disturb tests running in parallel.)
    let mut device = Connected::new(options, PostureAction::Alert).await;
    let pool = device.context.pool.clone();
    let challenge = device.challenge().await;
    let response = device.report(&challenge.nonce, Some(facts(true)), "").await;
    assert_eq!(status(&response), PostureReportStatus::Compliant);
    let digest = response.digest.clone();

    // Reports stop: alert only, the session stays, one event.
    let channels = device.context.channels.clone();
    let enforced = device
        .context
        .continuous
        .enforce_expired(&pool, &channels, Instant::now() + Duration::from_mins(12))
        .await;
    assert_eq!(enforced, 1);
    assert!(device.active_session().await.is_some());
    let events = device.compliance_events();
    assert!(matches!(
        events.as_slice(),
        [DesktopClientMfaEvent::PostureComplianceLost {
            reports_stopped: true,
            action: PostureAction::Alert,
            ..
        }]
    ));
    // Reports resume: the digest is not enough after a gap, then compliant again (one event).
    let response = device
        .report(&response.next.unwrap().nonce, None, &digest)
        .await;
    assert_eq!(status(&response), PostureReportStatus::FullReportRequired);
    let response = device
        .report(&response.next.unwrap().nonce, Some(facts(true)), "")
        .await;
    assert_eq!(status(&response), PostureReportStatus::Compliant);
    assert_eq!(device.compliance_events().len(), 1);

    device.context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_quarantined_device_mfa_start_refused(_: PgPoolOptions, options: PgConnectOptions) {
    let mut context = HandlerTestContext::new(options).await;
    complete_proxy_handshake(&mut context).await;
    let network = super::support::create_mfa_network(&context.pool).await;
    let (mut user, device) = create_user_with_device(&context.pool).await;
    super::support::setup_user_totp_mfa(&context.pool, &mut user).await;
    attach_policy(&context.pool, network.id, PostureAction::Quarantine).await;
    PostureQuarantine {
        device_id: device.id,
        location_id: network.id,
        since: chrono::Utc::now().naive_utc(),
        failed_checks: vec!["posture reports stopped".into()],
    }
    .upsert(&context.pool)
    .await
    .unwrap();

    context.mock_proxy().send_request(CoreRequest {
        id: 3,
        device_info: Some(make_device_info()),
        payload: Some(core_request::Payload::ClientMfaStart(
            xguard_proto::client_types::ClientMfaStartRequest {
                location_id: network.id,
                pubkey: device.wireguard_pubkey.clone(),
                method: xguard_proto::client_types::MfaMethod::Totp as i32,
                posture: Some(facts(true)),
            },
        )),
    });
    let response = context.mock_proxy_mut().recv_outbound().await;
    let (code, message, error_code) = assert_error_response_full(&response);
    assert_eq!(code, Code::PermissionDenied);
    assert_eq!(error_code, CoreErrorCode::PostureQuarantined);
    assert!(
        message.starts_with("Device posture check failed: "),
        "{message}"
    );

    context.finish().await.expect_server_finished().await;
}
