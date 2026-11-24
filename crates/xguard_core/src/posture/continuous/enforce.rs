//! Enforcement of continuous posture: what happens when a connected device's compliance
//! changes. Runs only on a change of state, so a device that stays compliant (or stays
//! failing) causes no database writes and no events.
//!
//! - `alert`: an activity log event (and so a SIEM event through log streaming).
//! - `disconnect`: the device's sessions in the location are ended and the gateway removes the
//!   peer, through the same path the MFA engine's posture refusal uses.
//! - `quarantine`: like `disconnect`, and the device is recorded in
//!   `device_posture_quarantine`, which the connection paths refuse until a compliant report
//!   lifts it.
//! - A running forbidden process (reason [`reason::FORBIDDEN_PROCESS`]) is always at least a
//!   `disconnect`, also where the policies only `alert` ([`enforced_action`]); the escalation
//!   is logged as its own event.

use std::net::IpAddr;

use chrono::Utc;
use sqlx::PgPool;
use xguard_common::db::{
    Id,
    models::{
        Device, User, WireguardNetwork,
        device_posture::{PostureAction, PostureQuarantine},
        vpn_client_session::VpnClientSession,
    },
};

use crate::{
    events::{BidiRequestContext, BidiStreamEvent, BidiStreamEventType, DesktopClientMfaEvent},
    grpc::GatewayCommand,
    mfa_engine::authorize::{EventChannels, SessionDisconnectReason, disconnect_session},
    posture::{
        PostureFacts,
        evaluate::{FORBIDDEN_PROCESS_PREFIX, has_forbidden_process, reason},
    },
};

/// The action to apply for `checks` when the location's policies choose `configured`: the
/// one place that escalates a running forbidden process from `alert` to `disconnect`.
#[must_use]
pub fn enforced_action(configured: PostureAction, checks: &[String]) -> PostureAction {
    if has_forbidden_process(checks) {
        configured.max(PostureAction::Disconnect)
    } else {
        configured
    }
}

/// The device, its user and the location, loaded only when something must be enforced.
struct Subject {
    device: Device<Id>,
    user: User<Id>,
    location: WireguardNetwork<Id>,
}

async fn load(pool: &PgPool, device_id: Id, location_id: Id) -> sqlx::Result<Option<Subject>> {
    let Some(device) = Device::find_by_id(pool, device_id).await? else {
        return Ok(None);
    };
    let Some(user) = User::find_by_id(pool, device.user_id).await? else {
        return Ok(None);
    };
    let Some(location) = WireguardNetwork::find_by_id(pool, location_id).await? else {
        return Ok(None);
    };
    Ok(Some(Subject {
        device,
        user,
        location,
    }))
}

fn emit(
    channels: &EventChannels,
    subject: &Subject,
    ip: Option<IpAddr>,
    event: DesktopClientMfaEvent,
) {
    let context = BidiRequestContext {
        timestamp: Utc::now().naive_utc(),
        user_id: subject.user.id,
        username: subject.user.username.clone(),
        ip,
        device_name: format!("{}", subject.device),
    };
    if let Err(err) = channels.emit_event(BidiStreamEvent {
        context,
        event: BidiStreamEventType::DesktopClientMfa(Box::new(event)),
    }) {
        error!("Failed to emit continuous posture event: {err}");
    }
}

/// What enforcement did to the session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The device has no session in the location any more.
    pub session_ended: bool,
    /// The device is quarantined in the location.
    pub quarantined: bool,
    /// The action was raised to `disconnect` because a forbidden process runs.
    pub escalated: bool,
}

/// A failing device.
pub struct Failure<'a> {
    pub device_id: Id,
    pub location_id: Id,
    pub checks: &'a [String],
    pub action: PostureAction,
    pub reports_stopped: bool,
    /// Whether to write the activity log event (false when the device was already failing
    /// and only the action is applied again).
    pub log: bool,
    pub facts: Option<PostureFacts>,
    pub ip: Option<IpAddr>,
    pub hardware_key_fingerprint: Option<String>,
}

/// Applies the action for a device that stopped complying and logs it.
pub async fn failed(
    pool: &PgPool,
    channels: &EventChannels,
    failure: Failure<'_>,
) -> sqlx::Result<Outcome> {
    let Some(subject) = load(pool, failure.device_id, failure.location_id).await? else {
        return Ok(Outcome {
            session_ended: true,
            ..Outcome::default()
        });
    };
    let Subject {
        device,
        user,
        location,
    } = &subject;
    let action = enforced_action(failure.action, failure.checks);
    let escalated = action != failure.action;
    let outcome = match action {
        PostureAction::Alert => Outcome::default(),
        PostureAction::Disconnect | PostureAction::Quarantine => {
            let quarantine = action == PostureAction::Quarantine;
            let mut transaction = pool.begin().await?;
            if quarantine {
                PostureQuarantine {
                    device_id: device.id,
                    location_id: location.id,
                    since: Utc::now().naive_utc(),
                    failed_checks: failure.checks.to_vec(),
                }
                .upsert(&mut *transaction)
                .await?;
            }
            let sessions = VpnClientSession::get_all_active_device_sessions_in_location(
                &mut *transaction,
                location.id,
                device.id,
            )
            .await?;
            for session in sessions {
                if let Err(err) = disconnect_session(
                    channels,
                    &mut transaction,
                    session,
                    location,
                    user,
                    device,
                    SessionDisconnectReason::Disconnected,
                )
                .await
                {
                    error!(
                        "Failed to disconnect {device} after a continuous posture failure: {err}"
                    );
                }
            }
            transaction.commit().await?;
            // Also drops a peer that had no session row any more.
            if let Err(err) = channels
                .gateway_tx
                .send(GatewayCommand::VpnSessionDeauthorized(
                    location.id,
                    device.clone(),
                ))
            {
                error!("Failed to send gateway deauthorization: {err}");
            }
            Outcome {
                session_ended: true,
                quarantined: quarantine,
                escalated,
            }
        }
    };
    warn!(
        "Connected device {device} of {} no longer meets the posture policies of location \
         {location} (action: {:?}): {}",
        user.username,
        action,
        failure.checks.join("; ")
    );
    if failure.log && escalated {
        let processes = failure
            .checks
            .iter()
            .filter(|check| failure_is_forbidden_process(check))
            .map(|check| check[FORBIDDEN_PROCESS_PREFIX.len()..].to_owned())
            .collect();
        emit(
            channels,
            &subject,
            failure.ip,
            DesktopClientMfaEvent::PostureForbiddenProcessDisconnect {
                device: device.clone(),
                location: location.clone(),
                processes,
                configured_action: failure.action,
                hardware_key_fingerprint: failure.hardware_key_fingerprint.clone(),
            },
        );
    }
    if failure.log {
        emit(
            channels,
            &subject,
            failure.ip,
            DesktopClientMfaEvent::PostureComplianceLost {
                device: device.clone(),
                location: location.clone(),
                failed_checks: failure.checks.to_vec(),
                action,
                reports_stopped: failure.reports_stopped,
                facts: failure.facts,
                hardware_key_fingerprint: failure.hardware_key_fingerprint,
            },
        );
    }
    Ok(outcome)
}

/// Logs a device that complies again and lifts its quarantine.
pub async fn restored(
    pool: &PgPool,
    channels: &EventChannels,
    device_id: Id,
    location_id: Id,
    was_quarantined: bool,
    ip: Option<IpAddr>,
    hardware_key_fingerprint: Option<String>,
) -> sqlx::Result<Outcome> {
    let lifted = PostureQuarantine::delete(pool, device_id, location_id).await? || was_quarantined;
    let Some(subject) = load(pool, device_id, location_id).await? else {
        return Ok(Outcome {
            session_ended: true,
            ..Outcome::default()
        });
    };
    info!(
        "Device {} meets the posture policies of location {} again{}",
        subject.device,
        subject.location,
        if lifted { "; quarantine lifted" } else { "" }
    );
    emit(
        channels,
        &subject,
        ip,
        DesktopClientMfaEvent::PostureComplianceRestored {
            device: subject.device.clone(),
            location: subject.location.clone(),
            quarantine_lifted: lifted,
            hardware_key_fingerprint,
        },
    );
    Ok(Outcome {
        // A quarantined device was not connected; it reconnects now.
        session_ended: lifted,
        ..Outcome::default()
    })
}

fn failure_is_forbidden_process(check: &str) -> bool {
    crate::posture::evaluate::failure_reason_code(check) == reason::FORBIDDEN_PROCESS
}
