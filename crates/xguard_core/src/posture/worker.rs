//! Re-evaluates active sessions when posture policies or their assignments change.
//!
//! Handlers call [`policies_changed`] with the affected locations; it queues them and returns at
//! once. A single worker merges queued locations and, per location, evaluates every active
//! session against the device's stored snapshot (one query for sessions and snapshots, one for
//! the policies). Sessions that no longer comply, or whose device never reported posture, are
//! disconnected.

use std::{
    collections::BTreeSet,
    net::IpAddr,
    sync::{Arc, OnceLock},
};

use chrono::Utc;
use sqlx::PgPool;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use xguard_common::db::{
    Id,
    models::{
        Device, User, WireguardNetwork,
        device_hardware_key::DeviceHardwareKey,
        device_posture::{ActiveSessionPosture, DevicePosture, PostureSnapshot},
        vpn_client_session::VpnClientSession,
    },
};

use super::{
    PostureFacts, PostureResult, continuous::ContinuousPosture, evaluate_with_hwkey,
    geoip::GeoIpService,
};
use crate::{
    events::{BidiRequestContext, BidiStreamEvent, BidiStreamEventType, DesktopClientMfaEvent},
    grpc::GatewayCommand,
    mfa_engine::authorize::{EventChannels, SessionDisconnectReason, disconnect_session},
};

static QUEUE: OnceLock<UnboundedSender<Id>> = OnceLock::new();

/// Queues re-evaluation of the given locations (does nothing before the worker runs), and asks
/// every connected device for full facts in its next continuous report.
pub fn policies_changed<I: IntoIterator<Item = Id>>(locations: I) {
    super::continuous::request_full_reports();
    if let Some(queue) = QUEUE.get() {
        for location in locations {
            if queue.send(location).is_err() {
                warn!("Posture re-evaluation worker is not running");
                return;
            }
        }
    }
}

/// Runs the re-evaluation worker until the process ends.
pub async fn run_worker(
    pool: PgPool,
    gateway_tx: UnboundedSender<GatewayCommand>,
    bidi_event_tx: UnboundedSender<BidiStreamEvent>,
) {
    run_worker_with_geoip(
        pool,
        gateway_tx,
        bidi_event_tx,
        Arc::new(GeoIpService::empty()),
        Arc::new(ContinuousPosture::new()),
    )
    .await;
}

/// Runs the re-evaluation worker using the live [`GeoIpService`] and [`ContinuousPosture`] state.
pub async fn run_worker_with_geoip(
    pool: PgPool,
    gateway_tx: UnboundedSender<GatewayCommand>,
    bidi_event_tx: UnboundedSender<BidiStreamEvent>,
    geoip: Arc<GeoIpService>,
    continuous: Arc<ContinuousPosture>,
) {
    let (tx, rx) = unbounded_channel();
    if QUEUE.set(tx).is_err() {
        error!("Posture re-evaluation worker started twice");
        return;
    }
    run(
        pool,
        EventChannels::new(gateway_tx, bidi_event_tx),
        rx,
        geoip,
        continuous,
    )
    .await;
}

async fn run(
    pool: PgPool,
    channels: EventChannels,
    mut rx: UnboundedReceiver<Id>,
    geoip: Arc<GeoIpService>,
    continuous: Arc<ContinuousPosture>,
) {
    info!("Posture re-evaluation worker started");
    while let Some(first) = rx.recv().await {
        let mut locations = BTreeSet::from([first]);
        while let Ok(location) = rx.try_recv() {
            locations.insert(location);
        }
        for location_id in locations {
            match reevaluate_location_with_geoip(
                &pool,
                &channels,
                location_id,
                &geoip,
                Some(&continuous),
            )
            .await
            {
                Ok(0) => {}
                Ok(count) => info!(
                    "Disconnected {count} device(s) from location {location_id} after a posture \
                     policy change"
                ),
                Err(err) => {
                    error!("Failed to re-evaluate posture for location {location_id}: {err}")
                }
            }
        }
    }
}

/// Re-evaluates one location and returns how many devices were disconnected.
pub async fn reevaluate_location(
    pool: &PgPool,
    channels: &EventChannels,
    location_id: Id,
) -> sqlx::Result<usize> {
    reevaluate_location_with_geoip(pool, channels, location_id, &GeoIpService::empty(), None).await
}

/// Like [`reevaluate_location`], using the current [`GeoIpService`] and `last_ip` from
/// [`ContinuousPosture`] when available.
pub async fn reevaluate_location_with_geoip(
    pool: &PgPool,
    channels: &EventChannels,
    location_id: Id,
    geoip: &GeoIpService,
    continuous: Option<&ContinuousPosture>,
) -> sqlx::Result<usize> {
    let mut conn = pool.acquire().await?;
    let Some(location) = WireguardNetwork::find_by_id(&mut *conn, location_id).await? else {
        return Ok(0);
    };
    let location_policies = DevicePosture::find_for_location(&mut conn, location_id).await?;
    let firewall_policies =
        DevicePosture::find_for_location_firewall_rules(&mut conn, location_id).await?;
    if location_policies.is_empty() && firewall_policies.is_empty() {
        return Ok(0);
    }
    let all_policies = super::merge_unique_policies(&location_policies, &firewall_policies);
    let sessions = ActiveSessionPosture::for_location(&mut *conn, location_id).await?;
    let device_ids: Vec<Id> = sessions.iter().map(|s| s.device_id).collect();
    let hwkeys = DeviceHardwareKey::find_by_devices(&mut *conn, &device_ids).await?;
    let today = Utc::now().date_naive();

    type FailingEntry = (
        Id,
        Option<PostureFacts>,
        Vec<String>,
        Option<String>,
        Option<IpAddr>,
    );
    let mut failing: Vec<FailingEntry> = Vec::new();
    let mut refreshed_snapshots: Vec<(Id, serde_json::Value, bool, Vec<String>)> = Vec::new();
    let mut evaluated_devices = BTreeSet::new();
    let mut any_firewall_changed = false;
    for session in sessions {
        if !evaluated_devices.insert(session.device_id) {
            continue;
        }
        let orig_facts = session.facts.as_ref().and_then(PostureFacts::from_json);
        let effective_ip = continuous
            .and_then(|c| c.last_ip(session.device_id, location_id))
            .or_else(|| {
                orig_facts
                    .as_ref()
                    .and_then(|f| f.client_ip.as_deref())
                    .and_then(|s| s.parse::<IpAddr>().ok())
            });
        let mut facts = orig_facts.clone();
        if let (Some(f), Some(ip)) = (&mut facts, effective_ip) {
            f.stamp_geoip(Some(ip), geoip);
        }
        let hwkey = hwkeys.get(&session.device_id);
        let (fw_changed, all_failures) = super::evaluate_and_record_policy_statuses(
            &mut conn,
            session.device_id,
            &all_policies,
            facts.as_ref(),
            hwkey,
            today,
        )
        .await?;
        if !firewall_policies.is_empty() && fw_changed {
            any_firewall_changed = true;
        }
        if !location_policies.is_empty() {
            match evaluate_with_hwkey(&location_policies, facts.as_ref(), hwkey, today) {
                PostureResult::Fail(failures) => {
                    let fp = hwkey
                        .filter(|k| k.is_active())
                        .map(|k| k.fingerprint.clone());
                    failing.push((session.device_id, facts, failures, fp, effective_ip));
                }
                PostureResult::Pass => {
                    if let (Some(orig), Some(updated)) = (&orig_facts, &facts)
                        && orig != updated
                    {
                        refreshed_snapshots.push((
                            session.device_id,
                            updated.to_json(),
                            true,
                            Vec::new(),
                        ));
                    }
                }
            }
        } else if let Some(updated) = &facts {
            let compliant = all_failures.is_empty();
            if orig_facts.as_ref() != Some(updated) {
                refreshed_snapshots.push((
                    session.device_id,
                    updated.to_json(),
                    compliant,
                    all_failures,
                ));
            } else {
                PostureSnapshot::set_result(
                    &mut *conn,
                    session.device_id,
                    compliant,
                    &all_failures,
                )
                .await?;
            }
        }
    }
    for (device_id, facts_json, compliant, failed_checks) in refreshed_snapshots {
        PostureSnapshot::set_facts_and_result(
            &mut *conn,
            device_id,
            &facts_json,
            compliant,
            &failed_checks,
        )
        .await?;
    }
    drop(conn);
    if any_firewall_changed {
        channels.send_gateway_command(GatewayCommand::FirewallRulesChanged);
    }

    let mut disconnected = 0;
    for (device_id, facts, failures, hardware_key_fingerprint, effective_ip) in failing {
        let mut transaction = pool.begin().await?;
        let Some(device) = Device::find_by_id(&mut *transaction, device_id).await? else {
            continue;
        };
        let Some(user) = User::find_by_id(&mut *transaction, device.user_id).await? else {
            continue;
        };
        if let Some(ref f) = facts {
            PostureSnapshot::set_facts_and_result(
                &mut *transaction,
                device_id,
                &f.to_json(),
                false,
                &failures,
            )
            .await?;
        }
        let active = VpnClientSession::get_all_active_device_sessions_in_location(
            &mut *transaction,
            location_id,
            device_id,
        )
        .await?;
        for session in active {
            if let Err(err) = disconnect_session(
                channels,
                &mut transaction,
                session,
                &location,
                &user,
                &device,
                SessionDisconnectReason::Disconnected,
            )
            .await
            {
                error!("Failed to disconnect device {device} after a posture change: {err}");
            }
        }
        transaction.commit().await?;
        // Also drops the peer of a device that had no session yet.
        if let Err(err) = channels
            .gateway_tx
            .send(GatewayCommand::VpnSessionDeauthorized(
                location_id,
                device.clone(),
            ))
        {
            error!("Failed to send gateway deauthorization: {err}");
        }
        warn!(
            "Device {device} of {} no longer meets the posture policies of location {location}: \
             {}",
            user.username,
            failures.join("; ")
        );
        let context = BidiRequestContext {
            timestamp: Utc::now().naive_utc(),
            user_id: user.id,
            username: user.username.clone(),
            ip: effective_ip,
            device_name: format!("{device}"),
        };
        if let Err(err) = channels.emit_event(BidiStreamEvent {
            context,
            event: BidiStreamEventType::DesktopClientMfa(Box::new(
                DesktopClientMfaEvent::PostureCheckFailed {
                    device,
                    location: location.clone(),
                    facts,
                    failed_checks: failures,
                    hardware_key_fingerprint,
                },
            )),
        }) {
            error!("Failed to emit posture event: {err}");
        }
        disconnected += 1;
    }
    Ok(disconnected)
}
