//! XGuard device posture checks.
//!
//! Admins attach posture policies to locations ([`policy`]). When a desktop client connects to
//! such a location it reports posture facts about its device ([`facts`]); core evaluates them
//! ([`evaluate`]) and refuses the connection with the failed checks when the device does not
//! comply.
//!
//! - Evaluation happens when the client starts MFA (fail fast, before the user is asked for a
//!   code), again when the session is authorized at the end of MFA (against the stored snapshot
//!   and the policies as they are then), and on the posture-only connect path for locations
//!   without MFA.
//! - The last snapshot of each device is stored for admins ([`PostureSnapshot`]).
//! - When policies or assignments change, [`worker`] re-evaluates active sessions of the
//!   affected locations against the stored snapshots and disconnects devices that no longer
//!   comply.
//!
//! - While connected, devices report their posture every scan interval ([`continuous`]); Core
//!   acts (alert, disconnect, quarantine) when they stop complying or stop reporting.
//!
//! Posture facts are an attestation by the client, not proof. A modified client can report
//! anything; posture checks keep honest-but-misconfigured devices out, they do not stop an
//! attacker who controls the device.

pub mod catalog;
pub mod continuous;
pub mod custom_checks;
pub mod evaluate;
pub mod facts;
pub mod geoip;
pub mod hwkey;
pub mod policy;
pub mod probes;
pub mod version;
pub mod worker;

#[cfg(test)]
mod tests;

use std::net::IpAddr;

use chrono::{NaiveDateTime, TimeDelta, Utc};
use sqlx::PgConnection;
use xguard_common::db::{
    Id,
    models::{
        device_hardware_key::DeviceHardwareKey,
        device_posture::{DevicePosture, PostureSnapshot},
    },
};
use xguard_proto::client_types::DevicePostureFacts;

pub use self::{
    evaluate::{PostureResult, evaluate, evaluate_with_hwkey},
    facts::{GeoIpFact, PostureFacts},
    geoip::GeoIpService,
};

/// Builds the wire `PostureProbeConfig` for `location_id`, `None` when nothing needs probing.
pub async fn probe_config_for_location(
    conn: &mut PgConnection,
    location_id: Id,
) -> sqlx::Result<Option<xguard_proto::client_types::PostureProbeConfig>> {
    let lists = DevicePosture::probe_lists_for_location(conn, location_id).await?;
    Ok(custom_checks::build_probe_config(&lists))
}

/// A snapshot older than this is not accepted when an MFA login completes; the client has to
/// start again and report fresh facts. Covers the longest MFA session.
pub const SNAPSHOT_MAX_AGE: TimeDelta = TimeDelta::minutes(15);

/// The outcome of a connection-time posture check.
#[derive(Debug)]
pub struct PostureCheck {
    pub result: PostureResult,
    /// The validated facts, `None` when the client sent none.
    pub facts: Option<PostureFacts>,
}

async fn save_snapshot(
    conn: &mut PgConnection,
    location_id: Id,
    device_id: Id,
    now: chrono::DateTime<Utc>,
    result: &PostureResult,
    facts: Option<&PostureFacts>,
) -> sqlx::Result<()> {
    PostureSnapshot {
        device_id,
        facts: facts.cloned().unwrap_or_default().to_json(),
        reported_at: now.naive_utc(),
        location_id: Some(location_id),
        compliant: result.is_pass(),
        failed_checks: result.failures().to_vec(),
    }
    .upsert(conn)
    .await
}

/// Evaluates the posture of `device_id` for `location_id` without storing a snapshot.
///
/// Used at unauthenticated MFA start so an unauthenticated caller cannot overwrite the device's
/// stored posture state before proving an MFA factor. Returns `None` when the location has no
/// posture policies.
pub async fn evaluate_connection(
    conn: &mut PgConnection,
    location_id: Id,
    reported: Option<&DevicePostureFacts>,
) -> sqlx::Result<Option<PostureCheck>> {
    evaluate_connection_with_hwkey(conn, location_id, reported, None).await
}

/// Like [`evaluate_connection`], checking any registered hardware key against `hardware_key_min_backing`.
pub async fn evaluate_connection_with_hwkey(
    conn: &mut PgConnection,
    location_id: Id,
    reported: Option<&DevicePostureFacts>,
    hardware_key: Option<&DeviceHardwareKey>,
) -> sqlx::Result<Option<PostureCheck>> {
    evaluate_connection_with_geoip(conn, location_id, reported, hardware_key, None, None).await
}

/// Like [`evaluate_connection_with_hwkey`], stamping server-observed `client_ip` and Geo-IP facts.
pub async fn evaluate_connection_with_geoip(
    conn: &mut PgConnection,
    location_id: Id,
    reported: Option<&DevicePostureFacts>,
    hardware_key: Option<&DeviceHardwareKey>,
    client_ip: Option<IpAddr>,
    geoip: Option<&GeoIpService>,
) -> sqlx::Result<Option<PostureCheck>> {
    let policies = DevicePosture::find_for_location(&mut *conn, location_id).await?;
    if policies.is_empty() {
        return Ok(None);
    }
    let facts = reported.map(|r| {
        let mut f = PostureFacts::from_proto(r);
        if let Some(ip) = client_ip {
            let empty = GeoIpService::empty();
            f.stamp_geoip(Some(ip), geoip.unwrap_or(&empty));
        }
        f
    });
    let result = evaluate_with_hwkey(
        &policies,
        facts.as_ref(),
        hardware_key,
        Utc::now().date_naive(),
    );
    Ok(Some(PostureCheck { result, facts }))
}

/// Evaluates and persists posture facts captured during MFA start once MFA has succeeded.
///
/// Refuses facts captured more than [`SNAPSHOT_MAX_AGE`] before completion without overwriting the
/// stored snapshot. Returns `None` when the location no longer has posture policies.
pub async fn commit_and_check_facts(
    conn: &mut PgConnection,
    location_id: Id,
    device_id: Id,
    facts_json: &serde_json::Value,
    reported_at: NaiveDateTime,
) -> sqlx::Result<Option<PostureCheck>> {
    commit_and_check_facts_with_geoip(
        conn,
        location_id,
        device_id,
        facts_json,
        reported_at,
        None,
        None,
    )
    .await
}

/// Like [`commit_and_check_facts`], refreshing `geo_ip` from the current `GeoIpService` against
/// the desktop client's MFA-start IP (never the MFA-completing caller's IP).
pub async fn commit_and_check_facts_with_geoip(
    conn: &mut PgConnection,
    location_id: Id,
    device_id: Id,
    facts_json: &serde_json::Value,
    reported_at: NaiveDateTime,
    fallback_ip: Option<IpAddr>,
    geoip: Option<&GeoIpService>,
) -> sqlx::Result<Option<PostureCheck>> {
    let policies = DevicePosture::find_for_location(&mut *conn, location_id).await?;
    if policies.is_empty() {
        return Ok(None);
    }
    let mut facts = PostureFacts::from_json(facts_json);
    if let Some(ref mut f) = facts {
        let effective_ip = f
            .client_ip
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .or(fallback_ip);
        if let Some(ip) = effective_ip
            && let Some(geoip) = geoip
        {
            f.stamp_geoip(Some(ip), geoip);
        }
    }
    if let Some(result) = continuous::quarantine_failure(&mut *conn, device_id, location_id).await?
    {
        return Ok(Some(PostureCheck { result, facts }));
    }
    let now = Utc::now();
    if now.naive_utc() - reported_at > SNAPSHOT_MAX_AGE {
        return Ok(Some(PostureCheck {
            result: PostureResult::Fail(vec![
                "the device posture report is too old; connect again".into(),
            ]),
            facts,
        }));
    }
    let hwkey = DeviceHardwareKey::find_by_device(&mut *conn, device_id).await?;
    let result = evaluate_with_hwkey(&policies, facts.as_ref(), hwkey.as_ref(), now.date_naive());
    save_snapshot(
        &mut *conn,
        location_id,
        device_id,
        now,
        &result,
        facts.as_ref(),
    )
    .await?;
    Ok(Some(PostureCheck { result, facts }))
}

/// Evaluates the posture of `device_id` for `location_id` and stores the snapshot.
///
/// Returns `None` when the location has no posture policies (nothing is stored then).
pub async fn check_connection(
    conn: &mut PgConnection,
    location_id: Id,
    device_id: Id,
    reported: Option<&DevicePostureFacts>,
) -> sqlx::Result<Option<PostureCheck>> {
    check_connection_with_geoip(conn, location_id, device_id, reported, None, None).await
}

/// Like [`check_connection`], stamping server-observed `client_ip` and Geo-IP facts.
pub async fn check_connection_with_geoip(
    conn: &mut PgConnection,
    location_id: Id,
    device_id: Id,
    reported: Option<&DevicePostureFacts>,
    client_ip: Option<IpAddr>,
    geoip: Option<&GeoIpService>,
) -> sqlx::Result<Option<PostureCheck>> {
    let policies = DevicePosture::find_for_location(&mut *conn, location_id).await?;
    if policies.is_empty() {
        return Ok(None);
    }
    let facts = reported.map(|r| {
        let mut f = PostureFacts::from_proto(r);
        if let Some(ip) = client_ip {
            let empty = GeoIpService::empty();
            f.stamp_geoip(Some(ip), geoip.unwrap_or(&empty));
        }
        f
    });
    if let Some(result) = continuous::quarantine_failure(&mut *conn, device_id, location_id).await?
    {
        // Quarantined: refused whatever the facts say, and the stored snapshot (the last
        // continuous report) is kept.
        return Ok(Some(PostureCheck { result, facts }));
    }
    let now = Utc::now();
    let hwkey = DeviceHardwareKey::find_by_device(&mut *conn, device_id).await?;
    let result = evaluate_with_hwkey(&policies, facts.as_ref(), hwkey.as_ref(), now.date_naive());
    save_snapshot(
        &mut *conn,
        location_id,
        device_id,
        now,
        &result,
        facts.as_ref(),
    )
    .await?;
    Ok(Some(PostureCheck { result, facts }))
}

/// Checks the stored snapshot of a device right before a session is authorized.
///
/// Passes when the location has no posture policies. Otherwise the snapshot must be recent and
/// comply with the policies as they are now.
pub async fn check_stored_snapshot(
    conn: &mut PgConnection,
    location_id: Id,
    device_id: Id,
) -> sqlx::Result<PostureResult> {
    check_stored_snapshot_with_geoip(conn, location_id, device_id, None, None).await
}

/// Like [`check_stored_snapshot`], refreshing `geo_ip` against `GeoIpService` when available.
pub async fn check_stored_snapshot_with_geoip(
    conn: &mut PgConnection,
    location_id: Id,
    device_id: Id,
    fallback_ip: Option<IpAddr>,
    geoip: Option<&GeoIpService>,
) -> sqlx::Result<PostureResult> {
    let policies = DevicePosture::find_for_location(&mut *conn, location_id).await?;
    if policies.is_empty() {
        return Ok(PostureResult::Pass);
    }
    if let Some(result) = continuous::quarantine_failure(&mut *conn, device_id, location_id).await?
    {
        return Ok(result);
    }
    let now = Utc::now();
    let Some(snapshot) = PostureSnapshot::find(&mut *conn, device_id).await? else {
        return Ok(PostureResult::Fail(vec![
            "no device posture was reported; connect again".into(),
        ]));
    };
    if now.naive_utc() - snapshot.reported_at > SNAPSHOT_MAX_AGE {
        return Ok(PostureResult::Fail(vec![
            "the device posture report is too old; connect again".into(),
        ]));
    }
    let mut facts = PostureFacts::from_json(&snapshot.facts);
    if let (Some(f), Some(geoip)) = (&mut facts, geoip) {
        let effective_ip = f
            .client_ip
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .or(fallback_ip);
        if let Some(ip) = effective_ip {
            f.stamp_geoip(Some(ip), geoip);
        }
    }
    let hwkey = DeviceHardwareKey::find_by_device(&mut *conn, device_id).await?;
    let result = evaluate_with_hwkey(&policies, facts.as_ref(), hwkey.as_ref(), now.date_naive());
    if result.is_pass() != snapshot.compliant {
        PostureSnapshot::set_result(&mut *conn, device_id, result.is_pass(), result.failures())
            .await?;
    }
    Ok(result)
}
