//! Device posture policies API (admin only).
//!
//! - Every change goes to the activity log.
//! - When the policies of a location change, active sessions there are re-evaluated against
//!   the stored device snapshots (see [`crate::posture::worker`]). Locations that start or stop
//!   requiring posture get a gateway update, because their peers are then authorized per
//!   session.

use std::net::IpAddr;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use xguard_common::db::{
    Id,
    models::{
        Device, User, WireguardNetwork,
        device_hardware_key::{DeviceHardwareKey, DeviceHardwareKeyView},
        device_posture::{
            DevicePosture, DevicePosturePolicyStatus, DevicePosturePolicyStatusView,
            GeoIpDatabaseRecord, LocationPostures, PostureQuarantine, PostureSnapshot,
        },
    },
};

use super::{ApiResponse, ApiResult};
#[cfg(feature = "openapi")]
use crate::handlers::ApiErrorResponse;
#[cfg(feature = "openapi")]
use crate::posture::geoip::ApiGeoIpStatus;
use crate::{
    appstate::AppState,
    auth::{AdminRole, SessionInfo},
    error::WebError,
    events::{ApiEvent, ApiEventType, ApiRequestContext},
    grpc::GatewayCommand,
    location_management::allowed_peers::get_location_allowed_peers,
    posture::{
        geoip::{ApiGeoIpLookup, mmdb::MmdbError, validate_mmdb_upload},
        policy::{
            ApiDevicePosture, EditDevicePosture, MAX_NAME_LEN, PolicyError, VersionCatalog,
            normalize_ids,
        },
        worker::policies_changed,
    },
};

impl From<PolicyError> for WebError {
    fn from(err: PolicyError) -> Self {
        Self::BadRequest(err.0)
    }
}

impl From<MmdbError> for WebError {
    fn from(err: MmdbError) -> Self {
        Self::BadRequest(err.0)
    }
}

async fn find_posture(conn: &mut PgConnection, id: Id) -> Result<ApiDevicePosture, WebError> {
    DevicePosture::find_with_rules(conn, id)
        .await?
        .map(ApiDevicePosture::from)
        .ok_or_else(|| WebError::ObjectNotFound(format!("Posture policy {id} not found")))
}

/// Gateway updates for locations whose need for posture changed: their peers switch between
/// "always allowed" and "allowed per authorized session". `before` lists the locations that had
/// policies before the change; `affected` every location the change touched.
async fn gateway_updates(
    conn: &mut PgConnection,
    affected: &[Id],
    before: &[Id],
) -> Result<Vec<GatewayCommand>, WebError> {
    let after = LocationPostures::with_postures(&mut *conn, affected).await?;
    let mut commands = Vec::new();
    for location_id in affected {
        if before.contains(location_id) == after.contains(location_id) {
            continue;
        }
        let Some(location) = WireguardNetwork::find_by_id(&mut *conn, *location_id).await? else {
            continue;
        };
        if location.mfa_enabled {
            // Peers of MFA locations are authorized per session either way.
            continue;
        }
        let peers = get_location_allowed_peers(&location, &mut *conn).await?;
        commands.push(GatewayCommand::NetworkModified(location, peers));
    }
    Ok(commands)
}

/// List posture policies
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/device-posture",
    tag = "device posture",
    responses(
        (status = 200, description = "All posture policies, by name.", body = [ApiDevicePosture]),
        (status = 403, description = "Requires admin privileges.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn list_device_postures(
    _admin: AdminRole,
    State(appstate): State<AppState>,
) -> ApiResult {
    let mut conn = appstate.pool.acquire().await?;
    let postures: Vec<ApiDevicePosture> = DevicePosture::list_with_rules(&mut conn)
        .await?
        .into_iter()
        .map(Into::into)
        .collect();
    Ok(ApiResponse::json(postures, StatusCode::OK))
}

/// Suggested versions for posture rules
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/device-posture/versions",
    tag = "device posture",
    responses(
        (status = 200, description = "Version shortcuts for the web UI.", body = VersionCatalog),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn device_posture_versions(_admin: AdminRole) -> ApiResult {
    Ok(ApiResponse::json(VersionCatalog::new(), StatusCode::OK))
}

/// Get a posture policy
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/device-posture/{id}",
    tag = "device posture",
    params(("id" = Id, Path, description = "Policy ID")),
    responses(
        (status = 200, description = "The policy.", body = ApiDevicePosture),
        (status = 404, description = "No such policy.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn get_device_posture(
    _admin: AdminRole,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult {
    let mut conn = appstate.pool.acquire().await?;
    let posture = find_posture(&mut conn, id).await?;
    Ok(ApiResponse::json(posture, StatusCode::OK))
}

/// Create a posture policy
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/device-posture",
    tag = "device posture",
    request_body = EditDevicePosture,
    responses(
        (status = 201, description = "Policy created.", body = ApiDevicePosture),
        (status = 400, description = "Invalid policy.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn create_device_posture(
    _admin: AdminRole,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Json(input): Json<EditDevicePosture>,
) -> ApiResult {
    let policy = input.validate()?;
    let mut transaction = appstate.pool.begin().await?;
    let posture = policy.posture.save(&mut transaction).await?;
    posture
        .replace_rules(&mut transaction, &policy.os_rules)
        .await?;
    let created = find_posture(&mut transaction, posture.id).await?;
    transaction.commit().await?;
    info!("Created posture policy {} ({})", created.name, created.id);
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::DevicePostureCreated {
            posture: created.clone(),
        }),
    })?;
    Ok(ApiResponse::json(created, StatusCode::CREATED))
}

/// Update a posture policy
///
/// Devices connected to the policy's locations are re-evaluated against their last posture
/// report and disconnected if they no longer comply.
#[cfg_attr(feature = "openapi", utoipa::path(
    put,
    path = "/api/v1/device-posture/{id}",
    tag = "device posture",
    params(("id" = Id, Path, description = "Policy ID")),
    request_body = EditDevicePosture,
    responses(
        (status = 200, description = "Policy updated.", body = ApiDevicePosture),
        (status = 400, description = "Invalid policy.", body = ApiErrorResponse),
        (status = 404, description = "No such policy.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn update_device_posture(
    _admin: AdminRole,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
    Json(input): Json<EditDevicePosture>,
) -> ApiResult {
    let policy = input.validate()?;
    let mut transaction = appstate.pool.begin().await?;
    let before = find_posture(&mut transaction, id).await?;
    let posture = DevicePosture {
        id,
        name: policy.posture.name,
        description: policy.posture.description,
        min_desktop_client_version: policy.posture.min_desktop_client_version,
        min_mobile_client_version: policy.posture.min_mobile_client_version,
        allow_prerelease_client: policy.posture.allow_prerelease_client,
        forbidden_processes: policy.posture.forbidden_processes,
        trusted_root_sha256: policy.posture.trusted_root_sha256,
        scan_interval: policy.posture.scan_interval,
        grace_reports: policy.posture.grace_reports,
        action: policy.posture.action,
        geo_allowed_countries: policy.posture.geo_allowed_countries,
        geo_blocked_countries: policy.posture.geo_blocked_countries,
        geo_allowed_regions: policy.posture.geo_allowed_regions,
        geo_blocked_regions: policy.posture.geo_blocked_regions,
        geo_allow_private_ips: policy.posture.geo_allow_private_ips,
    };
    posture.update(&mut transaction).await?;
    posture
        .replace_rules(&mut transaction, &policy.os_rules)
        .await?;
    let after = find_posture(&mut transaction, id).await?;
    transaction.commit().await?;
    if before == after {
        return Ok(ApiResponse::json(after, StatusCode::OK));
    }
    info!("Updated posture policy {} ({id})", after.name);
    let affected = DevicePosture::affected_locations(&appstate.pool, id).await?;
    policies_changed(affected);
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::DevicePostureUpdated {
            before,
            after: after.clone(),
        }),
    })?;
    Ok(ApiResponse::json(after, StatusCode::OK))
}

/// Delete a posture policy
#[cfg_attr(feature = "openapi", utoipa::path(
    delete,
    path = "/api/v1/device-posture/{id}",
    tag = "device posture",
    params(("id" = Id, Path, description = "Policy ID")),
    responses(
        (status = 200, description = "Policy deleted."),
        (status = 404, description = "No such policy.", body = ApiErrorResponse),
        (status = 409, description = "Firewall rules require the policy; the body lists them \
            in `firewall_rules`."),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn delete_device_posture(
    _admin: AdminRole,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult {
    let mut transaction = appstate.pool.begin().await?;
    // Lock the policy first: attaching it to a firewall rule takes a key-share lock on this
    // row, so no rule can start requiring it between the check below and the delete.
    let exists: Option<Id> =
        sqlx::query_scalar("SELECT id FROM device_posture WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *transaction)
            .await?;
    if exists.is_none() {
        return Err(WebError::ObjectNotFound(format!(
            "Posture policy {id} not found"
        )));
    }
    // Deleting a policy that gates firewall Allow rules would silently open those rules to
    // every device. Refuse, and say which rules to change first.
    let gated: Vec<(Id, String)> = sqlx::query_as(
        "SELECT r.id, r.name FROM firewall_rule r \
         JOIN firewall_rule_posture rp ON rp.rule_id = r.id \
         WHERE rp.posture_id = $1 ORDER BY lower(r.name), r.id",
    )
    .bind(id)
    .fetch_all(&mut *transaction)
    .await?;
    if !gated.is_empty() {
        let names: Vec<&str> = gated.iter().map(|(_, name)| name.as_str()).collect();
        return Ok(ApiResponse::json(
            serde_json::json!({
                "msg": format!(
                    "This posture policy is required by firewall rules: {}. Remove it from \
                     those rules first.",
                    names.join(", ")
                ),
                "firewall_rules": gated
                    .iter()
                    .map(|(id, name)| serde_json::json!({ "id": id, "name": name }))
                    .collect::<Vec<_>>(),
            }),
            StatusCode::CONFLICT,
        ));
    }
    let deleted = find_posture(&mut transaction, id).await?;
    let affected = DevicePosture::affected_locations(&mut *transaction, id).await?;
    let before = LocationPostures::with_postures(&mut *transaction, &affected).await?;
    let posture = DevicePosture::find_by_id(&mut *transaction, id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("Posture policy {id} not found")))?;
    posture.delete(&mut transaction).await?;
    let commands = gateway_updates(&mut transaction, &affected, &before).await?;
    transaction.commit().await?;
    appstate.send_multiple_gateway_commands(commands);
    // Removing a policy can only relax the remaining ones; nothing to re-evaluate.
    info!("Deleted posture policy {} ({id})", deleted.name);
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::DevicePostureDeleted { posture: deleted }),
    })?;
    Ok(ApiResponse::new(serde_json::Value::Null, StatusCode::OK))
}

/// The name of a copy: `<name> (copy)`, shortened to fit.
fn copy_name(name: &str) -> String {
    const SUFFIX: &str = " (copy)";
    let keep = MAX_NAME_LEN - SUFFIX.len();
    let base: String = name.chars().take(keep).collect();
    format!("{}{SUFFIX}", base.trim_end())
}

/// Duplicate a posture policy
///
/// The copy has the same rules and no locations.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/device-posture/{id}/duplicate",
    tag = "device posture",
    params(("id" = Id, Path, description = "Policy ID")),
    responses(
        (status = 201, description = "The copy.", body = ApiDevicePosture),
        (status = 404, description = "No such policy.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn duplicate_device_posture(
    _admin: AdminRole,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult {
    let mut transaction = appstate.pool.begin().await?;
    let original = DevicePosture::find_with_rules(&mut transaction, id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("Posture policy {id} not found")))?;
    let copy = DevicePosture {
        id: xguard_common::db::NoId,
        name: copy_name(&original.posture.name),
        description: original.posture.description.clone(),
        min_desktop_client_version: original.posture.min_desktop_client_version.clone(),
        min_mobile_client_version: original.posture.min_mobile_client_version.clone(),
        allow_prerelease_client: original.posture.allow_prerelease_client,
        forbidden_processes: original.posture.forbidden_processes.clone(),
        trusted_root_sha256: original.posture.trusted_root_sha256.clone(),
        scan_interval: original.posture.scan_interval,
        grace_reports: original.posture.grace_reports,
        action: original.posture.action,
        geo_allowed_countries: original.posture.geo_allowed_countries.clone(),
        geo_blocked_countries: original.posture.geo_blocked_countries.clone(),
        geo_allowed_regions: original.posture.geo_allowed_regions.clone(),
        geo_blocked_regions: original.posture.geo_blocked_regions.clone(),
        geo_allow_private_ips: original.posture.geo_allow_private_ips,
    }
    .save(&mut transaction)
    .await?;
    copy.replace_rules(&mut transaction, &original.os_rules)
        .await?;
    let duplicate = find_posture(&mut transaction, copy.id).await?;
    transaction.commit().await?;
    info!(
        "Duplicated posture policy {} as {} ({})",
        original.posture.name, duplicate.name, duplicate.id
    );
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::DevicePostureDuplicated {
            original: original.into(),
            duplicate: duplicate.clone(),
        }),
    })?;
    Ok(ApiResponse::json(duplicate, StatusCode::CREATED))
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AssignLocations {
    pub locations: Vec<Id>,
}

/// Set the locations of a posture policy
#[cfg_attr(feature = "openapi", utoipa::path(
    put,
    path = "/api/v1/device-posture/{id}/locations",
    tag = "device posture",
    params(("id" = Id, Path, description = "Policy ID")),
    request_body = AssignLocations,
    responses(
        (status = 200, description = "Locations set.", body = ApiDevicePosture),
        (status = 400, description = "Unknown location.", body = ApiErrorResponse),
        (status = 404, description = "No such policy.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn set_device_posture_locations(
    _admin: AdminRole,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
    Json(input): Json<AssignLocations>,
) -> ApiResult {
    let locations = normalize_ids(&input.locations)?;
    let mut transaction = appstate.pool.begin().await?;
    let posture = DevicePosture::find_by_id(&mut *transaction, id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("Posture policy {id} not found")))?;
    let existing: i64 =
        sqlx::query_scalar("SELECT count(*) FROM wireguard_network WHERE id = ANY($1)")
            .bind(&locations)
            .fetch_one(&mut *transaction)
            .await?;
    if usize::try_from(existing).ok() != Some(locations.len()) {
        return Err(WebError::BadRequest("Unknown location.".into()));
    }
    // Service locations run without a user session, so nothing could report posture for them.
    let service_locations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM wireguard_network \
        WHERE id = ANY($1) AND service_location_mode <> 'disabled'",
    )
    .bind(&locations)
    .fetch_one(&mut *transaction)
    .await?;
    if service_locations > 0 {
        return Err(WebError::BadRequest(
            "Posture policies cannot be attached to service locations.".into(),
        ));
    }
    let current = posture.location_ids(&mut *transaction).await?;
    if current == locations {
        let unchanged = find_posture(&mut transaction, id).await?;
        return Ok(ApiResponse::json(unchanged, StatusCode::OK));
    }
    let mut affected = current.clone();
    affected.extend(locations.iter().copied());
    affected.sort_unstable();
    affected.dedup();
    let before = LocationPostures::with_postures(&mut *transaction, &affected).await?;
    posture.set_locations(&mut transaction, &locations).await?;
    let commands = gateway_updates(&mut transaction, &affected, &before).await?;
    let updated = find_posture(&mut transaction, id).await?;
    transaction.commit().await?;
    appstate.send_multiple_gateway_commands(commands);
    // Only newly attached locations can get stricter.
    policies_changed(locations.iter().copied().filter(|l| !current.contains(l)));
    info!(
        "Assigned posture policy {} ({id}) to locations {locations:?}",
        posture.name
    );
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::DevicePostureLocationsAssigned {
            posture_id: id,
            posture_name: posture.name,
            location_ids: locations,
        }),
    })?;
    Ok(ApiResponse::json(updated, StatusCode::OK))
}

/// A device's last posture report, for admins.
#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DevicePostureView {
    pub device_id: Id,
    pub device_name: String,
    /// `None` when the device never reported posture.
    pub snapshot: Option<PostureSnapshot>,
    /// Locations where continuous posture quarantined the device (new connections refused
    /// until it sends a compliant report or an admin releases it).
    pub quarantines: Vec<PostureQuarantine>,
    /// Registered hardware-bound identity key for this device, if enrolled.
    pub hardware_key: Option<DeviceHardwareKeyView>,
    /// Compliance breakdown per evaluated posture policy (location baseline and firewall rules).
    pub policy_statuses: Vec<DevicePosturePolicyStatusView>,
}

/// Get the last posture report of a device
///
/// The facts are what the client reported about its device: an attestation, not proof.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/device/{device_id}/posture",
    tag = "device posture",
    params(("device_id" = Id, Path, description = "Device ID")),
    responses(
        (status = 200, description = "The device's last posture report.", body = DevicePostureView),
        (status = 404, description = "No such device.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn get_device_posture_snapshot(
    _admin: AdminRole,
    State(appstate): State<AppState>,
    Path(device_id): Path<Id>,
) -> ApiResult {
    let device = Device::find_by_id(&appstate.pool, device_id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("device id {device_id} not found")))?;
    let snapshot = PostureSnapshot::find(&appstate.pool, device_id).await?;
    let quarantines = PostureQuarantine::for_device(&appstate.pool, device_id).await?;
    let hardware_key = DeviceHardwareKey::find_by_device(&appstate.pool, device_id)
        .await?
        .map(DeviceHardwareKeyView::from);
    let policy_statuses =
        DevicePosturePolicyStatus::for_device_view(&appstate.pool, device_id).await?;
    Ok(ApiResponse::json(
        DevicePostureView {
            device_id,
            device_name: device.name,
            snapshot,
            quarantines,
            hardware_key,
            policy_statuses,
        },
        StatusCode::OK,
    ))
}

/// Revoke a device's hardware-bound identity key and terminate all active access for it
///
/// Marks the hardware key revoked, deletes all client polling tokens, marks the device
/// unconfigured, disconnects all active VPN sessions, and deauthorizes the peer on gateways.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/device/{device_id}/hardware-key/revoke",
    tag = "device posture",
    params(("device_id" = Id, Path, description = "Device ID")),
    responses(
        (status = 200, description = "Hardware key revoked and device deauthorized.", body = DeviceHardwareKeyView),
        (status = 404, description = "Device or active hardware key not found.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn revoke_device_hardware_key(
    _admin: AdminRole,
    session: SessionInfo,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Path(device_id): Path<Id>,
) -> ApiResult {
    let device = Device::find_by_id(&appstate.pool, device_id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("device id {device_id} not found")))?;
    let owner = device.get_owner(&appstate.pool).await?;

    let mut transaction = appstate.pool.begin().await?;
    let revoked_key = DeviceHardwareKey::revoke(&mut *transaction, device_id, session.user.id)
        .await?
        .ok_or_else(|| {
            WebError::ObjectNotFound(format!("device {device_id} has no active hardware key"))
        })?;

    sqlx::query("DELETE FROM pollingtoken WHERE device_id = $1")
        .bind(device_id)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("DELETE FROM vpn_client_mfa_session WHERE device_id = $1")
        .bind(device_id)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("UPDATE device SET configured = FALSE WHERE id = $1")
        .bind(device_id)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "UPDATE vpn_client_session SET state = 'disconnected', disconnected_at = $2 \
         WHERE device_id = $1 AND state IN ('new', 'connected')",
    )
    .bind(device_id)
    .bind(Utc::now().naive_utc())
    .execute(&mut *transaction)
    .await?;

    let network_ids: Vec<Id> = sqlx::query_scalar(
        "SELECT wireguard_network_id FROM wireguard_network_device WHERE device_id = $1",
    )
    .bind(device_id)
    .fetch_all(&mut *transaction)
    .await?;

    transaction.commit().await?;

    appstate.continuous_posture.remove_device(device_id);
    if !network_ids.is_empty() {
        let commands = network_ids
            .into_iter()
            .map(|network_id| GatewayCommand::VpnSessionDeauthorized(network_id, device.clone()))
            .collect();
        appstate.send_multiple_gateway_commands(commands);
    }

    let fingerprint = revoked_key.fingerprint.clone();
    let backing = revoked_key.backing;
    let view = DeviceHardwareKeyView::from(revoked_key);
    info!(
        "Admin {} revoked hardware key ({}) of device {device}",
        session.user.username, fingerprint
    );
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::DeviceHardwareKeyRevoked {
            device,
            owner,
            fingerprint,
            backing,
        }),
    })?;
    Ok(ApiResponse::json(view, StatusCode::OK))
}

/// Release a device from a continuous posture quarantine
///
/// The device may connect to the location again (its posture is still checked when it
/// connects).
#[cfg_attr(feature = "openapi", utoipa::path(
    delete,
    path = "/api/v1/device/{device_id}/posture/quarantine/{location_id}",
    tag = "device posture",
    params(
        ("device_id" = Id, Path, description = "Device ID"),
        ("location_id" = Id, Path, description = "Location ID"),
    ),
    responses(
        (status = 200, description = "Quarantine lifted."),
        (status = 404, description = "The device is not quarantined there.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn release_device_posture_quarantine(
    _admin: AdminRole,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Path((device_id, location_id)): Path<(Id, Id)>,
) -> ApiResult {
    let device = Device::find_by_id(&appstate.pool, device_id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("device id {device_id} not found")))?;
    let location = WireguardNetwork::find_by_id(&appstate.pool, location_id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("location {location_id} not found")))?;
    if !PostureQuarantine::delete(&appstate.pool, device_id, location_id).await? {
        return Err(WebError::ObjectNotFound(format!(
            "device {device_id} is not quarantined in location {location_id}"
        )));
    }
    info!("Released the posture quarantine of device {device} in location {location}");
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::DevicePostureQuarantineReleased { device, location }),
    })?;
    Ok(ApiResponse::new(serde_json::Value::Null, StatusCode::OK))
}

/// Get the last posture reports of a user's devices
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/user/{username}/device-posture",
    tag = "device posture",
    params(("username" = String, Path, description = "Device owner")),
    responses(
        (status = 200, description = "Posture reports of the user's devices that have one.", body = [PostureSnapshot]),
        (status = 404, description = "No such user.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn list_user_device_postures(
    _admin: AdminRole,
    State(appstate): State<AppState>,
    Path(username): Path<String>,
) -> ApiResult {
    let user = User::find_by_username(&appstate.pool, &username)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("user {username} not found")))?;
    let snapshots = PostureSnapshot::find_for_user(&appstate.pool, user.id).await?;
    Ok(ApiResponse::json(snapshots, StatusCode::OK))
}

const DEFAULT_GEOIP_FILENAME: &str = "geoip.mmdb";
const MAX_GEOIP_FILENAME_LEN: usize = 128;

/// Decodes `%XX` escapes (invalid escapes stay as they are; invalid UTF-8 is replaced).
fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                char::from(bytes[i + 1]).to_digit(16),
                char::from(bytes[i + 2]).to_digit(16),
            )
        {
            out.push(u8::try_from(hi * 16 + lo).unwrap_or(b'_'));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn sanitize_geoip_filename(headers: &HeaderMap) -> String {
    let raw = headers
        .get("x-geoip-filename")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    // The web UI percent-encodes the name (headers carry Latin-1 only); decode it first.
    let decoded = percent_decode(raw);
    let basename = decoded.rsplit(['/', '\\']).next().unwrap_or_default().trim();
    let cleaned: String = basename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let trimmed = cleaned.trim_start_matches('.');
    if trimmed.is_empty() {
        return DEFAULT_GEOIP_FILENAME.to_owned();
    }
    trimmed.chars().take(MAX_GEOIP_FILENAME_LEN).collect()
}

/// Return current Geo-IP database load status and metadata
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/device-posture/geoip/status",
    tag = "device posture",
    responses(
        (status = 200, description = "Current Geo-IP database status.", body = ApiGeoIpStatus),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn geoip_status(_admin: AdminRole, State(appstate): State<AppState>) -> ApiResult {
    Ok(ApiResponse::json(appstate.geoip.status(), StatusCode::OK))
}

/// Upload or replace the Geo-IP MaxMind DB v2 database and hot-reload active sessions
#[cfg_attr(feature = "openapi", utoipa::path(
    put,
    path = "/api/v1/device-posture/geoip/database",
    tag = "device posture",
    request_body(
        content = Vec<u8>,
        content_type = "application/octet-stream",
        description = "Raw MaxMind DB v2 (.mmdb) binary database"
    ),
    params(
        ("X-GeoIP-Filename" = Option<String>, Header, description = "Optional filename metadata for the uploaded MMDB file"),
    ),
    responses(
        (status = 200, description = "Geo-IP database validated, stored, and hot-reloaded.", body = ApiGeoIpStatus),
        (status = 400, description = "Invalid MMDB database upload.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn upload_geoip_database(
    _admin: AdminRole,
    State(appstate): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let filename = sanitize_geoip_filename(&headers);
    // Parsing and checking every record is CPU-bound: keep it off the async workers.
    let validated = tokio::task::spawn_blocking(move || validate_mmdb_upload(body.to_vec()))
        .await
        .map_err(|err| {
            error!("Geo-IP validation task failed: {err}");
            WebError::Http(StatusCode::INTERNAL_SERVER_ERROR)
        })??;
    let meta = GeoIpDatabaseRecord::upsert(
        &appstate.pool,
        &filename,
        &validated.database_type,
        validated.has_subdivisions,
        validated.build_epoch,
        validated.size_bytes,
        &validated.sha256,
        validated.reader.bytes(),
    )
    .await?;
    appstate.geoip.install_validated(&meta, validated);
    let locations = LocationPostures::all_with_postures(&appstate.pool).await?;
    policies_changed(locations);
    let status = appstate.geoip.status();
    info!(
        "Uploaded Geo-IP database {filename} ({}, {} bytes, subdivisions={})",
        meta.database_type, meta.size_bytes, meta.has_subdivisions
    );
    Ok(ApiResponse::json(status, StatusCode::OK))
}

/// Delete the uploaded Geo-IP database (falling back to any configured local file)
#[cfg_attr(feature = "openapi", utoipa::path(
    delete,
    path = "/api/v1/device-posture/geoip/database",
    tag = "device posture",
    responses(
        (status = 200, description = "Uploaded Geo-IP database deleted and runtime reloaded.", body = ApiGeoIpStatus),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn delete_geoip_database(
    _admin: AdminRole,
    State(appstate): State<AppState>,
) -> ApiResult {
    let removed = GeoIpDatabaseRecord::delete(&appstate.pool).await?;
    appstate.geoip.reload_fallback_only();
    if removed {
        let locations = LocationPostures::all_with_postures(&appstate.pool).await?;
        policies_changed(locations);
        info!("Deleted uploaded Geo-IP database; reloaded fallback configuration");
    }
    Ok(ApiResponse::json(appstate.geoip.status(), StatusCode::OK))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams))]
pub struct GeoIpLookupQuery {
    /// IPv4 or IPv6 address to look up.
    pub ip: String,
}

/// Look up an IPv4 or IPv6 address using the active Geo-IP database and overrides
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/device-posture/geoip/lookup",
    tag = "device posture",
    params(GeoIpLookupQuery),
    responses(
        (status = 200, description = "Geo-IP lookup result.", body = ApiGeoIpLookup),
        (status = 400, description = "Invalid IP address query parameter.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn geoip_lookup(
    _admin: AdminRole,
    State(appstate): State<AppState>,
    Query(query): Query<GeoIpLookupQuery>,
) -> ApiResult {
    let trimmed = query.ip.trim();
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| WebError::BadRequest(format!("Invalid IP address: {trimmed}")))?;
    let outcome = appstate.geoip.lookup(ip);
    Ok(ApiResponse::json(
        ApiGeoIpLookup {
            ip: ip.to_string(),
            loaded: outcome.loaded,
            found: outcome.found,
            geo_ip: outcome.geo_ip,
        },
        StatusCode::OK,
    ))
}

#[cfg(test)]
mod tests {
    use super::{copy_name, sanitize_geoip_filename};
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn copy_names_fit() {
        assert_eq!(copy_name("Laptops"), "Laptops (copy)");
        let long = "n".repeat(64);
        let copy = copy_name(&long);
        assert_eq!(copy.chars().count(), 64);
        assert!(copy.ends_with(" (copy)"));
    }

    #[test]
    fn sanitize_filename_strips_paths_and_unsafe_chars() {
        let mut headers = HeaderMap::new();
        assert_eq!(sanitize_geoip_filename(&headers), "geoip.mmdb");
        headers.insert(
            "x-geoip-filename",
            HeaderValue::from_static("../../etc/GeoLite2-City.mmdb"),
        );
        assert_eq!(sanitize_geoip_filename(&headers), "GeoLite2-City.mmdb");
        headers.insert("x-geoip-filename", HeaderValue::from_static(".."));
        assert_eq!(sanitize_geoip_filename(&headers), "geoip.mmdb");
        // The web UI percent-encodes names (a header can't carry "–" or Cyrillic); decoded,
        // then the unsafe characters are dropped.
        headers.insert(
            "x-geoip-filename",
            HeaderValue::from_static("GeoLite2%E2%80%93City%20%D0%B3%2F..%2Fx.mmdb"),
        );
        assert_eq!(sanitize_geoip_filename(&headers), "x.mmdb");
        headers.insert(
            "x-geoip-filename",
            HeaderValue::from_static("GeoLite2%E2%80%93City%20%D0%B3.mmdb%"),
        );
        assert_eq!(sanitize_geoip_filename(&headers), "GeoLite2City.mmdb");
    }
}
