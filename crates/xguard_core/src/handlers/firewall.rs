//! Firewall rules API (admin only).
//!
//! Every change is audited and makes gateways re-check their policy; a gateway only receives a
//! new policy when its compiled revision actually changed.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde_json::json;
use sqlx::PgConnection;
use xguard_common::{
    db::{
        Id,
        models::{
            WireguardNetwork, device_posture::LocationPostures,
            gateway_firewall_status::GatewayFirewallStatus,
        },
    },
    firewall::{self, FirewallRule, FirewallRuleInput, SnatBinding, SnatBindingInput},
    gateway_event::GatewayCommand,
};

use super::{ApiResponse, ApiResult};
#[cfg(feature = "openapi")]
use crate::handlers::ApiErrorResponse;
use crate::{
    appstate::AppState,
    auth::{AdminRole, SessionInfo},
    error::WebError,
    events::{ApiEvent, ApiEventType, ApiRequestContext},
    location_management::allowed_peers::get_location_allowed_peers,
};

async fn affected_locations_for_rules(
    conn: &mut PgConnection,
    all_locations: bool,
    location_lists: &[&[Id]],
) -> Result<Vec<Id>, WebError> {
    if all_locations {
        let ids: Vec<Id> = sqlx::query_scalar(
            "SELECT id FROM wireguard_network \
             WHERE acl_enabled AND service_location_mode = 'disabled' ORDER BY id",
        )
        .fetch_all(&mut *conn)
        .await?;
        return Ok(ids);
    }
    let mut ids: Vec<Id> = location_lists
        .iter()
        .flat_map(|list| list.iter().copied())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

async fn posture_gateway_updates(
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
            continue;
        }
        let peers = get_location_allowed_peers(&location, &mut *conn).await?;
        commands.push(GatewayCommand::NetworkModified(location, peers));
    }
    Ok(commands)
}

async fn find_rule_with(conn: &mut PgConnection, id: Id) -> Result<FirewallRule, WebError> {
    FirewallRule::find_by_id(conn, id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("Firewall rule {id} not found")))
}

async fn find_rule(appstate: &AppState, id: Id) -> Result<FirewallRule, WebError> {
    FirewallRule::find_by_id(&appstate.pool, id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("Firewall rule {id} not found")))
}

/// List firewall rules in evaluation order
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/firewall/rule",
    tag = "firewall",
    responses(
        (status = 200, description = "All firewall rules, in evaluation order.", body = [FirewallRule]),
        (status = 401, description = "Session is missing or invalid.", body = ApiErrorResponse),
        (status = 403, description = "Requires admin privileges.", body = ApiErrorResponse),
    ),
    security(("cookie" = []))
))]
pub async fn list_firewall_rules(_admin: AdminRole, State(appstate): State<AppState>) -> ApiResult {
    let rules = FirewallRule::all(&appstate.pool).await?;
    Ok(ApiResponse::json(rules, StatusCode::OK))
}

/// Get a firewall rule
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/firewall/rule/{id}",
    tag = "firewall",
    params(("id" = Id, Path, description = "Rule ID")),
    responses(
        (status = 200, description = "The rule.", body = FirewallRule),
        (status = 404, description = "No such rule.", body = ApiErrorResponse),
    ),
    security(("cookie" = []))
))]
pub async fn get_firewall_rule(
    _admin: AdminRole,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult {
    let rule = find_rule(&appstate, id).await?;
    Ok(ApiResponse::json(rule, StatusCode::OK))
}

/// Create a firewall rule
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/firewall/rule",
    tag = "firewall",
    request_body = FirewallRuleInput,
    responses(
        (status = 201, description = "Rule created.", body = FirewallRule),
        (status = 400, description = "Invalid rule.", body = ApiErrorResponse),
    ),
    security(("cookie" = []))
))]
pub async fn create_firewall_rule(
    _admin: AdminRole,
    session: SessionInfo,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Json(input): Json<FirewallRuleInput>,
) -> ApiResult {
    let input = input.validate()?;
    let touches_postures = !input.postures.is_empty();
    let mut transaction = appstate.pool.begin().await?;
    let affected = if touches_postures {
        affected_locations_for_rules(&mut transaction, input.all_locations, &[&input.locations])
            .await?
    } else {
        Vec::new()
    };
    let before_postures = if touches_postures {
        LocationPostures::with_postures(&mut *transaction, &affected).await?
    } else {
        Vec::new()
    };
    let id = FirewallRule::create(&mut transaction, &input).await?;
    let mut gateway_commands = if touches_postures {
        posture_gateway_updates(&mut transaction, &affected, &before_postures).await?
    } else {
        Vec::new()
    };
    let rule = find_rule_with(&mut transaction, id).await?;
    transaction.commit().await?;
    info!(
        "User {} added firewall rule {} ({id})",
        session.user.username, rule.name
    );
    gateway_commands.push(GatewayCommand::FirewallRulesChanged);
    appstate.send_multiple_gateway_commands(gateway_commands);
    if touches_postures {
        crate::posture::worker::policies_changed(affected);
    }
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::FirewallRuleAdded { rule: rule.clone() }),
    })?;
    Ok(ApiResponse::json(rule, StatusCode::CREATED))
}

/// Replace a firewall rule
#[cfg_attr(feature = "openapi", utoipa::path(
    put,
    path = "/api/v1/firewall/rule/{id}",
    tag = "firewall",
    params(("id" = Id, Path, description = "Rule ID")),
    request_body = FirewallRuleInput,
    responses(
        (status = 200, description = "Rule updated.", body = FirewallRule),
        (status = 400, description = "Invalid rule.", body = ApiErrorResponse),
        (status = 404, description = "No such rule.", body = ApiErrorResponse),
    ),
    security(("cookie" = []))
))]
pub async fn update_firewall_rule(
    _admin: AdminRole,
    session: SessionInfo,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
    Json(input): Json<FirewallRuleInput>,
) -> ApiResult {
    let input = input.validate()?;
    let mut transaction = appstate.pool.begin().await?;
    let before = find_rule_with(&mut transaction, id).await?;
    let touches_postures = !before.postures.is_empty() || !input.postures.is_empty();
    let affected = if touches_postures {
        affected_locations_for_rules(
            &mut transaction,
            before.all_locations || input.all_locations,
            &[&before.locations, &input.locations],
        )
        .await?
    } else {
        Vec::new()
    };
    let before_postures = if touches_postures {
        LocationPostures::with_postures(&mut *transaction, &affected).await?
    } else {
        Vec::new()
    };
    FirewallRule::update(&mut transaction, id, &input).await?;
    let mut gateway_commands = if touches_postures {
        posture_gateway_updates(&mut transaction, &affected, &before_postures).await?
    } else {
        Vec::new()
    };
    let after = find_rule_with(&mut transaction, id).await?;
    transaction.commit().await?;
    info!(
        "User {} modified firewall rule {} ({id})",
        session.user.username, after.name
    );
    gateway_commands.push(GatewayCommand::FirewallRulesChanged);
    appstate.send_multiple_gateway_commands(gateway_commands);
    if touches_postures {
        crate::posture::worker::policies_changed(affected);
    }
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::FirewallRuleModified {
            before,
            after: after.clone(),
        }),
    })?;
    Ok(ApiResponse::json(after, StatusCode::OK))
}

/// Delete a firewall rule
#[cfg_attr(feature = "openapi", utoipa::path(
    delete,
    path = "/api/v1/firewall/rule/{id}",
    tag = "firewall",
    params(("id" = Id, Path, description = "Rule ID")),
    responses(
        (status = 200, description = "Rule deleted."),
        (status = 404, description = "No such rule.", body = ApiErrorResponse),
    ),
    security(("cookie" = []))
))]
pub async fn delete_firewall_rule(
    _admin: AdminRole,
    session: SessionInfo,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult {
    let mut transaction = appstate.pool.begin().await?;
    let rule = find_rule_with(&mut transaction, id).await?;
    let touches_postures = !rule.postures.is_empty();
    let affected = if touches_postures {
        affected_locations_for_rules(&mut transaction, rule.all_locations, &[&rule.locations])
            .await?
    } else {
        Vec::new()
    };
    let before_postures = if touches_postures {
        LocationPostures::with_postures(&mut *transaction, &affected).await?
    } else {
        Vec::new()
    };
    FirewallRule::delete(&mut *transaction, id).await?;
    let mut gateway_commands = if touches_postures {
        posture_gateway_updates(&mut transaction, &affected, &before_postures).await?
    } else {
        Vec::new()
    };
    transaction.commit().await?;
    info!(
        "User {} removed firewall rule {} ({id})",
        session.user.username, rule.name
    );
    gateway_commands.push(GatewayCommand::FirewallRulesChanged);
    appstate.send_multiple_gateway_commands(gateway_commands);
    if touches_postures {
        crate::posture::worker::policies_changed(affected);
    }
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::FirewallRuleRemoved { rule }),
    })?;
    Ok(ApiResponse::with_status(StatusCode::OK))
}

/// Show the policy a location's gateways enforce
///
/// The compiled form of the rules: which rules apply at the location, in order, and how many
/// addresses each one covers. Useful to check a change before relying on it.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/firewall/location/{id}/policy",
    tag = "firewall",
    params(("id" = Id, Path, description = "Location ID")),
    responses(
        (status = 200, description = "Compiled policy, or null when the location has none."),
        (status = 404, description = "No such location.", body = ApiErrorResponse),
    ),
    security(("cookie" = []))
))]
pub async fn location_firewall_policy(
    _admin: AdminRole,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult {
    let mut conn = appstate.pool.acquire().await?;
    let location = WireguardNetwork::find_by_id(&mut *conn, id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("Location {id} not found")))?;
    let Some(policy) = firewall::compile(&mut conn, &location).await? else {
        return Ok(ApiResponse::json(json!(null), StatusCode::OK));
    };
    let set_size = |set: Option<u32>| set.map(|s| policy.sets[s as usize].len());
    let rules: Vec<_> = policy
        .rules
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "action": rule.action,
                "source_ranges": set_size(rule.source),
                "destination_ranges": set_size(rule.destination),
                "protocols": rule.protocols,
                "ports": rule.ports.iter().map(|p| format!("{}-{}", p.start(), p.end())).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(ApiResponse::json(
        json!({
            "revision": policy.revision,
            "default_action": policy.default_action,
            "rules": rules,
            "snat_bindings": policy.snat.len(),
        }),
        StatusCode::OK,
    ))
}

/// Show what each gateway of a location enforces
///
/// Compares the revision of the location's compiled policy with what every gateway last
/// reported: whether it applied that revision, the error if it could not, and whether it has
/// firewall management turned off or withholds its peers because of a failure.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/firewall/location/{id}/status",
    tag = "firewall",
    params(("id" = Id, Path, description = "Location ID")),
    responses(
        (status = 200, description = "Expected revision and each gateway's report."),
        (status = 404, description = "No such location.", body = ApiErrorResponse),
    ),
    security(("cookie" = []))
))]
pub async fn location_firewall_status(
    _admin: AdminRole,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult {
    let mut conn = appstate.pool.acquire().await?;
    let location = WireguardNetwork::find_by_id(&mut *conn, id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("Location {id} not found")))?;
    let expected = firewall::compile(&mut conn, &location)
        .await?
        .map(|policy| policy.revision);
    let gateways = GatewayFirewallStatus::for_location(&mut *conn, id).await?;
    let gateways: Vec<_> = gateways
        .into_iter()
        .map(|gateway| {
            let state = firewall_state(&gateway, expected.as_deref());
            json!({
                "gateway_id": gateway.gateway_id,
                "gateway_name": gateway.gateway_name,
                "connected": gateway.connected,
                "state": state,
                "applied_revision": gateway.applied_revision,
                "requested_revision": gateway.requested_revision,
                "error": gateway.error,
                "management_disabled": gateway.management_disabled,
                "peers_withheld": gateway.peers_withheld,
                "reported_at": gateway.reported_at,
            })
        })
        .collect();
    Ok(ApiResponse::json(
        json!({ "expected_revision": expected, "gateways": gateways }),
        StatusCode::OK,
    ))
}

/// One word for what a gateway's firewall is doing, worst first.
fn firewall_state(gateway: &GatewayFirewallStatus, expected: Option<&str>) -> &'static str {
    if gateway.reported_at.is_none() {
        "unknown"
    } else if gateway.management_disabled {
        "disabled"
    } else if gateway.error.is_some() {
        "failed"
    } else if gateway.applied_revision.as_deref() == expected {
        "enforced"
    } else {
        // The gateway has not caught up with the latest change yet.
        "pending"
    }
}

/// Body of a SNAT binding update.
#[derive(serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SnatPublicIp {
    pub public_ip: String,
}

/// List SNAT bindings
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/firewall/snat",
    tag = "firewall",
    responses((status = 200, description = "All SNAT bindings.", body = [SnatBinding])),
    security(("cookie" = []))
))]
pub async fn list_snat_bindings(_admin: AdminRole, State(appstate): State<AppState>) -> ApiResult {
    let bindings = SnatBinding::all(&appstate.pool).await?;
    Ok(ApiResponse::json(bindings, StatusCode::OK))
}

/// Add a SNAT binding
///
/// Traffic from the user's devices at the location leaves the gateway with `public_ip`.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/firewall/snat",
    tag = "firewall",
    request_body = SnatBindingInput,
    responses(
        (status = 201, description = "Binding created.", body = SnatBinding),
        (status = 400, description = "Invalid or duplicate binding.", body = ApiErrorResponse),
    ),
    security(("cookie" = []))
))]
pub async fn create_snat_binding(
    _admin: AdminRole,
    session: SessionInfo,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Json(input): Json<SnatBindingInput>,
) -> ApiResult {
    let binding = SnatBinding::create(&appstate.pool, &input).await?;
    info!(
        "User {} added SNAT to {} for user {} at location {}",
        session.user.username, binding.public_ip, binding.user_id, binding.location_id
    );
    appstate.send_gateway_command(GatewayCommand::FirewallRulesChanged);
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::UserSnatBindingAdded {
            binding: binding.clone(),
        }),
    })?;
    Ok(ApiResponse::json(binding, StatusCode::CREATED))
}

/// Change a SNAT binding's public address
#[cfg_attr(feature = "openapi", utoipa::path(
    put,
    path = "/api/v1/firewall/snat/{id}",
    tag = "firewall",
    params(("id" = Id, Path, description = "Binding ID")),
    request_body = SnatPublicIp,
    responses(
        (status = 200, description = "Binding updated.", body = SnatBinding),
        (status = 400, description = "Invalid address.", body = ApiErrorResponse),
        (status = 404, description = "No such binding.", body = ApiErrorResponse),
    ),
    security(("cookie" = []))
))]
pub async fn update_snat_binding(
    _admin: AdminRole,
    session: SessionInfo,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
    Json(body): Json<SnatPublicIp>,
) -> ApiResult {
    let before = SnatBinding::find_by_id(&appstate.pool, id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("SNAT binding {id} not found")))?;
    let after = SnatBinding::set_public_ip(&appstate.pool, id, &body.public_ip).await?;
    info!(
        "User {} changed SNAT binding {id} to {}",
        session.user.username, after.public_ip
    );
    appstate.send_gateway_command(GatewayCommand::FirewallRulesChanged);
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::UserSnatBindingModified {
            before,
            after: after.clone(),
        }),
    })?;
    Ok(ApiResponse::json(after, StatusCode::OK))
}

/// Delete a SNAT binding
#[cfg_attr(feature = "openapi", utoipa::path(
    delete,
    path = "/api/v1/firewall/snat/{id}",
    tag = "firewall",
    params(("id" = Id, Path, description = "Binding ID")),
    responses(
        (status = 200, description = "Binding deleted."),
        (status = 404, description = "No such binding.", body = ApiErrorResponse),
    ),
    security(("cookie" = []))
))]
pub async fn delete_snat_binding(
    _admin: AdminRole,
    session: SessionInfo,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult {
    let binding = SnatBinding::find_by_id(&appstate.pool, id)
        .await?
        .ok_or_else(|| WebError::ObjectNotFound(format!("SNAT binding {id} not found")))?;
    SnatBinding::delete(&appstate.pool, id).await?;
    info!("User {} removed SNAT binding {id}", session.user.username);
    appstate.send_gateway_command(GatewayCommand::FirewallRulesChanged);
    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::UserSnatBindingRemoved { binding }),
    })?;
    Ok(ApiResponse::with_status(StatusCode::OK))
}
