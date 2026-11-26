//! Admin REST API for RADIUS MFA settings and connectivity testing.

use std::{net::IpAddr, time::Duration};

use axum::{Json, extract::State, http::StatusCode};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
#[cfg(feature = "openapi")]
use xguard_common::db::models::radius::RadiusSettingsView;
use xguard_common::{
    db::models::radius::{RadiusSettings, RadiusUsernameFormat},
    secret::SecretStringWrapper,
};

use super::{ApiResponse, ApiResult};
#[cfg(feature = "openapi")]
use crate::handlers::ApiErrorResponse;
use crate::{
    AppState,
    auth::AdminRole,
    error::WebError,
    events::{ApiEvent, ApiEventType, ApiRequestContext},
    radius::client::{RadiusClientConfig, RadiusOutcome, RadiusServerConfig, authenticate},
};

/// Payload for `PUT /api/v1/settings/radius`.
#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpdateRadiusSettingsRequest {
    pub enabled: bool,
    pub web_login_enabled: bool,
    pub vpn_mfa_enabled: bool,
    pub primary_host: String,
    #[serde(default = "default_port")]
    pub primary_port: u16,
    /// Omit or leave empty to keep the existing primary shared secret.
    pub primary_secret: Option<String>,
    pub secondary_host: Option<String>,
    #[serde(default = "default_port")]
    pub secondary_port: u16,
    /// Omit or leave empty to keep the existing secondary shared secret.
    pub secondary_secret: Option<String>,
    #[serde(default)]
    pub clear_secondary_secret: bool,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_retries")]
    pub retries: u8,
    #[serde(default = "default_nas_identifier")]
    pub nas_identifier: String,
    pub nas_ip_address: Option<String>,
    #[serde(default)]
    pub username_format: RadiusUsernameFormat,
    #[serde(default)]
    pub push_enabled: bool,
    #[serde(default = "default_poll_interval")]
    pub push_poll_interval_secs: u32,
}

fn default_port() -> u16 {
    1812
}
fn default_timeout() -> u64 {
    3
}
fn default_retries() -> u8 {
    3
}
fn default_nas_identifier() -> String {
    "xguard".to_owned()
}
fn default_poll_interval() -> u32 {
    2
}

const MAX_RADIUS_HOST_LEN: usize = 255;
const MAX_RADIUS_SECRET_LEN: usize = 256;
const MAX_RADIUS_NAS_ID_LEN: usize = 255;

fn is_blocked_radius_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_link_local() || v4.is_unspecified())
        }
    }
}

fn validate_radius_host(host: &str, label: &str) -> Result<(), WebError> {
    if host.len() > MAX_RADIUS_HOST_LEN {
        return Err(WebError::BadRequest(format!(
            "{label} must be at most {MAX_RADIUS_HOST_LEN} characters"
        )));
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(WebError::BadRequest(format!(
            "{label} must not contain whitespace or control characters"
        )));
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("metadata.google.internal")
        || bare.eq_ignore_ascii_case("metadata.goog")
    {
        return Err(WebError::BadRequest(format!(
            "{label} cannot target cloud metadata endpoints"
        )));
    }
    if let Ok(ip) = bare.parse::<IpAddr>()
        && is_blocked_radius_ip(ip)
    {
        return Err(WebError::BadRequest(format!(
            "{label} cannot use a link-local or unspecified IP address"
        )));
    }
    Ok(())
}

fn validate_radius_secret(secret: &str, label: &str) -> Result<(), WebError> {
    if secret.len() > MAX_RADIUS_SECRET_LEN {
        return Err(WebError::BadRequest(format!(
            "{label} must be at most {MAX_RADIUS_SECRET_LEN} bytes"
        )));
    }
    Ok(())
}

/// Payload for `POST /api/v1/settings/radius/test`.
#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TestRadiusRequest {
    pub username: String,
    pub password: String,
    /// Optional overrides to test unsaved form values; falls back to stored settings.
    pub primary_host: Option<String>,
    pub primary_port: Option<u16>,
    pub primary_secret: Option<String>,
    pub secondary_host: Option<String>,
    pub secondary_port: Option<u16>,
    pub secondary_secret: Option<String>,
    pub timeout_secs: Option<u64>,
    pub retries: Option<u8>,
    pub nas_identifier: Option<String>,
    pub nas_ip_address: Option<String>,
}

/// Response from `POST /api/v1/settings/radius/test`.
#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TestRadiusResponse {
    /// `"accept"`, `"reject"`, or `"challenge"`.
    pub decision: &'static str,
    pub reply_message: Option<String>,
    pub challenge: bool,
}

/// Get RADIUS MFA settings (secrets are never returned).
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/settings/radius",
    tag = "settings",
    responses(
        (status = 200, description = "RADIUS MFA settings.", body = RadiusSettingsView),
        (status = 401, description = "Unauthorized.", body = ApiErrorResponse),
        (status = 403, description = "Admin access required.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn get_radius_settings(_admin: AdminRole, State(appstate): State<AppState>) -> ApiResult {
    let settings = RadiusSettings::get(&appstate.pool).await?;
    Ok(ApiResponse::json(settings.to_view(), StatusCode::OK))
}

/// Whether two RADIUS server addresses name the same server.
fn same_server(host: &str, port: u16, other_host: &str, other_port: u16) -> bool {
    port == other_port && host.trim().eq_ignore_ascii_case(other_host.trim())
}

const REENTER_PRIMARY_SECRET: &str = "Enter the primary shared secret again: a saved secret is \
    only used with the server it was saved for";
const REENTER_SECONDARY_SECRET: &str = "Enter the secondary shared secret (or the primary one) \
    again: a saved secret is only used with the server it was saved for";

/// Picks the secrets for an update. A secret left empty keeps the saved one, but only for the
/// server it was saved for: moving a server to another host or port needs the secret again, so
/// a changed address can't make Core use the saved secret with a host of the caller's choosing.
/// Returns the primary and the secondary secret (`None`: the secondary uses the primary one).
fn secrets_for_update(
    req: &UpdateRadiusSettingsRequest,
    existing: &RadiusSettings,
    primary_host: &str,
    secondary_host: Option<&str>,
) -> Result<(SecretStringWrapper, Option<SecretStringWrapper>), WebError> {
    let entered = |secret: Option<&str>| {
        secret
            .filter(|s| !s.is_empty())
            .map(SecretStringWrapper::from)
    };
    let entered_primary = entered(req.primary_secret.as_deref());
    let primary_secret = match &entered_primary {
        Some(secret) => secret.clone(),
        None => {
            let saved = !existing.primary_secret.expose_secret().is_empty();
            if saved
                && !primary_host.is_empty()
                && !same_server(
                    primary_host,
                    req.primary_port,
                    &existing.primary_host,
                    existing.primary_port,
                )
            {
                return Err(WebError::BadRequest(REENTER_PRIMARY_SECRET.into()));
            }
            existing.primary_secret.clone()
        }
    };

    let Some(secondary_host) = secondary_host else {
        return Ok((primary_secret, None));
    };
    if req.clear_secondary_secret {
        // The secondary will use the primary secret.
        let same = existing.secondary_host.as_deref().is_some_and(|host| {
            same_server(
                secondary_host,
                req.secondary_port,
                host,
                existing.secondary_port,
            )
        });
        if entered_primary.is_none() && !primary_secret.expose_secret().is_empty() && !same {
            return Err(WebError::BadRequest(REENTER_SECONDARY_SECRET.into()));
        }
        return Ok((primary_secret, None));
    }
    let secondary_secret = match entered(req.secondary_secret.as_deref()) {
        Some(secret) => Some(secret),
        None => {
            let same = existing.secondary_host.as_deref().is_some_and(|host| {
                same_server(
                    secondary_host,
                    req.secondary_port,
                    host,
                    existing.secondary_port,
                )
            });
            // Whatever is saved (its own secret, or the primary one it falls back to) was
            // saved for another server.
            let reuses_saved = existing.secondary_secret.is_some()
                || (entered_primary.is_none() && !primary_secret.expose_secret().is_empty());
            if !same && reuses_saved {
                return Err(WebError::BadRequest(REENTER_SECONDARY_SECRET.into()));
            }
            existing.secondary_secret.clone()
        }
    };
    Ok((primary_secret, secondary_secret))
}

/// Update RADIUS MFA settings.
#[cfg_attr(feature = "openapi", utoipa::path(
    put,
    path = "/api/v1/settings/radius",
    tag = "settings",
    request_body = UpdateRadiusSettingsRequest,
    responses(
        (status = 200, description = "RADIUS MFA settings updated.", body = RadiusSettingsView),
        (status = 400, description = "Invalid RADIUS configuration.", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized.", body = ApiErrorResponse),
        (status = 403, description = "Admin access required.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn update_radius_settings(
    _admin: AdminRole,
    context: ApiRequestContext,
    State(appstate): State<AppState>,
    Json(req): Json<UpdateRadiusSettingsRequest>,
) -> ApiResult {
    let existing = RadiusSettings::get(&appstate.pool).await?;

    let primary_host = req.primary_host.trim().to_owned();
    if !primary_host.is_empty() {
        validate_radius_host(&primary_host, "Primary RADIUS host")?;
    }
    if let Some(secret) = req.primary_secret.as_deref() {
        validate_radius_secret(secret, "Primary shared secret")?;
    }
    if let Some(secret) = req.secondary_secret.as_deref() {
        validate_radius_secret(secret, "Secondary shared secret")?;
    }
    let nas_identifier_trimmed = req.nas_identifier.trim();
    if nas_identifier_trimmed.len() > MAX_RADIUS_NAS_ID_LEN
        || nas_identifier_trimmed.chars().any(char::is_control)
    {
        return Err(WebError::BadRequest(format!(
            "NAS-Identifier must be at most {MAX_RADIUS_NAS_ID_LEN} printable characters"
        )));
    }
    if req.primary_port == 0 {
        return Err(WebError::BadRequest(
            "Primary port must be between 1 and 65535".into(),
        ));
    }
    if req.secondary_port == 0 {
        return Err(WebError::BadRequest(
            "Secondary port must be between 1 and 65535".into(),
        ));
    }
    if !(1..=30).contains(&req.timeout_secs) {
        return Err(WebError::BadRequest(
            "Timeout must be between 1 and 30 seconds".into(),
        ));
    }
    if !(1..=10).contains(&req.retries) {
        return Err(WebError::BadRequest(
            "Retries must be between 1 and 10".into(),
        ));
    }
    if !(1..=15).contains(&req.push_poll_interval_secs) {
        return Err(WebError::BadRequest(
            "Push poll interval must be between 1 and 15 seconds".into(),
        ));
    }

    let nas_ip_address = match req
        .nas_ip_address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            raw.parse::<IpAddr>()
                .map_err(|_| WebError::BadRequest("Invalid NAS IP address".into()))?,
        ),
        None => None,
    };

    let secondary_host = req
        .secondary_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(host) = secondary_host.as_deref() {
        validate_radius_host(host, "Secondary RADIUS host")?;
    }

    let (primary_secret, secondary_secret) =
        secrets_for_update(&req, &existing, &primary_host, secondary_host.as_deref())?;

    if req.enabled && (primary_host.is_empty() || primary_secret.expose_secret().is_empty()) {
        return Err(WebError::BadRequest(
            "Primary RADIUS host and shared secret are required when RADIUS MFA is enabled".into(),
        ));
    }

    let updated = RadiusSettings {
        enabled: req.enabled,
        web_login_enabled: req.web_login_enabled,
        vpn_mfa_enabled: req.vpn_mfa_enabled,
        primary_host,
        primary_port: req.primary_port,
        primary_secret,
        secondary_host,
        secondary_port: req.secondary_port,
        secondary_secret,
        timeout_secs: req.timeout_secs,
        retries: req.retries,
        nas_identifier: if req.nas_identifier.trim().is_empty() {
            "xguard".to_owned()
        } else {
            req.nas_identifier.trim().to_owned()
        },
        nas_ip_address,
        username_format: req.username_format,
        push_enabled: req.push_enabled,
        push_poll_interval_secs: req.push_poll_interval_secs,
    };

    updated.save(&appstate.pool).await?;

    appstate.emit_event(ApiEvent {
        context,
        event: Box::new(ApiEventType::RadiusSettingsUpdated {
            enabled: updated.enabled,
            web_login_enabled: updated.web_login_enabled,
            vpn_mfa_enabled: updated.vpn_mfa_enabled,
            primary_host: updated.primary_host.clone(),
        }),
    })?;

    Ok(ApiResponse::json(updated.to_view(), StatusCode::OK))
}

/// Send a test RADIUS Access-Request using submitted or stored server settings.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/settings/radius/test",
    tag = "settings",
    request_body = TestRadiusRequest,
    responses(
        (status = 200, description = "RADIUS server responded.", body = TestRadiusResponse),
        (status = 400, description = "Invalid request or missing RADIUS config.", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized.", body = ApiErrorResponse),
        (status = 403, description = "Admin access required.", body = ApiErrorResponse),
        (status = 502, description = "RADIUS server unreachable.", body = ApiErrorResponse),
    ),
    security(("cookie" = []), ("api_token" = []))
))]
pub async fn test_radius_settings(
    _admin: AdminRole,
    State(appstate): State<AppState>,
    Json(req): Json<TestRadiusRequest>,
) -> ApiResult {
    let username = req.username.trim();
    if username.is_empty() {
        return Err(WebError::BadRequest("Test username is required".into()));
    }

    let stored = RadiusSettings::get(&appstate.pool).await?;
    let primary_host = req
        .primary_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| stored.primary_host.clone(), str::to_owned);
    let primary_port = req.primary_port.unwrap_or(stored.primary_port);
    // A saved secret is only sent to the server it was saved for; testing another server needs
    // its secret in the request.
    let entered_primary = req
        .primary_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let primary_secret = match &entered_primary {
        Some(secret) => secret.clone(),
        None if same_server(
            &primary_host,
            primary_port,
            &stored.primary_host,
            stored.primary_port,
        ) =>
        {
            stored.primary_secret.expose_secret().to_owned()
        }
        None => return Err(WebError::BadRequest(REENTER_PRIMARY_SECRET.into())),
    };

    if primary_host.is_empty() || primary_secret.is_empty() {
        return Err(WebError::BadRequest(
            "Primary RADIUS host and shared secret are required to run a test".into(),
        ));
    }
    validate_radius_host(&primary_host, "Primary RADIUS host")?;
    validate_radius_secret(&primary_secret, "Primary shared secret")?;

    let secondary_host = req
        .secondary_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| stored.secondary_host.clone());
    if let Some(host) = secondary_host.as_deref() {
        validate_radius_host(host, "Secondary RADIUS host")?;
    }
    let secondary_port = req.secondary_port.unwrap_or(stored.secondary_port);
    let secondary_is_stored = secondary_host.as_deref().is_some_and(|host| {
        stored.secondary_host.as_deref().is_some_and(|stored_host| {
            same_server(host, secondary_port, stored_host, stored.secondary_port)
        })
    });
    let secondary_secret = match req.secondary_secret.as_deref().filter(|s| !s.is_empty()) {
        Some(secret) => Some(secret.to_owned()),
        None if secondary_is_stored => stored
            .secondary_secret
            .as_ref()
            .map(|s| s.expose_secret().to_owned()),
        None => None,
    };
    // Without its own secret the secondary uses the primary one, which must then be entered
    // here unless this is the saved secondary server.
    if secondary_host.is_some()
        && secondary_secret.is_none()
        && entered_primary.is_none()
        && !secondary_is_stored
    {
        return Err(WebError::BadRequest(REENTER_SECONDARY_SECRET.into()));
    }

    let nas_ip_address = match req.nas_ip_address.as_deref().map(str::trim) {
        Some("") => None,
        Some(raw) => Some(
            raw.parse::<IpAddr>()
                .map_err(|_| WebError::BadRequest("Invalid NAS IP address".into()))?,
        ),
        None => stored.nas_ip_address,
    };

    let cfg = RadiusClientConfig {
        primary: RadiusServerConfig {
            host: primary_host,
            port: primary_port,
            secret: SecretString::from(primary_secret.clone()),
        },
        secondary: secondary_host.map(|host| RadiusServerConfig {
            host,
            port: secondary_port,
            secret: SecretString::from(
                secondary_secret
                    .filter(|s| !s.is_empty())
                    .unwrap_or(primary_secret),
            ),
        }),
        timeout: Duration::from_secs(req.timeout_secs.unwrap_or(stored.timeout_secs).clamp(1, 30)),
        retries: req.retries.unwrap_or(stored.retries).clamp(1, 10),
        nas_identifier: req
            .nas_identifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or(stored.nas_identifier, str::to_owned),
        nas_ip_address,
    };

    match authenticate(&cfg, username, &req.password, None).await {
        Ok(RadiusOutcome::Accept { reply_message }) => Ok(ApiResponse::json(
            TestRadiusResponse {
                decision: "accept",
                reply_message,
                challenge: false,
            },
            StatusCode::OK,
        )),
        Ok(RadiusOutcome::Reject { reply_message }) => Ok(ApiResponse::json(
            TestRadiusResponse {
                decision: "reject",
                reply_message,
                challenge: false,
            },
            StatusCode::OK,
        )),
        Ok(RadiusOutcome::Challenge { reply_message, .. }) => Ok(ApiResponse::json(
            TestRadiusResponse {
                decision: "challenge",
                reply_message,
                challenge: true,
            },
            StatusCode::OK,
        )),
        Err(err) => Err(WebError::BadRequest(format!("RADIUS test failed: {err}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved() -> RadiusSettings {
        RadiusSettings {
            primary_host: "radius1.corp".into(),
            primary_port: 1812,
            primary_secret: SecretStringWrapper::from("primary-secret"),
            secondary_host: Some("radius2.corp".into()),
            secondary_port: 1812,
            secondary_secret: Some(SecretStringWrapper::from("secondary-secret")),
            ..RadiusSettings::default()
        }
    }

    fn request(
        primary: (&str, u16, &str),
        secondary: (&str, u16, &str),
    ) -> UpdateRadiusSettingsRequest {
        serde_json::from_value(serde_json::json!({
            "enabled": true,
            "web_login_enabled": true,
            "vpn_mfa_enabled": false,
            "primary_host": primary.0,
            "primary_port": primary.1,
            "primary_secret": primary.2,
            "secondary_host": secondary.0,
            "secondary_port": secondary.1,
            "secondary_secret": secondary.2,
            "clear_secondary_secret": false,
            "timeout_secs": 3,
            "retries": 3,
            "nas_identifier": "xguard",
            "nas_ip_address": null,
            "username_format": "username",
            "push_enabled": false,
            "push_poll_interval_secs": 2
        }))
        .unwrap()
    }

    fn update(req: &UpdateRadiusSettingsRequest) -> Result<(String, Option<String>), WebError> {
        let secondary =
            Some(req.secondary_host.as_deref().unwrap_or_default()).filter(|h| !h.is_empty());
        secrets_for_update(req, &saved(), req.primary_host.trim(), secondary).map(|(p, s)| {
            (
                p.expose_secret().to_owned(),
                s.map(|s| s.expose_secret().to_owned()),
            )
        })
    }

    #[test]
    fn saved_secrets_stay_with_their_servers() {
        // Unchanged servers keep their saved secrets.
        let req = request(("radius1.corp", 1812, ""), ("RADIUS2.corp", 1812, ""));
        assert_eq!(
            update(&req).unwrap(),
            ("primary-secret".into(), Some("secondary-secret".into()))
        );

        // A new primary host or port needs the secret again.
        for primary in [("evil.example", 1812, ""), ("radius1.corp", 1645, "")] {
            let req = request(primary, ("radius2.corp", 1812, ""));
            assert!(matches!(update(&req), Err(WebError::BadRequest(_))));
        }
        let req = request(
            ("evil.example", 1812, "new-secret"),
            ("radius2.corp", 1812, ""),
        );
        assert_eq!(update(&req).unwrap().0, "new-secret");

        // The same for the secondary.
        let req = request(("radius1.corp", 1812, ""), ("evil.example", 1812, ""));
        assert!(matches!(update(&req), Err(WebError::BadRequest(_))));
        let req = request(("radius1.corp", 1812, ""), ("radius2.corp", 1813, ""));
        assert!(matches!(update(&req), Err(WebError::BadRequest(_))));
        let req = request(("radius1.corp", 1812, ""), ("evil.example", 1812, "s2"));
        assert_eq!(update(&req).unwrap().1.as_deref(), Some("s2"));
    }

    #[test]
    fn a_moved_secondary_without_its_own_secret_needs_the_primary_one_again() {
        let mut req = request(("radius1.corp", 1812, ""), ("evil.example", 1812, ""));
        req.clear_secondary_secret = true;
        assert!(matches!(update(&req), Err(WebError::BadRequest(_))));
        // Entering the primary secret again is enough: the secondary falls back to it.
        req.primary_secret = Some("primary-secret".into());
        assert_eq!(update(&req).unwrap(), ("primary-secret".into(), None));
        // Clearing the secondary secret of an unchanged server is fine.
        let mut req = request(("radius1.corp", 1812, ""), ("radius2.corp", 1812, ""));
        req.clear_secondary_secret = true;
        assert_eq!(update(&req).unwrap(), ("primary-secret".into(), None));
    }

    #[test]
    fn same_server_compares_host_and_port() {
        assert!(same_server("Radius.Corp ", 1812, "radius.corp", 1812));
        assert!(!same_server("radius.corp", 1812, "radius.corp", 1813));
        assert!(!same_server("radius.corp.evil", 1812, "radius.corp", 1812));
    }

    #[test]
    fn validates_radius_hosts_and_secrets() {
        assert!(validate_radius_host("radius.corp.internal", "Primary").is_ok());
        assert!(validate_radius_host("10.0.1.50", "Primary").is_ok());
        assert!(validate_radius_host("127.0.0.1", "Primary").is_ok());
        assert!(validate_radius_host("[::1]", "Primary").is_ok());

        for blocked in [
            "169.254.169.254",
            "0.0.0.0",
            "fe80::1",
            "[fe80::1]",
            "::",
            "::ffff:169.254.169.254",
            "metadata.google.internal",
            "metadata.goog",
            "radius.local host",
            "radius\n.local",
        ] {
            assert!(
                validate_radius_host(blocked, "Primary").is_err(),
                "expected {blocked} to be rejected"
            );
        }
        assert!(validate_radius_host(&"a".repeat(256), "Primary").is_err());
        assert!(validate_radius_secret(&"s".repeat(256), "Secret").is_ok());
        assert!(validate_radius_secret(&"s".repeat(257), "Secret").is_err());
    }
}
