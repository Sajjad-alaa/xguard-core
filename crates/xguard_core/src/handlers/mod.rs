use std::net::{IpAddr, SocketAddr};

use axum::{
    Json,
    extract::{ConnectInfo, FromRef, FromRequestParts},
    http::{HeaderName, StatusCode, header::FORWARDED, request::Parts},
    response::{IntoResponse, Response},
};
use axum_extra::{TypedHeader, headers::UserAgent};
use ipnetwork::{IpNetwork, IpNetworkError};
use serde_json::{Value, json};
use sqlx::PgPool;
use webauthn_rs::prelude::RegisterPublicKeyCredential;
use xguard_common::{
    config::{SERVER_CONFIG, server_config},
    db::{
        Id, NoId,
        models::{Device, User},
    },
    types::user_info::UserInfo,
};
use xguard_static_ip::error::StaticIpError;

use crate::{
    appstate::AppState, auth::SessionInfo, db::WebHook, error::WebError, events::ApiRequestContext,
};

pub(crate) mod activity_log;
pub(crate) mod api_tokens;
pub mod app_info;
pub mod auth;
pub(crate) mod client_downloads;
pub(crate) mod client_settings;
pub mod component_setup;
pub mod core_certs;
pub(crate) mod device_limits;
pub(crate) mod device_posture;
pub(crate) mod directory;
pub mod dirsync;
pub(crate) mod firewall;
pub(crate) mod forward_auth;
pub mod gateway;
pub(crate) mod group;
pub(crate) mod location_stats;
pub(crate) mod log_stream;
pub mod mail;
pub(crate) mod mfa_flow;
pub mod network_devices;
pub mod openid_clients;
pub mod openid_flow;
pub(crate) mod pagination;
pub(crate) mod provisioning;
pub mod proxy;
pub mod radius;
pub(crate) mod reserved;
pub mod resource_display;
pub mod session_info;
pub mod settings;
pub(crate) mod ssh_authorized_keys;
pub(crate) mod sso;
pub(crate) mod static_ips;
pub(crate) mod support;
pub(crate) mod updates;
pub mod user;
pub(crate) mod webhooks;
pub mod wireguard;
pub mod worker;
pub(crate) mod yubikey;

/// Machine-readable error code.
///
/// - `network_full`: the location has no free IP address left for another device.
/// - `user_groups_not_synced`: the groups of an externally authenticated user are not synced yet.
/// - `license_limit_reached`: the user limit of the license has been reached.
/// - `cert_missing_cert_pem`: `cert_pem` is missing.
/// - `cert_missing_key_pem`: `key_pem` is missing.
/// - `cert_invalid_cert_or_key`: the certificate or the private key is not valid PEM.
/// - `cert_invalid_validity_period`: the validity period of the certificate cannot be used.
/// - `cert_expired`: the certificate has expired.
/// - `cert_not_yet_valid`: the certificate is not valid yet.
/// - `cert_parse_error`: the certificate could not be parsed.
/// - `smtp_not_configured`: SMTP settings are empty.
/// - `mail_send_failed`: the message could not be sent.
/// - `reauth_required`: confirm the password or an authenticator code first
///   (`POST /api/v1/auth/reauth`).
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WebErrorCode {
    NetworkFull,
    UserGroupsNotSynced,
    LicenseLimitReached,
    DeviceLimitReached,
    CertMissingCertPem,
    CertMissingKeyPem,
    CertInvalidCertOrKey,
    CertInvalidValidityPeriod,
    CertExpired,
    CertNotYetValid,
    CertParseError,
    SmtpNotConfigured,
    MailSendFailed,
    ReauthRequired,
}

/// Body returned with error responses.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ApiErrorResponse {
    /// Human-readable error message.
    pub msg: String,
    /// Machine-readable error code, returned for selected errors.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub code: Option<WebErrorCode>,
}

pub static SESSION_COOKIE_NAME: &str = "xguard_session";
pub(crate) static SIGN_IN_COOKIE_NAME: &str = "xguard_sign_in";
pub(crate) const SIGN_IN_COOKIE_MAX_AGE: time::Duration = time::Duration::minutes(10);

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

#[must_use]
pub fn is_trusted_proxy(peer_ip: IpAddr, trusted_proxies: &[IpNetwork]) -> bool {
    if trusted_proxies.is_empty() {
        peer_ip.is_loopback()
    } else {
        trusted_proxies.iter().any(|net| net.contains(peer_ip))
    }
}

/// The client address of a request from `peer_ip`: the rightmost `Forwarded` (or, without it,
/// `X-Forwarded-For`) address when the peer is a trusted proxy (see [`is_trusted_proxy`]), the
/// peer itself otherwise. `None` when a trusted proxy sent an unparsable header.
#[must_use]
pub fn client_ip(
    peer_ip: IpAddr,
    headers: &axum::http::HeaderMap,
    trusted_proxies: &[IpNetwork],
) -> Option<IpAddr> {
    if !is_trusted_proxy(peer_ip, trusted_proxies) {
        return Some(peer_ip);
    }
    if headers.contains_key(FORWARDED) {
        client_ip::rightmost_forwarded(headers).ok()
    } else if headers.contains_key(X_FORWARDED_FOR) {
        client_ip::rightmost_x_forwarded_for(headers).ok()
    } else {
        Some(peer_ip)
    }
}

/// Rate-limiter key: the client address as [`ClientIpAddr`] sees it (forwarding headers are
/// trusted only from trusted proxies, unlike `SmartIpKeyExtractor`), with IPv6 clients grouped
/// by /64, since one host usually controls a whole /64.
#[derive(Clone, Copy, Debug, Default)]
pub struct TrustedClientIpKeyExtractor;

impl tower_governor::key_extractor::KeyExtractor for TrustedClientIpKeyExtractor {
    type Key = IpAddr;

    fn extract<T>(
        &self,
        req: &axum::http::Request<T>,
    ) -> Result<Self::Key, tower_governor::GovernorError> {
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip())
            .ok_or(tower_governor::GovernorError::UnableToExtractKey)?;
        let trusted = SERVER_CONFIG
            .get()
            .map_or(&[][..], |cfg| cfg.trusted_proxies.as_slice());
        client_ip(peer, req.headers(), trusted)
            .map(ip_bucket)
            .ok_or(tower_governor::GovernorError::UnableToExtractKey)
    }
}

/// Groups IPv6 addresses by /64 (IPv4 and IPv4-mapped addresses stay as they are), for rate
/// limits and throttles: a client rotating addresses within its /64 is still one client.
#[must_use]
pub fn ip_bucket(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(std::net::Ipv6Addr::from(
                v6.to_bits() & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000,
            )),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Extracts client IP address from `ConnectInfo`. Reads "forwarded" / "x-forwarded-for"
/// headers only when the peer socket belongs to a configured trusted proxy (or loopback if
/// `trusted_proxies` is empty).
pub struct ClientIpAddr(pub IpAddr);

impl<S> FromRequestParts<S> for ClientIpAddr
where
    S: Send + Sync,
{
    type Rejection = WebError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let ConnectInfo(socket_addr) = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .map_err(|_| WebError::ClientIpError)?;
        let peer_ip = socket_addr.ip();
        let trusted_proxies = SERVER_CONFIG
            .get()
            .map_or(&[][..], |cfg| cfg.trusted_proxies.as_slice());

        let ip_addr =
            client_ip(peer_ip, &parts.headers, trusted_proxies).ok_or(WebError::ClientIpError)?;
        Ok(Self(ip_addr))
    }
}

pub(crate) fn cookie_domain() -> Option<String> {
    server_config().cookie_domain.clone().or_else(|| {
        let settings = xguard_common::db::models::Settings::get_current_settings();
        settings
            .cookie_domain()
            .map_err(|err| {
                warn!("Failed to derive cookie domain: {err}");
            })
            .ok()
    })
}

#[derive(Default)]
pub struct ApiResponse {
    json: Value,
    status: StatusCode,
}

impl ApiResponse {
    /// Build a new [`ApiResponse`].
    #[must_use]
    pub fn new(json: Value, status: StatusCode) -> Self {
        Self { json, status }
    }

    /// Response with `json` set to "{}", and a status code.
    #[must_use]
    pub fn with_status(status: StatusCode) -> Self {
        Self {
            json: Value::Object(serde_json::Map::new()),
            status,
        }
    }

    /// Response with serializable value for JSON, and a status code.
    #[must_use]
    pub fn json<T: serde::Serialize>(value: T, status: StatusCode) -> Self {
        let json = serde_json::to_value(value).expect("Failed to convert value to JSON");
        Self { json, status }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiResponseCode {
    LicenseReactivated,
}

impl From<ApiResponseCode> for ApiResponse {
    fn from(code: ApiResponseCode) -> Self {
        match code {
            ApiResponseCode::LicenseReactivated => Self::new(
                json!({"code": ApiResponseCode::LicenseReactivated}),
                StatusCode::OK,
            ),
        }
    }
}

impl From<WebError> for ApiResponse {
    fn from(web_error: WebError) -> Self {
        match web_error {
            WebError::ObjectNotFound(msg) => Self::new(json!({"msg": msg}), StatusCode::NOT_FOUND),
            WebError::ObjectAlreadyExists(msg) => {
                Self::new(json!({"msg": msg}), StatusCode::CONFLICT)
            }
            WebError::Authorization(msg) => {
                error!(msg);
                Self::new(json!({"msg": msg}), StatusCode::UNAUTHORIZED)
            }
            WebError::Authentication => Self::with_status(StatusCode::UNAUTHORIZED),
            WebError::Forbidden(msg) => {
                error!(msg);
                Self::new(json!({"msg": msg}), StatusCode::FORBIDDEN)
            }
            WebError::DbError(_)
            | WebError::Grpc(_)
            | WebError::WebauthnRegistration(_)
            | WebError::Serialization(_)
            | WebError::ModelError(_)
            | WebError::Email(_)
            | WebError::ClientIpError
            | WebError::ApiEventChannelError(_)
            | WebError::UrlParseError(_)
            | WebError::CertificateError(_) => {
                error!("{web_error}");
                Self::new(
                    json!({"msg": "Internal server error"}),
                    StatusCode::INTERNAL_SERVER_ERROR,
                )
            }
            WebError::StaticIpError(err) => match err {
                StaticIpError::InvalidIpAssignment(err) => {
                    Self::new(json!({"msg": err.to_string()}), StatusCode::BAD_REQUEST)
                }
                StaticIpError::NetworkNotFound(_) | StaticIpError::DeviceNotInNetwork(_, _) => {
                    error!("{err}");
                    Self::new(json!({"msg": err.to_string()}), StatusCode::BAD_REQUEST)
                }
                StaticIpError::SqlxError(_) => {
                    error!("{err}");
                    Self::new(
                        json!({"msg": "Internal server error"}),
                        StatusCode::INTERNAL_SERVER_ERROR,
                    )
                }
            },
            WebError::Http(status) => {
                error!("{status}");
                Self::new(
                    json!({"msg": status.canonical_reason().unwrap_or_default()}),
                    status,
                )
            }
            WebError::TooManyLoginAttempts => Self::new(
                json!({"msg": "Too many login attempts"}),
                StatusCode::TOO_MANY_REQUESTS,
            ),
            WebError::PubkeyValidation(msg)
            | WebError::PubkeyExists(msg)
            | WebError::BadRequest(msg) => {
                error!(msg);
                Self::new(json!({"msg": msg}), StatusCode::BAD_REQUEST)
            }
            WebError::NetworkFull(msg) => {
                warn!(msg);
                Self::new(
                    json!({"msg": msg, "code": WebErrorCode::NetworkFull}),
                    StatusCode::BAD_REQUEST,
                )
            }
            WebError::UserGroupsNotSynced(msg) => {
                warn!(msg);
                Self::new(
                    json!({"msg": msg, "code": WebErrorCode::UserGroupsNotSynced}),
                    StatusCode::UNAUTHORIZED,
                )
            }
            WebError::LicenseLimitReached(msg) => {
                warn!(msg);
                Self::new(
                    json!({"msg": msg, "code": WebErrorCode::LicenseLimitReached}),
                    StatusCode::FORBIDDEN,
                )
            }
            WebError::DeviceLimitReached(limit) => {
                let msg = format!("Maximum number of registered devices ({limit}) reached.");
                warn!("{msg}");
                Self::new(
                    json!({"msg": msg, "code": WebErrorCode::DeviceLimitReached, "limit": limit}),
                    StatusCode::FORBIDDEN,
                )
            }
            WebError::CertMissingCertPem => Self::new(
                json!({"msg": web_error.to_string(), "code": WebErrorCode::CertMissingCertPem}),
                StatusCode::BAD_REQUEST,
            ),
            WebError::CertMissingKeyPem => Self::new(
                json!({"msg": web_error.to_string(), "code": WebErrorCode::CertMissingKeyPem}),
                StatusCode::BAD_REQUEST,
            ),
            WebError::CertInvalidCertOrKey => Self::new(
                json!({"msg": web_error.to_string(), "code": WebErrorCode::CertInvalidCertOrKey}),
                StatusCode::BAD_REQUEST,
            ),
            WebError::CertInvalidValidityPeriod => Self::new(
                json!({"msg": web_error.to_string(), "code": WebErrorCode::CertInvalidValidityPeriod}),
                StatusCode::BAD_REQUEST,
            ),
            WebError::CertExpired => Self::new(
                json!({"msg": web_error.to_string(), "code": WebErrorCode::CertExpired}),
                StatusCode::BAD_REQUEST,
            ),
            WebError::CertNotYetValid => Self::new(
                json!({"msg": web_error.to_string(), "code": WebErrorCode::CertNotYetValid}),
                StatusCode::BAD_REQUEST,
            ),
            WebError::CertParseError(msg) => {
                warn!(msg);
                Self::new(
                    json!({"msg": msg, "code": WebErrorCode::CertParseError}),
                    StatusCode::BAD_REQUEST,
                )
            }
            WebError::ReauthRequired => Self::new(
                json!({"msg": web_error.to_string(), "code": WebErrorCode::ReauthRequired}),
                StatusCode::FORBIDDEN,
            ),
            WebError::SmtpNotConfigured => Self::new(
                json!({"msg": web_error.to_string(), "code": WebErrorCode::SmtpNotConfigured}),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            WebError::MailSendFailed => Self::new(
                json!({"msg": web_error.to_string(), "code": WebErrorCode::MailSendFailed}),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            WebError::TemplateError(err) => {
                error!("Template error: {err}");
                Self::new(
                    json!({"msg": "Internal server error"}),
                    StatusCode::INTERNAL_SERVER_ERROR,
                )
            }
            WebError::IpNetwork(err) => {
                let msg = match err {
                    IpNetworkError::InvalidAddr(msg) | IpNetworkError::InvalidCidrFormat(msg) => {
                        msg
                    }
                    IpNetworkError::InvalidPrefix => String::from("invalid prefix"),
                    _ => String::from("unknown error"),
                };
                warn!(msg);
                Self::new(json!({"msg": msg}), StatusCode::BAD_REQUEST)
            }
        }
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        ApiResponse::from(self).into_response()
    }
}

impl IntoResponse for ApiResponse {
    fn into_response(self) -> Response {
        let mut response = Json(self.json).into_response();
        *response.status_mut() = self.status;
        response
    }
}

pub type ApiResult = Result<ApiResponse, WebError>;

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Auth {
    username: String,
    password: String,
}

impl Auth {
    #[must_use]
    pub fn new<S: Into<String>>(username: S, password: S) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthTotp {
    pub secret: String,
}

impl AuthTotp {
    #[must_use]
    pub fn new<S: Into<String>>(secret: S) -> Self {
        Self {
            secret: secret.into(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthCode {
    code: String,
}

impl AuthCode {
    #[must_use]
    pub fn new<S: Into<String>>(code: S) -> Self {
        Self { code: code.into() }
    }
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GroupInfo {
    pub id: Id,
    pub name: String,
    pub members: Vec<String>,
    pub vpn_locations: Vec<String>,
    pub is_admin: bool,
}

impl GroupInfo {
    #[must_use]
    pub fn new<S: Into<String>>(
        id: Id,
        name: S,
        members: Vec<String>,
        vpn_locations: Vec<String>,
        is_admin: bool,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            members,
            vpn_locations,
            is_admin,
        }
    }
}

/// Dedicated `GroupInfo` variant for group modification operations.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EditGroupInfo {
    pub name: String,
    pub members: Vec<String>,
    pub is_admin: bool,
}

impl EditGroupInfo {
    #[must_use]
    pub fn new<S: Into<String>>(name: S, members: Vec<String>, is_admin: bool) -> Self {
        Self {
            name: name.into(),
            members,
            is_admin,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Username {
    pub username: String,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AddUserData {
    pub username: String,
    pub last_name: String,
    pub first_name: String,
    pub email: String,
    pub phone: Option<String>,
    pub password: Option<String>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct StartEnrollmentRequest {
    #[serde(default)]
    pub send_enrollment_notification: bool,
    pub email: Option<String>,
    pub token_expiration_time: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PasswordChangeSelf {
    pub old_password: String,
    pub new_password: String,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PasswordChange {
    pub new_password: String,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WebAuthnRegistration {
    pub name: String,
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub rpkc: RegisterPublicKeyCredential,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RecoveryCode {
    code: String,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RecoveryCodes {
    codes: Option<Vec<String>>,
}

impl RecoveryCodes {
    #[must_use]
    pub fn new(codes: Option<Vec<String>>) -> Self {
        Self { codes }
    }
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WebHookData {
    pub url: String,
    pub description: String,
    pub token: String,
    pub enabled: bool,
    pub on_user_created: bool,
    pub on_user_deleted: bool,
    pub on_user_modified: bool,
    pub on_hwkey_provision: bool,
}

impl From<WebHookData> for WebHook {
    fn from(data: WebHookData) -> Self {
        Self {
            id: NoId,
            url: data.url,
            description: data.description,
            token: data.token,
            enabled: data.enabled,
            on_user_created: data.on_user_created,
            on_user_deleted: data.on_user_deleted,
            on_user_modified: data.on_user_modified,
            on_hwkey_provision: data.on_hwkey_provision,
        }
    }
}

/// Return type needed for knowing if a user came from OpenID flow.
/// If so, fill in the optional URL field to redirect him later.
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthResponse {
    pub user: UserInfo,
    pub url: Option<String>,
}

/// Try to fetch [`User`] if the username is of the currently logged in user, or
/// the logged in user is an admin.
pub async fn user_for_admin_or_self(
    pool: &PgPool,
    session: &SessionInfo,
    username: &str,
) -> Result<User<Id>, WebError> {
    if session.user.username == username || session.is_admin {
        debug!(
            "The user meets one or both of these conditions: \
            1) the user from the current session has admin privileges, \
            2) the user performs this operation on themself."
        );
        if let Some(user) = User::find_by_username(pool, username).await? {
            debug!("User {} has been found in database.", user.username);
            Ok(user)
        } else {
            debug!("User with {username} does not exist in database.");
            Err(WebError::ObjectNotFound(format!(
                "user {username} not found"
            )))
        }
    } else {
        debug!(
            "User from the current session doesn't have enough privileges to do this operation."
        );
        Err(WebError::Forbidden("requires privileged access"))
    }
}

/// Try to fetch [`Device'] if the device.id is of the currently logged in user, or
/// the logged in user is an admin.
pub async fn device_for_admin_or_self<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    session: &SessionInfo,
    id: Id,
) -> Result<Device<Id>, WebError> {
    let fetch = if session.is_admin {
        Device::find_by_id(executor, id).await
    } else {
        Device::find_by_id_and_username(executor, id, &session.user.username).await
    }?;

    match fetch {
        Some(device) => Ok(device),
        None => Err(WebError::ObjectNotFound(format!(
            "device id {id} not found"
        ))),
    }
}

/// Validate name provided by user
#[must_use]
pub fn validate_name(name: &str) -> bool {
    xguard_common::names::is_safe_name(name)
}

impl<S> FromRequestParts<S> for ApiRequestContext
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = WebError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let TypedHeader(user_agent) = TypedHeader::<UserAgent>::from_request_parts(parts, state)
            .await
            .map_err(|_| WebError::BadRequest("Missing UserAgent header".to_owned()))?;
        let ClientIpAddr(ip_addr) = ClientIpAddr::from_request_parts(parts, state)
            .await
            .map_err(|_| WebError::BadRequest("Missing client IP".to_owned()))?;
        let session = if let Some(cached) = parts.extensions.get::<SessionInfo>() {
            cached.clone()
        } else {
            SessionInfo::from_request_parts(parts, state).await?
        };

        // Store session info into request extensions so future extractors can use it
        parts.extensions.insert(session.clone());
        Ok(Self::new(
            session.user.id,
            session.user.username,
            ip_addr,
            user_agent.to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::is_trusted_proxy;

    #[test]
    fn test_is_trusted_proxy() {
        let loopback_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let loopback_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let remote: IpAddr = "203.0.113.5".parse().unwrap();
        let proxy: IpAddr = "10.10.0.4".parse().unwrap();

        // Empty list trusts loopback only.
        assert!(is_trusted_proxy(loopback_v4, &[]));
        assert!(is_trusted_proxy(loopback_v6, &[]));
        assert!(!is_trusted_proxy(remote, &[]));

        // Configured list restricts trust strictly to the configured CIDRs.
        let configured = ["10.10.0.0/24".parse().unwrap()];
        assert!(is_trusted_proxy(proxy, &configured));
        assert!(!is_trusted_proxy(loopback_v4, &configured));
        assert!(!is_trusted_proxy(remote, &configured));
    }
}

#[cfg(test)]
mod client_ip_tests {
    use std::net::{IpAddr, SocketAddr};

    use axum::{extract::ConnectInfo, http::Request};
    use tower_governor::key_extractor::KeyExtractor;

    use super::{TrustedClientIpKeyExtractor, ip_bucket};

    fn request(peer: &str, forwarded_for: Option<&str>) -> Request<()> {
        let mut builder = Request::builder().uri("/api/v1/auth");
        if let Some(value) = forwarded_for {
            builder = builder.header("x-forwarded-for", value);
        }
        let mut req = builder.body(()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        req
    }

    /// Attack: a client sends a new `X-Forwarded-For` with every request to get a fresh
    /// rate-limit bucket. Only a trusted proxy's header counts.
    #[test]
    fn rate_limit_key_ignores_spoofed_forwarding_headers() {
        let extractor = TrustedClientIpKeyExtractor;
        let spoofed = request("203.0.113.9:5555", Some("198.51.100.1"));
        assert_eq!(
            extractor.extract(&spoofed).unwrap(),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        // From a trusted proxy (loopback when none are configured) the rightmost entry counts.
        let proxied = request("127.0.0.1:5555", Some("10.9.9.9, 198.51.100.1"));
        assert_eq!(
            extractor.extract(&proxied).unwrap(),
            "198.51.100.1".parse::<IpAddr>().unwrap()
        );
        // IPv6 clients share a bucket per /64.
        let v6 = request("[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:443", None);
        assert_eq!(
            extractor.extract(&v6).unwrap(),
            "2001:db8:1:2::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            ip_bucket("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }
}
