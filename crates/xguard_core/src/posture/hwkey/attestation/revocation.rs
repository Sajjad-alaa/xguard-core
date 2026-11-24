//! Google's Android attestation revocation status list
//! (<https://android.googleapis.com/attestation/status>), as an optional, cached and
//! offline-tolerant check of Android Key Attestation chains.
//!
//! - One background task ([`run`]) fetches the list at start and then once a day (an hour after
//!   a failed fetch), over HTTPS only (HTTP only to loopback, for tests), without following
//!   redirects, with a size cap. The last good list stays in memory when a fetch fails.
//! - Fail-open when the list is unavailable: registration is not refused because Google cannot
//!   be reached (a warning is logged); fail-closed for listed serials: a chain with a revoked or
//!   suspended certificate is refused ([`check_serials`]).
//! - After each refresh, already verified keys whose stored chain serials are listed are
//!   marked `failed` (one query to find them, one to update), so a later revocation also
//!   reaches devices that registered before it.
//! - An empty URL turns the check off.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use serde::Deserialize;
use sqlx::PgPool;
use xguard_common::db::Id;

/// The default location of the list.
pub const DEFAULT_STATUS_URL: &str = "https://android.googleapis.com/attestation/status";
/// How often a good list is refreshed.
pub const REFRESH_PERIOD: Duration = Duration::from_hours(24);
/// How long to wait after a failed fetch.
pub const RETRY_PERIOD: Duration = Duration::from_hours(1);
/// The list is a few hundred kilobytes today; refuse anything far larger.
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
/// At most this many entries are kept.
const MAX_ENTRIES: usize = 2_000_000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest serial number accepted from the list (20 octets in hex, per RFC 5280).
const MAX_SERIAL_HEX: usize = 40;

/// Serial numbers (lowercase hex, no leading zeros) and their status (`REVOKED`,
/// `SUSPENDED`, ...).
pub type StatusEntries = HashMap<String, String>;

/// The list currently in use (`None` until the first good fetch).
static LIST: RwLock<Option<Arc<StatusEntries>>> = RwLock::new(None);

#[derive(Debug, thiserror::Error)]
pub enum StatusListError {
    #[error("the status list URL must use https (or http to loopback): {0}")]
    InsecureUrl(String),
    #[error("request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("unexpected HTTP status {0}")]
    Status(reqwest::StatusCode),
    #[error("the status list is larger than {MAX_BODY_BYTES} bytes")]
    TooLarge,
    #[error("invalid status list: {0}")]
    Invalid(String),
}

/// Canonical form of a serial number: lowercase hex without leading zeros (`"0"` for zero).
#[must_use]
pub fn canonical_serial_hex(hex: &str) -> String {
    let lower = hex.trim().to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Canonical serial number of a certificate's raw (big-endian) serial bytes.
#[must_use]
pub fn serial_from_bytes(raw: &[u8]) -> String {
    canonical_serial_hex(&super::super::hex_lower(raw))
}

/// Parses the JSON list (`{"entries": {"<serial>": {"status": "REVOKED", ...}, ...}}`).
pub fn parse_status_list(body: &[u8]) -> Result<StatusEntries, StatusListError> {
    #[derive(Deserialize)]
    struct Entry {
        #[serde(default)]
        status: String,
    }
    #[derive(Deserialize)]
    struct List {
        entries: HashMap<String, Entry>,
    }
    let list: List =
        serde_json::from_slice(body).map_err(|err| StatusListError::Invalid(err.to_string()))?;
    if list.entries.len() > MAX_ENTRIES {
        return Err(StatusListError::Invalid(format!(
            "more than {MAX_ENTRIES} entries"
        )));
    }
    let mut entries = HashMap::with_capacity(list.entries.len());
    for (serial, entry) in list.entries {
        if serial.is_empty()
            || serial.len() > MAX_SERIAL_HEX
            || !serial.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(StatusListError::Invalid(format!(
                "malformed serial number {serial:?}"
            )));
        }
        let status = if entry.status.is_empty() {
            "REVOKED".to_owned()
        } else {
            entry.status.chars().take(32).collect()
        };
        entries.insert(canonical_serial_hex(&serial), status);
    }
    Ok(entries)
}

/// Makes `entries` the list in use.
pub fn install(entries: StatusEntries) {
    let mut list = LIST
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *list = Some(Arc::new(entries));
}

/// The list in use, if any.
#[must_use]
pub fn current() -> Option<Arc<StatusEntries>> {
    LIST.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The first serial of `serials` that `list` names, with its status. Without a list (never
/// fetched, or the check is off) nothing is listed.
#[must_use]
pub fn check_serials<'a>(
    list: Option<&StatusEntries>,
    serials: impl IntoIterator<Item = &'a str>,
) -> Option<(String, String)> {
    let list = list?;
    serials.into_iter().find_map(|serial| {
        list.get(serial)
            .map(|status| (serial.to_owned(), status.clone()))
    })
}

/// Whether the list is in use (it was fetched at least once).
#[must_use]
pub fn is_loaded() -> bool {
    current().is_some()
}

fn check_url(url: &str) -> Result<reqwest::Url, StatusListError> {
    let parsed =
        reqwest::Url::parse(url).map_err(|_| StatusListError::InsecureUrl(url.to_owned()))?;
    let loopback = parsed.host_str().is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if loopback => Ok(parsed),
        _ => Err(StatusListError::InsecureUrl(url.to_owned())),
    }
}

/// Fetches and parses the list from `url`.
pub async fn fetch(url: &str) -> Result<StatusEntries, StatusListError> {
    let url = check_url(url)?;
    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("xguard-core/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let mut response = client.get(url).send().await?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(StatusListError::Status(response.status()));
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_BODY_BYTES as u64)
    {
        return Err(StatusListError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(StatusListError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    parse_status_list(&body)
}

/// The chain serials stored with a verified Android key (`attestation_details.cert_serials`).
fn stored_serials(details: &serde_json::Value) -> Vec<String> {
    details
        .get("cert_serials")
        .and_then(serde_json::Value::as_array)
        .map(|serials| {
            serials
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(canonical_serial_hex)
                .collect()
        })
        .unwrap_or_default()
}

/// Marks verified Android keys whose chain has a listed certificate as `failed`. Returns the
/// affected devices.
pub async fn downgrade_listed_keys(pool: &PgPool) -> sqlx::Result<Vec<Id>> {
    let Some(list) = current() else {
        return Ok(Vec::new());
    };
    let rows: Vec<(Id, serde_json::Value)> = sqlx::query_as(
        "SELECT device_id, attestation_details FROM device_hardware_key \
         WHERE attestation_status = 'verified' AND revoked_at IS NULL \
         AND attestation_format = 'android_key_attestation' \
         AND attestation_details IS NOT NULL",
    )
    .fetch_all(pool)
    .await?;
    let listed: Vec<Id> = rows
        .into_iter()
        .filter(|(_, details)| {
            stored_serials(details)
                .iter()
                .any(|serial| list.contains_key(serial))
        })
        .map(|(device_id, _)| device_id)
        .collect();
    if listed.is_empty() {
        return Ok(listed);
    }
    sqlx::query(
        "UPDATE device_hardware_key SET attestation_status = 'failed', \
         attestation_details = attestation_details || \
         jsonb_build_object('revocation', 'listed in the Android attestation status list') \
         WHERE device_id = ANY($1) AND attestation_status = 'verified'",
    )
    .bind(&listed)
    .execute(pool)
    .await?;
    Ok(listed)
}

/// One refresh: fetch, install and apply the list. Returns whether the fetch succeeded.
pub async fn refresh(pool: &PgPool, url: &str) -> bool {
    match fetch(url).await {
        Ok(entries) => {
            let count = entries.len();
            install(entries);
            debug!("Loaded the Android attestation status list ({count} entries) from {url}");
            match downgrade_listed_keys(pool).await {
                Ok(devices) if !devices.is_empty() => {
                    warn!(
                        "Android attestation status list: marked the device keys of devices \
                         {devices:?} as failed (a certificate of their attestation chain is \
                         revoked or suspended)"
                    );
                    crate::posture::continuous::request_full_reports();
                }
                Ok(_) => {}
                Err(err) => error!("Failed to apply the Android attestation status list: {err}"),
            }
            true
        }
        Err(err) => {
            warn!(
                "Could not load the Android attestation status list from {url}: {err}; {}",
                if is_loaded() {
                    "keeping the previous list"
                } else {
                    "Android key attestations are verified without revocation checks until it \
                     loads"
                }
            );
            false
        }
    }
}

/// The background task. Does nothing when `url` is empty (the check is off).
pub async fn run(pool: PgPool, url: String) {
    let url = url.trim().to_owned();
    if url.is_empty() {
        info!("Android attestation revocation status checks are off");
        std::future::pending::<()>().await;
        return;
    }
    if let Err(err) = check_url(&url) {
        error!("Android attestation revocation status checks are off: {err}");
        std::future::pending::<()>().await;
        return;
    }
    loop {
        let wait = if refresh(&pool, &url).await {
            REFRESH_PERIOD
        } else {
            RETRY_PERIOD
        };
        tokio::time::sleep(wait).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serials_are_canonical() {
        assert_eq!(canonical_serial_hex("00AbC"), "abc");
        assert_eq!(canonical_serial_hex("000"), "0");
        assert_eq!(serial_from_bytes(&[0x00, 0x2c, 0x8c]), "2c8c");
    }

    #[test]
    fn parses_the_google_format_and_refuses_junk() {
        let body = br#"{"entries": {
            "2c8cdddfd5e03bfc": {"status": "REVOKED", "expires": "2020-11-13",
                                 "reason": "KEY_COMPROMISE", "comment": "Key stored on unsecure system"},
            "00C8966FCB2FBB0D7A": {"status": "SUSPENDED", "reason": "SOFTWARE_FLAW"}
        }}"#;
        let entries = parse_status_list(body).unwrap();
        assert_eq!(entries.get("2c8cdddfd5e03bfc").unwrap(), "REVOKED");
        assert_eq!(entries.get("c8966fcb2fbb0d7a").unwrap(), "SUSPENDED");
        assert!(parse_status_list(b"{}").is_err());
        assert!(parse_status_list(br#"{"entries": {"xyz": {"status": "REVOKED"}}}"#).is_err());
        assert!(parse_status_list(b"not json").is_err());
    }

    #[test]
    fn only_https_or_loopback_http() {
        assert!(check_url(DEFAULT_STATUS_URL).is_ok());
        assert!(check_url("http://127.0.0.1:8080/status").is_ok());
        assert!(check_url("http://[::1]:8080/status").is_ok());
        assert!(check_url("http://android.googleapis.com/attestation/status").is_err());
        assert!(check_url("ftp://example.com/x").is_err());
        assert!(check_url("not a url").is_err());
    }

    #[test]
    fn stored_serials_are_read_from_details() {
        let details = serde_json::json!({"cert_serials": ["00ab", "CD"], "other": 1});
        assert_eq!(stored_serials(&details), ["ab", "cd"]);
        assert!(stored_serials(&serde_json::json!({})).is_empty());
    }
}
