//! Enterprise posture probes: the catalog of named EDR agents, the default forbidden-process
//! watchlist, and validation of the probe inputs an admin enters (process names, root CA
//! thumbprints, management server host, directory domain).
//!
//! The same canonical forms are used on both sides: Core stores and sends them (in
//! `DeviceConfig.posture_probes`), the client compares with them and reports matches only.

use serde::Serialize;
use sha2::{Digest, Sha256};
use xguard_common::db::models::device_posture::OsType;

/// Most forbidden process names per policy.
pub const MAX_FORBIDDEN_PROCESSES: usize = 64;
/// Longest forbidden process name.
pub const MAX_PROCESS_NAME_LEN: usize = 64;
/// Most root CA thumbprints per policy.
pub const MAX_TRUSTED_ROOTS: usize = 16;
/// Longest host or domain name (DNS limit).
pub const MAX_HOST_LEN: usize = 253;

const DESKTOP: &[OsType] = &[OsType::Windows, OsType::Macos, OsType::Linux];

/// A named EDR agent whose health a policy can require: running, and its binary signed by the
/// vendor. The client knows how to find and verify each one (`posture/parse.rs` in the client).
#[derive(Clone, Copy, Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EdrAgent {
    pub id: &'static str,
    pub label: &'static str,
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<OsType>))]
    pub platforms: &'static [OsType],
}

/// Named EDR agents, in the order the web form lists them.
pub const EDR_AGENTS: &[EdrAgent] = &[
    EdrAgent {
        id: "crowdstrike_falcon",
        label: "CrowdStrike Falcon",
        platforms: DESKTOP,
    },
    EdrAgent {
        id: "sentinelone",
        label: "SentinelOne",
        platforms: DESKTOP,
    },
    EdrAgent {
        id: "defender_endpoint",
        label: "Microsoft Defender for Endpoint",
        platforms: DESKTOP,
    },
    EdrAgent {
        id: "wazuh",
        label: "Wazuh agent",
        platforms: DESKTOP,
    },
    EdrAgent {
        id: "osquery",
        label: "osquery",
        platforms: DESKTOP,
    },
    EdrAgent {
        id: "clamav",
        label: "ClamAV daemon",
        platforms: &[OsType::Linux],
    },
];

/// The agent with this ID, if it exists.
#[must_use]
pub fn edr_agent(id: &str) -> Option<&'static EdrAgent> {
    EDR_AGENTS.iter().find(|agent| agent.id == id)
}

/// Tunnels, reverse proxies and credential dumpers blocked by the default watchlist.
pub const DEFAULT_FORBIDDEN_PROCESSES: &[&str] =
    &["chisel", "frpc", "ligolo", "ligolo-ng", "mimikatz", "ngrok"];
/// Remote-management tools: an optional group of the watchlist.
pub const REMOTE_ACCESS_TOOLS: &[&str] = &["anydesk", "rustdesk", "teamviewer"];

/// The defaults shown by the web form.
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ProbeCatalog {
    pub edr_agents: Vec<EdrAgent>,
    pub default_forbidden_processes: Vec<&'static str>,
    pub remote_access_tools: Vec<&'static str>,
}

impl ProbeCatalog {
    #[must_use]
    pub fn new() -> Self {
        Self {
            edr_agents: EDR_AGENTS.to_vec(),
            default_forbidden_processes: DEFAULT_FORBIDDEN_PROCESSES.to_vec(),
            remote_access_tools: REMOTE_ACCESS_TOOLS.to_vec(),
        }
    }
}

impl Default for ProbeCatalog {
    fn default() -> Self {
        Self::new()
    }
}

/// The canonical form of a process name: trimmed, lowercase, without a `.exe` suffix, so one
/// entry matches `ngrok` on macOS and Linux and `ngrok.exe` on Windows.
#[must_use]
pub fn canonical_process_name(name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    match name.strip_suffix(".exe") {
        Some(stem) if !stem.is_empty() => stem.to_owned(),
        _ => name,
    }
}

/// Validates a watchlist: names of 1-64 letters, digits, spaces and `. _ - +`, no paths.
/// Returns the canonical names, sorted and without duplicates.
pub fn validate_process_names(names: &[String]) -> Result<Vec<String>, String> {
    if names.len() > MAX_FORBIDDEN_PROCESSES {
        return Err(format!(
            "The watchlist can have at most {MAX_FORBIDDEN_PROCESSES} process names."
        ));
    }
    let mut canonical = Vec::with_capacity(names.len());
    for name in names {
        let value = canonical_process_name(name);
        if value.is_empty() {
            continue;
        }
        if value.chars().count() > MAX_PROCESS_NAME_LEN
            || !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-' | '+'))
            || value.starts_with('.')
        {
            return Err(format!(
                "\"{}\" is not a process name (use the program's file name, such as ngrok).",
                name.trim()
                    .chars()
                    .take(MAX_PROCESS_NAME_LEN)
                    .collect::<String>()
            ));
        }
        canonical.push(value);
    }
    canonical.sort_unstable();
    canonical.dedup();
    Ok(canonical)
}

/// SHA-256 (lowercase hex) of a canonical watchlist: the sorted names joined with `\n`. The
/// client reports the digest of the list it compared with.
#[must_use]
pub fn watchlist_digest(names: &[String]) -> String {
    let mut sorted: Vec<&str> = names.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    hex_lower(&Sha256::digest(sorted.join("\n").as_bytes()))
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Canonicalises a SHA-256 thumbprint: 64 hex digits, separators (`:`, spaces) removed,
/// lowercase.
#[must_use]
pub fn canonical_thumbprint(value: &str) -> Option<String> {
    let hex: String = value
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect::<String>()
        .to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex)
}

/// Validates root CA thumbprints; returns them canonical, sorted and without duplicates.
pub fn validate_thumbprints(values: &[String]) -> Result<Vec<String>, String> {
    if values.len() > MAX_TRUSTED_ROOTS {
        return Err(format!(
            "At most {MAX_TRUSTED_ROOTS} root CA thumbprints can be required."
        ));
    }
    let mut canonical = Vec::with_capacity(values.len());
    for value in values {
        if value.trim().is_empty() {
            continue;
        }
        canonical.push(canonical_thumbprint(value).ok_or_else(|| {
            "A root CA thumbprint must be a SHA-256 fingerprint: 64 hexadecimal digits \
             (colons and spaces are allowed)."
                .to_string()
        })?);
    }
    canonical.sort_unstable();
    canonical.dedup();
    Ok(canonical)
}

/// A DNS name: 1-253 characters, labels of 1-63 letters, digits and hyphens (not at either
/// end), at least one dot when `dotted`. Returned lowercase without a trailing dot.
fn dns_name(value: &str, dotted: bool) -> Option<String> {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() || value.len() > MAX_HOST_LEN || (dotted && !value.contains('.')) {
        return None;
    }
    value
        .split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .then_some(value)
}

/// Validates the expected management server: a host name or IP address, or a URL whose host is
/// taken. Returns the lowercase host.
pub fn validate_host(value: Option<&str>) -> Result<Option<String>, String> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let error = || "The management server must be a host name such as mdm.example.com.".to_string();
    let host = if value.contains("://") {
        url::Url::parse(value)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .ok_or_else(error)?
    } else {
        value.to_owned()
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(Some(host.to_ascii_lowercase()));
    }
    dns_name(host, false).map(Some).ok_or_else(error)
}

/// Validates the expected directory domain (a DNS domain such as `corp.example.com`). Returns it
/// lowercase.
pub fn validate_domain(value: Option<&str>) -> Result<Option<String>, String> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    dns_name(value, true)
        .map(Some)
        .ok_or_else(|| "The domain must be a DNS domain name such as corp.example.com.".into())
}

/// Validates required EDR agents for `os`: known IDs available on that system. Returns them in
/// catalog order without duplicates.
pub fn validate_agents(ids: &[String], os: OsType) -> Result<Vec<String>, String> {
    for id in ids {
        match edr_agent(id.trim()) {
            Some(agent) if agent.platforms.contains(&os) => {}
            Some(agent) => {
                return Err(format!(
                    "{} cannot be checked on {}.",
                    agent.label,
                    os.display_name()
                ));
            }
            None => return Err(format!("Unknown EDR agent \"{}\".", id.trim())),
        }
    }
    Ok(EDR_AGENTS
        .iter()
        .filter(|agent| ids.iter().any(|id| id.trim() == agent.id))
        .map(|agent| agent.id.to_owned())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_names_are_canonical() {
        let names = validate_process_names(&[
            " NGROK.exe ".into(),
            "ngrok".into(),
            "Ligolo-NG".into(),
            String::new(),
            "AnyDesk".into(),
        ])
        .unwrap();
        assert_eq!(names, ["anydesk", "ligolo-ng", "ngrok"]);
        assert_eq!(canonical_process_name(".exe"), ".exe");
        for bad in [
            "/usr/bin/ngrok",
            "C:\\x\\ngrok.exe",
            "a;b",
            ".hidden",
            &"n".repeat(65),
        ] {
            assert!(validate_process_names(&[bad.into()]).is_err(), "{bad}");
        }
        assert!(validate_process_names(&vec!["x".into(); MAX_FORBIDDEN_PROCESSES + 1]).is_err());
        // The defaults are valid and canonical.
        for list in [DEFAULT_FORBIDDEN_PROCESSES, REMOTE_ACCESS_TOOLS] {
            let owned: Vec<String> = list.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(validate_process_names(&owned).unwrap(), owned);
        }
    }

    #[test]
    fn watchlist_digest_ignores_order_and_duplicates() {
        let a = watchlist_digest(&["ngrok".into(), "chisel".into()]);
        let b = watchlist_digest(&["chisel".into(), "ngrok".into(), "ngrok".into()]);
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        // Known value: sha256("chisel\nngrok").
        assert_eq!(a, hex_lower(&Sha256::digest(b"chisel\nngrok")),);
        assert_ne!(a, watchlist_digest(&["ngrok".into()]));
    }

    #[test]
    fn thumbprints_are_canonical() {
        let colon = "AB:".repeat(31) + "AB";
        let values = validate_thumbprints(&[colon.clone(), "ab".repeat(32), " ".into()]).unwrap();
        assert_eq!(values, ["ab".repeat(32)]);
        assert!(validate_thumbprints(&["ab".repeat(20)].map(String::from)).is_err());
        assert!(validate_thumbprints(&["zz".repeat(32)].map(String::from)).is_err());
        assert!(validate_thumbprints(&vec!["ab".repeat(32); MAX_TRUSTED_ROOTS + 1]).is_err());
    }

    #[test]
    fn hosts_and_domains_are_canonical() {
        assert_eq!(
            validate_host(Some("https://MDM.Example.com:8443/mdm/checkin")).unwrap(),
            Some("mdm.example.com".into())
        );
        assert_eq!(
            validate_host(Some("fleet.corp.")).unwrap(),
            Some("fleet.corp".into())
        );
        assert_eq!(
            validate_host(Some("10.0.0.5")).unwrap(),
            Some("10.0.0.5".into())
        );
        assert_eq!(validate_host(Some("  ")).unwrap(), None);
        for bad in ["-bad.example", "a b", "https://", "x..y", &"a".repeat(254)] {
            assert!(validate_host(Some(bad)).is_err(), "{bad}");
        }
        assert_eq!(
            validate_domain(Some(" CORP.Example.COM ")).unwrap(),
            Some("corp.example.com".into())
        );
        assert!(validate_domain(Some("corp")).is_err());
        assert!(validate_domain(Some("corp.example.com/x")).is_err());
    }

    #[test]
    fn agents_are_checked_per_system() {
        assert_eq!(
            validate_agents(
                &[
                    "osquery".into(),
                    "crowdstrike_falcon".into(),
                    "osquery".into()
                ],
                OsType::Linux
            )
            .unwrap(),
            ["crowdstrike_falcon", "osquery"]
        );
        assert!(validate_agents(&["clamav".into()], OsType::Windows).is_err());
        assert!(validate_agents(&["norton".into()], OsType::Macos).is_err());
        assert!(validate_agents(&["clamav".into()], OsType::Linux).is_ok());
    }
}
