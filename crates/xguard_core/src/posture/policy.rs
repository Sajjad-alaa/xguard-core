//! API types for posture policies and their validation.

use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize};
use xguard_common::{
    db::{
        Id, NoId,
        models::{
            device_hardware_key::HardwareKeyBacking,
            device_posture::{
                CustomCheckGroup, DEFAULT_POSTURE_GRACE_REPORTS, DEFAULT_POSTURE_SCAN_INTERVAL,
                DevicePosture, DevicePostureOsRule, DevicePostureWithRules, EdrMatchMode,
                MAX_POSTURE_GRACE_REPORTS, OsType, POSTURE_SCAN_INTERVALS, PostureAction,
            },
        },
    },
    names::is_safe_name,
};

use super::{
    custom_checks,
    probes::{self, ProbeCatalog},
    version::{DottedVersion, parse_client_version},
};

pub const MAX_NAME_LEN: usize = 64;
pub const MAX_DESCRIPTION_LEN: usize = 512;
pub const MAX_AGE_DAYS: i32 = 3650;
/// Most locations a policy can be attached to in one request.
pub const MAX_ASSIGNMENTS: usize = 1000;
/// Most ISO 3166-1 alpha-2 country codes in one Geo-IP list.
pub const MAX_GEO_COUNTRIES: usize = 250;
/// Most ISO 3166-2 region codes in one Geo-IP list.
pub const MAX_GEO_REGIONS: usize = 500;

/// A version in a request: a dotted string, or a bare number as older web pages send it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionInput(pub String);

impl<'de> Deserialize<'de> for VersionInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Number(u32),
            Text(String),
        }
        Ok(Self(match Raw::deserialize(deserializer)? {
            Raw::Number(n) => n.to_string(),
            Raw::Text(s) => s,
        }))
    }
}

impl Serialize for VersionInput {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// The requirements for one operating system.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "os_type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ApiOsRule {
    Windows {
        /// Minimum Windows build, e.g. `10.0.22631` (Windows 11 23H2).
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
        min_os_version: Option<VersionInput>,
        #[serde(default)]
        disk_encryption_required: Option<bool>,
        #[serde(default)]
        firewall_required: Option<bool>,
        #[serde(default)]
        screen_lock_required: Option<bool>,
        #[serde(default)]
        antivirus_required: Option<bool>,
        #[serde(default)]
        ad_domain_joined_required: Option<bool>,
        #[serde(default)]
        windows_security_update_max_age: Option<i32>,
        /// EDR agents (IDs from the catalog) that must be running and signed by their vendor.
        #[serde(default)]
        required_edr_agents: Vec<String>,
        /// How `required_edr_agents` is matched (`all`, `any`, or `any_catalog`).
        #[serde(default)]
        edr_match_mode: EdrMatchMode,
        /// Require any registered antivirus in Windows Security Center enabled and up to date.
        #[serde(default)]
        windows_security_center_required: bool,
        /// Require Microsoft Defender real-time protection on.
        #[serde(default)]
        defender_realtime_required: bool,
        /// Maximum Microsoft Defender virus definition age in days.
        #[serde(default)]
        defender_signature_max_age_days: Option<i32>,
        /// Admin-defined custom posture check groups (`all`/`any` conditions per group).
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<CustomCheckGroup>))]
        custom_check_groups: Vec<CustomCheckGroup>,
        /// The policy's corporate root CAs are in the machine trust store.
        #[serde(default)]
        trust_anchor_required: Option<bool>,
        /// Enrolled in device management.
        #[serde(default)]
        mdm_enrolled_required: Option<bool>,
        /// Expected management server host (needs `mdm_enrolled_required`).
        #[serde(default)]
        mdm_server_host: Option<String>,
        /// The XGuard binaries match the manifest embedded in the service.
        #[serde(default)]
        client_integrity_required: Option<bool>,
        /// No debugger attached to the XGuard service or UI.
        #[serde(default)]
        no_debugger_required: Option<bool>,
        /// IP forwarding is off (no routing between networks).
        #[serde(default)]
        ip_forwarding_disabled_required: Option<bool>,
        /// Expected directory domain (needs `ad_domain_joined_required`).
        #[serde(default)]
        ad_domain_name: Option<String>,
        /// Minimum hardware key backing required on Windows (`tpm`).
        #[serde(default)]
        hardware_key_min_backing: Option<HardwareKeyBacking>,
        /// The device key's backing must be proven by a verified platform attestation (needs
        /// `hardware_key_min_backing`). Without it the backing is only reported by the client.
        #[serde(default)]
        hardware_key_attestation_required: Option<bool>,
    },
    Macos {
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
        min_os_version: Option<VersionInput>,
        #[serde(default)]
        disk_encryption_required: Option<bool>,
        #[serde(default)]
        firewall_required: Option<bool>,
        #[serde(default)]
        screen_lock_required: Option<bool>,
        #[serde(default)]
        device_integrity_required: Option<bool>,
        /// An antivirus or EDR agent is running (XProtect alone does not count).
        #[serde(default)]
        antivirus_required: Option<bool>,
        /// Bound to an Active Directory or LDAP (Open Directory) domain.
        #[serde(default)]
        ad_domain_joined_required: Option<bool>,
        /// Maximum age in days of the last installed macOS security update.
        #[serde(default)]
        security_update_max_age: Option<i32>,
        /// EDR agents (IDs from the catalog) that must be running and signed by their vendor.
        #[serde(default)]
        required_edr_agents: Vec<String>,
        /// How `required_edr_agents` is matched (`all`, `any`, or `any_catalog`).
        #[serde(default)]
        edr_match_mode: EdrMatchMode,
        /// Admin-defined custom posture check groups (`all`/`any` conditions per group).
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<CustomCheckGroup>))]
        custom_check_groups: Vec<CustomCheckGroup>,
        /// The policy's corporate root CAs are in the machine trust store.
        #[serde(default)]
        trust_anchor_required: Option<bool>,
        /// Enrolled in device management.
        #[serde(default)]
        mdm_enrolled_required: Option<bool>,
        /// Expected management server host (needs `mdm_enrolled_required`).
        #[serde(default)]
        mdm_server_host: Option<String>,
        /// The XGuard binaries match the manifest embedded in the service.
        #[serde(default)]
        client_integrity_required: Option<bool>,
        /// No debugger attached to the XGuard service or UI.
        #[serde(default)]
        no_debugger_required: Option<bool>,
        /// IP forwarding is off (no routing between networks).
        #[serde(default)]
        ip_forwarding_disabled_required: Option<bool>,
        /// Expected directory domain (needs `ad_domain_joined_required`).
        #[serde(default)]
        ad_domain_name: Option<String>,
        /// Minimum hardware key backing required on macOS (`secure_enclave`).
        #[serde(default)]
        hardware_key_min_backing: Option<HardwareKeyBacking>,
        /// The device key's backing must be proven by a verified platform attestation (needs
        /// `hardware_key_min_backing`). Without it the backing is only reported by the client.
        #[serde(default)]
        hardware_key_attestation_required: Option<bool>,
    },
    Linux {
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
        min_kernel_version: Option<VersionInput>,
        #[serde(default)]
        disk_encryption_required: Option<bool>,
        #[serde(default)]
        firewall_required: Option<bool>,
        #[serde(default)]
        screen_lock_required: Option<bool>,
        /// ClamAV or a known EDR agent is running.
        #[serde(default)]
        antivirus_required: Option<bool>,
        /// Joined to a domain through realmd/SSSD or winbind.
        #[serde(default)]
        ad_domain_joined_required: Option<bool>,
        /// Maximum age in days of the last package update (dnf/yum, apt, zypper, pacman).
        #[serde(default)]
        security_update_max_age: Option<i32>,
        /// EDR agents (IDs from the catalog) that must be running and signed by their vendor.
        #[serde(default)]
        required_edr_agents: Vec<String>,
        /// How `required_edr_agents` is matched (`all`, `any`, or `any_catalog`).
        #[serde(default)]
        edr_match_mode: EdrMatchMode,
        /// Admin-defined custom posture check groups (`all`/`any` conditions per group).
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<CustomCheckGroup>))]
        custom_check_groups: Vec<CustomCheckGroup>,
        /// The policy's corporate root CAs are in the machine trust store.
        #[serde(default)]
        trust_anchor_required: Option<bool>,
        /// Enrolled in Fleet (orbit) or osquery TLS management.
        #[serde(default)]
        mdm_enrolled_required: Option<bool>,
        /// Expected management server host (needs `mdm_enrolled_required`).
        #[serde(default)]
        mdm_server_host: Option<String>,
        /// The XGuard binaries match the manifest embedded in the service.
        #[serde(default)]
        client_integrity_required: Option<bool>,
        /// No debugger attached to the XGuard service or UI.
        #[serde(default)]
        no_debugger_required: Option<bool>,
        /// IP forwarding is off (no routing between networks).
        #[serde(default)]
        ip_forwarding_disabled_required: Option<bool>,
        /// Expected directory domain (needs `ad_domain_joined_required`).
        #[serde(default)]
        ad_domain_name: Option<String>,
        /// Minimum hardware key backing required on Linux (`tpm`).
        #[serde(default)]
        hardware_key_min_backing: Option<HardwareKeyBacking>,
        /// The device key's backing must be proven by a verified platform attestation (needs
        /// `hardware_key_min_backing`). Without it the backing is only reported by the client.
        #[serde(default)]
        hardware_key_attestation_required: Option<bool>,
    },
    Ios {
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
        min_os_version: Option<VersionInput>,
        /// A passcode is set.
        #[serde(default)]
        screen_lock_required: Option<bool>,
        /// Data Protection is on, which iOS ties to the passcode.
        #[serde(default)]
        disk_encryption_required: Option<bool>,
        /// Admin-defined custom posture check groups (`all`/`any` conditions per group).
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<CustomCheckGroup>))]
        custom_check_groups: Vec<CustomCheckGroup>,
        /// Managed by an MDM: a managed app configuration is present.
        #[serde(default)]
        mdm_enrolled_required: Option<bool>,
        /// Minimum hardware key backing required on iOS (`secure_enclave`).
        #[serde(default)]
        hardware_key_min_backing: Option<HardwareKeyBacking>,
        /// The device key's backing must be proven by a verified platform attestation (needs
        /// `hardware_key_min_backing`). Without it the backing is only reported by the client.
        #[serde(default)]
        hardware_key_attestation_required: Option<bool>,
    },
    Android {
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
        min_os_version: Option<VersionInput>,
        #[serde(default)]
        device_integrity_required: Option<bool>,
        #[serde(default)]
        android_security_patch_level_max_age: Option<i32>,
        /// Admin-defined custom posture check groups (`all`/`any` conditions per group).
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<CustomCheckGroup>))]
        custom_check_groups: Vec<CustomCheckGroup>,
        /// A secure lock screen (PIN, pattern or password) is set.
        #[serde(default)]
        screen_lock_required: Option<bool>,
        /// Storage is encrypted with a key protected by the lock screen credential.
        #[serde(default)]
        disk_encryption_required: Option<bool>,
        /// Managed: a work profile or a device owner.
        #[serde(default)]
        mdm_enrolled_required: Option<bool>,
        /// Developer options and USB debugging are off.
        #[serde(default)]
        developer_mode_disabled_required: Option<bool>,
        /// Minimum hardware key backing required on Android (`tee` or `strongbox`).
        #[serde(default)]
        hardware_key_min_backing: Option<HardwareKeyBacking>,
        /// The device key's backing must be proven by a verified platform attestation (needs
        /// `hardware_key_min_backing`). Without it the backing is only reported by the client.
        #[serde(default)]
        hardware_key_attestation_required: Option<bool>,
    },
}

/// A posture policy as the API returns it.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ApiDevicePosture {
    pub id: Id,
    pub name: String,
    pub description: Option<String>,
    pub min_desktop_client_version: Option<String>,
    pub min_mobile_client_version: Option<String>,
    pub allow_prerelease_client: bool,
    /// Forbidden process names (desktop systems).
    pub forbidden_processes: Vec<String>,
    /// SHA-256 thumbprints of the corporate root CAs (for `trust_anchor_required`).
    pub trusted_root_sha256: Vec<String>,
    pub os_rules: Vec<ApiOsRule>,
    /// IDs of the locations this policy is attached to.
    pub locations: Vec<Id>,
    /// IDs of the firewall rules requiring this policy.
    #[serde(default)]
    pub firewall_rules: Vec<Id>,
    /// Continuous checking: minutes between scans of a connected device (1, 5 or 15).
    pub scan_interval: i32,
    /// Continuous checking: consecutive reports a connected device may miss (1-10).
    pub grace_reports: i32,
    /// Continuous checking: what happens when a connected device stops complying.
    pub action: PostureAction,
    /// Allowed ISO 3166-1 alpha-2 country codes (uppercase).
    pub geo_allowed_countries: Vec<String>,
    /// Blocked ISO 3166-1 alpha-2 country codes (uppercase).
    pub geo_blocked_countries: Vec<String>,
    /// Allowed ISO 3166-2 region codes (`<CC>-<SUB>`, uppercase).
    pub geo_allowed_regions: Vec<String>,
    /// Blocked ISO 3166-2 region codes (`<CC>-<SUB>`, uppercase).
    pub geo_blocked_regions: Vec<String>,
    /// Whether private/loopback/link-local/CGNAT/ULA IPs bypass Geo-IP checks.
    pub geo_allow_private_ips: bool,
}

/// Body for creating or updating a posture policy.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EditDevicePosture {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub min_desktop_client_version: Option<String>,
    #[serde(default)]
    pub min_mobile_client_version: Option<String>,
    #[serde(default)]
    pub allow_prerelease_client: bool,
    /// Forbidden process names: process or executable file names, matched case-insensitively
    /// on Windows, macOS and Linux (a `.exe` suffix is ignored).
    #[serde(default)]
    pub forbidden_processes: Vec<String>,
    /// SHA-256 thumbprints of corporate root CAs, for rules with `trust_anchor_required`.
    #[serde(default)]
    pub trusted_root_sha256: Vec<String>,
    #[serde(default)]
    pub os_rules: Vec<ApiOsRule>,
    /// Continuous checking: minutes between scans (1, 5 or 15; default 5).
    #[serde(default = "default_scan_interval")]
    pub scan_interval: i32,
    /// Continuous checking: consecutive reports a device may miss (1-10; default 2).
    #[serde(default = "default_grace_reports")]
    pub grace_reports: i32,
    /// Continuous checking: `alert`, `disconnect` (default) or `quarantine`.
    #[serde(default)]
    pub action: PostureAction,
    /// Allowed ISO 3166-1 alpha-2 country codes (uppercase).
    #[serde(default)]
    pub geo_allowed_countries: Vec<String>,
    /// Blocked ISO 3166-1 alpha-2 country codes (uppercase).
    #[serde(default)]
    pub geo_blocked_countries: Vec<String>,
    /// Allowed ISO 3166-2 region codes (`<CC>-<SUB>`, uppercase).
    #[serde(default)]
    pub geo_allowed_regions: Vec<String>,
    /// Blocked ISO 3166-2 region codes (`<CC>-<SUB>`, uppercase).
    #[serde(default)]
    pub geo_blocked_regions: Vec<String>,
    /// Whether private/loopback/link-local/CGNAT/ULA IPs bypass Geo-IP checks.
    #[serde(default)]
    pub geo_allow_private_ips: bool,
}

const fn default_scan_interval() -> i32 {
    DEFAULT_POSTURE_SCAN_INTERVAL
}

const fn default_grace_reports() -> i32 {
    DEFAULT_POSTURE_GRACE_REPORTS
}

fn validate_scan_interval(minutes: i32) -> Result<i32, PolicyError> {
    if POSTURE_SCAN_INTERVALS.contains(&minutes) {
        Ok(minutes)
    } else {
        Err(invalid("The scan interval must be 1, 5 or 15 minutes."))
    }
}

fn validate_grace_reports(reports: i32) -> Result<i32, PolicyError> {
    if (1..=MAX_POSTURE_GRACE_REPORTS).contains(&reports) {
        Ok(reports)
    } else {
        Err(invalid(format!(
            "The number of missed reports must be between 1 and {MAX_POSTURE_GRACE_REPORTS}."
        )))
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("{0}")]
pub struct PolicyError(pub String);

fn invalid(message: impl Into<String>) -> PolicyError {
    PolicyError(message.into())
}

/// Checks and trims a policy name.
pub fn validate_name(name: &str) -> Result<String, PolicyError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(invalid("The policy name is required."));
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(invalid(format!(
            "The policy name can have at most {MAX_NAME_LEN} characters."
        )));
    }
    if !is_safe_name(name) {
        return Err(invalid(
            "The policy name can use letters, digits, spaces and - _ . ( ) : / only.",
        ));
    }
    Ok(name.to_owned())
}

fn validate_description(description: Option<&str>) -> Result<Option<String>, PolicyError> {
    let Some(description) = description.map(str::trim).filter(|d| !d.is_empty()) else {
        return Ok(None);
    };
    if description.chars().count() > MAX_DESCRIPTION_LEN {
        return Err(invalid(format!(
            "The description can have at most {MAX_DESCRIPTION_LEN} characters."
        )));
    }
    if description
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(invalid("The description contains control characters."));
    }
    Ok(Some(description.to_owned()))
}

fn validate_client_version(value: Option<&str>, what: &str) -> Result<Option<String>, PolicyError> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    parse_client_version(value)
        .map(|v| Some(v.to_string()))
        .ok_or_else(|| invalid(format!("{what} must be a version such as 2.2.0.")))
}

/// Canonicalises a minimum version. Windows product numbers (10, 11) become their first build.
fn validate_version(
    value: Option<&VersionInput>,
    os: OsType,
    what: &str,
) -> Result<Option<String>, PolicyError> {
    let Some(value) = value.map(|v| v.0.trim()).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let value = match (os, value) {
        (OsType::Windows, "11") => "10.0.22000",
        (OsType::Windows, "10") => "10.0.10240",
        (_, value) => value,
    };
    DottedVersion::parse_strict(value)
        .map(|v| Some(v.canonical()))
        .ok_or_else(|| {
            invalid(format!(
                "{what} must be a dotted version such as 14.5 (at most 4 numbers)."
            ))
        })
}

fn validate_age(value: Option<i32>, what: &str) -> Result<Option<i32>, PolicyError> {
    match value {
        None => Ok(None),
        Some(days) if (1..=MAX_AGE_DAYS).contains(&days) => Ok(Some(days)),
        Some(_) => Err(invalid(format!(
            "{what} must be between 1 and {MAX_AGE_DAYS} days."
        ))),
    }
}

/// The enterprise probe settings of a desktop rule, as entered.
struct DesktopProbes {
    required_edr_agents: Vec<String>,
    edr_match_mode: EdrMatchMode,
    custom_check_groups: Vec<CustomCheckGroup>,
    trust_anchor_required: Option<bool>,
    mdm_enrolled_required: Option<bool>,
    mdm_server_host: Option<String>,
    client_integrity_required: Option<bool>,
    no_debugger_required: Option<bool>,
    ip_forwarding_disabled_required: Option<bool>,
    ad_domain_name: Option<String>,
}

/// Validates and stores the probe settings of a Windows, macOS or Linux rule.
fn apply_desktop_probes(
    rule: &mut DevicePostureOsRule,
    probes: DesktopProbes,
) -> Result<(), PolicyError> {
    rule.required_edr_agents =
        probes::validate_agents(&probes.required_edr_agents, rule.os_type).map_err(invalid)?;
    if probes.edr_match_mode == EdrMatchMode::Any && rule.required_edr_agents.is_empty() {
        return Err(invalid(format!(
            "{}: select at least one AV/EDR product when using 'any of' matching.",
            rule.os_type.display_name()
        )));
    }
    rule.edr_match_mode = probes.edr_match_mode;
    rule.custom_check_groups = sqlx::types::Json(
        custom_checks::validate_groups(probes.custom_check_groups, rule.os_type)
            .map_err(invalid)?,
    );
    rule.trust_anchor_required = probes.trust_anchor_required;
    rule.mdm_enrolled_required = probes.mdm_enrolled_required;
    rule.mdm_server_host =
        probes::validate_host(probes.mdm_server_host.as_deref()).map_err(invalid)?;
    if rule.mdm_server_host.is_some() && rule.mdm_enrolled_required != Some(true) {
        return Err(invalid(format!(
            "{}: an expected management server needs the management enrollment check.",
            rule.os_type.display_name()
        )));
    }
    rule.client_integrity_required = probes.client_integrity_required;
    rule.no_debugger_required = probes.no_debugger_required;
    rule.ip_forwarding_disabled_required = probes.ip_forwarding_disabled_required;
    rule.ad_domain_name =
        probes::validate_domain(probes.ad_domain_name.as_deref()).map_err(invalid)?;
    if rule.ad_domain_name.is_some() && rule.ad_domain_joined_required != Some(true) {
        return Err(invalid(format!(
            "{}: an expected domain needs the directory membership check.",
            rule.os_type.display_name()
        )));
    }
    Ok(())
}

impl ApiOsRule {
    #[must_use]
    pub fn os_type(&self) -> OsType {
        match self {
            Self::Windows { .. } => OsType::Windows,
            Self::Macos { .. } => OsType::Macos,
            Self::Linux { .. } => OsType::Linux,
            Self::Ios { .. } => OsType::Ios,
            Self::Android { .. } => OsType::Android,
        }
    }

    /// Validates and converts the rule to its stored form.
    fn into_db_rule(self, posture_id: Id) -> Result<DevicePostureOsRule, PolicyError> {
        let os = self.os_type();
        let mut rule = DevicePostureOsRule {
            posture_id,
            os_type: os,
            ..Default::default()
        };
        match self {
            Self::Windows {
                min_os_version,
                disk_encryption_required,
                firewall_required,
                screen_lock_required,
                antivirus_required,
                ad_domain_joined_required,
                windows_security_update_max_age,
                required_edr_agents,
                edr_match_mode,
                windows_security_center_required,
                defender_realtime_required,
                defender_signature_max_age_days,
                custom_check_groups,
                trust_anchor_required,
                mdm_enrolled_required,
                mdm_server_host,
                client_integrity_required,
                no_debugger_required,
                ip_forwarding_disabled_required,
                ad_domain_name,
                hardware_key_min_backing,
                hardware_key_attestation_required,
            } => {
                rule.min_os_version =
                    validate_version(min_os_version.as_ref(), os, "The Windows version")?;
                rule.disk_encryption_required = disk_encryption_required;
                rule.firewall_required = firewall_required;
                rule.screen_lock_required = screen_lock_required;
                rule.antivirus_required = antivirus_required;
                rule.ad_domain_joined_required = ad_domain_joined_required;
                rule.security_update_max_age =
                    validate_age(windows_security_update_max_age, "The security update age")?;
                rule.windows_security_center_required = windows_security_center_required;
                rule.defender_realtime_required = defender_realtime_required;
                rule.defender_signature_max_age_days = validate_age(
                    defender_signature_max_age_days,
                    "The Defender signature age",
                )?;
                rule.hardware_key_min_backing =
                    validate_hwkey_backing(os, hardware_key_min_backing)?;
                rule.hardware_key_attestation_required = validate_hwkey_attestation(
                    os,
                    rule.hardware_key_min_backing,
                    hardware_key_attestation_required,
                )?;
                apply_desktop_probes(
                    &mut rule,
                    DesktopProbes {
                        required_edr_agents,
                        edr_match_mode,
                        custom_check_groups,
                        trust_anchor_required,
                        mdm_enrolled_required,
                        mdm_server_host,
                        client_integrity_required,
                        no_debugger_required,
                        ip_forwarding_disabled_required,
                        ad_domain_name,
                    },
                )?;
            }
            Self::Macos {
                min_os_version,
                disk_encryption_required,
                firewall_required,
                screen_lock_required,
                device_integrity_required,
                antivirus_required,
                ad_domain_joined_required,
                security_update_max_age,
                required_edr_agents,
                edr_match_mode,
                custom_check_groups,
                trust_anchor_required,
                mdm_enrolled_required,
                mdm_server_host,
                client_integrity_required,
                no_debugger_required,
                ip_forwarding_disabled_required,
                ad_domain_name,
                hardware_key_min_backing,
                hardware_key_attestation_required,
            } => {
                rule.min_os_version =
                    validate_version(min_os_version.as_ref(), os, "The macOS version")?;
                rule.disk_encryption_required = disk_encryption_required;
                rule.firewall_required = firewall_required;
                rule.screen_lock_required = screen_lock_required;
                rule.device_integrity_required = device_integrity_required;
                rule.antivirus_required = antivirus_required;
                rule.ad_domain_joined_required = ad_domain_joined_required;
                rule.security_update_max_age =
                    validate_age(security_update_max_age, "The security update age")?;
                rule.hardware_key_min_backing =
                    validate_hwkey_backing(os, hardware_key_min_backing)?;
                rule.hardware_key_attestation_required = validate_hwkey_attestation(
                    os,
                    rule.hardware_key_min_backing,
                    hardware_key_attestation_required,
                )?;
                apply_desktop_probes(
                    &mut rule,
                    DesktopProbes {
                        required_edr_agents,
                        edr_match_mode,
                        custom_check_groups,
                        trust_anchor_required,
                        mdm_enrolled_required,
                        mdm_server_host,
                        client_integrity_required,
                        no_debugger_required,
                        ip_forwarding_disabled_required,
                        ad_domain_name,
                    },
                )?;
            }
            Self::Linux {
                min_kernel_version,
                disk_encryption_required,
                firewall_required,
                screen_lock_required,
                antivirus_required,
                ad_domain_joined_required,
                security_update_max_age,
                required_edr_agents,
                edr_match_mode,
                custom_check_groups,
                trust_anchor_required,
                mdm_enrolled_required,
                mdm_server_host,
                client_integrity_required,
                no_debugger_required,
                ip_forwarding_disabled_required,
                ad_domain_name,
                hardware_key_min_backing,
                hardware_key_attestation_required,
            } => {
                rule.min_kernel_version =
                    validate_version(min_kernel_version.as_ref(), os, "The kernel version")?;
                rule.disk_encryption_required = disk_encryption_required;
                rule.firewall_required = firewall_required;
                rule.screen_lock_required = screen_lock_required;
                rule.antivirus_required = antivirus_required;
                rule.ad_domain_joined_required = ad_domain_joined_required;
                rule.security_update_max_age =
                    validate_age(security_update_max_age, "The security update age")?;
                rule.hardware_key_min_backing =
                    validate_hwkey_backing(os, hardware_key_min_backing)?;
                rule.hardware_key_attestation_required = validate_hwkey_attestation(
                    os,
                    rule.hardware_key_min_backing,
                    hardware_key_attestation_required,
                )?;
                apply_desktop_probes(
                    &mut rule,
                    DesktopProbes {
                        required_edr_agents,
                        edr_match_mode,
                        custom_check_groups,
                        trust_anchor_required,
                        mdm_enrolled_required,
                        mdm_server_host,
                        client_integrity_required,
                        no_debugger_required,
                        ip_forwarding_disabled_required,
                        ad_domain_name,
                    },
                )?;
            }
            Self::Ios {
                min_os_version,
                screen_lock_required,
                disk_encryption_required,
                custom_check_groups,
                mdm_enrolled_required,
                hardware_key_min_backing,
                hardware_key_attestation_required,
            } => {
                rule.min_os_version =
                    validate_version(min_os_version.as_ref(), os, "The iOS version")?;
                rule.screen_lock_required = screen_lock_required;
                rule.disk_encryption_required = disk_encryption_required;
                rule.custom_check_groups = sqlx::types::Json(
                    custom_checks::validate_groups(custom_check_groups, os).map_err(invalid)?,
                );
                rule.mdm_enrolled_required = mdm_enrolled_required;
                rule.hardware_key_min_backing =
                    validate_hwkey_backing(os, hardware_key_min_backing)?;
                rule.hardware_key_attestation_required = validate_hwkey_attestation(
                    os,
                    rule.hardware_key_min_backing,
                    hardware_key_attestation_required,
                )?;
            }
            Self::Android {
                min_os_version,
                device_integrity_required,
                android_security_patch_level_max_age,
                custom_check_groups,
                screen_lock_required,
                disk_encryption_required,
                mdm_enrolled_required,
                developer_mode_disabled_required,
                hardware_key_min_backing,
                hardware_key_attestation_required,
            } => {
                rule.min_os_version =
                    validate_version(min_os_version.as_ref(), os, "The Android version")?;
                rule.custom_check_groups = sqlx::types::Json(
                    custom_checks::validate_groups(custom_check_groups, os).map_err(invalid)?,
                );
                rule.mdm_enrolled_required = mdm_enrolled_required;
                rule.developer_mode_disabled_required = developer_mode_disabled_required;
                rule.device_integrity_required = device_integrity_required;
                rule.android_security_patch_level_max_age = validate_age(
                    android_security_patch_level_max_age,
                    "The security patch age",
                )?;
                rule.screen_lock_required = screen_lock_required;
                rule.disk_encryption_required = disk_encryption_required;
                rule.hardware_key_min_backing =
                    validate_hwkey_backing(os, hardware_key_min_backing)?;
                rule.hardware_key_attestation_required = validate_hwkey_attestation(
                    os,
                    rule.hardware_key_min_backing,
                    hardware_key_attestation_required,
                )?;
            }
        }
        Ok(rule)
    }

    #[must_use]
    pub fn from_db_rule(rule: &DevicePostureOsRule) -> Self {
        let version = |v: &Option<String>| v.clone().map(VersionInput);
        match rule.os_type {
            OsType::Windows => Self::Windows {
                min_os_version: version(&rule.min_os_version),
                disk_encryption_required: rule.disk_encryption_required,
                firewall_required: rule.firewall_required,
                screen_lock_required: rule.screen_lock_required,
                antivirus_required: rule.antivirus_required,
                ad_domain_joined_required: rule.ad_domain_joined_required,
                windows_security_update_max_age: rule.security_update_max_age,
                required_edr_agents: rule.required_edr_agents.clone(),
                edr_match_mode: rule.edr_match_mode,
                windows_security_center_required: rule.windows_security_center_required,
                defender_realtime_required: rule.defender_realtime_required,
                defender_signature_max_age_days: rule.defender_signature_max_age_days,
                custom_check_groups: rule.custom_check_groups.0.clone(),
                trust_anchor_required: rule.trust_anchor_required,
                mdm_enrolled_required: rule.mdm_enrolled_required,
                mdm_server_host: rule.mdm_server_host.clone(),
                client_integrity_required: rule.client_integrity_required,
                no_debugger_required: rule.no_debugger_required,
                ip_forwarding_disabled_required: rule.ip_forwarding_disabled_required,
                ad_domain_name: rule.ad_domain_name.clone(),
                hardware_key_min_backing: rule.hardware_key_min_backing,
                hardware_key_attestation_required: rule.hardware_key_attestation_required,
            },
            OsType::Macos => Self::Macos {
                min_os_version: version(&rule.min_os_version),
                disk_encryption_required: rule.disk_encryption_required,
                firewall_required: rule.firewall_required,
                screen_lock_required: rule.screen_lock_required,
                device_integrity_required: rule.device_integrity_required,
                antivirus_required: rule.antivirus_required,
                ad_domain_joined_required: rule.ad_domain_joined_required,
                security_update_max_age: rule.security_update_max_age,
                required_edr_agents: rule.required_edr_agents.clone(),
                edr_match_mode: rule.edr_match_mode,
                custom_check_groups: rule.custom_check_groups.0.clone(),
                trust_anchor_required: rule.trust_anchor_required,
                mdm_enrolled_required: rule.mdm_enrolled_required,
                mdm_server_host: rule.mdm_server_host.clone(),
                client_integrity_required: rule.client_integrity_required,
                no_debugger_required: rule.no_debugger_required,
                ip_forwarding_disabled_required: rule.ip_forwarding_disabled_required,
                ad_domain_name: rule.ad_domain_name.clone(),
                hardware_key_min_backing: rule.hardware_key_min_backing,
                hardware_key_attestation_required: rule.hardware_key_attestation_required,
            },
            OsType::Linux => Self::Linux {
                min_kernel_version: version(&rule.min_kernel_version),
                disk_encryption_required: rule.disk_encryption_required,
                firewall_required: rule.firewall_required,
                screen_lock_required: rule.screen_lock_required,
                antivirus_required: rule.antivirus_required,
                ad_domain_joined_required: rule.ad_domain_joined_required,
                security_update_max_age: rule.security_update_max_age,
                required_edr_agents: rule.required_edr_agents.clone(),
                edr_match_mode: rule.edr_match_mode,
                custom_check_groups: rule.custom_check_groups.0.clone(),
                trust_anchor_required: rule.trust_anchor_required,
                mdm_enrolled_required: rule.mdm_enrolled_required,
                mdm_server_host: rule.mdm_server_host.clone(),
                client_integrity_required: rule.client_integrity_required,
                no_debugger_required: rule.no_debugger_required,
                ip_forwarding_disabled_required: rule.ip_forwarding_disabled_required,
                ad_domain_name: rule.ad_domain_name.clone(),
                hardware_key_min_backing: rule.hardware_key_min_backing,
                hardware_key_attestation_required: rule.hardware_key_attestation_required,
            },
            OsType::Ios => Self::Ios {
                min_os_version: version(&rule.min_os_version),
                screen_lock_required: rule.screen_lock_required,
                disk_encryption_required: rule.disk_encryption_required,
                custom_check_groups: rule.custom_check_groups.0.clone(),
                mdm_enrolled_required: rule.mdm_enrolled_required,
                hardware_key_min_backing: rule.hardware_key_min_backing,
                hardware_key_attestation_required: rule.hardware_key_attestation_required,
            },
            OsType::Android => Self::Android {
                min_os_version: version(&rule.min_os_version),
                device_integrity_required: rule.device_integrity_required,
                android_security_patch_level_max_age: rule.android_security_patch_level_max_age,
                custom_check_groups: rule.custom_check_groups.0.clone(),
                screen_lock_required: rule.screen_lock_required,
                disk_encryption_required: rule.disk_encryption_required,
                mdm_enrolled_required: rule.mdm_enrolled_required,
                developer_mode_disabled_required: rule.developer_mode_disabled_required,
                hardware_key_min_backing: rule.hardware_key_min_backing,
                hardware_key_attestation_required: rule.hardware_key_attestation_required,
            },
        }
    }
}

fn validate_hwkey_backing(
    os: OsType,
    backing: Option<HardwareKeyBacking>,
) -> Result<Option<HardwareKeyBacking>, PolicyError> {
    let Some(backing) = backing else {
        return Ok(None);
    };
    if !backing.valid_for_os(os) {
        return Err(invalid(format!(
            "Hardware key backing '{}' is not supported on {}.",
            backing.as_str(),
            os.display_name()
        )));
    }
    Ok(Some(backing))
}

/// "Require verified attestation" needs a minimum backing on the same rule; `false` is stored
/// as `None` (not required).
fn validate_hwkey_attestation(
    os: OsType,
    backing: Option<HardwareKeyBacking>,
    required: Option<bool>,
) -> Result<Option<bool>, PolicyError> {
    if required != Some(true) {
        return Ok(None);
    }
    if backing.is_none() {
        return Err(invalid(format!(
            "{}: requiring a verified key attestation needs a minimum hardware key backing.",
            os.display_name()
        )));
    }
    if !attestation_verifiable(os) {
        return Err(invalid(format!(
            "{}: Core cannot verify a hardware key attestation from {} devices (verification \
             exists for Android Key Attestation, iOS App Attest and Linux TPM2_Certify), so \
             requiring it would block all devices.",
            os.display_name(),
            os.display_name()
        )));
    }
    Ok(Some(true))
}

/// Whether Core can verify a hardware key attestation from `os` devices: Android Key
/// Attestation, Apple App Attest (iOS) and TPM2_Certify (Linux). Windows clients send no
/// TPM2_Certify and macOS has no App Attest, so their keys are only ever reported.
#[must_use]
pub fn attestation_verifiable(os: OsType) -> bool {
    matches!(os, OsType::Android | OsType::Ios | OsType::Linux)
}

/// A validated policy, ready to store. Rules carry posture ID 0 until the policy is saved.
#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedPolicy {
    pub posture: DevicePosture<NoId>,
    pub os_rules: Vec<DevicePostureOsRule>,
}

fn validate_geo_countries(raw: &[String], what: &str) -> Result<Vec<String>, PolicyError> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let code = entry.trim().to_ascii_uppercase();
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(invalid(format!(
                "Invalid country code \"{}\" in {what}: expected a 2-letter ISO 3166-1 alpha-2 code (e.g. US).",
                entry.trim()
            )));
        }
        out.push(code);
    }
    out.sort_unstable();
    out.dedup();
    if out.len() > MAX_GEO_COUNTRIES {
        return Err(invalid(format!(
            "{what} can contain at most {MAX_GEO_COUNTRIES} country codes."
        )));
    }
    Ok(out)
}

fn validate_geo_regions(raw: &[String], what: &str) -> Result<Vec<String>, PolicyError> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let code = entry.trim().to_ascii_uppercase();
        let valid = code.split_once('-').is_some_and(|(cc, sub)| {
            cc.len() == 2
                && cc.bytes().all(|b| b.is_ascii_uppercase())
                && (1..=3).contains(&sub.len())
                && sub
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        });
        if !valid {
            return Err(invalid(format!(
                "Invalid region code \"{}\" in {what}: expected ISO 3166-2 format <CC>-<SUB> (e.g. US-CA).",
                entry.trim()
            )));
        }
        out.push(code);
    }
    out.sort_unstable();
    out.dedup();
    if out.len() > MAX_GEO_REGIONS {
        return Err(invalid(format!(
            "{what} can contain at most {MAX_GEO_REGIONS} region codes."
        )));
    }
    Ok(out)
}

fn validate_geo_lists(
    allowed_countries: &[String],
    blocked_countries: &[String],
    allowed_regions: &[String],
    blocked_regions: &[String],
) -> Result<(Vec<String>, Vec<String>, Vec<String>, Vec<String>), PolicyError> {
    let allowed_countries = validate_geo_countries(allowed_countries, "allowed countries")?;
    let blocked_countries = validate_geo_countries(blocked_countries, "blocked countries")?;
    let allowed_regions = validate_geo_regions(allowed_regions, "allowed regions")?;
    let blocked_regions = validate_geo_regions(blocked_regions, "blocked regions")?;

    for cc in &allowed_countries {
        if blocked_countries.binary_search(cc).is_ok() {
            return Err(invalid(format!(
                "Country {cc} cannot be both allowed and blocked."
            )));
        }
    }
    for region in &allowed_regions {
        if blocked_regions.binary_search(region).is_ok() {
            return Err(invalid(format!(
                "Region {region} cannot be both allowed and blocked."
            )));
        }
        if let Some((cc, _)) = region.split_once('-')
            && blocked_countries.binary_search(&cc.to_owned()).is_ok()
        {
            return Err(invalid(format!(
                "Region {region} cannot be allowed because its country {cc} is blocked."
            )));
        }
    }
    Ok((
        allowed_countries,
        blocked_countries,
        allowed_regions,
        blocked_regions,
    ))
}

impl EditDevicePosture {
    pub fn validate(self) -> Result<ValidatedPolicy, PolicyError> {
        let mut seen = HashSet::new();
        let mut os_rules = Vec::with_capacity(self.os_rules.len());
        for rule in self.os_rules {
            if !seen.insert(rule.os_type()) {
                return Err(invalid(format!(
                    "There can be only one rule for {}.",
                    rule.os_type().display_name()
                )));
            }
            os_rules.push(rule.into_db_rule(0)?);
        }
        os_rules.sort_by_key(|rule| rule.os_type);
        let forbidden_processes =
            probes::validate_process_names(&self.forbidden_processes).map_err(invalid)?;
        let trusted_root_sha256 =
            probes::validate_thumbprints(&self.trusted_root_sha256).map_err(invalid)?;
        if trusted_root_sha256.is_empty()
            && os_rules
                .iter()
                .any(|rule| rule.trust_anchor_required == Some(true))
        {
            return Err(invalid(
                "Add the SHA-256 thumbprint of at least one corporate root CA to require it.",
            ));
        }
        let (
            geo_allowed_countries,
            geo_blocked_countries,
            geo_allowed_regions,
            geo_blocked_regions,
        ) = validate_geo_lists(
            &self.geo_allowed_countries,
            &self.geo_blocked_countries,
            &self.geo_allowed_regions,
            &self.geo_blocked_regions,
        )?;
        Ok(ValidatedPolicy {
            posture: DevicePosture {
                id: NoId,
                name: validate_name(&self.name)?,
                description: validate_description(self.description.as_deref())?,
                min_desktop_client_version: validate_client_version(
                    self.min_desktop_client_version.as_deref(),
                    "The minimum desktop client version",
                )?,
                min_mobile_client_version: validate_client_version(
                    self.min_mobile_client_version.as_deref(),
                    "The minimum mobile client version",
                )?,
                allow_prerelease_client: self.allow_prerelease_client,
                forbidden_processes,
                trusted_root_sha256,
                scan_interval: validate_scan_interval(self.scan_interval)?,
                grace_reports: validate_grace_reports(self.grace_reports)?,
                action: self.action,
                geo_allowed_countries,
                geo_blocked_countries,
                geo_allowed_regions,
                geo_blocked_regions,
                geo_allow_private_ips: self.geo_allow_private_ips,
            },
            os_rules,
        })
    }
}

impl From<DevicePostureWithRules> for ApiDevicePosture {
    fn from(value: DevicePostureWithRules) -> Self {
        let DevicePostureWithRules {
            posture,
            os_rules,
            locations,
            firewall_rules,
        } = value;
        Self {
            id: posture.id,
            name: posture.name,
            description: posture.description,
            min_desktop_client_version: posture.min_desktop_client_version,
            min_mobile_client_version: posture.min_mobile_client_version,
            allow_prerelease_client: posture.allow_prerelease_client,
            forbidden_processes: posture.forbidden_processes,
            trusted_root_sha256: posture.trusted_root_sha256,
            os_rules: os_rules.iter().map(ApiOsRule::from_db_rule).collect(),
            locations,
            firewall_rules,
            scan_interval: posture.scan_interval,
            grace_reports: posture.grace_reports,
            action: posture.action,
            geo_allowed_countries: posture.geo_allowed_countries,
            geo_blocked_countries: posture.geo_blocked_countries,
            geo_allowed_regions: posture.geo_allowed_regions,
            geo_blocked_regions: posture.geo_blocked_regions,
            geo_allow_private_ips: posture.geo_allow_private_ips,
        }
    }
}

/// A selectable version with a readable label.
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct VersionOption {
    pub value: &'static str,
    pub label: &'static str,
}

const fn opt(value: &'static str, label: &'static str) -> VersionOption {
    VersionOption { value, label }
}

/// XGuard desktop client releases offered as a minimum version. Add new releases at the end.
const DESKTOP_CLIENT_RELEASES: &[&str] = &["2.2.0", "2.3.0", "2.3.1", "2.3.2", "2.4.0"];
/// XGuard mobile app releases offered as a minimum version. Add new releases at the end.
const MOBILE_CLIENT_RELEASES: &[&str] = &["2.2.0", "2.3.0", "2.3.1"];

/// Suggested versions for the web UI, shown as dropdown choices. Any valid version is still
/// accepted (the web form has a "Custom" choice); these are shortcuts. Every `value` is in the
/// canonical form core stores, so a stored requirement matches its catalog entry.
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct VersionCatalog {
    pub windows: Vec<VersionOption>,
    pub macos: Vec<VersionOption>,
    pub ios: Vec<VersionOption>,
    pub android: Vec<VersionOption>,
    pub linux_kernel: Vec<VersionOption>,
    /// XGuard desktop client releases.
    pub desktop_client: Vec<VersionOption>,
    /// XGuard mobile app releases.
    pub mobile_client: Vec<VersionOption>,
    /// Named EDR agents and the default forbidden-process watchlist.
    pub probes: ProbeCatalog,
}

fn client_releases(releases: &'static [&'static str]) -> Vec<VersionOption> {
    releases
        .iter()
        .map(|&release| opt(release, release))
        .collect()
}

impl VersionCatalog {
    #[must_use]
    pub fn new() -> Self {
        Self {
            windows: vec![
                opt("10.0.19045", "Windows 10 22H2"),
                opt("10.0.22000", "Windows 11 21H2"),
                opt("10.0.22621", "Windows 11 22H2"),
                opt("10.0.22631", "Windows 11 23H2"),
                opt("10.0.26100", "Windows 11 24H2"),
                opt("10.0.26200", "Windows 11 25H2"),
            ],
            macos: vec![
                opt("12", "macOS 12 Monterey"),
                opt("13", "macOS 13 Ventura"),
                opt("14", "macOS 14 Sonoma"),
                opt("15", "macOS 15 Sequoia"),
                opt("26", "macOS 26 Tahoe"),
            ],
            ios: vec![
                opt("16", "iOS 16"),
                opt("17", "iOS 17"),
                opt("18", "iOS 18"),
                opt("26", "iOS 26"),
            ],
            android: vec![
                opt("12", "Android 12"),
                opt("13", "Android 13"),
                opt("14", "Android 14"),
                opt("15", "Android 15"),
                opt("16", "Android 16"),
            ],
            linux_kernel: vec![
                opt("5.10", "5.10 LTS"),
                opt("5.15", "5.15 LTS"),
                opt("6.1", "6.1 LTS"),
                opt("6.6", "6.6 LTS"),
                opt("6.12", "6.12 LTS"),
            ],
            desktop_client: client_releases(DESKTOP_CLIENT_RELEASES),
            mobile_client: client_releases(MOBILE_CLIENT_RELEASES),
            probes: ProbeCatalog::new(),
        }
    }
}

impl Default for VersionCatalog {
    fn default() -> Self {
        Self::new()
    }
}

/// Removes duplicates and checks the size of an assignment list.
pub fn normalize_ids(ids: &[Id]) -> Result<Vec<Id>, PolicyError> {
    if ids.len() > MAX_ASSIGNMENTS {
        return Err(invalid(format!(
            "At most {MAX_ASSIGNMENTS} items can be assigned at once."
        )));
    }
    let mut ids: Vec<Id> = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn edit(rules: serde_json::Value) -> Result<ValidatedPolicy, PolicyError> {
        serde_json::from_value::<EditDevicePosture>(json!({
            "name": "  Laptops  ",
            "description": "Company laptops\nonly",
            "min_desktop_client_version": "v2.2.0",
            "os_rules": rules,
        }))
        .unwrap()
        .validate()
    }

    #[test]
    fn valid_policy_is_canonicalised() {
        let policy = edit(json!([
            {"os_type": "windows", "min_os_version": 11, "disk_encryption_required": true,
             "windows_security_update_max_age": 30},
            {"os_type": "linux", "min_kernel_version": "6.01", "firewall_required": true},
            {"os_type": "macos", "min_os_version": "14.5", "screen_lock_required": true},
        ]))
        .unwrap();
        assert_eq!(policy.posture.name, "Laptops");
        assert_eq!(
            policy.posture.min_desktop_client_version.as_deref(),
            Some("2.2.0")
        );
        assert_eq!(policy.os_rules.len(), 3);
        let windows = &policy.os_rules[0];
        assert_eq!(windows.os_type, OsType::Windows);
        assert_eq!(windows.min_os_version.as_deref(), Some("10.0.22000"));
        let macos = &policy.os_rules[1];
        assert_eq!(macos.min_os_version.as_deref(), Some("14.5"));
        let linux = &policy.os_rules[2];
        assert_eq!(linux.min_kernel_version.as_deref(), Some("6.1"));
        assert_eq!(linux.firewall_required, Some(true));
        // Round trip through the API form keeps the values.
        let api = ApiOsRule::from_db_rule(linux);
        assert_eq!(api.into_db_rule(0).unwrap(), *linux);
    }

    #[test]
    fn invalid_policies_are_rejected() {
        let cases = [
            json!([{"os_type": "linux"}, {"os_type": "linux"}]),
            json!([{"os_type": "macos", "min_os_version": "14.x"}]),
            json!([{"os_type": "windows", "windows_security_update_max_age": 0}]),
            json!([{"os_type": "android", "android_security_patch_level_max_age": 9999}]),
        ];
        for case in cases {
            assert!(edit(case.clone()).is_err(), "{case}");
        }
        // Unknown fields and unknown operating systems are refused while parsing.
        assert!(
            serde_json::from_value::<ApiOsRule>(json!({"os_type": "linux", "min_os_version": "1"}))
                .is_err()
        );
        assert!(serde_json::from_value::<ApiOsRule>(json!({"os_type": "beos"})).is_err());

        for name in ["", "   ", "<b>x</b>", &"n".repeat(65)] {
            assert!(validate_name(name).is_err(), "{name}");
        }
        assert!(validate_description(Some(&"d".repeat(513))).is_err());
        assert!(validate_description(Some("bell\u{7}")).is_err());
        assert_eq!(validate_description(Some("   ")).unwrap(), None);
        assert!(validate_client_version(Some("2.2"), "v").is_err());
    }

    #[test]
    fn new_platform_checks_round_trip() {
        let policy = edit(json!([
            {"os_type": "macos", "antivirus_required": true, "ad_domain_joined_required": true,
             "security_update_max_age": 30},
            {"os_type": "linux", "antivirus_required": true, "ad_domain_joined_required": true,
             "security_update_max_age": 14},
            {"os_type": "ios", "screen_lock_required": true, "disk_encryption_required": true},
            {"os_type": "android", "screen_lock_required": true,
             "disk_encryption_required": true, "android_security_patch_level_max_age": 90},
            {"os_type": "windows", "windows_security_update_max_age": 7},
        ]))
        .unwrap();
        let [windows, macos, linux, ios, android] = policy.os_rules.as_slice() else {
            panic!("five rules expected");
        };
        assert_eq!(windows.security_update_max_age, Some(7));
        assert_eq!(macos.antivirus_required, Some(true));
        assert_eq!(macos.ad_domain_joined_required, Some(true));
        assert_eq!(macos.security_update_max_age, Some(30));
        assert_eq!(linux.antivirus_required, Some(true));
        assert_eq!(linux.ad_domain_joined_required, Some(true));
        assert_eq!(linux.security_update_max_age, Some(14));
        assert_eq!(ios.screen_lock_required, Some(true));
        assert_eq!(ios.disk_encryption_required, Some(true));
        assert_eq!(android.screen_lock_required, Some(true));
        assert_eq!(android.disk_encryption_required, Some(true));
        assert_eq!(android.android_security_patch_level_max_age, Some(90));
        for rule in &policy.os_rules {
            assert_eq!(
                ApiOsRule::from_db_rule(rule).into_db_rule(0).unwrap(),
                *rule
            );
        }
        // The Windows field keeps its API name.
        let api = serde_json::to_value(ApiOsRule::from_db_rule(windows)).unwrap();
        assert_eq!(api["windows_security_update_max_age"], 7);

        assert!(edit(json!([{"os_type": "macos", "security_update_max_age": 0}])).is_err());
        assert!(edit(json!([{"os_type": "linux", "security_update_max_age": 4000}])).is_err());
        // Each OS only takes its own fields.
        for case in [
            json!({"os_type": "ios", "firewall_required": true}),
            json!({"os_type": "android", "antivirus_required": true}),
            json!({"os_type": "macos", "windows_security_update_max_age": 3}),
            json!({"os_type": "linux", "device_integrity_required": true}),
        ] {
            assert!(
                serde_json::from_value::<ApiOsRule>(case.clone()).is_err(),
                "{case}"
            );
        }
    }

    #[test]
    fn catalog_values_are_canonical() {
        let catalog = VersionCatalog::new();
        for options in [
            &catalog.windows,
            &catalog.macos,
            &catalog.ios,
            &catalog.android,
            &catalog.linux_kernel,
        ] {
            assert!(!options.is_empty());
            for option in options {
                let parsed = DottedVersion::parse_strict(option.value).unwrap();
                assert_eq!(parsed.canonical(), option.value);
                assert!(!option.label.is_empty());
            }
        }
        let desktop: Vec<&str> = catalog.desktop_client.iter().map(|o| o.value).collect();
        assert_eq!(desktop, ["2.2.0", "2.3.0", "2.3.1", "2.3.2", "2.4.0"]);
        let mobile: Vec<&str> = catalog.mobile_client.iter().map(|o| o.value).collect();
        assert_eq!(mobile, ["2.2.0", "2.3.0", "2.3.1"]);
        for options in [&catalog.desktop_client, &catalog.mobile_client] {
            for option in options {
                assert_eq!(
                    validate_client_version(Some(option.value), "v")
                        .unwrap()
                        .as_deref(),
                    Some(option.value)
                );
            }
        }
        let json = serde_json::to_value(&catalog).unwrap();
        assert_eq!(json["desktop_client"][2]["value"], "2.3.1");
        assert_eq!(json["mobile_client"][0]["label"], "2.2.0");
    }

    #[test]
    fn continuous_settings_are_validated() {
        let parse = |extra: serde_json::Value| {
            let mut body = json!({"name": "Laptops"});
            body.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<EditDevicePosture>(body)
        };
        // Defaults: every 5 minutes, 2 missed reports, disconnect.
        let policy = parse(json!({})).unwrap().validate().unwrap();
        assert_eq!(policy.posture.scan_interval, 5);
        assert_eq!(policy.posture.grace_reports, 2);
        assert_eq!(policy.posture.action, PostureAction::Disconnect);

        let policy =
            parse(json!({"scan_interval": 1, "grace_reports": 10, "action": "quarantine"}))
                .unwrap()
                .validate()
                .unwrap();
        assert_eq!(policy.posture.scan_interval, 1);
        assert_eq!(policy.posture.grace_reports, 10);
        assert_eq!(policy.posture.action, PostureAction::Quarantine);
        let policy = parse(json!({"scan_interval": 15, "action": "alert"}))
            .unwrap()
            .validate()
            .unwrap();
        assert_eq!(policy.posture.action, PostureAction::Alert);

        for interval in [0, 2, 10, 60, -5] {
            assert!(
                parse(json!({"scan_interval": interval}))
                    .unwrap()
                    .validate()
                    .is_err(),
                "{interval}"
            );
        }
        for grace in [0, 11, -1] {
            assert!(
                parse(json!({"grace_reports": grace}))
                    .unwrap()
                    .validate()
                    .is_err(),
                "{grace}"
            );
        }
        assert!(parse(json!({"action": "reboot"})).is_err());
        assert!(parse(json!({"scan_interval": "5"})).is_err());
    }

    #[test]
    fn assignment_lists_are_normalised() {
        assert_eq!(normalize_ids(&[3, 1, 3, 2]).unwrap(), vec![1, 2, 3]);
        assert!(normalize_ids(&vec![1; MAX_ASSIGNMENTS + 1]).is_err());
    }

    #[test]
    fn enterprise_probes_round_trip_and_validate() {
        let policy = serde_json::from_value::<EditDevicePosture>(json!({
            "name": "Probes",
            "forbidden_processes": ["NGROK.exe", "chisel", "ngrok"],
            "trusted_root_sha256": ["AB:".repeat(31) + "AB"],
            "os_rules": [
                {"os_type": "windows", "required_edr_agents": ["osquery", "crowdstrike_falcon"],
                 "trust_anchor_required": true, "mdm_enrolled_required": true,
                 "mdm_server_host": "https://Enrollment.Manage.Microsoft.com/x",
                 "client_integrity_required": true, "no_debugger_required": true,
                 "ip_forwarding_disabled_required": true, "ad_domain_joined_required": true,
                 "ad_domain_name": "CORP.example.com"},
                {"os_type": "linux", "required_edr_agents": ["clamav"],
                 "mdm_enrolled_required": true},
                {"os_type": "ios", "mdm_enrolled_required": true},
                {"os_type": "android", "mdm_enrolled_required": true,
                 "developer_mode_disabled_required": true},
            ],
        }))
        .unwrap()
        .validate()
        .unwrap();
        assert_eq!(policy.posture.forbidden_processes, ["chisel", "ngrok"]);
        assert_eq!(policy.posture.trusted_root_sha256, ["ab".repeat(32)]);
        let [windows, linux, ios, android] = policy.os_rules.as_slice() else {
            panic!("four rules expected");
        };
        assert_eq!(
            windows.required_edr_agents,
            ["crowdstrike_falcon", "osquery"]
        );
        assert_eq!(
            windows.mdm_server_host.as_deref(),
            Some("enrollment.manage.microsoft.com")
        );
        assert_eq!(windows.ad_domain_name.as_deref(), Some("corp.example.com"));
        assert_eq!(windows.ip_forwarding_disabled_required, Some(true));
        assert_eq!(linux.required_edr_agents, ["clamav"]);
        assert_eq!(ios.mdm_enrolled_required, Some(true));
        assert_eq!(android.developer_mode_disabled_required, Some(true));
        for rule in &policy.os_rules {
            assert_eq!(
                ApiOsRule::from_db_rule(rule).into_db_rule(0).unwrap(),
                *rule
            );
        }

        let invalid = [
            // A root CA is required but none is listed.
            json!({"name": "p", "os_rules": [{"os_type": "macos", "trust_anchor_required": true}]}),
            json!({"name": "p", "trusted_root_sha256": ["abc"]}),
            json!({"name": "p", "forbidden_processes": ["/usr/bin/ngrok"]}),
            json!({"name": "p", "os_rules": [{"os_type": "windows", "required_edr_agents": ["clamav"]}]}),
            json!({"name": "p", "os_rules": [{"os_type": "linux", "required_edr_agents": ["x"]}]}),
            // A server or domain without the check it refines.
            json!({"name": "p", "os_rules": [{"os_type": "macos", "mdm_server_host": "mdm.example.com"}]}),
            json!({"name": "p", "os_rules": [{"os_type": "linux", "ad_domain_name": "corp.example.com"}]}),
            json!({"name": "p", "os_rules": [{"os_type": "windows", "ad_domain_joined_required": true, "ad_domain_name": "corp"}]}),
        ];
        for case in invalid {
            let edit = serde_json::from_value::<EditDevicePosture>(case.clone()).unwrap();
            assert!(edit.validate().is_err(), "{case}");
        }
        // Mobile rules only take the mobile probes.
        for case in [
            json!({"os_type": "ios", "developer_mode_disabled_required": true}),
            json!({"os_type": "android", "required_edr_agents": []}),
            json!({"os_type": "ios", "client_integrity_required": true}),
        ] {
            assert!(
                serde_json::from_value::<ApiOsRule>(case.clone()).is_err(),
                "{case}"
            );
        }
        // The catalog lists the agents and the default watchlist.
        let catalog = serde_json::to_value(VersionCatalog::new()).unwrap();
        assert_eq!(
            catalog["probes"]["edr_agents"][0]["id"],
            "crowdstrike_falcon"
        );
        let agents = catalog["probes"]["edr_agents"].as_array().unwrap();
        assert_eq!(agents.len(), 34);
        assert_eq!(
            agents.iter().find(|a| a["id"] == "clamav").unwrap()["platforms"],
            json!(["linux"])
        );
        assert_eq!(
            catalog["probes"]["remote_access_tools"],
            json!(["anydesk", "rustdesk", "teamviewer"])
        );
    }

    #[test]
    fn hardware_key_min_backing_validation_and_round_trip() {
        for (os, backing) in [
            ("windows", "tpm"),
            ("linux", "tpm"),
            ("macos", "secure_enclave"),
            ("ios", "secure_enclave"),
            ("android", "tee"),
            ("android", "strongbox"),
        ] {
            let edit = serde_json::from_value::<EditDevicePosture>(json!({
                "name": "hw",
                "os_rules": [{"os_type": os, "hardware_key_min_backing": backing}],
            }))
            .unwrap();
            let validated = edit.validate().unwrap();
            let round_tripped = ApiOsRule::from_db_rule(&validated.os_rules[0])
                .into_db_rule(0)
                .unwrap();
            assert_eq!(round_tripped, validated.os_rules[0]);
        }

        // Software is never allowed, and cross-platform backings are rejected.
        for (os, backing) in [
            ("windows", "software"),
            ("android", "software"),
            ("windows", "secure_enclave"),
            ("ios", "tpm"),
            ("linux", "strongbox"),
            ("android", "tpm"),
        ] {
            let edit = serde_json::from_value::<EditDevicePosture>(json!({
                "name": "hw",
                "os_rules": [{"os_type": os, "hardware_key_min_backing": backing}],
            }))
            .unwrap();
            assert!(edit.validate().is_err(), "{os} + {backing} must fail");
        }
    }

    #[test]
    fn hardware_key_attestation_requirement_validation() {
        for os in ["windows", "macos", "linux", "ios", "android"] {
            let backing = match os {
                "windows" | "linux" => "tpm",
                "macos" | "ios" => "secure_enclave",
                _ => "tee",
            };
            // Needs a minimum backing on the same rule.
            let edit: EditDevicePosture = serde_json::from_value(json!({
                "name": "p",
                "os_rules": [{"os_type": os, "hardware_key_attestation_required": true}],
            }))
            .unwrap();
            assert!(edit.validate().is_err(), "{os}");

            // Core verifies Android Key Attestation, iOS App Attest and Linux TPM2_Certify;
            // Windows and macOS rules must reject `hardware_key_attestation_required = true`
            // rather than locking users out.
            let required_true: EditDevicePosture = serde_json::from_value(json!({
                "name": "p",
                "os_rules": [{"os_type": os, "hardware_key_min_backing": backing,
                              "hardware_key_attestation_required": true}],
            }))
            .unwrap();
            if matches!(os, "android" | "ios" | "linux") {
                let policy = required_true.validate().unwrap();
                let rule = &policy.os_rules[0];
                assert_eq!(rule.hardware_key_attestation_required, Some(true), "{os}");
                let api = serde_json::to_value(ApiOsRule::from_db_rule(rule)).unwrap();
                assert_eq!(
                    api["hardware_key_attestation_required"],
                    json!(Some(true)),
                    "{os}"
                );
                assert_eq!(
                    ApiOsRule::from_db_rule(rule).into_db_rule(0).unwrap(),
                    *rule
                );
            } else {
                assert!(
                    required_true.validate().is_err(),
                    "{os} must reject hardware_key_attestation_required=true: nothing to verify"
                );
            }

            // `false` is always stored as "not required" (`None`).
            let required_false: EditDevicePosture = serde_json::from_value(json!({
                "name": "p",
                "os_rules": [{"os_type": os, "hardware_key_min_backing": backing,
                              "hardware_key_attestation_required": false}],
            }))
            .unwrap();
            let policy = required_false.validate().unwrap();
            let rule = &policy.os_rules[0];
            assert_eq!(rule.hardware_key_attestation_required, None, "{os}");
            let api = serde_json::to_value(ApiOsRule::from_db_rule(rule)).unwrap();
            assert_eq!(
                api["hardware_key_attestation_required"],
                json!(None::<bool>),
                "{os}"
            );
            assert_eq!(
                ApiOsRule::from_db_rule(rule).into_db_rule(0).unwrap(),
                *rule
            );
        }
    }

    #[test]
    fn geo_ip_policy_validation_and_round_trip() {
        let valid: EditDevicePosture = serde_json::from_value(json!({
            "name": "GeoPolicy",
            "geo_allowed_countries": ["us", " US ", "de"],
            "geo_blocked_countries": ["ru"],
            "geo_allowed_regions": ["us-ca", "DE-be", "US-CA"],
            "geo_blocked_regions": ["us-tx"],
            "geo_allow_private_ips": true
        }))
        .unwrap();
        let validated = valid.validate().unwrap();
        assert_eq!(validated.posture.geo_allowed_countries, ["DE", "US"]);
        assert_eq!(validated.posture.geo_blocked_countries, ["RU"]);
        assert_eq!(validated.posture.geo_allowed_regions, ["DE-BE", "US-CA"]);
        assert_eq!(validated.posture.geo_blocked_regions, ["US-TX"]);
        assert!(validated.posture.geo_allow_private_ips);

        let db_posture = DevicePosture {
            id: 1,
            name: validated.posture.name.clone(),
            description: validated.posture.description.clone(),
            min_desktop_client_version: validated.posture.min_desktop_client_version.clone(),
            min_mobile_client_version: validated.posture.min_mobile_client_version.clone(),
            allow_prerelease_client: validated.posture.allow_prerelease_client,
            forbidden_processes: validated.posture.forbidden_processes.clone(),
            trusted_root_sha256: validated.posture.trusted_root_sha256.clone(),
            scan_interval: validated.posture.scan_interval,
            grace_reports: validated.posture.grace_reports,
            action: validated.posture.action,
            geo_allowed_countries: validated.posture.geo_allowed_countries.clone(),
            geo_blocked_countries: validated.posture.geo_blocked_countries.clone(),
            geo_allowed_regions: validated.posture.geo_allowed_regions.clone(),
            geo_blocked_regions: validated.posture.geo_blocked_regions.clone(),
            geo_allow_private_ips: validated.posture.geo_allow_private_ips,
        };
        let api = ApiDevicePosture::from(DevicePostureWithRules {
            posture: db_posture,
            os_rules: Vec::new(),
            locations: vec![7],
            firewall_rules: Vec::new(),
        });
        assert_eq!(api.geo_allowed_countries, ["DE", "US"]);
        assert_eq!(api.geo_blocked_countries, ["RU"]);
        assert_eq!(api.geo_allowed_regions, ["DE-BE", "US-CA"]);
        assert_eq!(api.geo_blocked_regions, ["US-TX"]);
        assert!(api.geo_allow_private_ips);

        let invalid_cases = [
            json!({"name": "p", "geo_allowed_countries": ["USA"]}),
            json!({"name": "p", "geo_blocked_countries": ["12"]}),
            json!({"name": "p", "geo_allowed_regions": ["CA"]}),
            json!({"name": "p", "geo_blocked_regions": ["US-CALIF"]}),
            json!({"name": "p", "geo_allowed_countries": ["US"], "geo_blocked_countries": ["us"]}),
            json!({"name": "p", "geo_allowed_regions": ["US-CA"], "geo_blocked_regions": ["us-ca"]}),
            json!({"name": "p", "geo_blocked_countries": ["DE"], "geo_allowed_regions": ["DE-BE"]}),
        ];
        for case in invalid_cases {
            let edit = serde_json::from_value::<EditDevicePosture>(case.clone()).unwrap();
            assert!(edit.validate().is_err(), "{case} should be rejected");
        }

        let mut too_many_countries = Vec::with_capacity(251);
        'outer: for a in b'A'..=b'Z' {
            for b in b'A'..=b'Z' {
                too_many_countries.push(format!("{}{}", a as char, b as char));
                if too_many_countries.len() == 251 {
                    break 'outer;
                }
            }
        }
        let edit_countries: EditDevicePosture = serde_json::from_value(json!({
            "name": "too-many-countries",
            "geo_allowed_countries": too_many_countries,
        }))
        .unwrap();
        assert!(edit_countries.validate().is_err());

        let too_many_regions: Vec<String> = (0..501).map(|i| format!("US-{i:03}")).collect();
        let edit_regions: EditDevicePosture = serde_json::from_value(json!({
            "name": "too-many-regions",
            "geo_allowed_regions": too_many_regions,
        }))
        .unwrap();
        assert!(edit_regions.validate().is_err());
    }
}
