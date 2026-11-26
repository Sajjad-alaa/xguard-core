//! Posture facts reported by a client, validated and size-limited.
//!
//! The facts are an attestation made by the client, not proof. Core only checks that they are
//! well formed: a value that is malformed or too long is dropped (treated as unknown), so it can
//! never pass a rule, and the stored snapshot stays small.

use std::net::IpAddr;

use chrono::{DateTime, NaiveDate};
use serde::{Deserialize, Serialize};
use xguard_common::db::models::device_posture::OsType;
use xguard_proto::client_types::{DevicePostureFacts, PostureCheckOutcome, PostureOs};

use super::{
    geoip::GeoIpService,
    probes::{self, MAX_PROCESS_NAME_LEN, MAX_TRUSTED_ROOTS},
    version::{DottedVersion, MAX_VERSION_LEN, parse_client_version},
};

const MAX_NAME_LEN: usize = 128;
/// Ten years: a larger update age is nonsense and is dropped.
const MAX_AGE_DAYS: u32 = 3650;
/// Highest facts revision a client can claim; larger values are dropped.
const MAX_FACTS_REVISION: u32 = 1000;

/// The facts revision of clients that report every fact their platform can detect: antivirus,
/// directory membership and update age on macOS and Linux as well as Windows.
pub const FACTS_REVISION_ALL_PLATFORMS: u32 = 2;
/// The facts revision of clients that report the enterprise probes: EDR agent health, the
/// process watchlist, root CAs, MDM, self-integrity, debugger, IP forwarding, the joined domain
/// and Android developer options.
pub const FACTS_REVISION_ENTERPRISE_PROBES: u32 = 3;
/// The facts revision of clients that evaluate custom posture checks, dynamic AV/EDR catalog
/// entries, and Windows Security Center / Defender AV status.
pub const FACTS_REVISION_CUSTOM_CHECKS: u32 = 4;

/// Most EDR agents kept from a report.
const MAX_EDR_AGENTS: usize = 40;
/// Most custom check results kept from a report.
const MAX_CUSTOM_CHECK_RESULTS: usize = 100;
/// Most Windows AV products kept from a report.
const MAX_WINDOWS_AV_PRODUCTS: usize = 16;
/// Most watchlist matches kept from a report (more still fail, the first ones are listed).
const MAX_PROCESS_MATCHES: usize = 8;
/// Stored facts stay below the snapshot limit of the database (32 KiB): above this size
/// optional details are dropped.
const MAX_FACTS_JSON: usize = 24 * 1024;
/// Longest executable path / detail kept.
const MAX_PATH_LEN: usize = 512;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum CustomCheckOutcomeFact {
    True,
    False,
    Unknown,
}

/// Evaluation outcome reported by the client for one custom check condition.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CustomCheckResultFact {
    pub id: String,
    pub outcome: CustomCheckOutcomeFact,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_detail: Option<String>,
}

/// Windows Security Center (`root/SecurityCenter2 AntiVirusProduct`) and Defender status.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WindowsAvStatusFact {
    pub product_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_state: Option<u32>,
    pub enabled: bool,
    pub definitions_up_to_date: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realtime_protection_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_age_days: Option<u32>,
}

/// The health of one named EDR agent, as reported.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EdrAgentFact {
    pub id: String,
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_signed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

/// A running process that matches the forbidden-process watchlist.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ProcessMatchFact {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

/// Server-resolved Geo-IP details for the device's connecting IP address.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoIpFact {
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub country_name: Option<String>,
    #[serde(default)]
    pub region_code: Option<String>,
    #[serde(default)]
    pub region_name: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub is_private: bool,
}

/// Validated posture facts, also the JSON stored in `device_posture_snapshot.facts`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PostureFacts {
    pub os: Option<OsType>,
    pub os_version: Option<String>,
    pub os_name: Option<String>,
    pub kernel_version: Option<String>,
    pub client_version: Option<String>,
    pub disk_encrypted: Option<bool>,
    pub firewall_enabled: Option<bool>,
    pub screen_lock_enabled: Option<bool>,
    pub antivirus_enabled: Option<bool>,
    pub domain_joined: Option<bool>,
    pub device_integrity: Option<bool>,
    pub security_update_age_days: Option<u32>,
    pub security_patch_date: Option<NaiveDate>,
    /// When the client says it collected the facts (Unix seconds, client clock).
    pub collected_at: Option<i64>,
    /// Which set of facts the client knows how to report; `None` for older clients (and for
    /// snapshots stored before the field existed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts_revision: Option<u32>,
    // Enterprise probes (facts revision 3). Left out of the stored JSON when unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edr_agents: Vec<EdrAgentFact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_watchlist_checked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_watchlist_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbidden_processes: Vec<ProcessMatchFact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_store_checked: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_roots_present: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdm_enrolled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdm_server_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_integrity_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debugger_attached: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_forwarding_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub developer_options_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adb_enabled: Option<bool>,
    // Custom checks and catalog AV/EDR facts (facts revision 4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_check_results: Vec<CustomCheckResultFact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows_av_products: Vec<WindowsAvStatusFact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub av_signature_age_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_digest: Option<String>,
    /// Server-stamped connecting IP address (client-supplied values are never accepted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    /// Server-stamped Geo-IP lookup result for `client_ip`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo_ip: Option<GeoIpFact>,
}

/// Keeps a version-like string only when it is short, printable ASCII and starts with a number.
fn version_string(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    (!value.is_empty()
        && value.len() <= MAX_VERSION_LEN
        && value.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        && DottedVersion::parse_prefix(value).is_some())
    .then(|| value.to_owned())
}

/// Keeps a display name, with control characters removed and its length capped.
fn display_string(value: Option<&str>) -> Option<String> {
    capped_string(value, MAX_NAME_LEN)
}

/// Like [`display_string`] with another length cap.
fn capped_string(value: Option<&str>, max: usize) -> Option<String> {
    let cleaned: String = value?
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect();
    let cleaned = cleaned.trim();
    (!cleaned.is_empty()).then(|| cleaned.to_owned())
}

/// A host or domain name, lowercase; anything else is dropped.
fn host_string(value: Option<&str>) -> Option<String> {
    probes::validate_host(value).ok().flatten()
}

fn edr_agents(facts: &DevicePostureFacts) -> Vec<EdrAgentFact> {
    let mut agents: Vec<EdrAgentFact> = facts
        .edr_agents
        .iter()
        .filter(|agent| probes::edr_agent(&agent.id).is_some())
        .take(MAX_EDR_AGENTS)
        .map(|agent| EdrAgentFact {
            id: agent.id.clone(),
            running: agent.running,
            vendor_signed: agent.vendor_signed,
            signer: display_string(agent.signer.as_deref()),
        })
        .collect();
    agents.sort_by(|a, b| a.id.cmp(&b.id));
    agents.dedup_by(|a, b| a.id == b.id);
    agents
}

fn custom_check_results(facts: &DevicePostureFacts) -> Vec<CustomCheckResultFact> {
    let mut results: Vec<CustomCheckResultFact> = facts
        .custom_check_results
        .iter()
        .filter_map(|item| {
            let id = capped_string(Some(&item.id), 64)?;
            let outcome = match PostureCheckOutcome::try_from(item.outcome) {
                Ok(PostureCheckOutcome::True) => CustomCheckOutcomeFact::True,
                Ok(PostureCheckOutcome::False) => CustomCheckOutcomeFact::False,
                Ok(PostureCheckOutcome::Unknown) => CustomCheckOutcomeFact::Unknown,
                Ok(PostureCheckOutcome::Unspecified) | Err(_) => return None,
            };
            Some(CustomCheckResultFact {
                id,
                outcome,
                // Never persist client-supplied matched_detail (e.g. registry values) into
                // snapshots, activity logs, SIEM, or the web UI.
                matched_detail: None,
            })
        })
        .take(MAX_CUSTOM_CHECK_RESULTS)
        .collect();
    results.sort_by(|a, b| a.id.cmp(&b.id));
    results.dedup_by(|a, b| a.id == b.id);
    results
}

fn windows_av_products(facts: &DevicePostureFacts) -> Vec<WindowsAvStatusFact> {
    facts
        .windows_av_products
        .iter()
        .filter_map(|item| {
            let product_name = display_string(Some(&item.product_name))?;
            Some(WindowsAvStatusFact {
                product_name,
                product_state: item.product_state,
                enabled: item.enabled,
                definitions_up_to_date: item.definitions_up_to_date,
                realtime_protection_enabled: item.realtime_protection_enabled,
                signature_age_days: item.signature_age_days.filter(|d| *d <= MAX_AGE_DAYS),
            })
        })
        .take(MAX_WINDOWS_AV_PRODUCTS)
        .collect()
}

fn process_matches(facts: &DevicePostureFacts) -> Vec<ProcessMatchFact> {
    facts
        .forbidden_processes
        .iter()
        .filter_map(|found| {
            let name = probes::canonical_process_name(&found.name);
            (!name.is_empty() && name.chars().count() <= MAX_PROCESS_NAME_LEN).then(|| {
                ProcessMatchFact {
                    name: capped_string(Some(&name), MAX_PROCESS_NAME_LEN).unwrap_or_default(),
                    path: capped_string(found.path.as_deref(), MAX_PATH_LEN),
                    signer: display_string(found.signer.as_deref()),
                }
            })
        })
        .filter(|found| !found.name.is_empty())
        .take(MAX_PROCESS_MATCHES)
        .collect()
}

impl PostureFacts {
    /// Validates facts received from a client.
    #[must_use]
    pub fn from_proto(facts: &DevicePostureFacts) -> Self {
        let os = match PostureOs::try_from(facts.os) {
            Ok(PostureOs::Linux) => Some(OsType::Linux),
            Ok(PostureOs::Macos) => Some(OsType::Macos),
            Ok(PostureOs::Windows) => Some(OsType::Windows),
            Ok(PostureOs::Ios) => Some(OsType::Ios),
            Ok(PostureOs::Android) => Some(OsType::Android),
            Ok(PostureOs::Unspecified) | Err(_) => None,
        };
        let client_version = parse_client_version(&facts.client_version).map(|v| v.to_string());
        let security_patch_date = facts
            .security_patch_date
            .as_deref()
            .filter(|d| d.len() == 10)
            .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok());
        let collected_at = (facts.collected_at > 0
            && DateTime::from_timestamp(facts.collected_at, 0).is_some())
        .then_some(facts.collected_at);
        Self {
            os,
            os_version: version_string(facts.os_version.as_deref()),
            os_name: display_string(facts.os_name.as_deref()),
            kernel_version: version_string(facts.kernel_version.as_deref()),
            client_version,
            disk_encrypted: facts.disk_encrypted,
            firewall_enabled: facts.firewall_enabled,
            screen_lock_enabled: facts.screen_lock_enabled,
            antivirus_enabled: facts.antivirus_enabled,
            domain_joined: facts.domain_joined,
            device_integrity: facts.device_integrity,
            security_update_age_days: facts
                .security_update_age_days
                .filter(|days| *days <= MAX_AGE_DAYS),
            security_patch_date,
            collected_at,
            facts_revision: (1..=MAX_FACTS_REVISION)
                .contains(&facts.facts_revision)
                .then_some(facts.facts_revision),
            edr_agents: edr_agents(facts),
            process_watchlist_checked: facts.process_watchlist_checked,
            process_watchlist_digest: facts
                .process_watchlist_digest
                .as_deref()
                .and_then(probes::canonical_thumbprint),
            forbidden_processes: process_matches(facts),
            trust_store_checked: facts.trust_store_checked,
            trusted_roots_present: {
                let mut roots: Vec<String> = facts
                    .trusted_roots_present
                    .iter()
                    .filter_map(|value| probes::canonical_thumbprint(value))
                    .take(MAX_TRUSTED_ROOTS)
                    .collect();
                roots.sort_unstable();
                roots.dedup();
                roots
            },
            mdm_enrolled: facts.mdm_enrolled,
            mdm_server_host: host_string(facts.mdm_server_host.as_deref()),
            client_integrity_ok: facts.client_integrity_ok,
            debugger_attached: facts.debugger_attached,
            ip_forwarding_enabled: facts.ip_forwarding_enabled,
            domain_name: host_string(facts.domain_name.as_deref()),
            developer_options_enabled: facts.developer_options_enabled,
            adb_enabled: facts.adb_enabled,
            custom_check_results: custom_check_results(facts),
            windows_av_products: windows_av_products(facts),
            catalog_version: capped_string(facts.catalog_version.as_deref(), 32),
            av_signature_age_days: facts
                .av_signature_age_days
                .filter(|days| *days <= MAX_AGE_DAYS),
            catalog_digest: facts
                .catalog_digest
                .as_deref()
                .and_then(probes::canonical_thumbprint),
            client_ip: None,
            geo_ip: None,
        }
        .shrink()
    }

    /// Stamps server-observed `client_ip` and resolves `geo_ip` via `geoip`.
    /// Always overwrites any prior values so client input cannot spoof location.
    pub fn stamp_geoip(&mut self, ip: Option<IpAddr>, geoip: &GeoIpService) {
        match ip {
            Some(addr) => {
                self.client_ip = Some(addr.to_string());
                self.geo_ip = geoip.lookup_fact(addr);
            }
            None => {
                self.client_ip = None;
                self.geo_ip = None;
            }
        }
    }

    /// Drops optional details when the facts would not fit in a snapshot.
    fn shrink(mut self) -> Self {
        if serde_json::to_string(&self).map_or(0, |json| json.len()) > MAX_FACTS_JSON {
            for found in &mut self.forbidden_processes {
                found.path = None;
                found.signer = None;
            }
            for agent in &mut self.edr_agents {
                agent.signer = None;
            }
            for result in &mut self.custom_check_results {
                result.matched_detail = None;
            }
        }
        self
    }

    /// Whether the client predates `revision`, so a missing fact means "too old to report it"
    /// rather than "could not be determined".
    #[must_use]
    pub fn predates(&self, revision: u32) -> bool {
        self.facts_revision.unwrap_or(1) < revision
    }

    /// The facts as stored JSON.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_default()
    }

    /// Reads stored facts. Unreadable JSON gives `None`, which no policy accepts.
    #[must_use]
    pub fn from_json(value: &serde_json::Value) -> Option<Self> {
        serde_json::from_value(value.clone()).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proto() -> DevicePostureFacts {
        DevicePostureFacts {
            os: PostureOs::Linux as i32,
            os_version: Some("24.04".into()),
            os_name: Some("Ubuntu 24.04.1 LTS".into()),
            kernel_version: Some("6.8.0-45-generic".into()),
            client_version: "2.2.0".into(),
            disk_encrypted: Some(true),
            firewall_enabled: Some(false),
            screen_lock_enabled: None,
            antivirus_enabled: None,
            domain_joined: None,
            device_integrity: None,
            security_update_age_days: Some(4),
            security_patch_date: Some("2026-10-05".into()),
            collected_at: 1_790_000_000,
            facts_revision: 2,
            ..Default::default()
        }
    }

    #[test]
    fn valid_facts_are_kept() {
        let facts = PostureFacts::from_proto(&proto());
        assert_eq!(facts.os, Some(OsType::Linux));
        assert_eq!(facts.kernel_version.as_deref(), Some("6.8.0-45-generic"));
        assert_eq!(facts.client_version.as_deref(), Some("2.2.0"));
        assert_eq!(facts.disk_encrypted, Some(true));
        assert_eq!(facts.firewall_enabled, Some(false));
        assert_eq!(facts.screen_lock_enabled, None);
        assert_eq!(
            facts.security_patch_date,
            NaiveDate::from_ymd_opt(2026, 10, 5)
        );
        assert_eq!(facts.facts_revision, Some(2));
        assert!(!facts.predates(FACTS_REVISION_ALL_PLATFORMS));
        let json = facts.to_json();
        assert_eq!(PostureFacts::from_json(&json), Some(facts));
        assert!(json.to_string().len() < 1024);
    }

    #[test]
    fn malformed_facts_are_dropped() {
        let mut raw = proto();
        raw.os = 99;
        raw.os_version = Some("x".repeat(500));
        raw.os_name = Some(format!("Evil\u{0}\n{}", "n".repeat(1000)));
        raw.kernel_version = Some("not a version".into());
        raw.client_version = "<script>".into();
        raw.security_update_age_days = Some(u32::MAX);
        raw.security_patch_date = Some("2026-13-40".into());
        raw.collected_at = -5;
        raw.facts_revision = u32::MAX;
        let facts = PostureFacts::from_proto(&raw);
        assert_eq!(facts.facts_revision, None);
        assert!(facts.predates(FACTS_REVISION_ALL_PLATFORMS));
        assert_eq!(facts.os, None);
        assert_eq!(facts.os_version, None);
        assert_eq!(facts.kernel_version, None);
        assert_eq!(facts.client_version, None);
        assert_eq!(facts.security_update_age_days, None);
        assert_eq!(facts.security_patch_date, None);
        assert_eq!(facts.collected_at, None);
        let name = facts.os_name.unwrap();
        assert!(name.starts_with("Evil"));
        assert!(name.chars().count() <= MAX_NAME_LEN);
        assert!(!name.chars().any(char::is_control));
    }

    #[test]
    fn old_clients_and_snapshots_have_no_revision() {
        let mut raw = proto();
        raw.facts_revision = 0;
        let facts = PostureFacts::from_proto(&raw);
        assert_eq!(facts.facts_revision, None);
        assert!(facts.predates(FACTS_REVISION_ALL_PLATFORMS));
        // Stored without the field: still readable, and the JSON does not grow.
        let json = facts.to_json();
        assert!(json.get("facts_revision").is_none());
        let stored = serde_json::json!({"os": "macos", "client_version": "2.3.1"});
        let facts = PostureFacts::from_json(&stored).unwrap();
        assert_eq!(facts.facts_revision, None);
        assert_eq!(facts.os, Some(OsType::Macos));
    }

    #[test]
    fn enterprise_probe_facts_are_validated_and_capped() {
        use xguard_proto::client_types::{PostureEdrAgent, PostureProcessMatch};
        let mut raw = proto();
        raw.facts_revision = FACTS_REVISION_ENTERPRISE_PROBES;
        raw.edr_agents = vec![
            PostureEdrAgent {
                id: "osquery".into(),
                running: true,
                vendor_signed: Some(true),
                signer: Some("osquery\u{7}".into()),
            },
            PostureEdrAgent {
                id: "made_up".into(),
                running: true,
                ..Default::default()
            },
            PostureEdrAgent {
                id: "crowdstrike_falcon".into(),
                running: false,
                ..Default::default()
            },
        ];
        raw.process_watchlist_checked = Some(true);
        raw.process_watchlist_digest = Some("AB".repeat(32));
        raw.forbidden_processes = (0..40)
            .map(|i| PostureProcessMatch {
                name: format!("NGROK{i}.exe"),
                path: Some(format!("/tmp/{}", "p".repeat(1000))),
                signer: None,
            })
            .collect();
        raw.trust_store_checked = Some(true);
        raw.trusted_roots_present = vec!["cd".repeat(32), "not hex".into(), "CD".repeat(32)];
        raw.mdm_enrolled = Some(true);
        raw.mdm_server_host = Some("MDM.Example.com".into());
        raw.domain_name = Some("corp example".into());
        raw.debugger_attached = Some(false);
        raw.ip_forwarding_enabled = Some(true);
        raw.client_integrity_ok = Some(true);

        let facts = PostureFacts::from_proto(&raw);
        assert!(!facts.predates(FACTS_REVISION_ENTERPRISE_PROBES));
        let ids: Vec<&str> = facts.edr_agents.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["crowdstrike_falcon", "osquery"]);
        assert_eq!(facts.edr_agents[1].signer.as_deref(), Some("osquery"));
        assert_eq!(facts.process_watchlist_digest, Some("ab".repeat(32)));
        assert_eq!(facts.forbidden_processes.len(), MAX_PROCESS_MATCHES);
        assert_eq!(facts.forbidden_processes[0].name, "ngrok0");
        assert!(
            facts.forbidden_processes[0]
                .path
                .as_ref()
                .unwrap()
                .chars()
                .count()
                <= MAX_PATH_LEN
        );
        assert_eq!(facts.trusted_roots_present, ["cd".repeat(32)]);
        assert_eq!(facts.mdm_server_host.as_deref(), Some("mdm.example.com"));
        assert_eq!(facts.domain_name, None);
        // Round trip, and the stored snapshot stays within the database limit.
        let json = facts.to_json();
        assert_eq!(PostureFacts::from_json(&json), Some(facts));
        assert!(json.to_string().len() < 16 * 1024);

        // Multi-byte paths and signers that would overflow the snapshot are dropped.
        for found in &mut raw.forbidden_processes {
            found.path = Some("\u{1F600}".repeat(1000));
            found.signer = Some("\u{1F600}".repeat(1000));
        }
        for agent in &mut raw.edr_agents {
            agent.signer = Some("\u{1F600}".repeat(1000));
        }
        let facts = PostureFacts::from_proto(&raw);
        assert_eq!(facts.forbidden_processes.len(), MAX_PROCESS_MATCHES);
        assert!(facts.to_json().to_string().len() <= MAX_FACTS_JSON);
    }

    #[test]
    fn custom_check_matched_detail_is_never_persisted_and_catalog_digest_is_kept() {
        use xguard_proto::client_types::{PostureCheckOutcome, PostureCustomCheckResult};

        let mut raw = proto();
        raw.facts_revision = FACTS_REVISION_CUSTOM_CHECKS;
        raw.catalog_digest = Some("EF".repeat(32));
        raw.custom_check_results = vec![PostureCustomCheckResult {
            id: "cc_0123456789abcdef".into(),
            outcome: PostureCheckOutcome::True as i32,
            matched_detail: Some("SuperSecretDefaultPassword123".into()),
        }];
        let facts = PostureFacts::from_proto(&raw);
        assert_eq!(facts.catalog_digest, Some("ef".repeat(32)));
        assert_eq!(facts.custom_check_results.len(), 1);
        assert_eq!(facts.custom_check_results[0].matched_detail, None);
    }
}
