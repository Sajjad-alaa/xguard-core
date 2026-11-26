//! Pure posture evaluation: policies plus facts give a list of failed checks.
//!
//! Rules:
//! - A device must pass every policy attached to the location.
//! - An operating system without a rule in a policy is not allowed by it. A policy without
//!   rules allows every operating system.
//! - A fact needed by a rule that is missing or malformed fails that rule ("could not be
//!   determined"): missing facts are never compliant. When the client predates the facts
//!   revision that added the fact on its platform, the failure says the client is too old to
//!   report it, so the user knows to update instead of fixing the device.
//! - Each failure message maps to a reason code ([`failure_reason_code`]). Forbidden-process
//!   matches have their own code ([`reason::FORBIDDEN_PROCESS`]) so enforcement can treat them
//!   more strictly; they are listed first and are never cut off by the failure limit.

use std::net::IpAddr;

use chrono::NaiveDate;
use xguard_common::db::models::{
    device_hardware_key::{DeviceHardwareKey, HardwareKeyAttestationStatus},
    device_posture::{
        CustomCheckCondition, CustomCheckExpect, DevicePosture, DevicePostureOsRule,
        DevicePostureWithRules, EdrMatchMode, GroupLogic, OsType,
    },
};

use super::{
    custom_checks::describe_condition,
    facts::{
        CustomCheckOutcomeFact, FACTS_REVISION_ALL_PLATFORMS, FACTS_REVISION_CUSTOM_CHECKS,
        FACTS_REVISION_ENTERPRISE_PROBES, PostureFacts,
    },
    probes::{edr_agent, watchlist_digest},
    version::{DottedVersion, client_meets_minimum, dotted_meets_minimum, parse_client_version},
};

/// Machine-readable reason codes of posture failures.
pub mod reason {
    /// A process on the forbidden-process watchlist is running. Enforcement treats it as at
    /// least `disconnect`.
    pub const FORBIDDEN_PROCESS: &str = "forbidden_process";
    /// The XGuard client binaries do not match the release manifest.
    pub const CLIENT_MODIFIED: &str = "client_modified";
    /// A debugger is attached to the XGuard client.
    pub const DEBUGGER_ATTACHED: &str = "debugger_attached";
    /// IP forwarding is on (anti-bridge).
    pub const IP_FORWARDING: &str = "ip_forwarding";
    /// Required hardware-backed device key missing, too weak, or not attested as required.
    pub const HARDWARE_KEY: &str = "hardware_key";
    /// Geo-IP country/region or private-IP restriction failed or could not be resolved.
    pub const GEO_LOCATION: &str = "geo_location";
    /// Any other failed check.
    pub const POSTURE_CHECK: &str = "posture_check";
}

/// Prefix of every Geo-IP posture failure; [`failure_reason_code`] relies on it.
const GEO_LOCATION_PREFIX: &str = "device location ";
/// Prefix of every forbidden-process failure; [`failure_reason_code`] relies on it.
pub const FORBIDDEN_PROCESS_PREFIX: &str = "forbidden process running: ";
const CLIENT_MODIFIED_MESSAGE: &str =
    "the XGuard client was modified (its files do not match the release)";
const DEBUGGER_MESSAGE: &str = "a debugger is attached to the XGuard client";
/// Prefixes of the hardware-backed device key failures; [`failure_reason_code`] relies on them.
const HARDWARE_KEY_REQUIRED_PREFIX: &str = "a hardware-backed device key ";
const HARDWARE_KEY_BACKING_PREFIX: &str = "device key backing ";
const HARDWARE_KEY_ATTESTATION_PREFIX: &str = "the device key attestation ";
/// Added to a key backing that no platform attestation proved.
const REPORTED_NOT_VERIFIED: &str = ", reported by the client, not verified";
const IP_FORWARDING_MESSAGE: &str =
    "IP forwarding is enabled on this device (it could route other networks into the VPN)";

/// The reason code of one failure message from [`evaluate`] (also for stored snapshots).
#[must_use]
pub fn failure_reason_code(failure: &str) -> &'static str {
    if failure.starts_with(FORBIDDEN_PROCESS_PREFIX) {
        reason::FORBIDDEN_PROCESS
    } else if failure == CLIENT_MODIFIED_MESSAGE {
        reason::CLIENT_MODIFIED
    } else if failure == DEBUGGER_MESSAGE {
        reason::DEBUGGER_ATTACHED
    } else if failure == IP_FORWARDING_MESSAGE {
        reason::IP_FORWARDING
    } else if failure.starts_with(HARDWARE_KEY_REQUIRED_PREFIX)
        || failure.starts_with(HARDWARE_KEY_BACKING_PREFIX)
        || failure.starts_with(HARDWARE_KEY_ATTESTATION_PREFIX)
    {
        reason::HARDWARE_KEY
    } else if failure.starts_with(GEO_LOCATION_PREFIX) {
        reason::GEO_LOCATION
    } else {
        reason::POSTURE_CHECK
    }
}

/// At most this many failure messages are reported (the rest are summarised).
const MAX_FAILURES: usize = 16;

/// The result of evaluating a device against a location's policies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PostureResult {
    Pass,
    Fail(Vec<String>),
}

impl PostureResult {
    #[must_use]
    pub fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }

    #[must_use]
    pub fn failures(&self) -> &[String] {
        match self {
            Self::Pass => &[],
            Self::Fail(failures) => failures,
        }
    }

    /// The distinct reason codes of the failures, sorted (empty when the device passed).
    #[must_use]
    pub fn reason_codes(&self) -> Vec<&'static str> {
        let mut codes: Vec<&'static str> = self
            .failures()
            .iter()
            .map(|failure| failure_reason_code(failure))
            .collect();
        codes.sort_unstable();
        codes.dedup();
        codes
    }

    /// Whether a process on the forbidden-process watchlist is running.
    #[must_use]
    pub fn has_forbidden_process(&self) -> bool {
        has_forbidden_process(self.failures())
    }
}

/// Whether any of `failures` is a running forbidden process.
#[must_use]
pub fn has_forbidden_process(failures: &[String]) -> bool {
    failures
        .iter()
        .any(|failure| failure_reason_code(failure) == reason::FORBIDDEN_PROCESS)
}

/// Evaluates `facts` against all `policies`. `today` is used for patch-level ages.
#[must_use]
pub fn evaluate(
    policies: &[DevicePostureWithRules],
    facts: Option<&PostureFacts>,
    today: NaiveDate,
) -> PostureResult {
    evaluate_with_hwkey(policies, facts, None, today)
}

/// Evaluates `facts` and registered `hardware_key` against all `policies`.
#[must_use]
pub fn evaluate_with_hwkey(
    policies: &[DevicePostureWithRules],
    facts: Option<&PostureFacts>,
    hardware_key: Option<&DeviceHardwareKey>,
    today: NaiveDate,
) -> PostureResult {
    if policies.is_empty() {
        return PostureResult::Pass;
    }
    let Some(facts) = facts else {
        return PostureResult::Fail(vec![
            "the client did not report device posture (update the XGuard client)".into(),
        ]);
    };
    // The client compares with the merged watchlist and catalog entries of all the location's
    // policies, as sent in its device configuration and PostureChallenge.
    let mut watchlist: Vec<String> = policies
        .iter()
        .flat_map(|policy| policy.posture.forbidden_processes.iter().cloned())
        .collect();
    watchlist.sort_unstable();
    watchlist.dedup();
    let expected_digest = (!watchlist.is_empty()).then(|| watchlist_digest(&watchlist));

    let all_catalog = policies
        .iter()
        .flat_map(|p| &p.os_rules)
        .any(|r| r.edr_match_mode == EdrMatchMode::AnyCatalog);
    let mut catalog_ids: Vec<String> = policies
        .iter()
        .flat_map(|p| &p.os_rules)
        .flat_map(|r| r.required_edr_agents.iter().cloned())
        .collect();
    catalog_ids.sort_unstable();
    catalog_ids.dedup();
    let catalog_products = if all_catalog || !catalog_ids.is_empty() {
        super::catalog::proto_products_for(&catalog_ids, all_catalog)
    } else {
        Vec::new()
    };
    let expected_catalog_digest =
        (!catalog_products.is_empty()).then(|| super::catalog::catalog_digest(&catalog_products));

    let mut failures = Vec::new();
    for policy in policies {
        evaluate_policy(
            policy,
            facts,
            hardware_key,
            today,
            expected_digest.as_deref(),
            expected_catalog_digest.as_deref(),
            &mut failures,
        );
    }
    // Forbidden processes first, so the limit below never hides them.
    failures.sort_by_key(|failure| !failure.starts_with(FORBIDDEN_PROCESS_PREFIX));
    failures.dedup();
    let mut unique = Vec::with_capacity(failures.len());
    for failure in failures {
        if !unique.contains(&failure) {
            unique.push(failure);
        }
    }
    if unique.len() > MAX_FAILURES {
        let more = unique.len() - MAX_FAILURES;
        unique.truncate(MAX_FAILURES);
        unique.push(format!("and {more} more"));
    }
    if unique.is_empty() {
        PostureResult::Pass
    } else {
        PostureResult::Fail(unique)
    }
}

fn evaluate_policy(
    policy: &DevicePostureWithRules,
    facts: &PostureFacts,
    hardware_key: Option<&DeviceHardwareKey>,
    today: NaiveDate,
    expected_digest: Option<&str>,
    expected_catalog_digest: Option<&str>,
    failures: &mut Vec<String>,
) {
    let posture = &policy.posture;
    let Some(os) = facts.os else {
        failures.push("the operating system could not be determined".into());
        return;
    };

    // Client version.
    let minimum = if os.is_mobile() {
        posture.min_mobile_client_version.as_deref()
    } else {
        posture.min_desktop_client_version.as_deref()
    };
    let client = facts
        .client_version
        .as_deref()
        .and_then(parse_client_version);
    match (&client, minimum) {
        (None, _) => failures.push("the XGuard client version could not be determined".into()),
        (Some(_), Some(raw)) if parse_client_version(raw).is_none() => {
            failures.push("XGuard client version requirement is invalid".into());
        }
        (Some(actual), Some(raw)) => {
            if let Some(minimum) = parse_client_version(raw)
                && !client_meets_minimum(&minimum, actual)
            {
                failures.push(format!(
                    "XGuard client {actual} is older than the required {minimum}"
                ));
            }
        }
        (Some(_), None) => {}
    }
    if let Some(actual) = client.as_ref().filter(|actual| !actual.pre.is_empty())
        && !posture.allow_prerelease_client
    {
        failures.push(format!("pre-release XGuard client {actual} is not allowed"));
    }

    if !os.is_mobile() && !posture.forbidden_processes.is_empty() {
        evaluate_watchlist(
            &posture.forbidden_processes,
            facts,
            expected_digest,
            failures,
        );
    }

    evaluate_geoip(posture, facts, failures);

    if policy.os_rules.is_empty() {
        return;
    }
    let Some(rule) = policy.os_rules.iter().find(|rule| rule.os_type == os) else {
        failures.push(format!(
            "{} devices are not allowed by policy \"{}\"",
            os.display_name(),
            posture.name
        ));
        return;
    };
    evaluate_rule(rule, facts, hardware_key, today, failures);
    evaluate_probes(
        rule,
        &posture.trusted_root_sha256,
        facts,
        expected_catalog_digest,
        failures,
    );
    evaluate_windows_av(rule, facts, failures);
    evaluate_custom_checks(rule, facts, failures);
}

fn evaluate_geoip<I>(posture: &DevicePosture<I>, facts: &PostureFacts, failures: &mut Vec<String>) {
    if !posture.has_geo_constraints() {
        return;
    }
    let valid_ip = facts
        .client_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<IpAddr>().ok());
    if valid_ip.is_none() {
        failures.push(format!(
            "{GEO_LOCATION_PREFIX}could not be verified: client IP address is missing or invalid"
        ));
        return;
    }

    let Some(geo) = facts.geo_ip.as_ref() else {
        failures.push(format!(
            "{GEO_LOCATION_PREFIX}could not be verified: Geo-IP database did not resolve this IP"
        ));
        return;
    };

    if geo.is_private {
        if !posture.geo_allow_private_ips {
            failures.push(format!(
                "{GEO_LOCATION_PREFIX}is not allowed: private IP addresses are not permitted by policy"
            ));
        }
        return;
    }

    let Some(country) = geo
        .country_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
    else {
        failures.push(format!(
            "{GEO_LOCATION_PREFIX}could not be verified: country could not be determined from IP"
        ));
        return;
    };

    if posture
        .geo_blocked_countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&country))
    {
        failures.push(format!(
            "{GEO_LOCATION_PREFIX}is blocked: country {country} is not allowed"
        ));
    }
    if !posture.geo_allowed_countries.is_empty()
        && !posture
            .geo_allowed_countries
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&country))
    {
        failures.push(format!(
            "{GEO_LOCATION_PREFIX}is not allowed: country {country} is not in the allowed countries list"
        ));
    }

    let has_region_rules =
        !posture.geo_allowed_regions.is_empty() || !posture.geo_blocked_regions.is_empty();
    if !has_region_rules {
        return;
    }

    let Some(region) = geo
        .region_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
    else {
        failures.push(format!(
            "{GEO_LOCATION_PREFIX}could not be verified: region/subdivision could not be determined (upload a City/subdivision Geo-IP database)"
        ));
        return;
    };

    if posture
        .geo_blocked_regions
        .iter()
        .any(|r| r.eq_ignore_ascii_case(&region))
    {
        failures.push(format!(
            "{GEO_LOCATION_PREFIX}is blocked: region {region} is not allowed"
        ));
    }
    if !posture.geo_allowed_regions.is_empty()
        && !posture
            .geo_allowed_regions
            .iter()
            .any(|r| r.eq_ignore_ascii_case(&region))
    {
        failures.push(format!(
            "{GEO_LOCATION_PREFIX}is not allowed: region {region} is not in the allowed regions list"
        ));
    }
}

/// The forbidden-process watchlist of one policy (desktop systems).
fn evaluate_watchlist(
    watchlist: &[String],
    facts: &PostureFacts,
    expected_digest: Option<&str>,
    failures: &mut Vec<String>,
) {
    if facts.predates(FACTS_REVISION_ENTERPRISE_PROBES) {
        failures.push(too_old(
            "running processes against the forbidden-process watchlist",
        ));
        return;
    }
    // A match is a match even when the device compared with an older list.
    let mut matched = false;
    for found in &facts.forbidden_processes {
        if watchlist.contains(&found.name) {
            matched = true;
            failures.push(match &found.path {
                Some(path) => format!("{FORBIDDEN_PROCESS_PREFIX}{} ({path})", found.name),
                None => format!("{FORBIDDEN_PROCESS_PREFIX}{}", found.name),
            });
        }
    }
    if matched {
        return;
    }
    if facts.process_watchlist_checked != Some(true) {
        failures.push("running processes could not be checked against the watchlist".into());
    } else if facts.process_watchlist_digest.as_deref() != expected_digest {
        failures.push(
            "the process watchlist on this device is out of date; connect again in a minute".into(),
        );
    }
}

/// How a missing fact of the enterprise probes is reported.
fn probes_missing(facts: &PostureFacts) -> Missing {
    if facts.predates(FACTS_REVISION_ENTERPRISE_PROBES) {
        Missing::ClientTooOld
    } else {
        Missing::Unknown
    }
}

/// Fails when a condition that must be off is on (or unknown).
fn require_false(
    needed: Option<bool>,
    actual: Option<bool>,
    on_message: &str,
    what: &str,
    missing: Missing,
    failures: &mut Vec<String>,
) {
    if !required(needed) {
        return;
    }
    match (actual, missing) {
        (Some(false), _) => {}
        (Some(true), _) => failures.push(on_message.to_owned()),
        (None, Missing::Unknown) => failures.push(format!("{what} could not be determined")),
        (None, Missing::ClientTooOld) => failures.push(too_old(what)),
    }
}

const LEGACY_EDR_IDS: &[&str] = &[
    "crowdstrike_falcon",
    "sentinelone",
    "defender_endpoint",
    "wazuh",
    "osquery",
    "clamav",
];

fn agent_label(id: &str) -> String {
    edr_agent(id).map_or_else(|| id.to_owned(), |agent| agent.label)
}

fn evaluate_edr_agents(
    rule: &DevicePostureOsRule,
    facts: &PostureFacts,
    missing: Missing,
    expected_catalog_digest: Option<&str>,
    failures: &mut Vec<String>,
) {
    let any_non_legacy = rule
        .required_edr_agents
        .iter()
        .any(|id| !LEGACY_EDR_IDS.contains(&id.as_str()));
    let needs_custom_rev = rule.edr_match_mode == EdrMatchMode::AnyCatalog || any_non_legacy;
    if missing == Missing::ClientTooOld
        || (needs_custom_rev && facts.predates(FACTS_REVISION_CUSTOM_CHECKS))
    {
        match rule.edr_match_mode {
            EdrMatchMode::All => {
                for id in &rule.required_edr_agents {
                    let label = agent_label(id);
                    failures.push(too_old(&format!("the {label} agent status")));
                }
            }
            EdrMatchMode::Any => {
                if !rule.required_edr_agents.is_empty() {
                    failures.push(too_old("AV/EDR agent status"));
                }
            }
            EdrMatchMode::AnyCatalog => {
                failures.push(too_old("AV/EDR catalog agent status"));
            }
        }
        return;
    }

    let needs_edr_check =
        rule.edr_match_mode == EdrMatchMode::AnyCatalog || !rule.required_edr_agents.is_empty();
    if needs_edr_check
        && let Some(expected_digest) = expected_catalog_digest
        && (needs_custom_rev || !facts.predates(FACTS_REVISION_CUSTOM_CHECKS))
        && facts.catalog_digest.as_deref() != Some(expected_digest)
    {
        failures.push(
            "the AV/EDR catalog on this device is out of date; connect again in a minute".into(),
        );
        return;
    }

    match rule.edr_match_mode {
        EdrMatchMode::All => {
            for id in &rule.required_edr_agents {
                let label = agent_label(id);
                match facts.edr_agents.iter().find(|agent| agent.id == *id) {
                    None if facts.edr_agents.is_empty() => {
                        failures.push(format!("the {label} agent status could not be determined"));
                    }
                    None => failures.push(format!("{label} is not running")),
                    Some(agent) if !agent.running => {
                        failures.push(format!("{label} is not running"))
                    }
                    Some(agent) => match agent.vendor_signed {
                        Some(true) => {}
                        Some(false) => {
                            failures.push(format!("{label} is not signed by its vendor"));
                        }
                        None => {
                            failures.push(format!("the {label} signature could not be verified"));
                        }
                    },
                }
            }
        }
        EdrMatchMode::Any => {
            if rule.required_edr_agents.is_empty() {
                return;
            }
            let passed = rule.required_edr_agents.iter().any(|id| {
                facts
                    .edr_agents
                    .iter()
                    .find(|agent| agent.id == *id)
                    .is_some_and(|agent| agent.running && agent.vendor_signed == Some(true))
            });
            if !passed {
                let names: Vec<String> = rule
                    .required_edr_agents
                    .iter()
                    .map(|id| agent_label(id))
                    .collect();
                failures.push(format!(
                    "none of the required AV/EDR agents ({}) are running and vendor-signed",
                    names.join(", ")
                ));
            }
        }
        EdrMatchMode::AnyCatalog => {
            let passed = facts.edr_agents.iter().any(|agent| {
                edr_agent(&agent.id).is_some() && agent.running && agent.vendor_signed == Some(true)
            });
            if !passed {
                failures
                    .push("no catalog AV/EDR agent is running and verified by its vendor".into());
            }
        }
    }
}

/// Windows Security Center and Microsoft Defender real-time / signature age checks.
fn evaluate_windows_av(
    rule: &DevicePostureOsRule,
    facts: &PostureFacts,
    failures: &mut Vec<String>,
) {
    if rule.os_type != OsType::Windows {
        return;
    }
    if rule.windows_security_center_required {
        if facts.predates(FACTS_REVISION_CUSTOM_CHECKS) {
            failures.push(too_old("Windows Security Center antivirus status"));
        } else if facts.windows_av_products.is_empty() {
            failures.push("no registered antivirus was reported by Windows Security Center".into());
        } else if !facts
            .windows_av_products
            .iter()
            .any(|p| p.enabled && p.definitions_up_to_date)
        {
            failures.push(
                "no enabled and up-to-date antivirus is registered in Windows Security Center"
                    .into(),
            );
        }
    }
    if rule.defender_realtime_required {
        if facts.predates(FACTS_REVISION_CUSTOM_CHECKS) {
            failures.push(too_old("Microsoft Defender real-time protection status"));
        } else {
            let defender = facts
                .windows_av_products
                .iter()
                .filter_map(|p| p.realtime_protection_enabled)
                .collect::<Vec<_>>();
            if defender.is_empty() {
                failures.push(
                    "Microsoft Defender real-time protection status could not be determined".into(),
                );
            } else if !defender.iter().any(|&on| on) {
                failures.push("Microsoft Defender real-time protection is off".into());
            }
        }
    }
    if let Some(max_age) = rule.defender_signature_max_age_days {
        let missing = if facts.predates(FACTS_REVISION_CUSTOM_CHECKS) {
            Missing::ClientTooOld
        } else {
            Missing::Unknown
        };
        require_max_age(
            Some(max_age),
            facts.av_signature_age_days.map(i64::from),
            "Microsoft Defender virus definitions",
            missing,
            failures,
        );
    }
}

fn condition_passes(cond: &CustomCheckCondition, facts: &PostureFacts) -> Result<(), String> {
    let desc = describe_condition(cond);
    let expected_present = cond.expect == CustomCheckExpect::Present;
    let id = cond.canonical_probe_id();
    let result = facts.custom_check_results.iter().find(|r| r.id == id);
    match result.map(|r| r.outcome) {
        None | Some(CustomCheckOutcomeFact::Unknown) => {
            Err(format!("custom check \"{desc}\" could not be determined"))
        }
        Some(CustomCheckOutcomeFact::True) if expected_present => Ok(()),
        Some(CustomCheckOutcomeFact::False) if !expected_present => Ok(()),
        Some(CustomCheckOutcomeFact::True) => Err(format!(
            "custom check \"{desc}\" was present when expected absent"
        )),
        Some(CustomCheckOutcomeFact::False) => {
            Err(format!("custom check \"{desc}\" is missing or false"))
        }
    }
}

fn evaluate_custom_checks(
    rule: &DevicePostureOsRule,
    facts: &PostureFacts,
    failures: &mut Vec<String>,
) {
    if rule.custom_check_groups.0.is_empty() {
        return;
    }
    if facts.predates(FACTS_REVISION_CUSTOM_CHECKS) {
        failures.push(too_old("custom posture checks"));
        return;
    }
    for (idx, group) in rule.custom_check_groups.0.iter().enumerate() {
        if group.conditions.is_empty() {
            continue;
        }
        let mut group_errors = Vec::new();
        let mut any_passed = false;
        for cond in &group.conditions {
            match condition_passes(cond, facts) {
                Ok(()) => any_passed = true,
                Err(msg) => group_errors.push(msg),
            }
        }
        match group.logic {
            GroupLogic::All => failures.extend(group_errors),
            GroupLogic::Any if !any_passed => {
                failures.push(format!(
                    "none of the conditions in custom check group {} passed ({})",
                    idx + 1,
                    group_errors.join("; ")
                ));
            }
            GroupLogic::Any => {}
        }
    }
}

/// EDR agents, root CAs, MDM, self-integrity, debugger, IP forwarding, the expected domain and
/// Android developer options.
fn evaluate_probes(
    rule: &DevicePostureOsRule,
    trusted_roots: &[String],
    facts: &PostureFacts,
    expected_catalog_digest: Option<&str>,
    failures: &mut Vec<String>,
) {
    let missing = probes_missing(facts);
    evaluate_edr_agents(rule, facts, missing, expected_catalog_digest, failures);

    if required(rule.trust_anchor_required) {
        if missing == Missing::ClientTooOld {
            failures.push(too_old("corporate root CAs"));
        } else if facts.trust_store_checked != Some(true) {
            failures.push("the machine trust store could not be read".into());
        } else {
            for root in trusted_roots {
                if !facts.trusted_roots_present.contains(root) {
                    failures.push(format!(
                        "corporate root CA {}… is not in the machine trust store",
                        &root[..root.len().min(16)]
                    ));
                }
            }
        }
    }

    require_true(
        rule.mdm_enrolled_required,
        facts.mdm_enrolled,
        "device management enrollment",
        missing,
        failures,
    );
    if let Some(expected) = &rule.mdm_server_host
        && facts.mdm_enrolled == Some(true)
    {
        match &facts.mdm_server_host {
            Some(host) if host.eq_ignore_ascii_case(expected) => {}
            Some(host) => failures.push(format!(
                "the device is managed by {host}, not by the required {expected}"
            )),
            None => failures.push("the management server could not be determined".into()),
        }
    }

    if required(rule.client_integrity_required) {
        match (facts.client_integrity_ok, missing) {
            (Some(true), _) => {}
            (Some(false), _) => failures.push(CLIENT_MODIFIED_MESSAGE.into()),
            (None, Missing::Unknown) => failures.push(
                "XGuard client integrity could not be verified (development build, or the \
                 XGuard service is not running)"
                    .into(),
            ),
            (None, Missing::ClientTooOld) => failures.push(too_old("client integrity")),
        }
    }
    require_false(
        rule.no_debugger_required,
        facts.debugger_attached,
        DEBUGGER_MESSAGE,
        "debugger status",
        missing,
        failures,
    );
    require_false(
        rule.ip_forwarding_disabled_required,
        facts.ip_forwarding_enabled,
        IP_FORWARDING_MESSAGE,
        "IP forwarding status",
        missing,
        failures,
    );

    // A device that is not joined at all already fails the membership check.
    if let Some(expected) = &rule.ad_domain_name
        && facts.domain_joined == Some(true)
    {
        match (&facts.domain_name, missing) {
            (Some(domain), _) if domain.eq_ignore_ascii_case(expected) => {}
            (Some(domain), _) => failures.push(format!(
                "the device is joined to domain {domain}, not to the required {expected}"
            )),
            (None, Missing::Unknown) => {
                failures.push("the directory domain name could not be determined".into());
            }
            (None, Missing::ClientTooOld) => failures.push(too_old("the directory domain name")),
        }
    }

    if required(rule.developer_mode_disabled_required) {
        let developer = facts.developer_options_enabled;
        let adb = facts.adb_enabled;
        if adb == Some(true) {
            failures.push("USB debugging (ADB) is on".into());
        } else if developer == Some(true) {
            failures.push("developer options are on".into());
        } else if developer.is_none() || adb.is_none() {
            failures.push(match missing {
                Missing::Unknown => "developer options status could not be determined".into(),
                Missing::ClientTooOld => too_old("developer options status"),
            });
        }
    }
}

fn required(flag: Option<bool>) -> bool {
    flag == Some(true)
}

/// How a missing fact is reported.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Missing {
    /// The client knows the fact but could not determine it.
    Unknown,
    /// The client predates the fact on this platform.
    ClientTooOld,
}

fn too_old(what: &str) -> String {
    format!("this XGuard client is too old to report {what}; update the client")
}

fn require_true(
    needed: Option<bool>,
    actual: Option<bool>,
    what: &str,
    missing: Missing,
    failures: &mut Vec<String>,
) {
    if !required(needed) {
        return;
    }
    match (actual, missing) {
        (Some(true), _) => {}
        (Some(false), _) => failures.push(format!("{what} is required")),
        (None, Missing::Unknown) => {
            failures.push(format!("{what} status could not be determined"));
        }
        (None, Missing::ClientTooOld) => failures.push(too_old(&format!("{what} status"))),
    }
}

fn require_version(
    minimum: Option<&str>,
    actual: Option<&str>,
    what: &str,
    failures: &mut Vec<String>,
) {
    let Some(minimum) = minimum else {
        return;
    };
    let Some(minimum) = DottedVersion::parse_strict(minimum) else {
        // Validated on input; a broken stored value fails closed.
        failures.push(format!("{what} requirement is invalid"));
        return;
    };
    match actual.map(|actual| (actual, dotted_meets_minimum(&minimum, actual))) {
        Some((_, Some(true))) => {}
        Some((actual, Some(false))) => failures.push(format!(
            "{what} {actual} is older than the required {}",
            minimum.canonical()
        )),
        Some((_, None)) | None => failures.push(format!("{what} could not be determined")),
    }
}

fn require_max_age(
    max_days: Option<i32>,
    age_days: Option<i64>,
    what: &str,
    missing: Missing,
    failures: &mut Vec<String>,
) {
    let Some(max_days) = max_days else {
        return;
    };
    match (age_days, missing) {
        (Some(age), _) if age <= i64::from(max_days) => {}
        (Some(age), _) => failures.push(format!(
            "{what} is {age} days old (at most {max_days} allowed)"
        )),
        (None, Missing::Unknown) => failures.push(format!("{what} could not be determined")),
        (None, Missing::ClientTooOld) => failures.push(too_old(what)),
    }
}

fn evaluate_rule(
    rule: &DevicePostureOsRule,
    facts: &PostureFacts,
    hardware_key: Option<&DeviceHardwareKey>,
    today: NaiveDate,
    failures: &mut Vec<String>,
) {
    let os_name = rule.os_type.display_name();
    // Antivirus, directory membership and update age were Windows only before facts revision 2.
    let added_in_revision_2 = if matches!(rule.os_type, OsType::Macos | OsType::Linux)
        && facts.predates(FACTS_REVISION_ALL_PLATFORMS)
    {
        Missing::ClientTooOld
    } else {
        Missing::Unknown
    };
    let directory = if rule.os_type == OsType::Windows {
        "Active Directory domain membership"
    } else {
        "directory domain membership"
    };
    require_version(
        rule.min_os_version.as_deref(),
        facts.os_version.as_deref(),
        &format!("{os_name} version"),
        failures,
    );
    require_version(
        rule.min_kernel_version.as_deref(),
        facts.kernel_version.as_deref(),
        "kernel version",
        failures,
    );
    require_true(
        rule.disk_encryption_required,
        facts.disk_encrypted,
        "disk encryption",
        Missing::Unknown,
        failures,
    );
    require_true(
        rule.firewall_required,
        facts.firewall_enabled,
        "firewall",
        Missing::Unknown,
        failures,
    );
    require_true(
        rule.screen_lock_required,
        facts.screen_lock_enabled,
        "screen lock",
        Missing::Unknown,
        failures,
    );
    require_true(
        rule.antivirus_required,
        facts.antivirus_enabled,
        "antivirus",
        added_in_revision_2,
        failures,
    );
    require_true(
        rule.ad_domain_joined_required,
        facts.domain_joined,
        directory,
        added_in_revision_2,
        failures,
    );
    require_true(
        rule.device_integrity_required,
        facts.device_integrity,
        "device integrity protection",
        Missing::Unknown,
        failures,
    );
    require_max_age(
        rule.security_update_max_age,
        facts.security_update_age_days.map(i64::from),
        "the last security update",
        added_in_revision_2,
        failures,
    );
    require_max_age(
        rule.android_security_patch_level_max_age,
        facts
            .security_patch_date
            .map(|date| (today - date).num_days().max(0)),
        "the security patch level",
        Missing::Unknown,
        failures,
    );
    evaluate_hardware_key(rule, hardware_key, failures);
}

/// The hardware-backed device key check. The backing is what the client claimed when it
/// registered the key; only a verified platform attestation proves it, so every message says
/// when the backing was only reported.
fn evaluate_hardware_key(
    rule: &DevicePostureOsRule,
    hardware_key: Option<&DeviceHardwareKey>,
    failures: &mut Vec<String>,
) {
    let Some(min_backing) = rule.hardware_key_min_backing else {
        return;
    };
    let Some(key) = hardware_key.filter(|key| key.is_active()) else {
        failures.push(format!(
            "{HARDWARE_KEY_REQUIRED_PREFIX}({}) is required",
            min_backing.display_name()
        ));
        return;
    };
    let verified = key.attestation_status == HardwareKeyAttestationStatus::Verified;
    if !key.backing.satisfies(min_backing) {
        failures.push(format!(
            "{HARDWARE_KEY_BACKING_PREFIX}({}{}) does not meet the required {} (software keys \
             are not allowed)",
            key.backing.display_name(),
            if verified {
                ", verified"
            } else {
                REPORTED_NOT_VERIFIED
            },
            min_backing.display_name()
        ));
        return;
    }
    if required(rule.hardware_key_attestation_required) && !verified {
        failures.push(match key.attestation_status {
            HardwareKeyAttestationStatus::Failed => format!(
                "{HARDWARE_KEY_ATTESTATION_PREFIX}failed verification or was revoked, so its \
                 {} backing is not proven",
                key.backing.display_name()
            ),
            _ => format!(
                "{HARDWARE_KEY_ATTESTATION_PREFIX}is not verified: its {} backing is only \
                 reported by the client (a verified platform attestation is required)",
                key.backing.display_name()
            ),
        });
    }
}
