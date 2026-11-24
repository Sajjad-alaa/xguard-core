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

use chrono::NaiveDate;
use xguard_common::db::models::{
    device_hardware_key::{DeviceHardwareKey, HardwareKeyAttestationStatus},
    device_posture::{DevicePostureOsRule, DevicePostureWithRules, OsType},
};

use super::{
    facts::{FACTS_REVISION_ALL_PLATFORMS, FACTS_REVISION_ENTERPRISE_PROBES, PostureFacts},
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
    /// Any other failed check.
    pub const POSTURE_CHECK: &str = "posture_check";
}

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
    // The client compares with the merged watchlist of all the location's policies, as sent in
    // its device configuration.
    let mut watchlist: Vec<String> = policies
        .iter()
        .flat_map(|policy| policy.posture.forbidden_processes.iter().cloned())
        .collect();
    watchlist.sort_unstable();
    watchlist.dedup();
    let expected_digest = (!watchlist.is_empty()).then(|| watchlist_digest(&watchlist));
    let mut failures = Vec::new();
    for policy in policies {
        evaluate_policy(
            policy,
            facts,
            hardware_key,
            today,
            expected_digest.as_deref(),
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
    evaluate_probes(rule, &posture.trusted_root_sha256, facts, failures);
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

/// EDR agents, root CAs, MDM, self-integrity, debugger, IP forwarding, the expected domain and
/// Android developer options.
fn evaluate_probes(
    rule: &DevicePostureOsRule,
    trusted_roots: &[String],
    facts: &PostureFacts,
    failures: &mut Vec<String>,
) {
    let missing = probes_missing(facts);
    for id in &rule.required_edr_agents {
        let label = edr_agent(id).map_or(id.as_str(), |agent| agent.label);
        if missing == Missing::ClientTooOld {
            failures.push(too_old(&format!("the {label} agent status")));
            continue;
        }
        match facts.edr_agents.iter().find(|agent| agent.id == *id) {
            None if facts.edr_agents.is_empty() => {
                failures.push(format!("the {label} agent status could not be determined"));
            }
            None => failures.push(format!("{label} is not running")),
            Some(agent) if !agent.running => failures.push(format!("{label} is not running")),
            Some(agent) => match agent.vendor_signed {
                Some(true) => {}
                Some(false) => failures.push(format!("{label} is not signed by its vendor")),
                None => failures.push(format!("the {label} signature could not be verified")),
            },
        }
    }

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
