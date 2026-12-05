//! Evaluation tests: pure, no database.

use chrono::NaiveDate;
use xguard_common::db::models::device_posture::{
    DevicePosture, DevicePostureOsRule, DevicePostureWithRules, OsType, PostureAction,
};

use super::{PostureFacts, PostureResult, evaluate};

fn today() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 11, 18).unwrap()
}

fn policy(name: &str, rules: Vec<DevicePostureOsRule>) -> DevicePostureWithRules {
    DevicePostureWithRules {
        posture: DevicePosture {
            id: 1,
            name: name.into(),
            description: None,
            min_desktop_client_version: None,
            min_mobile_client_version: None,
            allow_prerelease_client: false,
            forbidden_processes: Vec::new(),
            trusted_root_sha256: Vec::new(),
            scan_interval: 5,
            grace_reports: 2,
            action: PostureAction::Disconnect,
            geo_allowed_countries: Vec::new(),
            geo_blocked_countries: Vec::new(),
            geo_allowed_regions: Vec::new(),
            geo_blocked_regions: Vec::new(),
            geo_allow_private_ips: false,
        },
        os_rules: rules,
        locations: vec![1],
        firewall_rules: Vec::new(),
    }
}

fn rule(os: OsType) -> DevicePostureOsRule {
    DevicePostureOsRule {
        posture_id: 1,
        os_type: os,
        ..Default::default()
    }
}

fn linux_facts() -> PostureFacts {
    PostureFacts {
        os: Some(OsType::Linux),
        os_version: Some("24.04".into()),
        kernel_version: Some("6.8.0-45-generic".into()),
        client_version: Some("2.2.0".into()),
        disk_encrypted: Some(true),
        firewall_enabled: Some(true),
        screen_lock_enabled: Some(true),
        ..Default::default()
    }
}

fn failures(result: &PostureResult) -> String {
    result.failures().join(" | ")
}

#[test]
fn no_policies_always_pass() {
    assert_eq!(evaluate(&[], None, today()), PostureResult::Pass);
}

#[test]
fn missing_report_fails() {
    let result = evaluate(&[policy("p", vec![])], None, today());
    assert!(failures(&result).contains("did not report"));
}

#[test]
fn empty_policy_allows_any_os_but_needs_os_and_client() {
    let policies = [policy("p", vec![])];
    assert!(evaluate(&policies, Some(&linux_facts()), today()).is_pass());

    let result = evaluate(&policies, Some(&PostureFacts::default()), today());
    assert!(failures(&result).contains("operating system could not be determined"));

    let mut facts = linux_facts();
    facts.client_version = None;
    let result = evaluate(&policies, Some(&facts), today());
    assert!(failures(&result).contains("client version could not be determined"));
}

#[test]
fn os_without_rule_is_not_allowed() {
    let policies = [policy("Mac only", vec![rule(OsType::Macos)])];
    let result = evaluate(&policies, Some(&linux_facts()), today());
    assert_eq!(
        result.failures(),
        ["Linux devices are not allowed by policy \"Mac only\""]
    );
}

#[test]
fn kernel_and_os_versions() {
    let mut linux = rule(OsType::Linux);
    linux.min_kernel_version = Some("6.1".into());
    assert!(
        evaluate(
            &[policy("p", vec![linux.clone()])],
            Some(&linux_facts()),
            today()
        )
        .is_pass()
    );

    linux.min_kernel_version = Some("6.10".into());
    let result = evaluate(
        &[policy("p", vec![linux.clone()])],
        Some(&linux_facts()),
        today(),
    );
    assert!(
        failures(&result)
            .contains("kernel version 6.8.0-45-generic is older than the required 6.10")
    );

    let mut facts = linux_facts();
    facts.kernel_version = None;
    linux.min_kernel_version = Some("5.0".into());
    let result = evaluate(&[policy("p", vec![linux])], Some(&facts), today());
    assert!(failures(&result).contains("kernel version could not be determined"));

    let mut windows = rule(OsType::Windows);
    windows.min_os_version = Some("10.0.22631".into());
    let mut facts = PostureFacts {
        os: Some(OsType::Windows),
        os_version: Some("10.0.22621.4317".into()),
        client_version: Some("2.2.0".into()),
        ..Default::default()
    };
    let result = evaluate(&[policy("p", vec![windows.clone()])], Some(&facts), today());
    assert!(failures(&result).contains("Windows version 10.0.22621.4317 is older"));
    facts.os_version = Some("10.0.26100".into());
    assert!(evaluate(&[policy("p", vec![windows])], Some(&facts), today()).is_pass());
}

#[test]
fn boolean_facts_missing_means_non_compliant() {
    let mut linux = rule(OsType::Linux);
    linux.disk_encryption_required = Some(true);
    linux.firewall_required = Some(true);
    linux.screen_lock_required = Some(true);
    let policies = [policy("p", vec![linux])];
    assert!(evaluate(&policies, Some(&linux_facts()), today()).is_pass());

    let mut facts = linux_facts();
    facts.disk_encrypted = Some(false);
    facts.firewall_enabled = None;
    facts.screen_lock_enabled = Some(false);
    let result = evaluate(&policies, Some(&facts), today());
    assert_eq!(
        result.failures(),
        [
            "disk encryption is required",
            "firewall status could not be determined",
            "screen lock is required",
        ]
    );
}

#[test]
fn not_required_flags_are_ignored() {
    let mut linux = rule(OsType::Linux);
    linux.disk_encryption_required = Some(false);
    let mut facts = linux_facts();
    facts.disk_encrypted = None;
    assert!(evaluate(&[policy("p", vec![linux])], Some(&facts), today()).is_pass());
}

#[test]
fn client_version_rules() {
    let mut p = policy("p", vec![]);
    p.posture.min_desktop_client_version = Some("2.3.0".into());
    let result = evaluate(&[p.clone()], Some(&linux_facts()), today());
    assert!(failures(&result).contains("XGuard client 2.2.0 is older than the required 2.3.0"));

    let mut facts = linux_facts();
    facts.client_version = Some("2.3.0-beta1".into());
    let result = evaluate(&[p.clone()], Some(&facts), today());
    assert_eq!(
        result.failures(),
        ["pre-release XGuard client 2.3.0-beta1 is not allowed"]
    );
    p.posture.allow_prerelease_client = true;
    assert!(evaluate(&[p.clone()], Some(&facts), today()).is_pass());

    // The mobile minimum does not apply to desktop clients.
    p.posture.min_desktop_client_version = None;
    p.posture.min_mobile_client_version = Some("9.0.0".into());
    assert!(evaluate(&[p], Some(&linux_facts()), today()).is_pass());
}

#[test]
fn update_and_patch_ages() {
    let mut windows = rule(OsType::Windows);
    windows.security_update_max_age = Some(30);
    let mut facts = PostureFacts {
        os: Some(OsType::Windows),
        client_version: Some("2.2.0".into()),
        security_update_age_days: Some(31),
        ..Default::default()
    };
    let policies = [policy("p", vec![windows])];
    let result = evaluate(&policies, Some(&facts), today());
    assert!(failures(&result).contains("31 days old (at most 30 allowed)"));
    facts.security_update_age_days = Some(30);
    assert!(evaluate(&policies, Some(&facts), today()).is_pass());
    facts.security_update_age_days = None;
    assert!(!evaluate(&policies, Some(&facts), today()).is_pass());

    let mut android = rule(OsType::Android);
    android.android_security_patch_level_max_age = Some(90);
    let mut facts = PostureFacts {
        os: Some(OsType::Android),
        client_version: Some("1.8.0".into()),
        security_patch_date: NaiveDate::from_ymd_opt(2026, 9, 1),
        ..Default::default()
    };
    let policies = [policy("p", vec![android])];
    assert!(evaluate(&policies, Some(&facts), today()).is_pass());
    facts.security_patch_date = NaiveDate::from_ymd_opt(2026, 1, 1);
    assert!(!evaluate(&policies, Some(&facts), today()).is_pass());
}

#[test]
fn every_policy_must_pass_and_failures_are_deduplicated() {
    let mut a = rule(OsType::Linux);
    a.disk_encryption_required = Some(true);
    let mut b = rule(OsType::Linux);
    b.disk_encryption_required = Some(true);
    b.firewall_required = Some(true);
    let mut facts = linux_facts();
    facts.disk_encrypted = Some(false);
    let policies = [policy("a", vec![a]), policy("b", vec![b])];
    let result = evaluate(&policies, Some(&facts), today());
    assert_eq!(result.failures(), ["disk encryption is required"]);

    facts.disk_encrypted = Some(true);
    facts.firewall_enabled = Some(false);
    let result = evaluate(&policies, Some(&facts), today());
    assert_eq!(result.failures(), ["firewall is required"]);
}

#[test]
fn broken_stored_requirement_fails_closed() {
    let mut linux = rule(OsType::Linux);
    linux.min_kernel_version = Some("six".into());
    let result = evaluate(&[policy("p", vec![linux])], Some(&linux_facts()), today());
    assert!(failures(&result).contains("requirement is invalid"));

    let mut invalid_client_policy = policy("p", vec![]);
    invalid_client_policy.posture.min_desktop_client_version = Some("not-a-semver".into());
    let result = evaluate(&[invalid_client_policy], Some(&linux_facts()), today());
    assert!(failures(&result).contains("version requirement is invalid"));
}

/// Facts of a current client (facts revision 2) on `os`.
fn current_facts(os: OsType) -> PostureFacts {
    PostureFacts {
        os: Some(os),
        client_version: Some("2.4.0".into()),
        facts_revision: Some(super::facts::FACTS_REVISION_ALL_PLATFORMS),
        ..Default::default()
    }
}

fn desktop_rule(os: OsType) -> DevicePostureOsRule {
    let mut rule = rule(os);
    rule.antivirus_required = Some(true);
    rule.ad_domain_joined_required = Some(true);
    rule.security_update_max_age = Some(30);
    rule
}

#[test]
fn macos_and_linux_antivirus_directory_and_update_age() {
    for os in [OsType::Macos, OsType::Linux] {
        let policies = [policy("p", vec![desktop_rule(os)])];

        // Pass.
        let mut facts = current_facts(os);
        facts.antivirus_enabled = Some(true);
        facts.domain_joined = Some(true);
        facts.security_update_age_days = Some(30);
        assert!(
            evaluate(&policies, Some(&facts), today()).is_pass(),
            "{os:?}"
        );

        // Fail.
        facts.antivirus_enabled = Some(false);
        facts.domain_joined = Some(false);
        facts.security_update_age_days = Some(45);
        let result = evaluate(&policies, Some(&facts), today());
        assert_eq!(
            result.failures(),
            [
                "antivirus is required",
                "directory domain membership is required",
                "the last security update is 45 days old (at most 30 allowed)",
            ],
            "{os:?}"
        );

        // A current client that could not tell.
        let facts = current_facts(os);
        let result = evaluate(&policies, Some(&facts), today());
        assert_eq!(
            result.failures(),
            [
                "antivirus status could not be determined",
                "directory domain membership status could not be determined",
                "the last security update could not be determined",
            ],
            "{os:?}"
        );

        // An old client (no facts revision) does not report the new facts.
        let mut old = current_facts(os);
        old.facts_revision = None;
        old.client_version = Some("2.3.1".into());
        let result = evaluate(&policies, Some(&old), today());
        assert_eq!(
            result.failures(),
            [
                "this XGuard client is too old to report antivirus status; update the client",
                "this XGuard client is too old to report directory domain membership status; \
                 update the client",
                "this XGuard client is too old to report the last security update; \
                 update the client",
            ],
            "{os:?}"
        );
        // ... but a fact it does send is still evaluated.
        old.antivirus_enabled = Some(true);
        old.domain_joined = Some(true);
        old.security_update_age_days = Some(1);
        assert!(evaluate(&policies, Some(&old), today()).is_pass(), "{os:?}");
    }
}

#[test]
fn old_clients_pass_when_new_checks_are_not_enabled() {
    for os in [OsType::Macos, OsType::Linux] {
        let mut rule = rule(os);
        rule.antivirus_required = Some(false);
        rule.disk_encryption_required = Some(true);
        let facts = PostureFacts {
            os: Some(os),
            client_version: Some("2.3.1".into()),
            disk_encrypted: Some(true),
            ..Default::default()
        };
        assert!(evaluate(&[policy("p", vec![rule])], Some(&facts), today()).is_pass());
    }
}

#[test]
fn windows_messages_are_unchanged_for_old_clients() {
    let policies = [policy("p", vec![desktop_rule(OsType::Windows)])];
    let facts = PostureFacts {
        os: Some(OsType::Windows),
        client_version: Some("2.3.1".into()),
        ..Default::default()
    };
    let result = evaluate(&policies, Some(&facts), today());
    assert_eq!(
        result.failures(),
        [
            "antivirus status could not be determined",
            "Active Directory domain membership status could not be determined",
            "the last security update could not be determined",
        ]
    );
}

#[test]
fn mobile_screen_lock_and_encryption() {
    for os in [OsType::Ios, OsType::Android] {
        let mut mobile = rule(os);
        mobile.screen_lock_required = Some(true);
        mobile.disk_encryption_required = Some(true);
        let policies = [policy("p", vec![mobile])];

        let mut facts = current_facts(os);
        facts.screen_lock_enabled = Some(true);
        facts.disk_encrypted = Some(true);
        assert!(
            evaluate(&policies, Some(&facts), today()).is_pass(),
            "{os:?}"
        );

        facts.screen_lock_enabled = Some(false);
        facts.disk_encrypted = Some(false);
        let result = evaluate(&policies, Some(&facts), today());
        assert_eq!(
            result.failures(),
            ["disk encryption is required", "screen lock is required"],
            "{os:?}"
        );

        // Mobile apps without a facts revision already reported both facts, so a missing one
        // is "could not be determined".
        let mut old = current_facts(os);
        old.facts_revision = None;
        let result = evaluate(&policies, Some(&old), today());
        assert_eq!(
            result.failures(),
            [
                "disk encryption status could not be determined",
                "screen lock status could not be determined",
            ],
            "{os:?}"
        );
    }
}

// Enterprise probes (facts revision 3).

use super::{
    evaluate::{FORBIDDEN_PROCESS_PREFIX, failure_reason_code, reason},
    facts::{EdrAgentFact, FACTS_REVISION_ENTERPRISE_PROBES, ProcessMatchFact},
    probes::watchlist_digest,
};

const ROOT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ROOT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Facts of a client that reports the enterprise probes.
fn probe_facts(os: OsType) -> PostureFacts {
    PostureFacts {
        facts_revision: Some(FACTS_REVISION_ENTERPRISE_PROBES),
        ..current_facts(os)
    }
}

/// Facts of a client from before the enterprise probes (revision 2).
fn revision_2_facts(os: OsType) -> PostureFacts {
    current_facts(os)
}

fn agent(id: &str, running: bool, signed: Option<bool>) -> EdrAgentFact {
    EdrAgentFact {
        id: id.into(),
        running,
        vendor_signed: signed,
        signer: None,
    }
}

fn watchlist_policy(names: &[&str], rules: Vec<DevicePostureOsRule>) -> DevicePostureWithRules {
    let mut policy = policy("p", rules);
    policy.posture.forbidden_processes = names.iter().map(|n| (*n).to_string()).collect();
    policy
}

fn clean_watchlist(facts: &mut PostureFacts, names: &[&str]) {
    facts.process_watchlist_checked = Some(true);
    facts.process_watchlist_digest = Some(watchlist_digest(
        &names.iter().map(|n| (*n).to_string()).collect::<Vec<_>>(),
    ));
}

#[test]
fn edr_agent_health() {
    for os in [OsType::Windows, OsType::Macos, OsType::Linux] {
        let mut rule = rule(os);
        rule.required_edr_agents = vec!["crowdstrike_falcon".into(), "osquery".into()];
        let policies = [policy("p", vec![rule])];

        let mut facts = probe_facts(os);
        facts.edr_agents = vec![
            agent("crowdstrike_falcon", true, Some(true)),
            agent("osquery", true, Some(true)),
            agent("sentinelone", false, None),
        ];
        assert!(
            evaluate(&policies, Some(&facts), today()).is_pass(),
            "{os:?}"
        );

        facts.edr_agents = vec![
            agent("crowdstrike_falcon", true, Some(false)),
            agent("osquery", false, None),
        ];
        assert_eq!(
            evaluate(&policies, Some(&facts), today()).failures(),
            [
                "CrowdStrike Falcon is not signed by its vendor",
                "osquery is not running",
            ],
            "{os:?}"
        );

        facts.edr_agents = vec![agent("crowdstrike_falcon", true, None)];
        assert_eq!(
            evaluate(&policies, Some(&facts), today()).failures(),
            [
                "the CrowdStrike Falcon signature could not be verified",
                "osquery is not running",
            ],
            "{os:?}"
        );

        // No agent list at all: the process list could not be read.
        facts.edr_agents.clear();
        assert_eq!(
            evaluate(&policies, Some(&facts), today()).failures(),
            [
                "the CrowdStrike Falcon agent status could not be determined",
                "the osquery agent status could not be determined",
            ],
            "{os:?}"
        );

        let result = evaluate(&policies, Some(&revision_2_facts(os)), today());
        assert_eq!(
            result.failures(),
            [
                "this XGuard client is too old to report the CrowdStrike Falcon agent status; \
                 update the client",
                "this XGuard client is too old to report the osquery agent status; update the \
                 client",
            ],
            "{os:?}"
        );
    }
}

#[test]
fn forbidden_process_watchlist() {
    let names = ["chisel", "ngrok"];
    let policies = [watchlist_policy(&names, vec![rule(OsType::Linux)])];

    let mut facts = probe_facts(OsType::Linux);
    clean_watchlist(&mut facts, &names);
    let result = evaluate(&policies, Some(&facts), today());
    assert!(result.is_pass());
    assert!(result.reason_codes().is_empty());

    facts.forbidden_processes = vec![
        ProcessMatchFact {
            name: "ngrok".into(),
            path: Some("/home/u/ngrok".into()),
            signer: None,
        },
        // Reported but not on this policy's list: ignored.
        ProcessMatchFact {
            name: "anydesk".into(),
            path: None,
            signer: None,
        },
    ];
    let result = evaluate(&policies, Some(&facts), today());
    assert_eq!(
        result.failures(),
        ["forbidden process running: ngrok (/home/u/ngrok)"]
    );
    assert!(result.has_forbidden_process());
    assert_eq!(result.reason_codes(), [reason::FORBIDDEN_PROCESS]);

    // The device compared with an older list and found nothing.
    let mut stale = probe_facts(OsType::Linux);
    clean_watchlist(&mut stale, &["ngrok"]);
    let result = evaluate(&policies, Some(&stale), today());
    assert_eq!(
        result.failures(),
        ["the process watchlist on this device is out of date; connect again in a minute"]
    );
    assert!(!result.has_forbidden_process());

    // Not checked (the process list could not be read).
    let unchecked = probe_facts(OsType::Linux);
    let result = evaluate(&policies, Some(&unchecked), today());
    assert_eq!(
        result.failures(),
        ["running processes could not be checked against the watchlist"]
    );

    // An old client fails only because the watchlist is enabled.
    let result = evaluate(&policies, Some(&revision_2_facts(OsType::Linux)), today());
    assert_eq!(
        result.failures(),
        [
            "this XGuard client is too old to report running processes against the \
             forbidden-process watchlist; update the client"
        ]
    );
    assert_eq!(result.reason_codes(), [reason::POSTURE_CHECK]);

    // Not enabled: an old client passes; mobile devices are never checked.
    let none = [policy("p", vec![rule(OsType::Linux)])];
    assert!(evaluate(&none, Some(&revision_2_facts(OsType::Linux)), today()).is_pass());
    let mobile = [watchlist_policy(&names, vec![rule(OsType::Android)])];
    assert!(evaluate(&mobile, Some(&probe_facts(OsType::Android)), today()).is_pass());
}

#[test]
fn watchlist_digest_covers_every_policy_and_matches_come_first() {
    // Two policies: the client compared with the merged list of both.
    let a = watchlist_policy(&["ngrok"], vec![]);
    let mut b = watchlist_policy(&["anydesk", "ngrok"], vec![]);
    b.posture.id = 2;
    let mut facts = probe_facts(OsType::Windows);
    clean_watchlist(&mut facts, &["anydesk", "ngrok"]);
    assert!(evaluate(&[a.clone(), b.clone()], Some(&facts), today()).is_pass());

    // Many other failures never push the match out of the list.
    let mut strict = rule(OsType::Windows);
    strict.required_edr_agents = super::probes::all_edr_agents()
        .into_iter()
        .filter(|agent| agent.platforms.contains(&OsType::Windows))
        .map(|agent| agent.id)
        .collect();
    strict.disk_encryption_required = Some(true);
    strict.firewall_required = Some(true);
    strict.screen_lock_required = Some(true);
    strict.antivirus_required = Some(true);
    strict.mdm_enrolled_required = Some(true);
    strict.client_integrity_required = Some(true);
    strict.no_debugger_required = Some(true);
    strict.ip_forwarding_disabled_required = Some(true);
    strict.min_os_version = Some("10.0.26100".into());
    let mut policies = vec![a, b];
    for id in 3..6 {
        let mut extra = policy(&format!("strict {id}"), vec![strict.clone()]);
        extra.posture.id = id;
        extra.posture.min_desktop_client_version = Some(format!("9.{id}.0"));
        policies.push(extra);
    }
    facts.forbidden_processes = vec![ProcessMatchFact {
        name: "anydesk".into(),
        path: None,
        signer: None,
    }];
    let result = evaluate(&policies, Some(&facts), today());
    assert_eq!(result.failures()[0], "forbidden process running: anydesk");
    assert!(result.failures().last().unwrap().starts_with("and "));
    assert!(result.has_forbidden_process());
    assert_eq!(
        failure_reason_code(&format!("{FORBIDDEN_PROCESS_PREFIX}x")),
        reason::FORBIDDEN_PROCESS
    );
}

#[test]
fn corporate_root_ca() {
    for os in [OsType::Windows, OsType::Macos, OsType::Linux] {
        let mut rule = rule(os);
        rule.trust_anchor_required = Some(true);
        let mut policy = policy("p", vec![rule]);
        policy.posture.trusted_root_sha256 = vec![ROOT_A.into(), ROOT_B.into()];
        let policies = [policy];

        let mut facts = probe_facts(os);
        facts.trust_store_checked = Some(true);
        facts.trusted_roots_present = vec![ROOT_A.into(), ROOT_B.into()];
        assert!(evaluate(&policies, Some(&facts), today()).is_pass());

        facts.trusted_roots_present = vec![ROOT_B.into()];
        assert_eq!(
            evaluate(&policies, Some(&facts), today()).failures(),
            ["corporate root CA aaaaaaaaaaaaaaaa… is not in the machine trust store"]
        );

        facts.trust_store_checked = None;
        assert_eq!(
            evaluate(&policies, Some(&facts), today()).failures(),
            ["the machine trust store could not be read"]
        );
        assert_eq!(
            evaluate(&policies, Some(&revision_2_facts(os)), today()).failures(),
            ["this XGuard client is too old to report corporate root CAs; update the client"]
        );
    }
}

#[test]
fn mdm_enrollment_and_server() {
    for os in OsType::ALL {
        let mut rule = rule(os);
        rule.mdm_enrolled_required = Some(true);
        if !os.is_mobile() {
            rule.mdm_server_host = Some("mdm.example.com".into());
        }
        let policies = [policy("p", vec![rule])];

        let mut facts = probe_facts(os);
        facts.mdm_enrolled = Some(true);
        facts.mdm_server_host = Some("MDM.example.com".into());
        assert!(
            evaluate(&policies, Some(&facts), today()).is_pass(),
            "{os:?}"
        );

        if !os.is_mobile() {
            facts.mdm_server_host = Some("evil.example.net".into());
            assert_eq!(
                evaluate(&policies, Some(&facts), today()).failures(),
                ["the device is managed by evil.example.net, not by the required mdm.example.com"]
            );
            facts.mdm_server_host = None;
            assert_eq!(
                evaluate(&policies, Some(&facts), today()).failures(),
                ["the management server could not be determined"]
            );
        }

        facts.mdm_enrolled = Some(false);
        assert_eq!(
            evaluate(&policies, Some(&facts), today()).failures(),
            ["device management enrollment is required"],
            "{os:?}"
        );
        assert_eq!(
            evaluate(&policies, Some(&probe_facts(os)), today()).failures(),
            ["device management enrollment status could not be determined"],
            "{os:?}"
        );
        assert_eq!(
            evaluate(&policies, Some(&revision_2_facts(os)), today()).failures(),
            [
                "this XGuard client is too old to report device management enrollment status; \
                 update the client"
            ],
            "{os:?}"
        );
    }
}

#[test]
fn self_integrity_debugger_and_ip_forwarding() {
    for os in [OsType::Windows, OsType::Macos, OsType::Linux] {
        let mut rule = rule(os);
        rule.client_integrity_required = Some(true);
        rule.no_debugger_required = Some(true);
        rule.ip_forwarding_disabled_required = Some(true);
        let policies = [policy("p", vec![rule])];

        let mut facts = probe_facts(os);
        facts.client_integrity_ok = Some(true);
        facts.debugger_attached = Some(false);
        facts.ip_forwarding_enabled = Some(false);
        assert!(evaluate(&policies, Some(&facts), today()).is_pass());

        facts.client_integrity_ok = Some(false);
        facts.debugger_attached = Some(true);
        facts.ip_forwarding_enabled = Some(true);
        let result = evaluate(&policies, Some(&facts), today());
        assert_eq!(
            result.failures(),
            [
                "the XGuard client was modified (its files do not match the release)",
                "a debugger is attached to the XGuard client",
                "IP forwarding is enabled on this device (it could route other networks into \
                 the VPN)",
            ]
        );
        assert_eq!(
            result.reason_codes(),
            [
                reason::CLIENT_MODIFIED,
                reason::DEBUGGER_ATTACHED,
                reason::IP_FORWARDING
            ]
        );

        assert_eq!(
            evaluate(&policies, Some(&probe_facts(os)), today()).failures(),
            [
                "XGuard client integrity could not be verified (development build, or the XGuard \
                 service is not running)",
                "debugger status could not be determined",
                "IP forwarding status could not be determined",
            ]
        );
        assert_eq!(
            evaluate(&policies, Some(&revision_2_facts(os)), today()).failures(),
            [
                "this XGuard client is too old to report client integrity; update the client",
                "this XGuard client is too old to report debugger status; update the client",
                "this XGuard client is too old to report IP forwarding status; update the client",
            ]
        );
    }
}

#[test]
fn directory_with_expected_domain() {
    for os in [OsType::Windows, OsType::Macos, OsType::Linux] {
        let mut rule = rule(os);
        rule.ad_domain_joined_required = Some(true);
        rule.ad_domain_name = Some("corp.example.com".into());
        let policies = [policy("p", vec![rule])];

        let mut facts = probe_facts(os);
        facts.domain_joined = Some(true);
        facts.domain_name = Some("CORP.example.com".into());
        assert!(evaluate(&policies, Some(&facts), today()).is_pass());

        facts.domain_name = Some("lab.example.com".into());
        assert_eq!(
            evaluate(&policies, Some(&facts), today()).failures(),
            [
                "the device is joined to domain lab.example.com, not to the required corp.example.com"
            ]
        );
        facts.domain_name = None;
        assert_eq!(
            evaluate(&policies, Some(&facts), today()).failures(),
            ["the directory domain name could not be determined"]
        );
        // Not joined: only the membership failure.
        facts.domain_joined = Some(false);
        assert_eq!(
            evaluate(&policies, Some(&facts), today()).failures().len(),
            1
        );

        let mut old = revision_2_facts(os);
        old.domain_joined = Some(true);
        assert_eq!(
            evaluate(&policies, Some(&old), today()).failures(),
            [
                "this XGuard client is too old to report the directory domain name; update the client"
            ]
        );
        // Without an expected domain, an old joined client still passes.
        let mut plain = super::tests::rule(os);
        plain.ad_domain_joined_required = Some(true);
        assert!(evaluate(&[policy("p", vec![plain])], Some(&old), today()).is_pass());
    }
}

#[test]
fn android_developer_options() {
    let mut rule = rule(OsType::Android);
    rule.developer_mode_disabled_required = Some(true);
    let policies = [policy("p", vec![rule])];

    let mut facts = probe_facts(OsType::Android);
    facts.developer_options_enabled = Some(false);
    facts.adb_enabled = Some(false);
    assert!(evaluate(&policies, Some(&facts), today()).is_pass());
    facts.adb_enabled = Some(true);
    assert_eq!(
        evaluate(&policies, Some(&facts), today()).failures(),
        ["USB debugging (ADB) is on"]
    );
    facts.adb_enabled = Some(false);
    facts.developer_options_enabled = Some(true);
    assert_eq!(
        evaluate(&policies, Some(&facts), today()).failures(),
        ["developer options are on"]
    );
    assert_eq!(
        evaluate(&policies, Some(&probe_facts(OsType::Android)), today()).failures(),
        ["developer options status could not be determined"]
    );
    assert_eq!(
        evaluate(&policies, Some(&revision_2_facts(OsType::Android)), today()).failures(),
        ["this XGuard client is too old to report developer options status; update the client"]
    );
}

#[test]
fn old_clients_pass_when_probes_are_not_enabled() {
    for os in OsType::ALL {
        let mut rule = rule(os);
        rule.required_edr_agents = Vec::new();
        rule.trust_anchor_required = Some(false);
        rule.mdm_enrolled_required = Some(false);
        rule.client_integrity_required = Some(false);
        rule.no_debugger_required = Some(false);
        rule.ip_forwarding_disabled_required = Some(false);
        rule.developer_mode_disabled_required = Some(false);
        let mut policy = policy("p", vec![rule]);
        policy.posture.trusted_root_sha256 = vec![ROOT_A.into()];
        assert!(
            evaluate(&[policy], Some(&revision_2_facts(os)), today()).is_pass(),
            "{os:?}"
        );
    }
}

#[test]
fn hardware_key_backing_evaluation_and_reason_codes() {
    use xguard_common::db::models::device_hardware_key::{
        DeviceHardwareKey, HardwareKeyAttestationStatus, HardwareKeyBacking,
    };

    use super::evaluate_with_hwkey;

    let sample_key = |backing: HardwareKeyBacking, revoked: bool| DeviceHardwareKey {
        device_id: 1,
        public_key_spki: vec![0x30; 91],
        fingerprint: "a".repeat(64),
        backing,
        attestation_status: HardwareKeyAttestationStatus::Reported,
        attestation_format: None,
        attestation_details: None,
        registered_at: chrono::Utc::now().naive_utc(),
        last_verified_at: None,
        revoked_at: revoked.then(|| chrono::Utc::now().naive_utc()),
        revoked_by: None,
    };

    let mut linux_rule = rule(OsType::Linux);
    linux_rule.hardware_key_min_backing = Some(HardwareKeyBacking::Tpm);
    let linux_policies = [policy("hw-linux", vec![linux_rule])];
    let l_facts = probe_facts(OsType::Linux);

    let missing = evaluate_with_hwkey(&linux_policies, Some(&l_facts), None, today());
    assert_eq!(missing.reason_codes(), vec![reason::HARDWARE_KEY]);

    let revoked = sample_key(HardwareKeyBacking::Tpm, true);
    let revoked_res = evaluate_with_hwkey(&linux_policies, Some(&l_facts), Some(&revoked), today());
    assert_eq!(revoked_res.reason_codes(), vec![reason::HARDWARE_KEY]);

    let sw = sample_key(HardwareKeyBacking::Software, false);
    let sw_res = evaluate_with_hwkey(&linux_policies, Some(&l_facts), Some(&sw), today());
    assert_eq!(sw_res.reason_codes(), vec![reason::HARDWARE_KEY]);

    let tpm = sample_key(HardwareKeyBacking::Tpm, false);
    assert!(evaluate_with_hwkey(&linux_policies, Some(&l_facts), Some(&tpm), today()).is_pass());

    // Android StrongBox satisfies TEE, while TEE does not satisfy StrongBox.
    let mut tee_rule = rule(OsType::Android);
    tee_rule.hardware_key_min_backing = Some(HardwareKeyBacking::Tee);
    let tee_policies = [policy("hw-android-tee", vec![tee_rule])];
    let a_facts = probe_facts(OsType::Android);

    let strongbox = sample_key(HardwareKeyBacking::Strongbox, false);
    assert!(
        evaluate_with_hwkey(&tee_policies, Some(&a_facts), Some(&strongbox), today()).is_pass()
    );

    let mut sb_rule = rule(OsType::Android);
    sb_rule.hardware_key_min_backing = Some(HardwareKeyBacking::Strongbox);
    let sb_policies = [policy("hw-android-sb", vec![sb_rule])];
    let tee = sample_key(HardwareKeyBacking::Tee, false);
    assert_eq!(
        evaluate_with_hwkey(&sb_policies, Some(&a_facts), Some(&tee), today()).reason_codes(),
        vec![reason::HARDWARE_KEY]
    );
}

#[test]
fn hardware_key_attestation_requirement_and_honest_messages() {
    use xguard_common::db::models::device_hardware_key::{
        DeviceHardwareKey, HardwareKeyAttestationStatus, HardwareKeyBacking,
    };

    use super::evaluate_with_hwkey;

    let key =
        |backing: HardwareKeyBacking, status: HardwareKeyAttestationStatus| DeviceHardwareKey {
            device_id: 1,
            public_key_spki: vec![0x30; 91],
            fingerprint: "a".repeat(64),
            backing,
            attestation_status: status,
            attestation_format: None,
            attestation_details: None,
            registered_at: chrono::Utc::now().naive_utc(),
            last_verified_at: None,
            revoked_at: None,
            revoked_by: None,
        };
    let facts = probe_facts(OsType::Android);
    let mut tee_rule = rule(OsType::Android);
    tee_rule.hardware_key_min_backing = Some(HardwareKeyBacking::Tee);
    let backing_only = [policy("backing-only", vec![tee_rule.clone()])];
    tee_rule.hardware_key_attestation_required = Some(true);
    let attested = [policy("attested", vec![tee_rule])];

    // A software key registered with a claimed TEE backing passes the backing check only
    // when attestation is not required.
    let reported = key(
        HardwareKeyBacking::Tee,
        HardwareKeyAttestationStatus::Reported,
    );
    assert!(evaluate_with_hwkey(&backing_only, Some(&facts), Some(&reported), today()).is_pass());
    let refused = evaluate_with_hwkey(&attested, Some(&facts), Some(&reported), today());
    assert_eq!(refused.reason_codes(), vec![reason::HARDWARE_KEY]);
    assert!(
        failures(&refused).contains("only reported by the client"),
        "{refused:?}"
    );

    let verified = key(
        HardwareKeyBacking::Strongbox,
        HardwareKeyAttestationStatus::Verified,
    );
    assert!(evaluate_with_hwkey(&attested, Some(&facts), Some(&verified), today()).is_pass());

    let failed = key(
        HardwareKeyBacking::Tee,
        HardwareKeyAttestationStatus::Failed,
    );
    let refused = evaluate_with_hwkey(&attested, Some(&facts), Some(&failed), today());
    assert_eq!(refused.reason_codes(), vec![reason::HARDWARE_KEY]);
    assert!(
        failures(&refused).contains("failed verification"),
        "{refused:?}"
    );

    // The minimum-backing failure says whether the backing was only reported.
    let mut sb_rule = rule(OsType::Android);
    sb_rule.hardware_key_min_backing = Some(HardwareKeyBacking::Strongbox);
    let sb = [policy("strongbox", vec![sb_rule])];
    let weak = evaluate_with_hwkey(&sb, Some(&facts), Some(&reported), today());
    assert!(
        failures(&weak).contains("reported by the client, not verified"),
        "{weak:?}"
    );
    assert_eq!(weak.reason_codes(), vec![reason::HARDWARE_KEY]);
    let weak_verified = key(
        HardwareKeyBacking::Tee,
        HardwareKeyAttestationStatus::Verified,
    );
    let weak = evaluate_with_hwkey(&sb, Some(&facts), Some(&weak_verified), today());
    assert!(!failures(&weak).contains("not verified"), "{weak:?}");
    assert!(failures(&weak).contains("verified"), "{weak:?}");
}

#[test]
fn edr_match_modes_and_windows_av_evaluation() {
    use xguard_common::db::models::device_posture::EdrMatchMode;

    use super::facts::{FACTS_REVISION_CUSTOM_CHECKS, WindowsAvStatusFact};

    let mut rule_any = rule(OsType::Windows);
    rule_any.required_edr_agents = vec!["bitdefender".into(), "trend_micro".into()];
    rule_any.edr_match_mode = EdrMatchMode::Any;
    let any_policies = [policy("edr-any", vec![rule_any])];

    let mut facts = probe_facts(OsType::Windows);
    facts.facts_revision = Some(FACTS_REVISION_CUSTOM_CHECKS);
    let any_catalog =
        super::catalog::proto_products_for(&["bitdefender".into(), "trend_micro".into()], false);
    let any_digest = super::catalog::catalog_digest(&any_catalog);
    facts.catalog_digest = Some(any_digest.clone());
    facts.edr_agents = vec![agent("trend_micro", true, Some(true))];
    assert!(evaluate(&any_policies, Some(&facts), today()).is_pass());

    // Tampered or missing catalog_digest fails even when agent claims to run.
    let mut wrong_digest = facts.clone();
    wrong_digest.catalog_digest = Some("0".repeat(64));
    assert!(
        failures(&evaluate(&any_policies, Some(&wrong_digest), today()))
            .contains("AV/EDR catalog on this device is out of date")
    );
    let mut missing_digest = facts.clone();
    missing_digest.catalog_digest = None;
    assert!(
        failures(&evaluate(&any_policies, Some(&missing_digest), today()))
            .contains("AV/EDR catalog on this device is out of date")
    );

    // Any fails when neither is running+signed, and rejects older revision 3 clients.
    facts.edr_agents = vec![agent("trend_micro", false, None)];
    assert!(!evaluate(&any_policies, Some(&facts), today()).is_pass());
    let old_facts = probe_facts(OsType::Windows);
    assert!(failures(&evaluate(&any_policies, Some(&old_facts), today())).contains("too old"));

    // AnyCatalog passes on any signed catalog product.
    let mut rule_cat = rule(OsType::Linux);
    rule_cat.edr_match_mode = EdrMatchMode::AnyCatalog;
    let cat_policies = [policy("edr-cat", vec![rule_cat])];
    let mut linux_facts = probe_facts(OsType::Linux);
    linux_facts.facts_revision = Some(FACTS_REVISION_CUSTOM_CHECKS);
    let all_catalog = super::catalog::proto_products_for(&[], true);
    linux_facts.catalog_digest = Some(super::catalog::catalog_digest(&all_catalog));
    linux_facts.edr_agents = vec![agent("sophos", true, Some(true))];
    assert!(evaluate(&cat_policies, Some(&linux_facts), today()).is_pass());
    linux_facts.edr_agents = vec![agent("sophos", true, Some(false))];
    assert!(!evaluate(&cat_policies, Some(&linux_facts), today()).is_pass());

    // Windows Security Center + Defender real-time & signature age.
    let mut wrule = rule(OsType::Windows);
    wrule.windows_security_center_required = true;
    wrule.defender_realtime_required = true;
    wrule.defender_signature_max_age_days = Some(3);
    let wpolicies = [policy("win-av", vec![wrule])];

    let mut wfacts = probe_facts(OsType::Windows);
    wfacts.facts_revision = Some(FACTS_REVISION_CUSTOM_CHECKS);
    wfacts.windows_av_products = vec![WindowsAvStatusFact {
        product_name: "Microsoft Defender".into(),
        product_state: Some(397_568),
        enabled: true,
        definitions_up_to_date: true,
        realtime_protection_enabled: Some(true),
        signature_age_days: Some(1),
    }];
    wfacts.av_signature_age_days = Some(1);
    assert!(evaluate(&wpolicies, Some(&wfacts), today()).is_pass());

    wfacts.windows_av_products[0].definitions_up_to_date = false;
    wfacts.windows_av_products[0].realtime_protection_enabled = Some(false);
    wfacts.av_signature_age_days = Some(10);
    let failed = evaluate(&wpolicies, Some(&wfacts), today());
    assert!(!failed.is_pass());
    let msg = failures(&failed);
    assert!(msg.contains("Windows Security Center"));
    assert!(msg.contains("real-time protection is off"));
    assert!(msg.contains("virus definitions"));
}

#[test]
fn custom_check_groups_and_probe_delivery() {
    use xguard_common::db::models::device_posture::{
        CustomCheckCondition, CustomCheckExpect, CustomCheckGroup, CustomCheckKind, EdrMatchMode,
        GroupLogic, PostureProbeLists, ServiceState,
    };

    use super::{
        custom_checks::build_probe_config,
        facts::{CustomCheckOutcomeFact, CustomCheckResultFact, FACTS_REVISION_CUSTOM_CHECKS},
    };

    let make_cond = |name: &str, expect: CustomCheckExpect| {
        let mut c = CustomCheckCondition {
            id: String::new(),
            kind: CustomCheckKind::Process,
            expect,
            label: Some(name.into()),
            name: Some(name.into()),
            path: None,
            signer: None,
            sha256: None,
            min_version: None,
            registry_value_name: None,
            registry_op: None,
            registry_expected: None,
            service_state: Some(ServiceState::Running),
            profile_id: None,
        };
        c.id = c.canonical_probe_id();
        c
    };

    let c1 = make_cond("proc1", CustomCheckExpect::Present);
    let c2 = make_cond("proc2", CustomCheckExpect::Present);
    let c3 = make_cond("badproc", CustomCheckExpect::Absent);

    let mut rule = rule(OsType::Linux);
    rule.custom_check_groups = sqlx::types::Json(vec![
        CustomCheckGroup {
            id: "g1".into(),
            logic: GroupLogic::Any,
            conditions: vec![c1.clone(), c2.clone()],
        },
        CustomCheckGroup {
            id: "g2".into(),
            logic: GroupLogic::All,
            conditions: vec![c3.clone()],
        },
    ]);
    let policies = [policy("custom", vec![rule])];

    // Revision 3 client fails with "too old".
    let old = probe_facts(OsType::Linux);
    assert!(failures(&evaluate(&policies, Some(&old), today())).contains("too old"));

    // Revision 4 client: c1=False, c2=True (satisfies OR group g1), c3=False (satisfies Absent g2).
    let mut facts = probe_facts(OsType::Linux);
    facts.facts_revision = Some(FACTS_REVISION_CUSTOM_CHECKS);
    facts.custom_check_results = vec![
        CustomCheckResultFact {
            id: c1.id.clone(),
            outcome: CustomCheckOutcomeFact::False,
            matched_detail: None,
        },
        CustomCheckResultFact {
            id: c2.id.clone(),
            outcome: CustomCheckOutcomeFact::True,
            matched_detail: Some("/usr/bin/proc2".into()),
        },
        CustomCheckResultFact {
            id: c3.id.clone(),
            outcome: CustomCheckOutcomeFact::False,
            matched_detail: None,
        },
    ];
    assert!(evaluate(&policies, Some(&facts), today()).is_pass());

    // Unknown or True for Absent fails.
    facts.custom_check_results[2].outcome = CustomCheckOutcomeFact::Unknown;
    assert!(!evaluate(&policies, Some(&facts), today()).is_pass());
    facts.custom_check_results[2].outcome = CustomCheckOutcomeFact::True;
    assert!(!evaluate(&policies, Some(&facts), today()).is_pass());

    // build_probe_config sends only needed catalog entries unless all_catalog_products is true.
    let subset_lists = PostureProbeLists {
        has_policies: true,
        forbidden_processes: vec![],
        trusted_root_sha256: vec![],
        custom_checks: vec![c1],
        catalog_product_ids: vec!["bitdefender".into()],
        all_catalog_products: false,
        collect_windows_av_status: true,
    };
    let subset_cfg = build_probe_config(&subset_lists).unwrap();
    assert_eq!(subset_cfg.catalog_products.len(), 1);
    assert_eq!(subset_cfg.catalog_products[0].id, "bitdefender");
    assert_eq!(subset_cfg.custom_checks.len(), 1);
    assert!(subset_cfg.collect_windows_av_status);

    let all_lists = PostureProbeLists {
        all_catalog_products: true,
        ..subset_lists
    };
    let all_cfg = build_probe_config(&all_lists).unwrap();
    assert_eq!(all_cfg.catalog_products.len(), 34);
    let _ = EdrMatchMode::All;
}

#[test]
fn custom_check_ids_always_bind_to_canonical_probe_id() {
    use xguard_common::db::models::device_posture::{
        CustomCheckCondition, CustomCheckExpect, CustomCheckGroup, CustomCheckKind, GroupLogic,
        PostureProbeLists,
    };

    use super::{
        custom_checks::build_probe_config,
        facts::{CustomCheckOutcomeFact, CustomCheckResultFact, FACTS_REVISION_CUSTOM_CHECKS},
    };

    let cond = CustomCheckCondition {
        id: "cc_tampered_id".into(),
        kind: CustomCheckKind::FileExists,
        expect: CustomCheckExpect::Present,
        label: None,
        name: None,
        path: Some("/etc/corp/marker".into()),
        signer: None,
        sha256: None,
        min_version: None,
        registry_value_name: None,
        registry_op: None,
        registry_expected: None,
        service_state: None,
        profile_id: None,
    };
    let canonical = cond.canonical_probe_id();
    assert_ne!(canonical, cond.id);

    let cfg = build_probe_config(&PostureProbeLists {
        has_policies: true,
        custom_checks: vec![cond.clone()],
        ..Default::default()
    })
    .unwrap();
    assert_eq!(cfg.custom_checks[0].id, canonical);

    let mut rule = rule(OsType::Linux);
    rule.custom_check_groups = sqlx::types::Json(vec![CustomCheckGroup {
        id: "g".into(),
        logic: GroupLogic::All,
        conditions: vec![cond.clone()],
    }]);
    let policies = [policy("custom", vec![rule])];

    let mut facts = probe_facts(OsType::Linux);
    facts.facts_revision = Some(FACTS_REVISION_CUSTOM_CHECKS);
    facts.custom_check_results = vec![CustomCheckResultFact {
        id: cond.id.clone(),
        outcome: CustomCheckOutcomeFact::True,
        matched_detail: None,
    }];
    assert!(!evaluate(&policies, Some(&facts), today()).is_pass());

    facts.custom_check_results = vec![CustomCheckResultFact {
        id: canonical,
        outcome: CustomCheckOutcomeFact::True,
        matched_detail: None,
    }];
    assert!(evaluate(&policies, Some(&facts), today()).is_pass());
}

#[test]
fn geo_ip_evaluation_enforces_rules_fail_closed_and_without_os_rules() {
    use super::evaluate::{failure_reason_code, reason};
    use super::facts::GeoIpFact;

    let mut geo_policy = policy("geo-only", Vec::new());
    geo_policy.posture.geo_allowed_countries = vec!["US".into()];

    // Facts present, but server has no client_ip / geo_ip (fails closed even with empty os_rules).
    let mut facts = linux_facts();
    let res = evaluate(&[geo_policy.clone()], Some(&facts), today());
    assert!(!res.is_pass());
    let first_msg = res.failures().first().expect("failure");
    assert_eq!(failure_reason_code(first_msg), reason::GEO_LOCATION);

    // Private IP fails unless geo_allow_private_ips is enabled.
    facts.client_ip = Some("10.0.0.5".into());
    facts.geo_ip = Some(GeoIpFact {
        country_code: None,
        country_name: None,
        region_code: None,
        region_name: None,
        city: None,
        is_private: true,
    });
    assert!(!evaluate(&[geo_policy.clone()], Some(&facts), today()).is_pass());

    let mut allow_private_policy = geo_policy.clone();
    allow_private_policy.posture.geo_allow_private_ips = true;
    assert!(evaluate(&[allow_private_policy], Some(&facts), today()).is_pass());

    // Public IP in US passes.
    facts.client_ip = Some("198.51.100.10".into());
    facts.geo_ip = Some(GeoIpFact {
        country_code: Some("US".into()),
        country_name: Some("United States".into()),
        region_code: Some("US-CA".into()),
        region_name: Some("California".into()),
        city: Some("San Francisco".into()),
        is_private: false,
    });
    assert!(evaluate(&[geo_policy.clone()], Some(&facts), today()).is_pass());

    // Public IP in DE fails country allowlist.
    facts.geo_ip.as_mut().unwrap().country_code = Some("DE".into());
    facts.geo_ip.as_mut().unwrap().region_code = Some("DE-BE".into());
    assert!(!evaluate(&[geo_policy.clone()], Some(&facts), today()).is_pass());

    // Country-only DB (region_code = None) fails closed when region rules exist.
    let mut region_policy = geo_policy.clone();
    region_policy.posture.geo_allowed_regions = vec!["US-CA".into()];
    facts.geo_ip = Some(GeoIpFact {
        country_code: Some("US".into()),
        country_name: Some("United States".into()),
        region_code: None,
        region_name: None,
        city: None,
        is_private: false,
    });
    let no_sub_res = evaluate(&[region_policy.clone()], Some(&facts), today());
    assert!(!no_sub_res.is_pass());
    assert_eq!(
        failure_reason_code(&no_sub_res.failures()[0]),
        reason::GEO_LOCATION
    );

    // Region allowlist + blocked region enforcement.
    facts.geo_ip.as_mut().unwrap().region_code = Some("US-CA".into());
    assert!(evaluate(&[region_policy.clone()], Some(&facts), today()).is_pass());

    region_policy.posture.geo_blocked_regions = vec!["US-CA".into()];
    assert!(!evaluate(&[region_policy], Some(&facts), today()).is_pass());

    // Blocked countries fail.
    let mut blocked_country_policy = policy("blocked-country", Vec::new());
    blocked_country_policy.posture.geo_blocked_countries = vec!["DE".into()];
    facts.geo_ip.as_mut().unwrap().country_code = Some("DE".into());
    assert!(!evaluate(&[blocked_country_policy], Some(&facts), today()).is_pass());
}

mod stale_compliance {
    use std::net::{IpAddr, Ipv4Addr};

    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use xguard_common::{
        db::{
            NoId,
            models::{
                Device, DeviceType, User, WireguardNetwork,
                device::WireguardNetworkDevice,
                device_posture::{DevicePosture, DevicePosturePolicyStatus, PostureAction},
                wireguard::ServiceLocationMode,
            },
            setup_pool,
        },
        firewall::{FirewallRule, FirewallRuleAction, FirewallRuleInput},
    };

    use crate::posture::{PostureResult, check_stored_snapshot_with_geoip};

    /// Attack: a device proved compliance in an earlier session, then completes MFA in a
    /// firewall-only posture location without sending facts. The old compliance must not keep
    /// the posture-gated rule open: it is marked failed and the firewall recompiled.
    #[sqlx::test]
    async fn mfa_finish_without_facts_fails_firewall_statuses(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = setup_pool(options).await;
        let location = WireguardNetwork::new(
            "office".into(),
            51820,
            "vpn.xguard.local".into(),
            None,
            Vec::new(),
            true,
            true,
            false,
            false,
            false,
            ServiceLocationMode::Disabled,
        )
        .save(&pool)
        .await
        .unwrap();
        let user = User::new("bob", None, "Test", "Bob", "bob@xguard.local", None)
            .save(&pool)
            .await
            .unwrap();
        let device = Device::new(
            "laptop".into(),
            "key-laptop".into(),
            user.id,
            DeviceType::User,
            None,
            true,
        )
        .save(&pool)
        .await
        .unwrap();
        WireguardNetworkDevice::new(
            location.id,
            device.id,
            vec![IpAddr::V4(Ipv4Addr::new(10, 6, 0, 3))],
        )
        .insert(&pool)
        .await
        .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        let strict = DevicePosture::<NoId> {
            id: NoId,
            name: "strict".into(),
            description: None,
            min_desktop_client_version: None,
            min_mobile_client_version: None,
            allow_prerelease_client: false,
            forbidden_processes: Vec::new(),
            trusted_root_sha256: Vec::new(),
            scan_interval: 5,
            grace_reports: 2,
            action: PostureAction::Alert,
            geo_allowed_countries: Vec::new(),
            geo_blocked_countries: Vec::new(),
            geo_allowed_regions: Vec::new(),
            geo_blocked_regions: Vec::new(),
            geo_allow_private_ips: false,
        }
        .save(&mut conn)
        .await
        .unwrap();
        let rule = FirewallRuleInput {
            name: "gated".into(),
            description: String::new(),
            enabled: true,
            priority: 10,
            action: FirewallRuleAction::Allow,
            all_locations: true,
            locations: Vec::new(),
            any_source: true,
            all_users: false,
            all_network_devices: false,
            users: Vec::new(),
            groups: Vec::new(),
            devices: Vec::new(),
            any_destination: false,
            destinations: vec!["192.168.20.0/24".into()],
            protocols: Vec::new(),
            ports: Vec::new(),
            postures: vec![strict.id],
            expires_at: None,
        }
        .validate()
        .unwrap();
        let mut transaction = pool.begin().await.unwrap();
        FirewallRule::create(&mut transaction, &rule).await.unwrap();
        transaction.commit().await.unwrap();

        // Compliant from an earlier session.
        DevicePosturePolicyStatus::upsert_many(&mut conn, device.id, &[(strict.id, true, vec![])])
            .await
            .unwrap();

        // MFA finish with no stored snapshot: the tunnel is admitted (firewall-only), but the
        // compliance is gone and the firewall must be recompiled.
        let check = check_stored_snapshot_with_geoip(&mut conn, location.id, device.id, None, None)
            .await
            .unwrap();
        assert!(matches!(check.result, PostureResult::Pass));
        assert!(check.firewall_changed);
        let statuses = DevicePosturePolicyStatus::for_device_view(&mut *conn, device.id)
            .await
            .unwrap();
        assert_eq!(statuses.len(), 1);
        assert!(!statuses[0].compliant);
    }
}
