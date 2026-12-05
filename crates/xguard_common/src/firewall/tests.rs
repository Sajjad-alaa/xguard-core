use std::net::{IpAddr, Ipv4Addr};

use chrono::{Duration, Utc};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use super::{
    address::AddressRange,
    allowed_ips::effective_allowed_ips,
    compile::{PolicyAction, compile, normalize},
    rule::{FirewallRule, FirewallRuleAction, FirewallRuleError, FirewallRuleInput},
};
use crate::db::{
    Id,
    models::{
        Device, DeviceType, User, WireguardNetwork, device::WireguardNetworkDevice, group::Group,
        wireguard::ServiceLocationMode,
    },
    setup_pool,
};

fn input(name: &str) -> FirewallRuleInput {
    FirewallRuleInput {
        name: name.into(),
        description: String::new(),
        enabled: true,
        priority: 1000,
        action: FirewallRuleAction::Allow,
        all_locations: true,
        locations: Vec::new(),
        any_source: true,
        all_users: false,
        all_network_devices: false,
        users: Vec::new(),
        groups: Vec::new(),
        devices: Vec::new(),
        any_destination: true,
        destinations: Vec::new(),
        protocols: Vec::new(),
        ports: Vec::new(),
        postures: Vec::new(),
        expires_at: None,
    }
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 6, 0, last))
}

fn host(last: u8) -> AddressRange {
    AddressRange::single(ip(last))
}

// --- validation (no database) ---

#[test]
fn validation_canonicalises_input() {
    let rule = FirewallRuleInput {
        name: "  web  ".into(),
        any_destination: false,
        destinations: vec!["10.0.0.9/24".into(), "10.0.0.0/24".into(), "fd00::1".into()],
        protocols: vec![17, 6, 6],
        ports: vec!["443".into(), "80 - 81".into()],
        users: vec![3, 1, 3],
        ..input("x")
    }
    .validate()
    .unwrap();
    assert_eq!(rule.name, "web");
    assert_eq!(rule.destinations, ["10.0.0.0/24", "fd00::1"]);
    assert_eq!(rule.protocols, [6, 17]);
    assert_eq!(rule.ports, ["443", "80-81"]);
    assert_eq!(rule.users, [1, 3]);
}

#[test]
fn validation_rejects_bad_rules() {
    let cases = [
        input("   "),
        FirewallRuleInput {
            all_locations: false,
            ..input("no locations")
        },
        FirewallRuleInput {
            any_source: false,
            ..input("nobody")
        },
        FirewallRuleInput {
            any_destination: false,
            ..input("nowhere")
        },
        FirewallRuleInput {
            destinations: vec!["10.0.0.1; flush ruleset".into()],
            ..input("injection")
        },
        FirewallRuleInput {
            protocols: vec![256],
            ..input("protocol")
        },
        FirewallRuleInput {
            protocols: vec![1],
            ports: vec!["22".into()],
            ..input("icmp ports")
        },
        FirewallRuleInput {
            ports: vec!["0".into()],
            ..input("port zero")
        },
        FirewallRuleInput {
            action: FirewallRuleAction::Deny,
            postures: vec![1],
            ..input("deny with posture")
        },
        FirewallRuleInput {
            action: FirewallRuleAction::Reject,
            postures: vec![1],
            ..input("reject with posture")
        },
        FirewallRuleInput {
            postures: (1..=40).collect(),
            ..input("too many postures")
        },
    ];
    for case in cases {
        let name = case.name.clone();
        assert!(
            matches!(case.validate(), Err(FirewallRuleError::Invalid(_))),
            "{name:?} should be rejected"
        );
    }
}

#[test]
fn normalize_merges_ranges_per_family() {
    let v6 = AddressRange::single("fd00::1".parse().unwrap());
    let merged = normalize(vec![host(3), v6, host(1), host(2), host(9)]);
    assert_eq!(
        merged,
        [
            AddressRange::V4(Ipv4Addr::new(10, 6, 0, 1), Ipv4Addr::new(10, 6, 0, 3)),
            host(9),
            v6
        ]
    );
}

// --- database ---

struct Fixture {
    location: WireguardNetwork<Id>,
    other_location: WireguardNetwork<Id>,
    alice: Id,
    bob: Id,
    group: Id,
    printer: Id,
    alice_laptop: Id,
    bob_laptop: Id,
    carol_laptop: Id,
}

async fn location(pool: &PgPool, name: &str, acl: bool) -> WireguardNetwork<Id> {
    WireguardNetwork::new(
        name.into(),
        51820,
        "vpn.xguard.local".into(),
        None,
        Vec::new(),
        true,
        acl,
        false,
        false,
        false,
        ServiceLocationMode::Disabled,
    )
    .save(pool)
    .await
    .unwrap()
}

async fn user(pool: &PgPool, name: &str, active: bool) -> User<Id> {
    let email = format!("{name}@xguard.local");
    let mut user = User::new(name, None, "Test", name, email.as_str(), None);
    user.is_active = active;
    user.save(pool).await.unwrap()
}

async fn device(pool: &PgPool, owner: Id, kind: DeviceType, location: Id, address: u8) -> Id {
    let device = Device::new(
        format!("device-{address}"),
        format!("key-{address}"),
        owner,
        kind,
        None,
        true,
    )
    .save(pool)
    .await
    .unwrap();
    WireguardNetworkDevice::new(location, device.id, vec![ip(address)])
        .insert(pool)
        .await
        .unwrap();
    device.id
}

async fn fixture(pool: &PgPool) -> Fixture {
    let location_main = location(pool, "office", true).await;
    let other_location = location(pool, "lab", true).await;
    let alice = user(pool, "alice", true).await;
    let bob = user(pool, "bob", true).await;
    let carol = user(pool, "carol", false).await;
    let group = Group::new("engineering").save(pool).await.unwrap();
    alice.add_to_group(pool, &group).await.unwrap();
    carol.add_to_group(pool, &group).await.unwrap();

    let alice_laptop = device(pool, alice.id, DeviceType::User, location_main.id, 2).await;
    let bob_laptop = device(pool, bob.id, DeviceType::User, location_main.id, 3).await;
    let carol_laptop = device(pool, carol.id, DeviceType::User, location_main.id, 4).await;
    let printer = device(pool, bob.id, DeviceType::Network, location_main.id, 10).await;
    Fixture {
        location: location_main,
        other_location,
        alice: alice.id,
        bob: bob.id,
        group: group.id,
        printer,
        alice_laptop,
        bob_laptop,
        carol_laptop,
    }
}

async fn create(pool: &PgPool, rule: FirewallRuleInput) -> Id {
    let rule = rule.validate().unwrap();
    let mut transaction = pool.begin().await.unwrap();
    let id = FirewallRule::create(&mut transaction, &rule).await.unwrap();
    transaction.commit().await.unwrap();
    id
}

#[sqlx::test]
async fn test_rule_crud(_: PgPoolOptions, options: PgConnectOptions) {
    let pool = setup_pool(options).await;
    let f = fixture(&pool).await;

    let id = create(
        &pool,
        FirewallRuleInput {
            all_locations: false,
            locations: vec![f.location.id],
            any_source: false,
            groups: vec![f.group],
            devices: vec![f.printer],
            any_destination: false,
            destinations: vec!["192.168.1.0/24".into()],
            ..input("engineering")
        },
    )
    .await;
    let stored = FirewallRule::find_by_id(&pool, id).await.unwrap().unwrap();
    assert_eq!(stored.locations, [f.location.id]);
    assert_eq!(stored.groups, [f.group]);
    assert_eq!(stored.devices, [f.printer]);
    assert_eq!(stored.destinations, ["192.168.1.0/24"]);

    let changed = FirewallRuleInput {
        any_source: false,
        users: vec![f.bob],
        action: FirewallRuleAction::Reject,
        ..input("bob only")
    }
    .validate()
    .unwrap();
    let mut transaction = pool.begin().await.unwrap();
    FirewallRule::update(&mut transaction, id, &changed)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    let stored = FirewallRule::find_by_id(&pool, id).await.unwrap().unwrap();
    assert_eq!(stored.name, "bob only");
    assert_eq!(stored.action, FirewallRuleAction::Reject);
    assert_eq!(stored.users, [f.bob]);
    assert!(stored.groups.is_empty() && stored.devices.is_empty());
    assert!(stored.locations.is_empty());

    // References to rows that don't exist are refused, and nothing is stored.
    let ghost = FirewallRuleInput {
        any_source: false,
        users: vec![987_654],
        ..input("ghost")
    }
    .validate()
    .unwrap();
    let mut transaction = pool.begin().await.unwrap();
    assert!(matches!(
        FirewallRule::create(&mut transaction, &ghost).await,
        Err(FirewallRuleError::UnknownReference)
    ));
    drop(transaction);
    assert_eq!(FirewallRule::all(&pool).await.unwrap().len(), 1);

    FirewallRule::delete(&pool, id).await.unwrap();
    assert!(matches!(
        FirewallRule::delete(&pool, id).await,
        Err(FirewallRuleError::NotFound)
    ));
}

#[sqlx::test]
async fn test_compile_resolves_sources(_: PgPoolOptions, options: PgConnectOptions) {
    let pool = setup_pool(options).await;
    let f = fixture(&pool).await;

    let web = create(
        &pool,
        FirewallRuleInput {
            priority: 10,
            any_source: false,
            groups: vec![f.group],
            any_destination: false,
            destinations: vec!["192.168.1.0/24".into()],
            protocols: vec![6],
            ports: vec!["443".into()],
            ..input("engineering web")
        },
    )
    .await;
    let users = create(
        &pool,
        FirewallRuleInput {
            priority: 20,
            any_source: false,
            all_users: true,
            action: FirewallRuleAction::Deny,
            ..input("users denied")
        },
    )
    .await;
    let alice_again = create(
        &pool,
        FirewallRuleInput {
            priority: 30,
            any_source: false,
            users: vec![f.alice],
            ..input("same source as the group rule")
        },
    )
    .await;
    let printers = create(
        &pool,
        FirewallRuleInput {
            priority: 40,
            any_source: false,
            all_network_devices: true,
            ..input("printers")
        },
    )
    .await;
    // Rules that must not show up at the office.
    create(
        &pool,
        FirewallRuleInput {
            enabled: false,
            ..input("disabled")
        },
    )
    .await;
    create(
        &pool,
        FirewallRuleInput {
            expires_at: Some((Utc::now() - Duration::hours(1)).naive_utc()),
            ..input("expired")
        },
    )
    .await;
    let lab_only = create(
        &pool,
        FirewallRuleInput {
            all_locations: false,
            locations: vec![f.other_location.id],
            ..input("lab only")
        },
    )
    .await;
    let bob_rule = create(
        &pool,
        FirewallRuleInput {
            any_source: false,
            users: vec![f.bob],
            ..input("bob")
        },
    )
    .await;

    let mut conn = pool.acquire().await.unwrap();
    let policy = compile(&mut conn, &f.location).await.unwrap().unwrap();
    assert_eq!(policy.default_action, Some(PolicyAction::Drop));
    let ids: Vec<_> = policy.rules.iter().map(|r| r.id).collect();
    assert_eq!(ids, [web, users, alice_again, printers, bob_rule]);

    let source = |rule: usize| {
        policy.rules[rule]
            .source
            .map(|s| policy.sets[s as usize].clone())
    };
    // Carol is in the group but disabled: only Alice.
    assert_eq!(source(0), Some(vec![host(2)]));
    // All active users' user devices; not the printer, not Carol.
    assert_eq!(
        source(1),
        Some(vec![AddressRange::V4(
            Ipv4Addr::new(10, 6, 0, 2),
            Ipv4Addr::new(10, 6, 0, 3)
        )])
    );
    // The same address set is shared, not repeated.
    assert_eq!(policy.rules[0].source, policy.rules[2].source);
    assert_eq!(source(3), Some(vec![host(10)]));
    assert_eq!(policy.rules[0].protocols, [6]);
    assert_eq!(policy.rules[0].ports.len(), 1);
    assert_eq!(policy.rules[0].ports[0], 443..=443);

    // Compiling again gives the same revision; a change gives a new one.
    let again = compile(&mut conn, &f.location).await.unwrap().unwrap();
    assert_eq!(again.revision, policy.revision);
    FirewallRule::delete(&pool, printers).await.unwrap();
    let changed = compile(&mut conn, &f.location).await.unwrap().unwrap();
    assert_ne!(changed.revision, policy.revision);

    // Nobody has a device in the lab: only "any source" rules can match there.
    let lab = compile(&mut conn, &f.other_location)
        .await
        .unwrap()
        .unwrap();
    let lab_ids: Vec<_> = lab.rules.iter().map(|r| r.id).collect();
    assert_eq!(lab_ids, [lab_only]);
}

#[sqlx::test]
async fn test_compile_off_and_snat(_: PgPoolOptions, options: PgConnectOptions) {
    let pool = setup_pool(options).await;
    let f = fixture(&pool).await;
    let plain = location(&pool, "plain", false).await;
    let mut conn = pool.acquire().await.unwrap();

    // Firewall off and no SNAT: nothing for the gateway to do.
    assert_eq!(compile(&mut conn, &plain).await.unwrap(), None);

    sqlx::query(
        "INSERT INTO user_snat_binding (user_id, location_id, public_ip) VALUES ($1, $2, $3)",
    )
    .bind(f.alice)
    .bind(f.location.id)
    .bind(ipnetwork::IpNetwork::from(IpAddr::V4(Ipv4Addr::new(
        203, 0, 113, 7,
    ))))
    .execute(&pool)
    .await
    .unwrap();
    let mut location = f.location.clone();
    location.acl_enabled = false;
    let policy = compile(&mut conn, &location).await.unwrap().unwrap();
    assert_eq!(policy.default_action, None);
    assert!(policy.rules.is_empty());
    assert_eq!(policy.snat.len(), 1);
    assert_eq!(policy.snat[0].to, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
    assert_eq!(policy.sets[policy.snat[0].source as usize], [host(2)]);
}

// --- AllowedIPs from firewall rules ---

async fn routes(pool: &PgPool, location: &WireguardNetwork<Id>, device: Id) -> Vec<String> {
    let mut conn = pool.acquire().await.unwrap();
    effective_allowed_ips(&mut conn, location, device)
        .await
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[sqlx::test]
async fn test_allowed_ips_follow_the_rules_for_each_device(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let pool = setup_pool(options).await;
    let f = fixture(&pool).await;
    let mut office = f
        .location
        .clone()
        .set_address(vec!["10.6.0.1/24".parse().unwrap()])
        .unwrap();
    office.allowed_ips = vec!["10.0.0.0/8".parse().unwrap()];
    office.allowed_ips_from_acl = true;

    // Group rule (Alice; Carol is disabled), overlapping user rule for Alice.
    create(
        &pool,
        FirewallRuleInput {
            any_source: false,
            groups: vec![f.group],
            any_destination: false,
            destinations: vec!["192.168.1.0/25".into()],
            protocols: vec![6],
            ports: vec!["443".into()],
            ..input("engineering web")
        },
    )
    .await;
    create(
        &pool,
        FirewallRuleInput {
            any_source: false,
            users: vec![f.alice],
            any_destination: false,
            destinations: vec!["192.168.1.128/25".into(), "192.168.1.200".into()],
            ..input("alice")
        },
    )
    .await;
    // A deny that selects everyone routes nothing and removes nothing.
    create(
        &pool,
        FirewallRuleInput {
            priority: 1,
            any_source: false,
            all_users: true,
            all_network_devices: true,
            action: FirewallRuleAction::Deny,
            any_destination: false,
            destinations: vec!["192.168.0.0/16".into()],
            ..input("deny lan")
        },
    )
    .await;
    // A device-specific rule and an all-network-devices rule for the printer.
    create(
        &pool,
        FirewallRuleInput {
            any_source: false,
            devices: vec![f.printer],
            any_destination: false,
            destinations: vec!["172.16.0.10-172.16.0.11".into()],
            ..input("printer server")
        },
    )
    .await;
    create(
        &pool,
        FirewallRuleInput {
            any_source: false,
            all_network_devices: true,
            any_destination: false,
            destinations: vec!["172.16.9.0/24".into()],
            ..input("network devices")
        },
    )
    .await;
    // An "any source" rule applies to every device.
    create(
        &pool,
        FirewallRuleInput {
            any_destination: false,
            destinations: vec!["fd00:10::/64".into()],
            ..input("everyone v6")
        },
    )
    .await;
    // Rules that must not count at the office.
    for rule in [
        FirewallRuleInput {
            enabled: false,
            any_destination: false,
            destinations: vec!["8.8.8.8".into()],
            ..input("disabled")
        },
        FirewallRuleInput {
            expires_at: Some((Utc::now() - Duration::hours(1)).naive_utc()),
            any_destination: false,
            destinations: vec!["8.8.4.4".into()],
            ..input("expired")
        },
        FirewallRuleInput {
            all_locations: false,
            locations: vec![f.other_location.id],
            any_destination: false,
            destinations: vec!["9.9.9.9".into()],
            ..input("lab only")
        },
    ] {
        create(&pool, rule).await;
    }

    assert_eq!(
        routes(&pool, &office, f.alice_laptop).await,
        ["10.6.0.0/24", "192.168.1.0/24", "fd00:10::/64"],
        "group and user rules are merged"
    );
    assert_eq!(
        routes(&pool, &office, f.bob_laptop).await,
        ["10.6.0.0/24", "fd00:10::/64"]
    );
    assert_eq!(
        routes(&pool, &office, f.carol_laptop).await,
        ["10.6.0.0/24", "fd00:10::/64"],
        "a disabled user's group membership counts for nothing"
    );
    assert_eq!(
        routes(&pool, &office, f.printer).await,
        [
            "10.6.0.0/24",
            "172.16.0.10/31",
            "172.16.9.0/24",
            "fd00:10::/64"
        ],
        "network devices get device and all-network-devices rules, not their owner's"
    );

    // A rule for "any destination" routes the location's static list.
    create(
        &pool,
        FirewallRuleInput {
            any_source: false,
            users: vec![f.bob],
            ..input("bob anywhere")
        },
    )
    .await;
    assert_eq!(
        routes(&pool, &office, f.bob_laptop).await,
        ["10.0.0.0/8", "fd00:10::/64"]
    );

    // Group membership changes are picked up on the next build.
    let group = Group::find_by_id(&pool, f.group).await.unwrap().unwrap();
    User::find_by_id(&pool, f.bob)
        .await
        .unwrap()
        .unwrap()
        .add_to_group(&pool, &group)
        .await
        .unwrap();
    assert_eq!(
        routes(&pool, &office, f.bob_laptop).await,
        ["10.0.0.0/8", "192.168.1.0/25", "fd00:10::/64"]
    );

    // Option off, or firewall off: the static list, exactly as before.
    let mut off = office.clone();
    off.allowed_ips_from_acl = false;
    assert_eq!(routes(&pool, &off, f.alice_laptop).await, ["10.0.0.0/8"]);
    let mut no_firewall = office.clone();
    no_firewall.acl_enabled = false;
    assert_eq!(
        routes(&pool, &no_firewall, f.alice_laptop).await,
        ["10.0.0.0/8"]
    );
}

#[sqlx::test]
async fn test_allowed_ips_match_the_compiled_policy(_: PgPoolOptions, options: PgConnectOptions) {
    // The routes a device gets are exactly the destinations of the compiled allow rules whose
    // source set holds the device's address: one source of truth for both.
    let pool = setup_pool(options).await;
    let f = fixture(&pool).await;
    let mut office = f.location.clone();
    office.allowed_ips_from_acl = true;
    let rules = [
        FirewallRuleInput {
            any_source: false,
            groups: vec![f.group],
            ..input("group")
        },
        FirewallRuleInput {
            any_source: false,
            users: vec![f.bob],
            ..input("bob")
        },
        FirewallRuleInput {
            any_source: false,
            all_users: true,
            ..input("users")
        },
        FirewallRuleInput {
            any_source: false,
            devices: vec![f.printer, f.carol_laptop],
            ..input("devices")
        },
    ];
    for (n, rule) in rules.into_iter().enumerate() {
        create(
            &pool,
            FirewallRuleInput {
                any_destination: false,
                destinations: vec![format!("192.168.{n}.0/24")],
                ..rule
            },
        )
        .await;
    }

    let mut conn = pool.acquire().await.unwrap();
    let policy = compile(&mut conn, &office).await.unwrap().unwrap();
    for (device, address) in [
        (f.alice_laptop, 2),
        (f.bob_laptop, 3),
        (f.carol_laptop, 4),
        (f.printer, 10),
    ] {
        let mut expected: Vec<AddressRange> = policy
            .rules
            .iter()
            .filter(|rule| {
                rule.source.is_some_and(|set| {
                    policy.sets[set as usize]
                        .iter()
                        .any(|range| range.contains(ip(address)))
                })
            })
            .flat_map(|rule| policy.sets[rule.destination.unwrap() as usize].clone())
            .collect();
        expected = normalize(expected);
        let derived: Vec<AddressRange> =
            super::allowed_ips::applicable_rules(&mut conn, &office, device)
                .await
                .unwrap()
                .iter()
                .flat_map(|rule| {
                    rule.destinations
                        .iter()
                        .map(|d| super::address::parse_destination(d).unwrap().1)
                })
                .collect();
        assert_eq!(normalize(derived), expected, "device at 10.6.0.{address}");
    }
}

#[sqlx::test]
async fn test_compile_filters_by_posture_policy_status(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    use crate::db::{
        NoId,
        models::device_posture::{DevicePosture, DevicePosturePolicyStatus, PostureAction},
    };

    let pool = setup_pool(options).await;
    let f = fixture(&pool).await;
    let mut office = f.location.clone();
    office.allowed_ips_from_acl = true;

    let make_posture = |name: &str| DevicePosture::<NoId> {
        id: NoId,
        name: name.into(),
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
    };
    let mut conn = pool.acquire().await.unwrap();
    let minimal = make_posture("minimal").save(&mut conn).await.unwrap();
    let strict = make_posture("strict").save(&mut conn).await.unwrap();
    drop(conn);

    let minimal_rule = create(
        &pool,
        FirewallRuleInput {
            priority: 10,
            any_source: false,
            all_users: true,
            any_destination: false,
            destinations: vec!["192.168.10.0/24".into()],
            ..input("minimal-apps")
        },
    )
    .await;
    let strict_users_rule = create(
        &pool,
        FirewallRuleInput {
            priority: 20,
            any_source: false,
            all_users: true,
            any_destination: false,
            destinations: vec!["192.168.20.0/24".into()],
            postures: vec![strict.id],
            ..input("strict-apps")
        },
    )
    .await;
    let strict_any_src_rule = create(
        &pool,
        FirewallRuleInput {
            priority: 30,
            any_source: true,
            any_destination: false,
            destinations: vec!["192.168.30.0/24".into()],
            postures: vec![strict.id, minimal.id],
            ..input("strict-any-src")
        },
    )
    .await;

    // 1. Before any posture evaluations, strict rules fail closed (omitted from compiled policy).
    let mut conn = pool.acquire().await.unwrap();
    let p0 = compile(&mut conn, &office).await.unwrap().unwrap();
    assert_eq!(p0.rules.len(), 1);
    assert_eq!(p0.rules[0].id, minimal_rule);

    // 2. Alice passes minimal only; Bob passes both minimal and strict.
    DevicePosturePolicyStatus::upsert_many(
        &mut conn,
        f.alice_laptop,
        &[
            (minimal.id, true, vec![]),
            (strict.id, false, vec!["edr_agents".into()]),
        ],
    )
    .await
    .unwrap();
    DevicePosturePolicyStatus::upsert_many(
        &mut conn,
        f.bob_laptop,
        &[(minimal.id, true, vec![]), (strict.id, true, vec![])],
    )
    .await
    .unwrap();

    let p1 = compile(&mut conn, &office).await.unwrap().unwrap();
    assert_eq!(p1.rules.len(), 3);
    assert_eq!(p1.rules[0].id, minimal_rule);
    assert_eq!(
        p1.sets[p1.rules[0].source.unwrap() as usize],
        [AddressRange::V4(
            Ipv4Addr::new(10, 6, 0, 2),
            Ipv4Addr::new(10, 6, 0, 3)
        )]
    );
    // Strict selective rule allows only Bob (10.6.0.3), excluding Alice (10.6.0.2).
    assert_eq!(p1.rules[1].id, strict_users_rule);
    assert_eq!(p1.sets[p1.rules[1].source.unwrap() as usize], [host(3)]);
    // Strict any_source rule must NOT use source = None; it resolves strictly to Bob (10.6.0.3).
    assert_eq!(p1.rules[2].id, strict_any_src_rule);
    assert_eq!(p1.sets[p1.rules[2].source.unwrap() as usize], [host(3)]);

    // 3. AllowedIPs stays stable for Alice even while strict posture fails (gateway drops packets).
    let alice_routes = effective_allowed_ips(&mut conn, &office, f.alice_laptop)
        .await
        .unwrap();
    assert!(alice_routes.contains(&"192.168.10.0/24".parse().unwrap()));
    assert!(alice_routes.contains(&"192.168.20.0/24".parse().unwrap()));
    assert!(alice_routes.contains(&"192.168.30.0/24".parse().unwrap()));

    // 4. Bob loses strict compliance: strict rules omit all sources while minimal stays active.
    assert!(
        DevicePosturePolicyStatus::upsert_many(
            &mut conn,
            f.bob_laptop,
            &[(strict.id, false, vec!["edr_agents".into()])],
        )
        .await
        .unwrap()
    );
    let p2 = compile(&mut conn, &office).await.unwrap().unwrap();
    assert_eq!(p2.rules.len(), 1);
    assert_eq!(p2.rules[0].id, minimal_rule);
}

/// Attack: a device proved compliance once and then stopped reporting (or its session ended).
/// Its old compliance row must not keep posture-gated Allow rules open.
#[sqlx::test]
async fn test_stale_posture_status_does_not_open_rules(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    use crate::db::{
        NoId,
        models::{
            device_posture::{DevicePosture, DevicePosturePolicyStatus, PostureAction},
            vpn_client_session::VpnClientSession,
        },
    };

    let pool = setup_pool(options).await;
    let f = fixture(&pool).await;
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
    drop(conn);
    let gated = create(
        &pool,
        FirewallRuleInput {
            any_source: false,
            all_users: true,
            any_destination: false,
            destinations: vec!["192.168.20.0/24".into()],
            postures: vec![strict.id],
            ..input("gated")
        },
    )
    .await;
    let mut conn = pool.acquire().await.unwrap();
    let opens_for_bob = |policy: &super::compile::CompiledPolicy| {
        policy
            .rules
            .iter()
            .any(|r| r.id == gated && policy.sets[r.source.unwrap() as usize] == [host(3)])
    };

    // Bob is compliant now: the rule opens for him.
    DevicePosturePolicyStatus::upsert_many(&mut conn, f.bob_laptop, &[(strict.id, true, vec![])])
        .await
        .unwrap();
    let policy = compile(&mut conn, &f.location).await.unwrap().unwrap();
    assert!(opens_for_bob(&policy));

    // Seven hours later nothing refreshed it: the compiler ignores the status.
    sqlx::query(
        "UPDATE device_posture_policy_status SET evaluated_at = now() - interval '7 hours' \
         WHERE device_id = $1",
    )
    .bind(f.bob_laptop)
    .execute(&mut *conn)
    .await
    .unwrap();
    let policy = compile(&mut conn, &f.location).await.unwrap().unwrap();
    assert!(!opens_for_bob(&policy), "a stale status opened the rule");
    // The periodic sweep marks it failed (and asks for a recompile).
    assert!(
        DevicePosturePolicyStatus::expire_stale(&mut *conn)
            .await
            .unwrap()
    );
    assert!(
        !DevicePosturePolicyStatus::expire_stale(&mut *conn)
            .await
            .unwrap()
    );

    // A fresh status of a device whose sessions all ended is expired at once.
    DevicePosturePolicyStatus::upsert_many(&mut conn, f.bob_laptop, &[(strict.id, true, vec![])])
        .await
        .unwrap();
    assert!(
        DevicePosturePolicyStatus::expire_without_session(&mut *conn, f.bob_laptop)
            .await
            .unwrap()
    );
    let policy = compile(&mut conn, &f.location).await.unwrap().unwrap();
    assert!(!opens_for_bob(&policy));

    // While the device still has an active session, its status stays.
    DevicePosturePolicyStatus::upsert_many(&mut conn, f.bob_laptop, &[(strict.id, true, vec![])])
        .await
        .unwrap();
    VpnClientSession::new(f.location.id, f.bob, f.bob_laptop, None, true)
        .save(&mut *conn)
        .await
        .unwrap();
    assert!(
        !DevicePosturePolicyStatus::expire_without_session(&mut *conn, f.bob_laptop)
            .await
            .unwrap()
    );
    assert!(
        !DevicePosturePolicyStatus::expire_stale(&mut *conn)
            .await
            .unwrap()
    );
    let policy = compile(&mut conn, &f.location).await.unwrap().unwrap();
    assert!(opens_for_bob(&policy));

    // Missing reports mark the given policies failed, even without an earlier row.
    assert!(
        DevicePosturePolicyStatus::mark_failed(&mut conn, f.bob_laptop, &[strict.id], "gone")
            .await
            .unwrap()
    );
    assert!(
        !DevicePosturePolicyStatus::mark_failed(&mut conn, f.alice_laptop, &[strict.id], "gone")
            .await
            .unwrap()
    );
    let policy = compile(&mut conn, &f.location).await.unwrap().unwrap();
    assert!(!opens_for_bob(&policy));
}
