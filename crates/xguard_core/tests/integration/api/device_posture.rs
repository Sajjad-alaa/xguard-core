use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use xguard_common::{
    db::{
        Id,
        models::{
            Device, DeviceType,
            device::WireguardNetworkDevice,
            device_hardware_key::{
                DeviceHardwareKey, HardwareKeyAttestationStatus, HardwareKeyBacking,
            },
            device_posture::{
                DevicePosture, LocationPostures, PostureAction, PostureQuarantine, PostureSnapshot,
            },
            polling_token::PollingToken,
            vpn_client_session::{VpnClientSession, VpnClientSessionState},
        },
    },
    gateway_event::GatewayCommand,
};
use xguard_core::events::ApiEventType;

use super::common::{authenticate_admin, get_db_user, make_network, make_test_client, setup_pool};

/// The body of a location update, from the location's details.
async fn location_body(client: &super::common::client::TestClient, location_id: Id) -> Value {
    let response = client
        .get(format!("/api/v1/network/{location_id}"))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut location: Value = response.json().await;
    let data = location.as_object_mut().unwrap();
    for field in ["id", "gateways", "has_devices"] {
        data.remove(field);
    }
    for field in ["address", "allowed_ips"] {
        let joined = data[field]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
            .join(",");
        data.insert(field.into(), Value::String(joined));
    }
    data.insert("mfa_flows".into(), json!([]));
    location
}

fn policy(name: &str) -> Value {
    json!({
        "name": name,
        "description": "Company laptops",
        "min_desktop_client_version": "2.2.0",
        "os_rules": [
            {"os_type": "linux", "min_kernel_version": "6.1", "disk_encryption_required": true,
             "firewall_required": true},
            {"os_type": "windows", "min_os_version": 11, "screen_lock_required": true},
        ],
    })
}

#[sqlx::test]
async fn test_device_posture_api(_: PgPoolOptions, options: PgConnectOptions) {
    let pool = setup_pool(options).await;
    let (mut client, mut state) = make_test_client(pool.clone()).await;

    // Admins only.
    let response = client.get("/api/v1/device-posture").send().await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    client.login_user("hpotter", "pass123").await;
    for path in [
        "/api/v1/device-posture",
        "/api/v1/device-posture/versions",
        "/api/v1/user/hpotter/device-posture",
    ] {
        let response = client.get(path).send().await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let response = client
        .post("/api/v1/device-posture")
        .json(&policy("p"))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    authenticate_admin(&mut client).await;
    client.drain_all_events();

    // Invalid input is refused with a reason and nothing is stored or audited.
    for bad in [
        json!({"name": ""}),
        json!({"name": "<script>"}),
        json!({"name": "ok", "min_desktop_client_version": "two"}),
        json!({"name": "ok", "os_rules": [{"os_type": "linux"}, {"os_type": "linux"}]}),
        json!({"name": "ok", "os_rules": [{"os_type": "macos", "min_os_version": "14.x"}]}),
        json!({"name": "ok", "os_rules": [{"os_type": "windows", "windows_security_update_max_age": 0}]}),
        json!({"name": "ok", "description": "d".repeat(513)}),
    ] {
        let response = client
            .post("/api/v1/device-posture")
            .json(&bad)
            .send()
            .await;
        assert!(
            response.status() == StatusCode::BAD_REQUEST
                || response.status() == StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            response.status()
        );
    }
    // Unknown fields for an operating system are refused while parsing.
    let response = client
        .post("/api/v1/device-posture")
        .json(
            &json!({"name": "ok", "os_rules": [{"os_type": "linux", "device_integrity_required": true}]}),
        )
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    client.assert_event_queue_is_empty();

    // Create: stored canonically and audited.
    let response = client
        .post("/api/v1/device-posture")
        .json(&policy("Laptops"))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created: Value = response.json().await;
    let id = created["id"].as_i64().unwrap();
    assert_eq!(created["name"], "Laptops");
    assert_eq!(created["locations"], json!([]));
    assert_eq!(created["os_rules"][0]["os_type"], "windows");
    assert_eq!(created["os_rules"][0]["min_os_version"], "10.0.22000");
    assert_eq!(created["os_rules"][1]["os_type"], "linux");
    assert_eq!(created["os_rules"][1]["min_kernel_version"], "6.1");
    let events = client.drain_all_events();
    assert_eq!(events.len(), 1);
    assert!(
        matches!(&events[0].0, ApiEventType::DevicePostureCreated { posture } if posture.id == id)
    );

    let response = client
        .get(format!("/api/v1/device-posture/{id}"))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let fetched: Value = response.json().await;
    assert_eq!(fetched, created);
    let response = client.get("/api/v1/device-posture/9999").send().await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let response = client.get("/api/v1/device-posture/versions").send().await;
    assert_eq!(response.status(), StatusCode::OK);
    let versions: Value = response.json().await;
    assert!(versions["windows"].as_array().unwrap().len() > 2);

    // Attach to a location (non-MFA): its peers become session-authorized, so the gateway
    // gets the new (empty) peer list.
    let location: Value = make_network(&client, "office").await.json().await;
    let location_id = location["id"].as_i64().unwrap();
    client.drain_all_events();
    while state.gateway_rx.try_recv().is_ok() {}
    let response = client
        .put(format!("/api/v1/device-posture/{id}/locations"))
        .json(&json!({"locations": [location_id, location_id]}))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let updated: Value = response.json().await;
    assert_eq!(updated["locations"], json!([location_id]));
    match state.gateway_rx.try_recv() {
        Ok(GatewayCommand::NetworkModified(network, peers)) => {
            assert_eq!(network.id, location_id);
            assert!(peers.is_empty());
        }
        other => panic!("expected NetworkModified, got {other:?}"),
    }
    let events = client.drain_all_events();
    assert!(matches!(
        &events[..],
        [(ApiEventType::DevicePostureLocationsAssigned { posture_id, location_ids, .. }, _, _)]
            if *posture_id == id && location_ids == &vec![location_id]
    ));
    // The location reports its policies.
    let response = client
        .get(format!("/api/v1/network/{location_id}"))
        .send()
        .await;
    let details: Value = response.json().await;
    assert_eq!(details["posture_checks"], json!([id]));
    // Unknown locations are refused; the same assignment again changes nothing.
    let response = client
        .put(format!("/api/v1/device-posture/{id}/locations"))
        .json(&json!({"locations": [424_242]}))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = client
        .put(format!("/api/v1/device-posture/{id}/locations"))
        .json(&json!({"locations": [location_id]}))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    client.assert_event_queue_is_empty();
    assert!(state.gateway_rx.try_recv().is_err());

    // Update: audited with before and after; identical updates are not.
    let mut body = policy("Laptops");
    body["os_rules"][0]["min_kernel_version"] = json!("6.6");
    let response = client
        .put(format!("/api/v1/device-posture/{id}"))
        .json(&body)
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let after: Value = response.json().await;
    assert_eq!(after["os_rules"][1]["min_kernel_version"], "6.6");
    assert_eq!(after["locations"], json!([location_id]));
    let events = client.drain_all_events();
    assert!(matches!(
        &events[..],
        [(ApiEventType::DevicePostureUpdated { .. }, _, _)]
    ));
    let response = client
        .put(format!("/api/v1/device-posture/{id}"))
        .json(&body)
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    client.assert_event_queue_is_empty();

    // Duplicate: same rules, no locations.
    let response = client
        .post(format!("/api/v1/device-posture/{id}/duplicate"))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let copy: Value = response.json().await;
    assert_eq!(copy["name"], "Laptops (copy)");
    assert_eq!(copy["os_rules"], after["os_rules"]);
    assert_eq!(copy["locations"], json!([]));
    let copy_id = copy["id"].as_i64().unwrap();
    let events = client.drain_all_events();
    assert!(matches!(
        &events[..],
        [(ApiEventType::DevicePostureDuplicated { .. }, _, _)]
    ));

    let response = client.get("/api/v1/device-posture").send().await;
    let list: Vec<Value> = response.json().await;
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["id"], id);

    // Location side: attach both through the location form.
    let mut location_body = location_body(&client, location_id).await;
    location_body["posture_checks"] = json!([copy_id, id]);
    let response = client
        .put(format!("/api/v1/network/{location_id}"))
        .json(&location_body)
        .send()
        .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await
    );
    assert_eq!(
        LocationPostures::find(&pool, location_id).await.unwrap(),
        vec![id, copy_id]
    );
    let events = client.drain_all_events();
    assert!(events.iter().any(|(event, _, _)| matches!(
        event,
        ApiEventType::LocationPosturesAssigned { posture_ids, .. } if posture_ids == &vec![id, copy_id]
    )));
    // Unknown policies are refused.
    location_body["posture_checks"] = json!([987_654]);
    let response = client
        .put(format!("/api/v1/network/{location_id}"))
        .json(&location_body)
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Leaving the field out keeps the assignments.
    location_body
        .as_object_mut()
        .unwrap()
        .remove("posture_checks");
    let response = client
        .put(format!("/api/v1/network/{location_id}"))
        .json(&location_body)
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        LocationPostures::find(&pool, location_id).await.unwrap(),
        vec![id, copy_id]
    );
    client.drain_all_events();

    // Delete: the location still has the copy, so no gateway update is needed.
    while state.gateway_rx.try_recv().is_ok() {}
    let response = client
        .delete(format!("/api/v1/device-posture/{id}"))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(state.gateway_rx.try_recv().is_err());
    let events = client.drain_all_events();
    assert!(matches!(
        &events[..],
        [(ApiEventType::DevicePostureDeleted { .. }, _, _)]
    ));
    // Deleting the last policy relaxes the location again.
    let response = client
        .delete(format!("/api/v1/device-posture/{copy_id}"))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(matches!(
        state.gateway_rx.try_recv(),
        Ok(GatewayCommand::NetworkModified(network, _)) if network.id == location_id
    ));
    let response = client
        .delete(format!("/api/v1/device-posture/{id}"))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn test_device_posture_all_platform_checks(_: PgPoolOptions, options: PgConnectOptions) {
    let pool = setup_pool(options).await;
    let (mut client, _state) = make_test_client(pool.clone()).await;
    authenticate_admin(&mut client).await;

    // The catalog offers client releases for the dropdowns.
    let response = client.get("/api/v1/device-posture/versions").send().await;
    assert_eq!(response.status(), StatusCode::OK);
    let catalog: Value = response.json().await;
    for list in ["desktop_client", "mobile_client"] {
        let values: Vec<&str> = catalog[list]
            .as_array()
            .unwrap()
            .iter()
            .map(|option| option["value"].as_str().unwrap())
            .collect();
        assert_eq!(values, ["2.2.0", "2.3.0", "2.3.1"], "{list}");
    }
    assert_eq!(catalog["windows"][0]["label"], "Windows 10 22H2");

    let body = json!({
        "name": "Everywhere",
        "min_mobile_client_version": "2.3.1",
        "os_rules": [
            {"os_type": "windows", "windows_security_update_max_age": 30, "antivirus_required": true},
            {"os_type": "macos", "antivirus_required": true, "ad_domain_joined_required": true,
             "security_update_max_age": 60},
            {"os_type": "linux", "antivirus_required": true, "ad_domain_joined_required": true,
             "security_update_max_age": 14},
            {"os_type": "ios", "screen_lock_required": true, "disk_encryption_required": true},
            {"os_type": "android", "screen_lock_required": true, "disk_encryption_required": true,
             "android_security_patch_level_max_age": 90},
        ],
    });
    let response = client
        .post("/api/v1/device-posture")
        .json(&body)
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created: Value = response.json().await;
    let id = created["id"].as_i64().unwrap();

    let response = client
        .get(format!("/api/v1/device-posture/{id}"))
        .send()
        .await;
    let stored: Value = response.json().await;
    let rule = |os: &str| {
        stored["os_rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["os_type"] == os)
            .unwrap()
            .clone()
    };
    assert_eq!(rule("windows")["windows_security_update_max_age"], 30);
    assert!(rule("windows").get("security_update_max_age").is_none());
    for os in ["macos", "linux"] {
        assert_eq!(rule(os)["antivirus_required"], true, "{os}");
        assert_eq!(rule(os)["ad_domain_joined_required"], true, "{os}");
    }
    assert_eq!(rule("macos")["security_update_max_age"], 60);
    assert_eq!(rule("linux")["security_update_max_age"], 14);
    for os in ["ios", "android"] {
        assert_eq!(rule(os)["screen_lock_required"], true, "{os}");
        assert_eq!(rule(os)["disk_encryption_required"], true, "{os}");
    }
    assert_eq!(rule("android")["android_security_patch_level_max_age"], 90);

    // Stored in the renamed column, which keeps the 1-3650 day range.
    let ages: Vec<(String, Option<i32>)> = sqlx::query_as(
        "SELECT os_type::text, security_update_max_age FROM device_posture_os_rule \
         WHERE posture_id = $1 ORDER BY device_posture_os_rule.os_type",
    )
    .bind(id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        ages,
        [
            ("windows".into(), Some(30)),
            ("macos".into(), Some(60)),
            ("linux".into(), Some(14)),
            ("ios".into(), None),
            ("android".into(), None),
        ]
    );
    let out_of_range = sqlx::query(
        "UPDATE device_posture_os_rule SET security_update_max_age = 0 WHERE posture_id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await;
    assert!(out_of_range.is_err());
}

#[sqlx::test]
async fn test_device_posture_enterprise_probes(_: PgPoolOptions, options: PgConnectOptions) {
    let pool = setup_pool(options).await;
    let (mut client, _state) = make_test_client(pool.clone()).await;
    authenticate_admin(&mut client).await;

    // The catalog lists the named EDR agents and the default watchlist.
    let catalog: Value = client
        .get("/api/v1/device-posture/versions")
        .send()
        .await
        .json()
        .await;
    assert_eq!(
        catalog["probes"]["edr_agents"][0]["label"],
        "CrowdStrike Falcon"
    );
    assert!(
        catalog["probes"]["default_forbidden_processes"]
            .as_array()
            .unwrap()
            .contains(&json!("ngrok"))
    );

    let root = "AB:".repeat(31) + "AB";
    let body = json!({
        "name": "Enterprise",
        "forbidden_processes": ["NGROK.exe", "chisel"],
        "trusted_root_sha256": [root],
        "os_rules": [
            {"os_type": "windows", "required_edr_agents": ["crowdstrike_falcon"],
             "trust_anchor_required": true, "mdm_enrolled_required": true,
             "mdm_server_host": "enrollment.manage.microsoft.com",
             "client_integrity_required": true, "no_debugger_required": true,
             "ip_forwarding_disabled_required": true, "ad_domain_joined_required": true,
             "ad_domain_name": "Corp.Example.com"},
            {"os_type": "android", "mdm_enrolled_required": true,
             "developer_mode_disabled_required": true},
        ],
    });
    let response = client
        .post("/api/v1/device-posture")
        .json(&body)
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created: Value = response.json().await;
    let id = created["id"].as_i64().unwrap();
    assert_eq!(created["forbidden_processes"], json!(["chisel", "ngrok"]));
    assert_eq!(created["trusted_root_sha256"], json!(["ab".repeat(32)]));
    let windows = &created["os_rules"][0];
    assert_eq!(
        windows["required_edr_agents"],
        json!(["crowdstrike_falcon"])
    );
    assert_eq!(windows["ad_domain_name"], "corp.example.com");
    assert_eq!(
        windows["mdm_server_host"],
        "enrollment.manage.microsoft.com"
    );
    assert_eq!(
        created["os_rules"][1]["developer_mode_disabled_required"],
        true
    );

    // Reading it back gives the same policy.
    let stored: Value = client
        .get(format!("/api/v1/device-posture/{id}"))
        .send()
        .await
        .json()
        .await;
    assert_eq!(stored, created);

    // Invalid probe inputs are refused.
    for invalid in [
        json!({"name": "x", "forbidden_processes": ["/tmp/ngrok"]}),
        json!({"name": "x", "os_rules": [{"os_type": "linux", "trust_anchor_required": true}]}),
        json!({"name": "x", "os_rules": [{"os_type": "windows", "required_edr_agents": ["clamav"]}]}),
    ] {
        let response = client
            .post("/api/v1/device-posture")
            .json(&invalid)
            .send()
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{invalid}");
    }

    // A second policy on the same location: the client gets the merged lists.
    let second = json!({"name": "Remote tools", "forbidden_processes": ["anydesk", "ngrok"]});
    let second: Value = client
        .post("/api/v1/device-posture")
        .json(&second)
        .send()
        .await
        .json()
        .await;
    let location: Value = make_network(&client, "office").await.json().await;
    let location_id = location["id"].as_i64().unwrap();
    assert!(
        !DevicePosture::probe_lists_for_location(&pool, location_id)
            .await
            .unwrap()
            .has_policies
    );
    for policy_id in [id, second["id"].as_i64().unwrap()] {
        let response = client
            .put(format!("/api/v1/device-posture/{policy_id}/locations"))
            .json(&json!({"locations": [location_id]}))
            .send()
            .await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    let lists = DevicePosture::probe_lists_for_location(&pool, location_id)
        .await
        .unwrap();
    assert!(lists.has_policies);
    assert_eq!(lists.forbidden_processes, ["anydesk", "chisel", "ngrok"]);
    assert_eq!(lists.trusted_root_sha256, ["ab".repeat(32)]);

    // Duplicating keeps the probe settings.
    let copy: Value = client
        .post(format!("/api/v1/device-posture/{id}/duplicate"))
        .send()
        .await
        .json()
        .await;
    assert_eq!(copy["forbidden_processes"], created["forbidden_processes"]);
    assert_eq!(copy["os_rules"], created["os_rules"]);

    // The database refuses oversized lists and snapshots.
    let too_many: Vec<String> = (0..65).map(|i| format!("p{i}")).collect();
    let refused = sqlx::query("UPDATE device_posture SET forbidden_processes = $2 WHERE id = $1")
        .bind(id)
        .bind(&too_many)
        .execute(&pool)
        .await;
    assert!(refused.is_err());
}

#[sqlx::test]
async fn test_device_posture_snapshot_view(_: PgPoolOptions, options: PgConnectOptions) {
    let pool = setup_pool(options).await;
    let (mut client, _state) = make_test_client(pool.clone()).await;
    authenticate_admin(&mut client).await;

    let user = get_db_user(&pool, "hpotter").await;
    let device = Device::new(
        "laptop".into(),
        "kQRWxvJkSRvfxxpDEkPYRnimpvX1ZqmBzmxeocBpi14=".into(),
        user.id,
        DeviceType::User,
        None,
        true,
    )
    .save(&pool)
    .await
    .unwrap();

    let response = client
        .get(format!("/api/v1/device/{}/posture", device.id))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view: Value = response.json().await;
    assert_eq!(view["device_name"], "laptop");
    assert_eq!(view["snapshot"], Value::Null);

    PostureSnapshot {
        device_id: device.id,
        facts: json!({"os": "linux", "disk_encrypted": false}),
        reported_at: chrono::Utc::now().naive_utc(),
        location_id: None,
        compliant: false,
        failed_checks: vec!["disk encryption is required".into()],
    }
    .upsert(&pool)
    .await
    .unwrap();
    let response = client
        .get(format!("/api/v1/device/{}/posture", device.id))
        .send()
        .await;
    let view: Value = response.json().await;
    assert_eq!(view["snapshot"]["compliant"], false);
    assert_eq!(view["snapshot"]["facts"]["os"], "linux");
    assert_eq!(
        view["snapshot"]["failed_checks"],
        json!(["disk encryption is required"])
    );

    let response = client
        .get("/api/v1/user/hpotter/device-posture")
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let list: Vec<PostureSnapshot> = response.json().await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].device_id, device.id);
    let response = client
        .get("/api/v1/user/nobody/device-posture")
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let missing: Id = 999_999;
    let response = client
        .get(format!("/api/v1/device/{missing}/posture"))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn test_device_posture_continuous_settings_and_quarantine(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let pool = setup_pool(options).await;
    let (mut client, _state) = make_test_client(pool.clone()).await;
    authenticate_admin(&mut client).await;

    // Defaults when left out: every 5 minutes, 2 missed reports, disconnect.
    let response = client
        .post("/api/v1/device-posture")
        .json(&policy("Defaults"))
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created: Value = response.json().await;
    assert_eq!(created["scan_interval"], 5);
    assert_eq!(created["grace_reports"], 2);
    assert_eq!(created["action"], "disconnect");

    // Set, read back and audited.
    let mut body = policy("Strict");
    body["scan_interval"] = json!(1);
    body["grace_reports"] = json!(3);
    body["action"] = json!("quarantine");
    let response = client
        .post("/api/v1/device-posture")
        .json(&body)
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let strict: Value = response.json().await;
    let id = strict["id"].as_i64().unwrap();
    let response = client
        .get(format!("/api/v1/device-posture/{id}"))
        .send()
        .await;
    let read: Value = response.json().await;
    assert_eq!(read["scan_interval"], 1);
    assert_eq!(read["grace_reports"], 3);
    assert_eq!(read["action"], "quarantine");
    client.drain_all_events();
    body["action"] = json!("alert");
    let response = client
        .put(format!("/api/v1/device-posture/{id}"))
        .json(&body)
        .send()
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let events = client.drain_all_events();
    assert!(matches!(
        &events[..],
        [(ApiEventType::DevicePostureUpdated { before, after }, _, _)]
            if before.action == PostureAction::Quarantine && after.action == PostureAction::Alert
    ));
    // Duplicates keep the settings.
    let response = client
        .post(format!("/api/v1/device-posture/{id}/duplicate"))
        .send()
        .await;
    let copy: Value = response.json().await;
    assert_eq!(copy["scan_interval"], 1);
    assert_eq!(copy["action"], "alert");

    // Invalid values are refused.
    for (field, value) in [
        ("scan_interval", json!(2)),
        ("scan_interval", json!(60)),
        ("grace_reports", json!(0)),
        ("grace_reports", json!(11)),
    ] {
        let mut invalid = policy("Invalid");
        invalid[field] = value.clone();
        let response = client
            .post("/api/v1/device-posture")
            .json(&invalid)
            .send()
            .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{field} {value}"
        );
    }
    let mut invalid = policy("Invalid");
    invalid["action"] = json!("reboot");
    let response = client
        .post("/api/v1/device-posture")
        .json(&invalid)
        .send()
        .await;
    assert!(response.status().is_client_error());
    // The database refuses them as well.
    assert!(
        sqlx::query("UPDATE device_posture SET scan_interval = 7")
            .execute(&pool)
            .await
            .is_err()
    );

    // Quarantine: shown in the device view, released by an admin (audited).
    let response = make_network(&client, "quarantine-net").await;
    let location: Value = response.json().await;
    let location_id = location["id"].as_i64().unwrap();
    let user = get_db_user(&pool, "hpotter").await;
    let device = Device::new(
        "laptop".into(),
        "kQRWxvJkSRvfxxpDEkPYRnimpvX1ZqmBzmxeocBpi14=".into(),
        user.id,
        DeviceType::User,
        None,
        true,
    )
    .save(&pool)
    .await
    .unwrap();
    PostureQuarantine {
        device_id: device.id,
        location_id,
        since: chrono::Utc::now().naive_utc(),
        failed_checks: vec!["firewall is required".into()],
    }
    .upsert(&pool)
    .await
    .unwrap();
    let view: Value = client
        .get(format!("/api/v1/device/{}/posture", device.id))
        .send()
        .await
        .json()
        .await;
    assert_eq!(view["quarantines"][0]["location_id"], location_id);
    assert_eq!(
        view["quarantines"][0]["failed_checks"],
        json!(["firewall is required"])
    );
    client.drain_all_events();
    let path = format!(
        "/api/v1/device/{}/posture/quarantine/{location_id}",
        device.id
    );
    client.login_user("hpotter", "pass123").await;
    assert_eq!(
        client.delete(&path).send().await.status(),
        StatusCode::FORBIDDEN
    );
    authenticate_admin(&mut client).await;
    client.drain_all_events();
    assert_eq!(client.delete(&path).send().await.status(), StatusCode::OK);
    let events = client.drain_all_events();
    assert!(matches!(
        &events[..],
        [(ApiEventType::DevicePostureQuarantineReleased { device: released, .. }, _, _)]
            if released.id == device.id
    ));
    assert!(
        PostureQuarantine::find(&pool, device.id, location_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        client.delete(&path).send().await.status(),
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test]
async fn test_device_hardware_key_view_and_admin_revoke(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let pool = setup_pool(options).await;
    let (mut client, _) = make_test_client(pool.clone()).await;
    authenticate_admin(&mut client).await;

    let response = make_network(&client, "hwkey-net").await;
    let location: Value = response.json().await;
    let location_id = location["id"].as_i64().unwrap();
    client.drain_all_events();
    let user = get_db_user(&pool, "hpotter").await;
    let device = Device::new(
        "hw-laptop".into(),
        "mQRWxvJkSRvfxxpDEkPYRnimpvX1ZqmBzmxeocBpi14=".into(),
        user.id,
        DeviceType::User,
        None,
        true,
    )
    .save(&pool)
    .await
    .unwrap();
    WireguardNetworkDevice::new(location_id, device.id, vec!["10.11.0.2".parse().unwrap()])
        .insert(&pool)
        .await
        .unwrap();
    let (polling_token, _) = PollingToken::new(device.id);
    polling_token.save(&pool).await.unwrap();
    let session = VpnClientSession::new(
        location_id,
        user.id,
        device.id,
        Some(chrono::Utc::now().naive_utc()),
        true,
    )
    .save(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vpn_client_mfa_session \
         (token_hash, location_id, device_id, user_id, steps_snapshot, current_step, \
          ephemeral_state, flow_kind, failed_attempts, created_at, expires_at) \
         VALUES ('revoke-test-hash', $1, $2, $3, '{}'::jsonb, 0, NULL, 'multi_step'::vpn_mfa_flow_kind, 0, NOW(), NOW() + interval '5 minutes')",
    )
    .bind(location_id)
    .bind(device.id)
    .bind(user.id)
    .execute(&pool)
    .await
    .unwrap();

    let spki = vec![0x30u8; 91];
    let fingerprint = "a".repeat(64);
    assert!(
        DeviceHardwareKey::insert_if_absent(
            &pool,
            device.id,
            &spki,
            &fingerprint,
            HardwareKeyBacking::Tpm,
            HardwareKeyAttestationStatus::Reported,
            Some("tpm_ek_cert"),
            None,
        )
        .await
        .unwrap()
    );

    let view: Value = client
        .get(format!("/api/v1/device/{}/posture", device.id))
        .send()
        .await
        .json()
        .await;
    assert_eq!(view["hardware_key"]["fingerprint"], fingerprint);
    assert_eq!(view["hardware_key"]["backing"], "tpm");
    assert_eq!(view["hardware_key"]["attestation_status"], "reported");
    assert!(view["hardware_key"]["revoked_at"].is_null());

    // Non-admin cannot revoke a device hardware key.
    let revoke_path = format!("/api/v1/device/{}/hardware-key/revoke", device.id);
    client.login_user("hpotter", "pass123").await;
    assert_eq!(
        client.post(&revoke_path).send().await.status(),
        StatusCode::FORBIDDEN
    );

    // Admin revoke updates DB, drops tokens, marks unconfigured, disconnects session, and audits.
    authenticate_admin(&mut client).await;
    client.drain_all_events();
    let res = client.post(&revoke_path).send().await;
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await;
    assert_eq!(body["fingerprint"], fingerprint);
    assert!(!body["revoked_at"].is_null());

    let tokens_left: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pollingtoken WHERE device_id = $1")
            .bind(device.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(tokens_left, 0);
    let mfa_sessions_left: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM vpn_client_mfa_session WHERE device_id = $1")
            .bind(device.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(mfa_sessions_left, 0);
    let updated_device = Device::find_by_id(&pool, device.id).await.unwrap().unwrap();
    assert!(!updated_device.configured);
    let active_sessions =
        VpnClientSession::get_all_active_device_sessions_in_location(&pool, location_id, device.id)
            .await
            .unwrap();
    assert!(active_sessions.is_empty());
    let updated_session = VpnClientSession::find_by_id(&pool, session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated_session.state, VpnClientSessionState::Disconnected);

    let events = client.drain_all_events();
    assert!(matches!(
        &events[..],
        [(
            ApiEventType::DeviceHardwareKeyRevoked {
                device: revoked_dev,
                fingerprint: revoked_fp,
                backing: HardwareKeyBacking::Tpm,
                ..
            },
            _,
            _,
        )] if revoked_dev.id == device.id && revoked_fp == &fingerprint
    ));

    // Repeat revoke returns 404.
    assert_eq!(
        client.post(&revoke_path).send().await.status(),
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test]
async fn custom_checks_and_av_catalog_api_roundtrip(_: PgPoolOptions, options: PgConnectOptions) {
    let pool = setup_pool(options).await;
    let (mut client, _state) = make_test_client(pool.clone()).await;
    authenticate_admin(&mut client).await;

    // Catalog endpoint returns version + all 34 AV/EDR products.
    let versions: Value = client
        .get("/api/v1/device-posture/versions")
        .send()
        .await
        .json()
        .await;
    assert_eq!(versions["probes"]["catalog_version"], "2026.11.1");
    assert_eq!(
        versions["probes"]["edr_agents"].as_array().unwrap().len(),
        34
    );

    let body = json!({
        "name": "Custom AV and File",
        "os_rules": [
            {
                "os_type": "windows",
                "edr_match_mode": "any",
                "required_edr_agents": ["bitdefender", "trend_micro"],
                "windows_security_center_required": true,
                "defender_realtime_required": true,
                "defender_signature_max_age_days": 3,
                "custom_check_groups": [
                    {
                        "logic": "any",
                        "conditions": [
                            {
                                "kind": "file_exists",
                                "expect": "present",
                                "label": "Corp Marker",
                                "path": "%ProgramData%\\Corp\\marker.txt"
                            },
                            {
                                "kind": "registry",
                                "expect": "present",
                                "path": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Corp",
                                "registry_value_name": "Compliant",
                                "registry_op": "equals",
                                "registry_expected": "1"
                            }
                        ]
                    }
                ]
            }
        ]
    });
    let resp = client
        .post("/api/v1/device-posture")
        .json(&body)
        .send()
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: Value = resp.json().await;
    let win = &created["os_rules"][0];
    assert_eq!(win["edr_match_mode"], "any");
    assert_eq!(win["windows_security_center_required"], true);
    assert_eq!(win["defender_realtime_required"], true);
    assert_eq!(win["defender_signature_max_age_days"], 3);
    let groups = win["custom_check_groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["conditions"][1]["path"], "HKLM\\SOFTWARE\\Corp");
    assert!(
        groups[0]["conditions"][0]["id"]
            .as_str()
            .unwrap()
            .starts_with("cc_")
    );

    // Invalid custom checks are refused with 400.
    for invalid in [
        json!({"name": "bad-ios", "os_rules": [{"os_type": "ios", "custom_check_groups": [{"logic": "all", "conditions": [{"kind": "file_exists", "path": "/tmp/a"}]}]}]}),
        json!({"name": "bad-dots", "os_rules": [{"os_type": "linux", "custom_check_groups": [{"logic": "all", "conditions": [{"kind": "file_exists", "path": "/etc/../passwd"}]}]}]}),
        json!({"name": "bad-hkcr", "os_rules": [{"os_type": "windows", "custom_check_groups": [{"logic": "all", "conditions": [{"kind": "registry", "path": "HKCR\\CLSID", "registry_op": "exists"}]}]}]}),
    ] {
        let bad_resp = client
            .post("/api/v1/device-posture")
            .json(&invalid)
            .send()
            .await;
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST, "{invalid}");
    }
}

/// Builds a compact, valid MaxMind DB v2 binary mapping `198.51.100.0/24` to US / US-CA /
/// San Francisco with `GeoLite2-City` metadata (24-bit IPv4 search tree).
fn synthetic_city_mmdb_for_test_net() -> Vec<u8> {
    fn write_ctrl_len(type_num: u8, len: usize, out: &mut Vec<u8>) {
        if len < 29 {
            out.push((type_num << 5) | (len as u8));
        } else {
            out.push((type_num << 5) | 29);
            out.push((len - 29) as u8);
        }
    }
    fn write_utf8(s: &str, out: &mut Vec<u8>) {
        write_ctrl_len(2, s.len(), out);
        out.extend_from_slice(s.as_bytes());
    }
    fn write_u16(v: u16, out: &mut Vec<u8>) {
        let bytes = v.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        write_ctrl_len(5, bytes.len() - start, out);
        out.extend_from_slice(&bytes[start..]);
    }
    fn write_u32(v: u32, out: &mut Vec<u8>) {
        let bytes = v.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        write_ctrl_len(6, bytes.len() - start, out);
        out.extend_from_slice(&bytes[start..]);
    }
    fn write_u64(v: u64, out: &mut Vec<u8>) {
        let bytes = v.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        out.push((bytes.len() - start) as u8);
        out.push(2); // ext 2 -> type 9 (uint64)
        out.extend_from_slice(&bytes[start..]);
    }

    // 24 nodes for 198.51.100.0/24 -> record (24 + 16 + 0 = 40) points to data section offset 0.
    let prefix_octets: [u8; 3] = [198, 51, 100];
    let node_count: u32 = 24;
    let empty_rec: u32 = node_count;
    let leaf_rec: u32 = node_count + 16;

    let mut out = Vec::new();
    for bit_idx in 0..24u32 {
        let bit = ((prefix_octets[(bit_idx / 8) as usize] >> (7 - (bit_idx % 8))) & 1) == 1;
        let match_target = if bit_idx == 23 { leaf_rec } else { bit_idx + 1 };
        let (left, right) = if bit {
            (empty_rec, match_target)
        } else {
            (match_target, empty_rec)
        };
        let lb = left.to_be_bytes();
        let rb = right.to_be_bytes();
        out.extend_from_slice(&lb[1..4]);
        out.extend_from_slice(&rb[1..4]);
    }
    // 16-byte separator
    out.extend_from_slice(&[0u8; 16]);

    // Record data map: country, subdivisions (ext array type 11 -> ext 4), city.
    write_ctrl_len(7, 3, &mut out);
    write_utf8("country", &mut out);
    write_ctrl_len(7, 2, &mut out);
    write_utf8("iso_code", &mut out);
    write_utf8("US", &mut out);
    write_utf8("names", &mut out);
    write_ctrl_len(7, 1, &mut out);
    write_utf8("en", &mut out);
    write_utf8("United States", &mut out);

    write_utf8("subdivisions", &mut out);
    out.push(1); // type 0 (ext) + array len 1
    out.push(4); // ext 4 -> type 11 (array)
    write_ctrl_len(7, 2, &mut out);
    write_utf8("iso_code", &mut out);
    write_utf8("CA", &mut out);
    write_utf8("names", &mut out);
    write_ctrl_len(7, 1, &mut out);
    write_utf8("en", &mut out);
    write_utf8("California", &mut out);

    write_utf8("city", &mut out);
    write_ctrl_len(7, 1, &mut out);
    write_utf8("names", &mut out);
    write_ctrl_len(7, 1, &mut out);
    write_utf8("en", &mut out);
    write_utf8("San Francisco", &mut out);

    out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    write_ctrl_len(7, 7, &mut out);
    write_utf8("node_count", &mut out);
    write_u32(node_count, &mut out);
    write_utf8("record_size", &mut out);
    write_u16(24, &mut out);
    write_utf8("ip_version", &mut out);
    write_u16(4, &mut out);
    write_utf8("database_type", &mut out);
    write_utf8("GeoLite2-City", &mut out);
    write_utf8("binary_format_major_version", &mut out);
    write_u16(2, &mut out);
    write_utf8("binary_format_minor_version", &mut out);
    write_u16(0, &mut out);
    write_utf8("build_epoch", &mut out);
    write_u64(1_760_000_000, &mut out);

    out
}

#[sqlx::test]
async fn test_device_posture_geoip_api(_: PgPoolOptions, options: PgConnectOptions) {
    use reqwest::header::{CONTENT_TYPE, HeaderName};

    let pool = setup_pool(options).await;
    let (mut client, _state) = make_test_client(pool.clone()).await;

    // Non-admin user receives 403 on all Geo-IP endpoints.
    client.login_user("hpotter", "pass123").await;
    assert_eq!(
        client
            .get("/api/v1/device-posture/geoip/status")
            .send()
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get("/api/v1/device-posture/geoip/lookup?ip=198.51.100.10")
            .send()
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .put("/api/v1/device-posture/geoip/database")
            .body(b"ignored".to_vec())
            .send()
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .delete("/api/v1/device-posture/geoip/database")
            .send()
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    authenticate_admin(&mut client).await;

    // Policy CRUD preserves & normalizes Geo-IP fields and validates invalid inputs.
    let geo_policy = json!({
        "name": "Geo Posture",
        "geo_allowed_countries": ["us", "gb"],
        "geo_blocked_countries": ["kp"],
        "geo_allowed_regions": ["us-ca", "GB-LND"],
        "geo_blocked_regions": ["us-tx"],
        "geo_allow_private_ips": true
    });
    let created_resp = client
        .post("/api/v1/device-posture")
        .json(&geo_policy)
        .send()
        .await;
    assert_eq!(created_resp.status(), StatusCode::CREATED);
    let created: Value = created_resp.json().await;
    let policy_id = created["id"].as_i64().unwrap();
    assert_eq!(created["geo_allowed_countries"], json!(["GB", "US"]));
    assert_eq!(created["geo_blocked_countries"], json!(["KP"]));
    assert_eq!(created["geo_allowed_regions"], json!(["GB-LND", "US-CA"]));
    assert_eq!(created["geo_blocked_regions"], json!(["US-TX"]));
    assert_eq!(created["geo_allow_private_ips"], true);

    let fetched: Value = client
        .get(format!("/api/v1/device-posture/{policy_id}"))
        .send()
        .await
        .json()
        .await;
    assert_eq!(fetched["geo_allowed_countries"], json!(["GB", "US"]));
    assert_eq!(fetched["geo_allow_private_ips"], true);

    for bad_geo in [
        json!({"name": "bad1", "geo_allowed_countries": ["USA"]}),
        json!({"name": "bad2", "geo_allowed_countries": ["US"], "geo_blocked_countries": ["US"]}),
        json!({"name": "bad3", "geo_blocked_countries": ["DE"], "geo_allowed_regions": ["DE-BE"]}),
    ] {
        assert_eq!(
            client
                .post("/api/v1/device-posture")
                .json(&bad_geo)
                .send()
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "{bad_geo}"
        );
    }

    // Initially unloaded.
    let initial_status: Value = client
        .get("/api/v1/device-posture/geoip/status")
        .send()
        .await
        .json()
        .await;
    assert_eq!(initial_status["loaded"], false);
    assert_eq!(initial_status["source"], "none");

    // Corrupt MMDB upload is refused.
    let bad_upload = client
        .put("/api/v1/device-posture/geoip/database")
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(b"corrupt-bytes".to_vec())
        .send()
        .await;
    assert_eq!(bad_upload.status(), StatusCode::BAD_REQUEST);

    // Valid synthetic MMDB upload is validated, sanitized, stored, and hot-reloaded.
    let mmdb_bytes = synthetic_city_mmdb_for_test_net();
    let expected_len = mmdb_bytes.len() as i64;
    let upload_resp = client
        .put("/api/v1/device-posture/geoip/database")
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(
            HeaderName::from_static("x-geoip-filename"),
            "../../evil/GeoLite2-City.mmdb",
        )
        .body(mmdb_bytes)
        .send()
        .await;
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let uploaded: Value = upload_resp.json().await;
    assert_eq!(uploaded["loaded"], true);
    assert_eq!(uploaded["source"], "uploaded");
    assert_eq!(uploaded["filename"], "GeoLite2-City.mmdb");
    assert_eq!(uploaded["database_type"], "GeoLite2-City");
    assert_eq!(uploaded["has_subdivisions"], true);
    assert_eq!(uploaded["build_epoch"], 1_760_000_000);
    assert_eq!(uploaded["size_bytes"], expected_len);
    assert_eq!(uploaded["sha256"].as_str().unwrap().len(), 64);

    // Lookup mapped public IP, private IP, unmapped public IP, and invalid IP.
    let found_resp: Value = client
        .get("/api/v1/device-posture/geoip/lookup?ip=198.51.100.10")
        .send()
        .await
        .json()
        .await;
    assert_eq!(found_resp["ip"], "198.51.100.10");
    assert_eq!(found_resp["loaded"], true);
    assert_eq!(found_resp["found"], true);
    assert_eq!(found_resp["geo_ip"]["country_code"], "US");
    assert_eq!(found_resp["geo_ip"]["region_code"], "US-CA");
    assert_eq!(found_resp["geo_ip"]["city"], "San Francisco");
    assert_eq!(found_resp["geo_ip"]["is_private"], false);

    let private_resp: Value = client
        .get("/api/v1/device-posture/geoip/lookup?ip=10.20.30.40")
        .send()
        .await
        .json()
        .await;
    assert_eq!(private_resp["loaded"], true);
    assert_eq!(private_resp["found"], false);
    assert_eq!(private_resp["geo_ip"]["is_private"], true);

    let missing_resp: Value = client
        .get("/api/v1/device-posture/geoip/lookup?ip=8.8.8.8")
        .send()
        .await
        .json()
        .await;
    assert_eq!(missing_resp["loaded"], true);
    assert_eq!(missing_resp["found"], false);
    assert!(missing_resp["geo_ip"].is_null());

    assert_eq!(
        client
            .get("/api/v1/device-posture/geoip/lookup?ip=not-an-ip")
            .send()
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Delete reverts to unloaded state.
    let deleted: Value = client
        .delete("/api/v1/device-posture/geoip/database")
        .send()
        .await
        .json()
        .await;
    assert_eq!(deleted["loaded"], false);
    assert_eq!(deleted["source"], "none");

    let after_delete: Value = client
        .get("/api/v1/device-posture/geoip/lookup?ip=198.51.100.10")
        .send()
        .await
        .json()
        .await;
    assert_eq!(after_delete["loaded"], false);
    assert_eq!(after_delete["found"], false);
    assert!(after_delete["geo_ip"].is_null());
}
