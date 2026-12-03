use std::{
    net::{IpAddr, Ipv4Addr},
    time::{SystemTime, UNIX_EPOCH},
};

use chrono::Utc;
use ipnetwork::IpNetwork;
use xguard_common::db::models::device_posture::GeoIpDatabaseMeta;

use super::{
    GeoIpOverrideEntry, GeoIpService, is_private_ip,
    mmdb::{
        MmdbReader,
        test_builder::{MmdbBuilder, TestValue, geo_record_value},
    },
    validate_mmdb_upload,
};

#[test]
fn parses_and_looks_up_ipv4_and_ipv6_across_all_record_sizes() {
    for record_size in [24u16, 28, 32] {
        let mut builder = MmdbBuilder::new(6, record_size, "GeoLite2-City");
        builder.insert_ip(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
            24,
            geo_record_value(
                Some("US"),
                Some("United States"),
                Some("CA"),
                Some("California"),
                Some("San Francisco"),
            ),
        );
        builder.insert_ip(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
            24,
            geo_record_value(
                Some("de"),
                Some("Germany"),
                Some("DE-BE"),
                Some("Berlin"),
                Some("Berlin"),
            ),
        );
        builder.insert_v6(
            "2001:db8:abcd::".parse().unwrap(),
            48,
            geo_record_value(
                Some("JP"),
                Some("Japan"),
                Some("13"),
                Some("Tokyo"),
                Some("Tokyo"),
            ),
        );

        let bytes = builder.build();
        let reader = MmdbReader::from_bytes(bytes).expect("valid synthetic MMDB");
        assert!(reader.has_subdivisions());
        assert_eq!(reader.metadata().record_size, record_size);
        assert_eq!(reader.metadata().database_type, "GeoLite2-City");

        let us = reader
            .lookup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
            .unwrap()
            .expect("US record");
        assert_eq!(us.country_code.as_deref(), Some("US"));
        assert_eq!(us.country_name.as_deref(), Some("United States"));
        assert_eq!(us.region_code.as_deref(), Some("US-CA"));
        assert_eq!(us.region_name.as_deref(), Some("California"));
        assert_eq!(us.city.as_deref(), Some("San Francisco"));

        // V4-mapped IPv6 address must resolve to the same IPv4 record.
        let us_mapped = reader
            .lookup("::ffff:198.51.100.42".parse().unwrap())
            .unwrap()
            .expect("mapped v4 record");
        assert_eq!(us_mapped, us);

        // Existing country prefix in subdivision ISO code must not double-prefix (`DE-BE`, not `DE-DE-BE`).
        let de = reader
            .lookup(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
            .unwrap()
            .expect("DE record");
        assert_eq!(de.country_code.as_deref(), Some("DE"));
        assert_eq!(de.region_code.as_deref(), Some("DE-BE"));

        let jp = reader
            .lookup("2001:db8:abcd::1".parse().unwrap())
            .unwrap()
            .expect("JP v6 record");
        assert_eq!(jp.country_code.as_deref(), Some("JP"));
        assert_eq!(jp.region_code.as_deref(), Some("JP-13"));
        assert_eq!(jp.city.as_deref(), Some("Tokyo"));

        assert_eq!(
            reader
                .lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
                .unwrap(),
            None
        );
    }
}

#[test]
fn ipv4_only_tree_supports_v4_and_returns_none_for_native_ipv6() {
    let mut builder = MmdbBuilder::new(4, 24, "GeoLite2-Country");
    builder.insert_v4(
        Ipv4Addr::new(192, 0, 2, 0),
        24,
        geo_record_value(Some("FR"), Some("France"), None, None, None),
    );
    let reader = MmdbReader::from_bytes(builder.build()).unwrap();
    assert!(!reader.has_subdivisions());

    let fr = reader
        .lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)))
        .unwrap()
        .expect("FR record");
    assert_eq!(fr.country_code.as_deref(), Some("FR"));
    assert_eq!(fr.region_code, None);

    assert_eq!(reader.lookup("2001:db8::1".parse().unwrap()).unwrap(), None);
    assert_eq!(
        reader
            .lookup("::ffff:192.0.2.99".parse().unwrap())
            .unwrap()
            .expect("mapped v4 works in v4 tree")
            .country_code
            .as_deref(),
        Some("FR")
    );
}

#[test]
fn registered_country_used_when_country_absent() {
    let mut builder = MmdbBuilder::new(4, 24, "GeoLite2-Country");
    builder.insert_v4(
        Ipv4Addr::new(198, 51, 100, 0),
        24,
        TestValue::Map(vec![(
            "registered_country".into(),
            TestValue::Map(vec![
                ("iso_code".into(), TestValue::Utf8("GB".into())),
                (
                    "names".into(),
                    TestValue::Map(vec![(
                        "en".into(),
                        TestValue::Utf8("United Kingdom".into()),
                    )]),
                ),
            ]),
        )]),
    );
    let reader = MmdbReader::from_bytes(builder.build()).unwrap();
    let rec = reader
        .lookup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
        .unwrap()
        .unwrap();
    assert_eq!(rec.country_code.as_deref(), Some("GB"));
    assert_eq!(rec.country_name.as_deref(), Some("United Kingdom"));
}

#[test]
fn decodes_pointers_and_guards_against_pointer_cycles() {
    // Craft a minimal valid 4-node 24-bit v4 MMDB where node 0 -> data offset 0 via record.
    // Data section:
    //   offset 0: pointer to offset 3 (short ptr 0x20 | 0x00, 0x03)
    //   offset 2: bool true (padding / extra byte)
    //   offset 3: small map with country iso_code pointer to utf8 string "CA"
    let mut mmdb = Vec::new();
    // Root node 0: left record = node 0 (unused), right? Actually point 192.0.2.0/24 via /1?
    // Put record_val = node_count (1) + 16 + 0 = 17 for both left & right of node 0 so every IP hits data offset 0.
    let node_count = 1u32;
    let rec_val = node_count + 16; // points to data_section[0]
    let rec_bytes = rec_val.to_be_bytes();
    mmdb.extend_from_slice(&rec_bytes[1..4]);
    mmdb.extend_from_slice(&rec_bytes[1..4]);
    // 16-byte zero separator
    mmdb.extend_from_slice(&[0u8; 16]);

    // data_section[0..]: short pointer (type 1, ptr_size 0 -> 0x20) -> offset 2
    mmdb.push(0x20);
    mmdb.push(2);
    // offset 2: map of 1 entry ("country" -> map of 1 entry ("iso_code" -> "CA"))
    mmdb.push((7 << 5) | 1);
    mmdb.push((2 << 5) | 7);
    mmdb.extend_from_slice(b"country");
    mmdb.push((7 << 5) | 1);
    mmdb.push((2 << 5) | 8);
    mmdb.extend_from_slice(b"iso_code");
    mmdb.push((2 << 5) | 2);
    mmdb.extend_from_slice(b"CA");

    // Append metadata marker + metadata map
    mmdb.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    let meta = TestValue::Map(vec![
        ("node_count".into(), TestValue::Uint32(node_count)),
        ("record_size".into(), TestValue::Uint16(24)),
        ("ip_version".into(), TestValue::Uint16(4)),
        ("database_type".into(), TestValue::Utf8("Test-Ptr".into())),
        ("binary_format_major_version".into(), TestValue::Uint16(2)),
        ("binary_format_minor_version".into(), TestValue::Uint16(0)),
    ]);
    append_test_value(&meta, &mut mmdb);

    let reader = MmdbReader::from_bytes(mmdb).expect("pointer MMDB parses");
    let rec = reader
        .lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        .unwrap()
        .unwrap();
    assert_eq!(rec.country_code.as_deref(), Some("CA"));

    // Test 1: cyclic pointer in root node 0 is rejected immediately on load (`from_bytes`).
    let mut cyclic_root = Vec::new();
    cyclic_root.extend_from_slice(&rec_bytes[1..4]);
    cyclic_root.extend_from_slice(&rec_bytes[1..4]);
    cyclic_root.extend_from_slice(&[0u8; 16]);
    cyclic_root.push(0x20);
    cyclic_root.push(0); // points to offset 0 -> infinite loop without cycle guard
    cyclic_root.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    append_test_value(&meta, &mut cyclic_root);

    let root_err = MmdbReader::from_bytes(cyclic_root).expect_err("root pointer cycle fails load");
    assert!(root_err.0.contains("pointer chain"));

    // Test 2: cyclic pointer reachable from a deeper node (`192.0.2.1` -> bit 0 = 1 -> node 1)
    // is rejected safely at `lookup`.
    let node_count_2 = 2u32;
    let empty_2 = node_count_2.to_be_bytes();
    let node1_idx = 1u32.to_be_bytes();
    let rec_2 = (node_count_2 + 16).to_be_bytes();
    let mut cyclic_leaf = Vec::new();
    // node 0: left = empty, right = node 1
    cyclic_leaf.extend_from_slice(&empty_2[1..4]);
    cyclic_leaf.extend_from_slice(&node1_idx[1..4]);
    // node 1: left = data[0], right = data[0]
    cyclic_leaf.extend_from_slice(&rec_2[1..4]);
    cyclic_leaf.extend_from_slice(&rec_2[1..4]);
    cyclic_leaf.extend_from_slice(&[0u8; 16]);
    cyclic_leaf.push(0x20);
    cyclic_leaf.push(0);
    cyclic_leaf.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    let meta_2 = TestValue::Map(vec![
        ("node_count".into(), TestValue::Uint32(node_count_2)),
        ("record_size".into(), TestValue::Uint16(24)),
        ("ip_version".into(), TestValue::Uint16(4)),
        ("database_type".into(), TestValue::Utf8("Test-Ptr".into())),
        ("binary_format_major_version".into(), TestValue::Uint16(2)),
        ("binary_format_minor_version".into(), TestValue::Uint16(0)),
    ]);
    append_test_value(&meta_2, &mut cyclic_leaf);

    // Every record the tree references is checked on load now, so a cycle reachable only from
    // a deeper node is refused on upload too.
    let leaf_err = MmdbReader::from_bytes(cyclic_leaf).expect_err("leaf pointer cycle fails load");
    assert!(leaf_err.0.contains("pointer chain"));
}

/// A "pointer bomb": `levels` maps of `keys` entries, every value a pointer to the next level,
/// so a few hundred bytes describe `keys^levels` values.
fn pointer_bomb(keys: usize, levels: usize) -> Vec<u8> {
    fn pointer(target: usize, out: &mut Vec<u8>) {
        out.push(0x20 | (3 << 3));
        out.extend_from_slice(&u32::try_from(target).unwrap().to_be_bytes());
    }
    let mut data = Vec::new();
    // The leaf: the string "x".
    let mut next = data.len();
    data.push((2 << 5) | 1);
    data.push(b'x');
    for _ in 0..levels {
        let here = data.len();
        data.push((7 << 5) | u8::try_from(keys).unwrap());
        for key in 0..keys {
            let key = format!("k{key}");
            data.push((2 << 5) | u8::try_from(key.len()).unwrap());
            data.extend_from_slice(key.as_bytes());
            pointer(next, &mut data);
        }
        next = here;
    }
    let root = next;

    let node_count = 1u32;
    let record = (node_count + 16 + u32::try_from(root).unwrap()).to_be_bytes();
    let mut mmdb = Vec::new();
    mmdb.extend_from_slice(&record[1..4]);
    mmdb.extend_from_slice(&record[1..4]);
    mmdb.extend_from_slice(&[0u8; 16]);
    mmdb.extend_from_slice(&data);
    mmdb.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    let meta = TestValue::Map(vec![
        ("node_count".into(), TestValue::Uint32(node_count)),
        ("record_size".into(), TestValue::Uint16(24)),
        ("ip_version".into(), TestValue::Uint16(4)),
        (
            "database_type".into(),
            TestValue::Utf8("GeoLite2-Country".into()),
        ),
        ("binary_format_major_version".into(), TestValue::Uint16(2)),
        ("binary_format_minor_version".into(), TestValue::Uint16(0)),
    ]);
    append_test_value(&meta, &mut mmdb);
    mmdb
}

/// Attack: an admin (or whoever holds an admin session) uploads a crafted MMDB whose record
/// expands exponentially through pointers. It used to be accepted and then exhaust memory on
/// lookups (and again at every start, from the stored copy). It is refused on upload, quickly.
#[test]
fn pointer_bomb_is_refused_on_upload() {
    // 4^8 = 65,536 values: small enough that the old decoder accepted it.
    let err = validate_mmdb_upload(pointer_bomb(4, 8)).expect_err("bomb refused");
    assert!(err.0.contains("decoding budget"), "{}", err.0);

    // 16^12 values: the old decoder never finished. Refused at once now.
    let started = std::time::Instant::now();
    let bomb = pointer_bomb(16, 12);
    assert!(bomb.len() < 4096);
    let err = MmdbReader::from_bytes(bomb).expect_err("bomb refused");
    assert!(err.0.contains("decoding budget"), "{}", err.0);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));

    // A lookup is bounded the same way, even if a bomb got past validation.
    let reader = MmdbReader::from_bytes_unchecked(pointer_bomb(16, 12)).unwrap();
    let err = reader
        .lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        .expect_err("bounded lookup");
    assert!(err.0.contains("decoding budget"), "{}", err.0);

    // A harmless pointer-sharing record within the budget still loads.
    MmdbReader::from_bytes(pointer_bomb(4, 4)).expect("small shared record loads");
}

#[test]
fn rejects_corrupt_or_invalid_mmdb_uploads() {
    assert!(validate_mmdb_upload(Vec::new()).is_err());
    assert!(validate_mmdb_upload(b"not-an-mmdb-database".to_vec()).is_err());

    // Valid marker + unsupported major format version
    let mut bad_ver = vec![0u8; 24];
    bad_ver.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    append_test_value(
        &TestValue::Map(vec![
            ("node_count".into(), TestValue::Uint32(1)),
            ("record_size".into(), TestValue::Uint16(24)),
            ("ip_version".into(), TestValue::Uint16(4)),
            ("database_type".into(), TestValue::Utf8("Bad".into())),
            ("binary_format_major_version".into(), TestValue::Uint16(1)),
            ("binary_format_minor_version".into(), TestValue::Uint16(0)),
        ]),
        &mut bad_ver,
    );
    assert!(validate_mmdb_upload(bad_ver).is_err());
}

#[test]
fn detects_private_and_special_ips_without_capturing_doc_nets() {
    for ip in [
        "10.0.0.1",
        "172.16.5.9",
        "192.168.1.10",
        "127.0.0.1",
        "169.254.10.20",
        "100.64.0.1",
        "100.127.255.254",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "::ffff:10.0.0.1",
        "::ffff:100.64.1.2",
    ] {
        let parsed: IpAddr = ip.parse().unwrap();
        assert!(is_private_ip(parsed), "{ip} must be private");
    }

    for ip in [
        "192.0.2.10",
        "198.51.100.42",
        "203.0.113.7",
        "8.8.8.8",
        "2001:db8::1",
    ] {
        let parsed: IpAddr = ip.parse().unwrap();
        assert!(!is_private_ip(parsed), "{ip} must be public");
    }
}

#[test]
fn overrides_longest_prefix_and_hot_reload_fallback_work() {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("xguard-geoip-test-{suffix}"));
    std::fs::create_dir_all(&dir).unwrap();

    let mut file_builder = MmdbBuilder::new(4, 24, "GeoLite2-Country");
    file_builder.insert_v4(
        Ipv4Addr::new(203, 0, 113, 0),
        24,
        geo_record_value(Some("GB"), Some("United Kingdom"), None, None, None),
    );
    let mmdb_path = dir.join("fallback.mmdb");
    std::fs::write(&mmdb_path, file_builder.build()).unwrap();

    let overrides_path = dir.join("overrides.json");
    let overrides = vec![
        GeoIpOverrideEntry {
            cidr: "198.51.100.0/24".parse::<IpNetwork>().unwrap(),
            country_code: Some("US".into()),
            country_name: Some("United States".into()),
            region_code: Some("NY".into()),
            region_name: Some("New York".into()),
            city: Some("New York".into()),
            is_private: Some(false),
        },
        GeoIpOverrideEntry {
            cidr: "198.51.100.128/25".parse::<IpNetwork>().unwrap(),
            country_code: Some("CA".into()),
            country_name: Some("Canada".into()),
            region_code: Some("ON".into()),
            region_name: Some("Ontario".into()),
            city: Some("Toronto".into()),
            is_private: Some(false),
        },
    ];
    std::fs::write(&overrides_path, serde_json::to_vec(&overrides).unwrap()).unwrap();

    let service = GeoIpService::from_paths(mmdb_path.to_str(), overrides_path.to_str());
    let file_status = service.status();
    assert!(file_status.loaded);
    assert_eq!(file_status.source, "file");
    assert_eq!(file_status.filename.as_deref(), Some("fallback.mmdb"));

    // Specific /25 override beats broader /24 override.
    let ca = service.lookup("198.51.100.200".parse().unwrap());
    assert!(ca.found);
    assert_eq!(
        ca.geo_ip.as_ref().unwrap().country_code.as_deref(),
        Some("CA")
    );
    assert_eq!(
        ca.geo_ip.as_ref().unwrap().region_code.as_deref(),
        Some("CA-ON")
    );

    let gb = service.lookup("203.0.113.5".parse().unwrap());
    assert!(gb.found);
    assert_eq!(
        gb.geo_ip.as_ref().unwrap().country_code.as_deref(),
        Some("GB")
    );

    // Hot-reload uploaded DB overrides fallback file DB.
    let mut upload_builder = MmdbBuilder::new(4, 24, "GeoLite2-City");
    upload_builder.insert_v4(
        Ipv4Addr::new(203, 0, 113, 0),
        24,
        geo_record_value(
            Some("NL"),
            Some("Netherlands"),
            Some("NH"),
            Some("North Holland"),
            Some("Amsterdam"),
        ),
    );
    let uploaded_bytes = upload_builder.build();
    let validated = validate_mmdb_upload(uploaded_bytes).unwrap();
    let meta = GeoIpDatabaseMeta {
        filename: "uploaded.mmdb".into(),
        database_type: validated.database_type.clone(),
        has_subdivisions: validated.has_subdivisions,
        build_epoch: validated.build_epoch,
        size_bytes: validated.size_bytes,
        sha256: validated.sha256.clone(),
        uploaded_at: Utc::now(),
    };
    service.install_validated(&meta, validated);

    assert_eq!(service.status().source, "uploaded");
    assert!(service.status().has_subdivisions);
    let nl = service.lookup("203.0.113.5".parse().unwrap());
    assert_eq!(
        nl.geo_ip.as_ref().unwrap().country_code.as_deref(),
        Some("NL")
    );
    assert_eq!(
        nl.geo_ip.as_ref().unwrap().region_code.as_deref(),
        Some("NL-NH")
    );

    // Deleting uploaded DB reverts to fallback file DB.
    service.reload_fallback_only();
    assert_eq!(service.status().source, "file");
    assert_eq!(
        service
            .lookup("203.0.113.5".parse().unwrap())
            .geo_ip
            .as_ref()
            .unwrap()
            .country_code
            .as_deref(),
        Some("GB")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn append_test_value(val: &TestValue, out: &mut Vec<u8>) {
    fn write_ctrl_and_size(type_num: u8, len: usize, out: &mut Vec<u8>) {
        if len < 29 {
            out.push((type_num << 5) | (len as u8));
        } else {
            out.push((type_num << 5) | 29);
            out.push((len - 29) as u8);
        }
    }

    match val {
        TestValue::Utf8(s) => {
            write_ctrl_and_size(2, s.len(), out);
            out.extend_from_slice(s.as_bytes());
        }
        TestValue::Uint16(v) => {
            let bytes = v.to_be_bytes();
            let trimmed = bytes
                .iter()
                .position(|&b| b != 0)
                .map_or(&bytes[2..], |i| &bytes[i..]);
            write_ctrl_and_size(5, trimmed.len(), out);
            out.extend_from_slice(trimmed);
        }
        TestValue::Uint32(v) => {
            let bytes = v.to_be_bytes();
            let trimmed = bytes
                .iter()
                .position(|&b| b != 0)
                .map_or(&bytes[4..], |i| &bytes[i..]);
            write_ctrl_and_size(6, trimmed.len(), out);
            out.extend_from_slice(trimmed);
        }
        TestValue::Uint64(v) => {
            let bytes = v.to_be_bytes();
            let trimmed = bytes
                .iter()
                .position(|&b| b != 0)
                .map_or(&bytes[8..], |i| &bytes[i..]);
            out.push((trimmed.len() as u8) & 0x1f);
            out.push(2); // ext 2 -> type 9 (uint64)
            out.extend_from_slice(trimmed);
        }
        TestValue::Bool(b) => {
            out.push(u8::from(*b));
            out.push(7); // ext 7 -> type 14 (bool)
        }
        TestValue::Array(items) => {
            if items.len() < 29 {
                out.push((items.len() as u8) & 0x1f);
            } else {
                out.push(29);
            }
            out.push(4);
            if items.len() >= 29 {
                out.push((items.len() - 29) as u8);
            }
            for item in items {
                append_test_value(item, out);
            }
        }
        TestValue::Map(entries) => {
            write_ctrl_and_size(7, entries.len(), out);
            for (k, v) in entries {
                write_ctrl_and_size(2, k.len(), out);
                out.extend_from_slice(k.as_bytes());
                append_test_value(v, out);
            }
        }
    }
}

#[test]
fn old_databases_are_reported_stale() {
    use chrono::TimeZone;

    use super::{GEOIP_STALE_AFTER_DAYS, geoip_is_stale};
    let now = Utc.with_ymd_and_hms(2026, 12, 2, 0, 0, 0).unwrap();
    let day = 86_400;
    assert!(!geoip_is_stale(Some(now.timestamp() - 7 * day), now));
    assert!(geoip_is_stale(
        Some(now.timestamp() - (GEOIP_STALE_AFTER_DAYS + 1) * day),
        now
    ));
    assert!(geoip_is_stale(None, now));
}
