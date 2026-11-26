//! Android Key Attestation chains built with rcgen: a genuine-looking chain verifies, and each
//! way of forging one is refused.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CustomExtension, DnType, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use xguard_common::db::models::device_hardware_key::{
    HardwareKeyAttestationStatus, HardwareKeyBacking,
};
use xguard_proto::client_types::HardwareKeyAttestation;

use super::{
    revocation::{self, StatusEntries},
    verify_attestation_with_roots, verify_attestation_with_status,
};
use crate::posture::hwkey::{HwKeyError, spki_fingerprint};

const KEY_ATTESTATION_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17];
const LEVEL_TEE: u8 = 1;
const LEVEL_STRONGBOX: u8 = 2;
const ORIGIN_GENERATED: u8 = 0;
const ORIGIN_IMPORTED: u8 = 2;
const PURPOSE_SIGN: u8 = 2;
const PURPOSE_DECRYPT: u8 = 1;

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![u8::try_from(len).unwrap()]
    } else {
        let bytes: Vec<u8> = u32::try_from(len)
            .unwrap()
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        let mut out = vec![0x80 | u8::try_from(bytes.len()).unwrap()];
        out.extend(bytes);
        out
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

/// `[tag] EXPLICIT` with the high-tag-number form above 30.
fn explicit(tag: u32, content: &[u8]) -> Vec<u8> {
    let mut out = if tag <= 30 {
        vec![0xa0 | u8::try_from(tag).unwrap()]
    } else {
        let mut groups = Vec::new();
        let mut rest = tag;
        while rest > 0 {
            groups.push(u8::try_from(rest & 0x7f).unwrap());
            rest >>= 7;
        }
        groups.reverse();
        let last = groups.len() - 1;
        for group in &mut groups[..last] {
            *group |= 0x80;
        }
        let mut out = vec![0xbf];
        out.extend(groups);
        out
    };
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn root_of_trust_tlv(device_locked: bool, boot_state: u8) -> Vec<u8> {
    let body = [
        der_tlv(0x04, &[0x11; 32]),
        der_tlv(0x01, &[if device_locked { 0xff } else { 0x00 }]),
        der_tlv(0x0a, &[boot_state]),
    ]
    .concat();
    der_tlv(0x30, &body)
}

fn attestation_app_id_tlv(packages: &[&str]) -> Vec<u8> {
    let pkg_set: Vec<u8> = packages
        .iter()
        .flat_map(|name| {
            let pkg_body = [der_tlv(0x04, name.as_bytes()), der_tlv(0x02, &[1])].concat();
            der_tlv(0x30, &pkg_body)
        })
        .collect();
    let sig_set = der_tlv(0x04, &[0x22; 32]);
    let app_seq = [der_tlv(0x31, &pkg_set), der_tlv(0x31, &sig_set)].concat();
    der_tlv(0x04, &der_tlv(0x30, &app_seq))
}

/// An `AuthorizationList` with `purpose`, `origin` and optional `rootOfTrust` / `appId`.
fn authorization_list(purposes: &[u8], origin: Option<u8>) -> Vec<u8> {
    authorization_list_full(purposes, origin, None, None)
}

fn authorization_list_full(
    purposes: &[u8],
    origin: Option<u8>,
    root_of_trust: Option<(bool, u8)>,
    app_id: Option<&[&str]>,
) -> Vec<u8> {
    let mut body = Vec::new();
    if !purposes.is_empty() {
        let set: Vec<u8> = purposes.iter().flat_map(|p| der_tlv(0x02, &[*p])).collect();
        body.extend(explicit(1, &der_tlv(0x31, &set)));
    }
    body.extend(explicit(3, &der_tlv(0x02, &[3]))); // algorithm EC
    if let Some(origin) = origin {
        body.extend(explicit(702, &der_tlv(0x02, &[origin])));
    }
    if let Some((locked, state)) = root_of_trust {
        body.extend(explicit(704, &root_of_trust_tlv(locked, state)));
    }
    if let Some(pkgs) = app_id {
        body.extend(explicit(709, &attestation_app_id_tlv(pkgs)));
    }
    der_tlv(0x30, &body)
}

struct KeyDescription {
    level: u8,
    challenge: Vec<u8>,
    hardware: Vec<u8>,
    software: Vec<u8>,
}

impl KeyDescription {
    fn genuine(level: u8, challenge: &str) -> Self {
        Self {
            level,
            challenge: challenge.as_bytes().to_vec(),
            hardware: authorization_list_full(
                &[PURPOSE_SIGN],
                Some(ORIGIN_GENERATED),
                Some((true, 0)),
                None,
            ),
            software: authorization_list_full(&[], None, None, Some(&["local.xguard.mobile"])),
        }
    }

    fn der(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(der_tlv(0x02, &[4])); // attestationVersion
        body.extend(der_tlv(0x0a, &[self.level])); // attestationSecurityLevel
        body.extend(der_tlv(0x02, &[41])); // keymasterVersion
        body.extend(der_tlv(0x0a, &[self.level])); // keymasterSecurityLevel
        body.extend(der_tlv(0x04, &self.challenge));
        body.extend(der_tlv(0x04, &[])); // uniqueId
        body.extend(self.software.clone());
        body.extend(self.hardware.clone());
        der_tlv(0x30, &body)
    }
}

fn params(name: &str, ca: Option<BasicConstraints>, cert_sign: bool) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    if let Some(constraints) = ca {
        params.is_ca = IsCa::Ca(constraints);
    }
    if cert_sign {
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    }
    params
}

fn with_extension(
    mut params: CertificateParams,
    description: &KeyDescription,
) -> CertificateParams {
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            KEY_ATTESTATION_OID,
            description.der(),
        ));
    params
}

/// A CA (or other issuer) with its key, to sign the next certificate.
struct Signer {
    cert: Certificate,
    params: CertificateParams,
    key: KeyPair,
}

impl Signer {
    fn root() -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let params = params(
            "Test Attestation Root",
            Some(BasicConstraints::Unconstrained),
            true,
        );
        let cert = params.self_signed(&key).unwrap();
        Self { cert, params, key }
    }

    fn sign(&self, params: CertificateParams) -> Signer {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let issuer = Issuer::new(self.params.clone(), &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        Signer { cert, params, key }
    }

    fn spki(&self) -> Vec<u8> {
        let (_, parsed) = x509_parser::parse_x509_certificate(self.cert.der()).unwrap();
        parsed.public_key().raw.to_vec()
    }

    fn serial(&self) -> String {
        let (_, parsed) = x509_parser::parse_x509_certificate(self.cert.der()).unwrap();
        revocation::serial_from_bytes(parsed.raw_serial())
    }
}

fn chain(certs: &[&Signer]) -> HardwareKeyAttestation {
    HardwareKeyAttestation {
        format: "android_key_attestation".into(),
        certificate_chain_b64: certs
            .iter()
            .map(|signer| BASE64.encode(signer.cert.der()))
            .collect(),
        attestation_object_b64: None,
    }
}

fn root_pin(root: &Signer) -> String {
    spki_fingerprint(&root.spki())
}

fn challenge() -> String {
    "a".repeat(64)
}

/// Root, intermediate CA and a device leaf with `description`.
fn genuine_chain(description: &KeyDescription) -> (Signer, Signer, Signer) {
    let root = Signer::root();
    let intermediate = root.sign(params(
        "Test Attestation Intermediate",
        Some(BasicConstraints::Unconstrained),
        true,
    ));
    let leaf = intermediate.sign(with_extension(
        params("Android Keystore Key", None, false),
        description,
    ));
    (root, intermediate, leaf)
}

fn verify(
    spki: &[u8],
    backing: HardwareKeyBacking,
    attestation: &HardwareKeyAttestation,
    root: &Signer,
    status: Option<&StatusEntries>,
) -> Result<super::AttestationOutcome, HwKeyError> {
    verify_attestation_with_status(
        spki,
        &challenge(),
        backing,
        Some(attestation),
        &[root_pin(root).as_str()],
        status,
    )
}

fn assert_refused(result: Result<super::AttestationOutcome, HwKeyError>, needle: &str) {
    match result {
        Err(HwKeyError::InvalidAttestation(message)) => {
            assert!(
                message.contains(needle),
                "{message:?} does not mention {needle:?}"
            );
        }
        other => panic!("expected a refusal mentioning {needle:?}, got {other:?}"),
    }
}

#[test]
fn genuine_chain_verifies_with_serials_recorded() {
    let description = KeyDescription::genuine(LEVEL_STRONGBOX, &challenge());
    let (root, intermediate, leaf) = genuine_chain(&description);
    let attestation = chain(&[&leaf, &intermediate, &root]);
    let outcome = verify(
        &leaf.spki(),
        HardwareKeyBacking::Strongbox,
        &attestation,
        &root,
        Some(&StatusEntries::new()),
    )
    .unwrap();
    assert_eq!(outcome.status, HardwareKeyAttestationStatus::Verified);
    let details = outcome.details.unwrap();
    assert_eq!(details["chain_length"], 3);
    assert_eq!(details["revocation_list_checked"], true);
    assert_eq!(details["device_locked"], true);
    assert_eq!(details["verified_boot_state"], 0);
    assert_eq!(
        details["package_names"],
        serde_json::json!(["local.xguard.mobile"])
    );
    assert_eq!(
        details["cert_serials"],
        serde_json::json!([leaf.serial(), intermediate.serial(), root.serial()])
    );

    // A two-certificate chain (leaf signed by the root) also verifies.
    let leaf = root.sign(with_extension(params("Key", None, false), &description));
    let attestation = chain(&[&leaf, &root]);
    assert!(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Strongbox,
            &attestation,
            &root,
            None
        )
        .is_ok()
    );
}

#[test]
fn wrong_challenge_and_unpinned_root_are_refused() {
    let description = KeyDescription::genuine(LEVEL_TEE, &challenge());
    let (root, intermediate, leaf) = genuine_chain(&description);
    let attestation = chain(&[&leaf, &intermediate, &root]);
    assert_refused(
        verify_attestation_with_status(
            &leaf.spki(),
            &"b".repeat(64),
            HardwareKeyBacking::Tee,
            Some(&attestation),
            &[root_pin(&root).as_str()],
            None,
        ),
        "challenge",
    );
    assert_refused(
        verify_attestation_with_roots(
            &leaf.spki(),
            &challenge(),
            HardwareKeyBacking::Tee,
            Some(&attestation),
            &["0".repeat(64).as_str()],
        ),
        "untrusted attestation root",
    );
}

/// The exploit: a genuinely attested non-CA key on a real phone signs a fake leaf for a
/// software key, with a forged KeyDescription.
#[test]
fn non_ca_issuer_is_refused() {
    let description = KeyDescription::genuine(LEVEL_STRONGBOX, &challenge());
    let root = Signer::root();
    let intermediate = root.sign(params(
        "Intermediate",
        Some(BasicConstraints::Unconstrained),
        true,
    ));
    // A real attested key: a leaf, not a CA.
    let attested = intermediate.sign(with_extension(
        params("Attested key", None, false),
        &description,
    ));
    // The forged leaf, signed with the attested key.
    let forged = attested.sign(with_extension(params("Forged", None, false), &description));
    let attestation = chain(&[&forged, &attested, &intermediate, &root]);
    assert_refused(
        verify(
            &forged.spki(),
            HardwareKeyBacking::Strongbox,
            &attestation,
            &root,
            None,
        ),
        "is not a CA",
    );

    // Even an issuer marked as a CA needs keyCertSign.
    let mut no_cert_sign_params = params(
        "CA without keyCertSign",
        Some(BasicConstraints::Unconstrained),
        false,
    );
    no_cert_sign_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let no_cert_sign = intermediate.sign(no_cert_sign_params);
    let forged = no_cert_sign.sign(with_extension(params("Forged", None, false), &description));
    let attestation = chain(&[&forged, &no_cert_sign, &intermediate, &root]);
    assert_refused(
        verify(
            &forged.spki(),
            HardwareKeyBacking::Strongbox,
            &attestation,
            &root,
            None,
        ),
        "keyCertSign",
    );
}

#[test]
fn extension_on_a_non_leaf_is_refused() {
    let description = KeyDescription::genuine(LEVEL_TEE, &challenge());
    let root = Signer::root();
    let intermediate = root.sign(with_extension(
        params("Intermediate", Some(BasicConstraints::Unconstrained), true),
        &description,
    ));
    let leaf = intermediate.sign(with_extension(params("Leaf", None, false), &description));
    let attestation = chain(&[&leaf, &intermediate, &root]);
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &attestation,
            &root,
            None,
        ),
        "carries the key attestation extension",
    );
}

#[test]
fn leaf_that_is_a_ca_or_breaks_path_length_is_refused() {
    let description = KeyDescription::genuine(LEVEL_TEE, &challenge());
    let root = Signer::root();
    let leaf = root.sign(with_extension(
        params("CA leaf", Some(BasicConstraints::Unconstrained), true),
        &description,
    ));
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &root]),
            &root,
            None,
        ),
        "must not be a CA",
    );

    // An intermediate limited to path length 0 may not issue another CA.
    let limited = root.sign(params(
        "Limited",
        Some(BasicConstraints::Constrained(0)),
        true,
    ));
    let below = limited.sign(params("Below", Some(BasicConstraints::Unconstrained), true));
    let leaf = below.sign(with_extension(params("Leaf", None, false), &description));
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &below, &limited, &root]),
            &root,
            None,
        ),
        "path length",
    );
}

#[test]
fn mismatched_leaf_key_is_refused() {
    let description = KeyDescription::genuine(LEVEL_TEE, &challenge());
    let (root, intermediate, leaf) = genuine_chain(&description);
    let attestation = chain(&[&leaf, &intermediate, &root]);
    let other = root.sign(params("Other key", None, false));
    assert_refused(
        verify(
            &other.spki(),
            HardwareKeyBacking::Tee,
            &attestation,
            &root,
            None,
        ),
        "does not match registered key",
    );
}

#[test]
fn imported_or_non_signing_keys_are_refused() {
    let mut imported = KeyDescription::genuine(LEVEL_TEE, &challenge());
    imported.hardware = authorization_list(&[PURPOSE_SIGN], Some(ORIGIN_IMPORTED));
    let (root, intermediate, leaf) = genuine_chain(&imported);
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &intermediate, &root]),
            &root,
            None,
        ),
        "not generated in secure hardware",
    );

    // An origin that only the software-enforced list claims does not count.
    let mut software_origin = KeyDescription::genuine(LEVEL_TEE, &challenge());
    software_origin.hardware = authorization_list(&[PURPOSE_SIGN], None);
    software_origin.software = authorization_list(&[], Some(ORIGIN_GENERATED));
    let (root, intermediate, leaf) = genuine_chain(&software_origin);
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &intermediate, &root]),
            &root,
            None,
        ),
        "origin is missing",
    );

    let mut decrypt_only = KeyDescription::genuine(LEVEL_TEE, &challenge());
    decrypt_only.hardware = authorization_list(&[PURPOSE_DECRYPT], Some(ORIGIN_GENERATED));
    let (root, intermediate, leaf) = genuine_chain(&decrypt_only);
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &intermediate, &root]),
            &root,
            None,
        ),
        "not a signing key",
    );
}

#[test]
fn security_level_must_match_the_claimed_backing() {
    // A TEE key claimed as StrongBox, and a StrongBox key claimed as TEE.
    for (level, claimed) in [
        (LEVEL_TEE, HardwareKeyBacking::Strongbox),
        (LEVEL_STRONGBOX, HardwareKeyBacking::Tee),
        (0, HardwareKeyBacking::Tee),
    ] {
        let description = KeyDescription::genuine(level, &challenge());
        let (root, intermediate, leaf) = genuine_chain(&description);
        assert_refused(
            verify(
                &leaf.spki(),
                claimed,
                &chain(&[&leaf, &intermediate, &root]),
                &root,
                None,
            ),
            "security level",
        );
    }
    let description = KeyDescription::genuine(LEVEL_TEE, &challenge());
    let (root, intermediate, leaf) = genuine_chain(&description);
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tpm,
            &chain(&[&leaf, &intermediate, &root]),
            &root,
            None,
        ),
        "requires TEE or StrongBox",
    );
}

#[test]
fn listed_serials_are_refused_and_no_list_fails_open() {
    let description = KeyDescription::genuine(LEVEL_TEE, &challenge());
    let (root, intermediate, leaf) = genuine_chain(&description);
    let attestation = chain(&[&leaf, &intermediate, &root]);
    let mut list = StatusEntries::new();
    list.insert(intermediate.serial(), "REVOKED".into());
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &attestation,
            &root,
            Some(&list),
        ),
        "revoked in the Android attestation status list",
    );
    let mut list = StatusEntries::new();
    list.insert(leaf.serial(), "SUSPENDED".into());
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &attestation,
            &root,
            Some(&list),
        ),
        "suspended",
    );
    // Unknown serials, or no list at all (Google unreachable), do not block.
    let mut list = StatusEntries::new();
    list.insert("1234".into(), "REVOKED".into());
    assert!(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &attestation,
            &root,
            Some(&list)
        )
        .is_ok()
    );
    let outcome = verify(
        &leaf.spki(),
        HardwareKeyBacking::Tee,
        &attestation,
        &root,
        None,
    )
    .unwrap();
    assert_eq!(outcome.details.unwrap()["revocation_list_checked"], false);
}

#[test]
fn malformed_key_descriptions_are_refused() {
    let mut truncated = KeyDescription::genuine(LEVEL_TEE, &challenge());
    truncated.hardware = vec![0x30, 0x05, 0xa1, 0x03];
    let (root, intermediate, leaf) = genuine_chain(&truncated);
    assert!(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &intermediate, &root]),
            &root,
            None
        )
        .is_err()
    );
}

/// The status list is fetched over HTTP(S) without following redirects, with a size cap.
#[tokio::test]
async fn status_list_fetch_against_a_mock_server() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/attestation/status"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"entries": {"0aBc": {"status": "REVOKED", "reason": "KEY_COMPROMISE"}}}"#,
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/moved"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/attestation/status", server.uri())),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/huge"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b' '; 17 * 1024 * 1024]))
        .mount(&server)
        .await;

    let entries = revocation::fetch(&format!("{}/attestation/status", server.uri()))
        .await
        .unwrap();
    assert_eq!(entries.get("abc").map(String::as_str), Some("REVOKED"));
    assert!(matches!(
        revocation::fetch(&format!("{}/moved", server.uri())).await,
        Err(revocation::StatusListError::Status(status)) if status.as_u16() == 302
    ));
    assert!(matches!(
        revocation::fetch(&format!("{}/huge", server.uri())).await,
        Err(revocation::StatusListError::TooLarge)
    ));
    assert!(matches!(
        revocation::fetch(&format!("{}/missing", server.uri())).await,
        Err(revocation::StatusListError::Status(_))
    ));
}

#[test]
fn root_of_trust_and_app_id_are_enforced() {
    let mut missing_rot = KeyDescription::genuine(LEVEL_TEE, &challenge());
    missing_rot.hardware = authorization_list(&[PURPOSE_SIGN], Some(ORIGIN_GENERATED));
    let (root, intermediate, leaf) = genuine_chain(&missing_rot);
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &intermediate, &root]),
            &root,
            None,
        ),
        "RootOfTrust",
    );

    let mut unlocked = KeyDescription::genuine(LEVEL_TEE, &challenge());
    unlocked.hardware = authorization_list_full(
        &[PURPOSE_SIGN],
        Some(ORIGIN_GENERATED),
        Some((false, 0)),
        None,
    );
    let (root, intermediate, leaf) = genuine_chain(&unlocked);
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &intermediate, &root]),
            &root,
            None,
        ),
        "bootloader is unlocked",
    );

    let mut bad_boot_state = KeyDescription::genuine(LEVEL_TEE, &challenge());
    bad_boot_state.hardware = authorization_list_full(
        &[PURPOSE_SIGN],
        Some(ORIGIN_GENERATED),
        Some((true, 2)),
        None,
    );
    let (root, intermediate, leaf) = genuine_chain(&bad_boot_state);
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &intermediate, &root]),
            &root,
            None,
        ),
        "is not Verified",
    );

    let mut missing_app = KeyDescription::genuine(LEVEL_TEE, &challenge());
    missing_app.software = authorization_list(&[], None);
    let (root, intermediate, leaf) = genuine_chain(&missing_app);
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &intermediate, &root]),
            &root,
            None,
        ),
        "attestationApplicationId",
    );

    let mut wrong_app = KeyDescription::genuine(LEVEL_TEE, &challenge());
    wrong_app.software = authorization_list_full(&[], None, None, Some(&["com.evil.app"]));
    let (root, intermediate, leaf) = genuine_chain(&wrong_app);
    assert_refused(
        verify(
            &leaf.spki(),
            HardwareKeyBacking::Tee,
            &chain(&[&leaf, &intermediate, &root]),
            &root,
            None,
        ),
        "allowed XGuard Android app",
    );

    // Apple App Attest and TPM EK certs are recorded as Reported and explicitly labeled unverified.
    let mut cbor_map = std::collections::BTreeMap::new();
    cbor_map.insert(
        serde_cbor::Value::Text("fmt".into()),
        serde_cbor::Value::Text("apple-appattest".into()),
    );
    cbor_map.insert(
        serde_cbor::Value::Text("attStmt".into()),
        serde_cbor::Value::Map(Default::default()),
    );
    cbor_map.insert(
        serde_cbor::Value::Text("authData".into()),
        serde_cbor::Value::Bytes(vec![1, 2, 3]),
    );
    let app_att = HardwareKeyAttestation {
        format: "apple_app_attest".into(),
        certificate_chain_b64: vec![],
        attestation_object_b64: Some(
            BASE64.encode(serde_cbor::to_vec(&serde_cbor::Value::Map(cbor_map)).unwrap()),
        ),
    };
    let apple_out = verify_attestation_with_status(
        &[],
        &challenge(),
        HardwareKeyBacking::SecureEnclave,
        Some(&app_att),
        &[],
        None,
    )
    .unwrap();
    assert_eq!(apple_out.status, HardwareKeyAttestationStatus::Reported);
    assert_eq!(apple_out.details.unwrap()["verified"], false);
}
