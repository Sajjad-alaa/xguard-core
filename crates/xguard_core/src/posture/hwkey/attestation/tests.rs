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

    // Attack: a repackaged app keeps the package name but is signed by someone else. With the
    // XGuard signing certificate digests pinned, its attestation is refused.
    let genuine = KeyDescription::genuine(LEVEL_TEE, &challenge());
    let (root, intermediate, leaf) = genuine_chain(&genuine);
    let attestation = chain(&[&leaf, &intermediate, &root]);
    let with_digests = |digests: &[String]| {
        super::verify_attestation_with_signing_digests(
            &leaf.spki(),
            &challenge(),
            HardwareKeyBacking::Tee,
            Some(&attestation),
            &[root_pin(&root).as_str()],
            None,
            super::DEFAULT_ANDROID_ATTESTATION_APP_IDS,
            digests,
        )
    };
    assert_refused(
        with_digests(&["33".repeat(32)]),
        "allowed signing certificate",
    );
    let pinned = with_digests(&["22".repeat(32)]).unwrap();
    assert_eq!(pinned.status, HardwareKeyAttestationStatus::Verified);
    assert_eq!(pinned.details.unwrap()["signing_digest_pinned"], true);
    let unpinned = with_digests(&[]).unwrap();
    assert_eq!(unpinned.details.unwrap()["signing_digest_pinned"], false);

    // TPM EK certificates continue to record Reported with verified: false until paired with
    // TPM2_Certify + configured TPM CA roots.
    let ek_root = Signer::root();
    let ek_leaf = ek_root.sign(params("TPM EK", None, false));
    let ek_att = HardwareKeyAttestation {
        format: "tpm_ek_cert".into(),
        certificate_chain_b64: vec![BASE64.encode(ek_leaf.cert.der())],
        attestation_object_b64: None,
    };
    let ek_out = verify_attestation_with_status(
        &[],
        &challenge(),
        HardwareKeyBacking::Tpm,
        Some(&ek_att),
        &[],
        None,
    )
    .unwrap();
    assert_eq!(ek_out.status, HardwareKeyAttestationStatus::Reported);
    assert_eq!(ek_out.details.unwrap()["verified"], false);
}

#[test]
fn embedded_apple_root_pem_decodes_cleanly() {
    let der = super::apple::apple_root_der();
    let (_, cert) = x509_parser::parse_x509_certificate(der).unwrap();
    assert_eq!(
        spki_fingerprint(cert.public_key().raw),
        "1ae751fd29896d0f1f13fe226c063f445d40d8938acc6245c251ecc0679330bd"
    );
}

fn build_apple_auth_data(
    app_id: &str,
    flags: u8,
    sign_count: u32,
    aaguid: &[u8; 16],
    cred_id: &[u8],
) -> Vec<u8> {
    use sha2::{Digest, Sha256};

    let mut out = Vec::new();
    out.extend_from_slice(&Sha256::digest(app_id.as_bytes()));
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out.extend_from_slice(aaguid);
    out.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    out.extend_from_slice(cred_id);
    out
}

fn build_apple_attestation_object(
    fmt: &str,
    auth_data: &[u8],
    certs: &[&Signer],
) -> String {
    let mut att_stmt = std::collections::BTreeMap::new();
    att_stmt.insert(
        serde_cbor::Value::Text("x5c".into()),
        serde_cbor::Value::Array(
            certs
                .iter()
                .map(|s| serde_cbor::Value::Bytes(s.cert.der().to_vec()))
                .collect(),
        ),
    );
    let mut map = std::collections::BTreeMap::new();
    map.insert(
        serde_cbor::Value::Text("fmt".into()),
        serde_cbor::Value::Text(fmt.into()),
    );
    map.insert(
        serde_cbor::Value::Text("attStmt".into()),
        serde_cbor::Value::Map(att_stmt),
    );
    map.insert(
        serde_cbor::Value::Text("authData".into()),
        serde_cbor::Value::Bytes(auth_data.to_vec()),
    );
    BASE64.encode(serde_cbor::to_vec(&serde_cbor::Value::Map(map)).unwrap())
}

fn apple_leaf_with_nonce(issuer: &Signer, nonce_digest: &[u8]) -> Signer {
    let mut leaf_params = params("Apple App Attest Key", None, false);
    // ASN.1 SEQUENCE { [1] EXPLICIT OCTET STRING(32) }
    let ext_der = der_tlv(0x30, &explicit(1, &der_tlv(0x04, nonce_digest)));
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 840, 113635, 100, 8, 2],
            ext_der,
        ));
    issuer.sign(leaf_params)
}

#[test]
fn apple_app_attest_verifies_root_omitted_chain_and_rejects_forgeries() {
    use sha2::{Digest, Sha256};

    let root = Signer::root();
    let intermediate = root.sign(params(
        "Apple App Attestation CA 1",
        Some(BasicConstraints::Unconstrained),
        true,
    ));
    let app_id = "82GZ7KN29J.local.xguard.mobile";
    let nonce = challenge();
    let client_data_hash = Sha256::digest(nonce.as_bytes());
    let nonce_digest = |auth_data: &[u8]| -> [u8; 32] {
        let mut combined = Vec::with_capacity(auth_data.len() + 32);
        combined.extend_from_slice(auth_data);
        combined.extend_from_slice(&client_data_hash);
        Sha256::digest(&combined).into()
    };

    // Derive target leaf SPKI from a leaf cert signed over matching nonce: wait — in Apple App
    // Attest, credId = SHA256(uncompressed_point) AND nonce_digest includes authData (which
    // includes credId), so compute leaf key first? Notice `Signer::sign` generates a fresh
    // KeyPair inside `Signer::sign`, so construct leaf with explicit keypair so credId & SPKI match!
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf_tmp = params("tmp", None, false).self_signed(&leaf_key).unwrap();
    let (_, parsed_spki_key) = x509_parser::parse_x509_certificate(leaf_tmp.der()).unwrap();
    let leaf_spki = parsed_spki_key.public_key().raw.to_vec();
    let cred_id = Sha256::digest(&leaf_spki[26..91]);

    let prod_aaguid = *b"appattest\x00\x00\x00\x00\x00\x00\x00";
    let auth_data = build_apple_auth_data(app_id, 0x41, 0, &prod_aaguid, cred_id.as_slice());
    let expected_nonce = nonce_digest(&auth_data);

    let mut leaf_params = params("Apple App Attest Key", None, false);
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 840, 113635, 100, 8, 2],
            der_tlv(0x30, &explicit(1, &der_tlv(0x04, &expected_nonce))),
        ));
    let issuer = Issuer::new(intermediate.params.clone(), &intermediate.key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let leaf = Signer {
        cert: leaf_cert,
        params: leaf_params,
        key: leaf_key,
    };

    // Genuine 2-cert x5c [credCert, intermediate] anchored by out-of-band Apple root DER.
    let obj_b64 = build_apple_attestation_object("apple-appattest", &auth_data, &[&leaf, &intermediate]);
    let root_der = vec![root.cert.der().to_vec()];
    let allowed = vec![app_id.to_owned()];

    let out = super::apple::verify_apple_app_attest_with_config(
        &leaf_spki,
        &nonce,
        HardwareKeyBacking::SecureEnclave,
        Some(&obj_b64),
        &root_der,
        &allowed,
        false,
    )
    .unwrap();
    assert_eq!(out.status, HardwareKeyAttestationStatus::Verified);
    assert_eq!(out.format.as_deref(), Some("apple_app_attest"));
    let details = out.details.unwrap();
    assert_eq!(details["verified"], true);
    assert_eq!(details["environment"], "production");
    assert_eq!(details["app_id"], app_id);
    assert_eq!(details["root_spki_sha256"], root_pin(&root));

    // Wrong backing is rejected.
    assert_refused(
        super::apple::verify_apple_app_attest_with_config(
            &leaf_spki,
            &nonce,
            HardwareKeyBacking::Tpm,
            Some(&obj_b64),
            &root_der,
            &allowed,
            false,
        ),
        "secure_enclave",
    );

    // Wrong nonce is rejected.
    assert_refused(
        super::apple::verify_apple_app_attest_with_config(
            &leaf_spki,
            &"b".repeat(64),
            HardwareKeyBacking::SecureEnclave,
            Some(&obj_b64),
            &root_der,
            &allowed,
            false,
        ),
        "nonce mismatch",
    );

    // Wrong App ID is rejected.
    assert_refused(
        super::apple::verify_apple_app_attest_with_config(
            &leaf_spki,
            &nonce,
            HardwareKeyBacking::SecureEnclave,
            Some(&obj_b64),
            &root_der,
            &["TEAM.other.app".to_owned()],
            false,
        ),
        "rpIdHash",
    );

    // Untrusted root is rejected.
    let other_root = Signer::root();
    assert_refused(
        super::apple::verify_apple_app_attest_with_config(
            &leaf_spki,
            &nonce,
            HardwareKeyBacking::SecureEnclave,
            Some(&obj_b64),
            &[other_root.cert.der().to_vec()],
            &allowed,
            false,
        ),
        "untrusted attestation root",
    );

    // Non-zero signCount is rejected.
    let bad_ctr_auth = build_apple_auth_data(app_id, 0x41, 1, &prod_aaguid, cred_id.as_slice());
    let bad_ctr_leaf = apple_leaf_with_nonce(&intermediate, &nonce_digest(&bad_ctr_auth));
    let bad_ctr_spki = bad_ctr_leaf.spki();
    let bad_ctr_obj =
        build_apple_attestation_object("apple-appattest", &bad_ctr_auth, &[&bad_ctr_leaf, &intermediate]);
    assert_refused(
        super::apple::verify_apple_app_attest_with_config(
            &bad_ctr_spki,
            &nonce,
            HardwareKeyBacking::SecureEnclave,
            Some(&bad_ctr_obj),
            &root_der,
            &allowed,
            false,
        ),
        "signCount",
    );

    // Development AAGUID rejected unless allow_dev = true.
    let dev_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let dev_tmp = params("tmp2", None, false).self_signed(&dev_key).unwrap();
    let (_, dev_parsed) = x509_parser::parse_x509_certificate(dev_tmp.der()).unwrap();
    let dev_spki = dev_parsed.public_key().raw.to_vec();
    let dev_cred_id = Sha256::digest(&dev_spki[26..91]);
    let dev_auth = build_apple_auth_data(app_id, 0x41, 0, b"appattestdevelop", dev_cred_id.as_slice());
    let mut dev_leaf_params = params("Apple Dev Key", None, false);
    dev_leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 840, 113635, 100, 8, 2],
            der_tlv(0x30, &explicit(1, &der_tlv(0x04, &nonce_digest(&dev_auth)))),
        ));
    let dev_leaf = Signer {
        cert: dev_leaf_params.clone().signed_by(&dev_key, &issuer).unwrap(),
        params: dev_leaf_params,
        key: dev_key,
    };
    let dev_obj = build_apple_attestation_object("apple-appattest", &dev_auth, &[&dev_leaf, &intermediate]);
    assert_refused(
        super::apple::verify_apple_app_attest_with_config(
            &dev_spki,
            &nonce,
            HardwareKeyBacking::SecureEnclave,
            Some(&dev_obj),
            &root_der,
            &allowed,
            false,
        ),
        "development environment",
    );
    let dev_out = super::apple::verify_apple_app_attest_with_config(
        &dev_spki,
        &nonce,
        HardwareKeyBacking::SecureEnclave,
        Some(&dev_obj),
        &root_der,
        &allowed,
        true,
    )
    .unwrap();
    assert_eq!(dev_out.details.unwrap()["environment"], "development");
}

/// Parameters of a TPM Attestation Key certificate: the TCG AK extended key usage and the
/// digitalSignature key usage.
fn ak_params(name: &str) -> CertificateParams {
    let mut params = params(name, None, false);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::Other(vec![
        2, 23, 133, 8, 3,
    ])];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params
}

fn build_tpm_pub_area(attrs: u32, x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0023u16.to_be_bytes()); // TPM_ALG_ECC
    out.extend_from_slice(&0x000Bu16.to_be_bytes()); // TPM_ALG_SHA256
    out.extend_from_slice(&attrs.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // authPolicy empty
    out.extend_from_slice(&0x0010u16.to_be_bytes()); // NULL symmetric
    out.extend_from_slice(&0x0018u16.to_be_bytes()); // ECDSA
    out.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA256
    out.extend_from_slice(&0x0003u16.to_be_bytes()); // NIST P-256
    out.extend_from_slice(&0x0010u16.to_be_bytes()); // NULL KDF
    out.extend_from_slice(&(x.len() as u16).to_be_bytes());
    out.extend_from_slice(x);
    out.extend_from_slice(&(y.len() as u16).to_be_bytes());
    out.extend_from_slice(y);
    out
}

fn build_tpms_attest_certify(extra_data: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xFF54_4347u32.to_be_bytes()); // TPM_GENERATED_VALUE
    out.extend_from_slice(&0x8017u16.to_be_bytes()); // TPM_ST_ATTEST_CERTIFY
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(b"akqn");
    out.extend_from_slice(&(extra_data.len() as u16).to_be_bytes());
    out.extend_from_slice(extra_data);
    out.extend_from_slice(&[0u8; 17]); // clockInfo
    out.extend_from_slice(&0x0001_0002_0003_0004u64.to_be_bytes()); // firmwareVersion
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(b"objq");
    out
}

fn build_tpm_cbor(cert_info: &[u8], sig: &[u8], pub_area: &[u8]) -> String {
    build_tpm_cbor_with_ak(cert_info, sig, pub_area, None)
}

fn build_tpm_cbor_with_ak(
    cert_info: &[u8],
    sig: &[u8],
    pub_area: &[u8],
    ak_pub_area: Option<&[u8]>,
) -> String {
    let mut map = std::collections::BTreeMap::new();
    if let Some(ak) = ak_pub_area {
        map.insert(
            serde_cbor::Value::Text("akPubArea".into()),
            serde_cbor::Value::Bytes(ak.to_vec()),
        );
    }
    map.insert(
        serde_cbor::Value::Text("ver".into()),
        serde_cbor::Value::Text("2.0".into()),
    );
    map.insert(
        serde_cbor::Value::Text("certInfo".into()),
        serde_cbor::Value::Bytes(cert_info.to_vec()),
    );
    map.insert(
        serde_cbor::Value::Text("sig".into()),
        serde_cbor::Value::Bytes(sig.to_vec()),
    );
    map.insert(
        serde_cbor::Value::Text("pubArea".into()),
        serde_cbor::Value::Bytes(pub_area.to_vec()),
    );
    BASE64.encode(serde_cbor::to_vec(&serde_cbor::Value::Map(map)).unwrap())
}

#[test]
fn tpm2_certify_verifies_ecdsa_and_rsa_ak_chains_and_enforces_security_checks() {
    use p256::ecdsa::signature::Signer as _;
    use rsa::{
        Pkcs1v15Sign, Pss, RsaPrivateKey,
        pkcs8::{EncodePrivateKey, LineEnding},
        sha2::Digest as _,
    };
    use sha2::{Digest, Sha256};

    let root = Signer::root();
    let ak_ec = root.sign(ak_params("TPM ECDSA AK"));

    let attested_sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let attested_spki = p256::pkcs8::EncodePublicKey::to_public_key_der(attested_sk.verifying_key())
        .unwrap()
        .as_bytes()
        .to_vec();
    let attrs = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 18); // FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | SIGN_ENCRYPT
    let pub_area = build_tpm_pub_area(attrs, &attested_spki[27..59], &attested_spki[59..91]);
    let mut name = vec![0x00, 0x0B];
    name.extend_from_slice(&Sha256::digest(&pub_area));

    let nonce = challenge();
    let extra_data = Sha256::digest(nonce.as_bytes());
    let cert_info = build_tpms_attest_certify(extra_data.as_slice(), &name);

    // Sign certInfo with ak_ec's P-256 key.
    let ak_sk = p256::SecretKey::from_sec1_pem(&ak_ec.key.serialize_pem())
        .or_else(|_| p256::pkcs8::DecodePrivateKey::from_pkcs8_pem(&ak_ec.key.serialize_pem()))
        .unwrap();
    let ak_signing = p256::ecdsa::SigningKey::from(ak_sk);
    let sig_fixed: p256::ecdsa::Signature = ak_signing.sign(&cert_info);
    let sig_bytes_raw = sig_fixed.to_bytes();
    let mut tpm_sig_ec = Vec::new();
    tpm_sig_ec.extend_from_slice(&0x0018u16.to_be_bytes());
    tpm_sig_ec.extend_from_slice(&0x000Bu16.to_be_bytes());
    tpm_sig_ec.extend_from_slice(&32u16.to_be_bytes());
    tpm_sig_ec.extend_from_slice(&sig_bytes_raw[..32]);
    tpm_sig_ec.extend_from_slice(&32u16.to_be_bytes());
    tpm_sig_ec.extend_from_slice(&sig_bytes_raw[32..64]);

    let store = super::tpm::TpmTrustStore {
        root_ders: vec![root.cert.der().to_vec()],
        root_spki_sha256: vec![root_pin(&root)],
    };
    let certs_b64 = vec![
        BASE64.encode(ak_ec.cert.der()),
        BASE64.encode(root.cert.der()),
    ];
    let obj_b64 = build_tpm_cbor(&cert_info, &tpm_sig_ec, &pub_area);

    let out = super::tpm::verify_tpm2_certify_with_store(
        &attested_spki,
        &nonce,
        HardwareKeyBacking::Tpm,
        &certs_b64,
        Some(&obj_b64),
        &store,
    )
    .unwrap();
    assert_eq!(out.status, HardwareKeyAttestationStatus::Verified);
    assert_eq!(out.format.as_deref(), Some("tpm2_certify"));
    assert_eq!(out.details.unwrap()["verified"], true);

    // Attack: any other certificate the same CA issued (a user, server or VPN certificate,
    // without the TCG AK extended key usage) used to be accepted as the AK, so a software key
    // signed by its holder showed as "verified". It is refused now.
    let not_ak = root.sign(params("Ordinary enterprise certificate", None, false));
    let not_ak_signing = p256::ecdsa::SigningKey::from(
        p256::SecretKey::from_sec1_pem(&not_ak.key.serialize_pem())
            .or_else(|_| {
                p256::pkcs8::DecodePrivateKey::from_pkcs8_pem(&not_ak.key.serialize_pem())
            })
            .unwrap(),
    );
    let forged: p256::ecdsa::Signature = not_ak_signing.sign(&cert_info);
    let forged_raw = forged.to_bytes();
    let mut forged_sig = vec![0x00, 0x18, 0x00, 0x0B, 0x00, 32];
    forged_sig.extend_from_slice(&forged_raw[..32]);
    forged_sig.extend_from_slice(&[0x00, 32]);
    forged_sig.extend_from_slice(&forged_raw[32..64]);
    let forged_obj = build_tpm_cbor(&cert_info, &forged_sig, &pub_area);
    assert_refused(
        super::tpm::verify_tpm2_certify_with_store(
            &attested_spki,
            &nonce,
            HardwareKeyBacking::Tpm,
            &[BASE64.encode(not_ak.cert.der())],
            Some(&forged_obj),
            &store,
        ),
        "Attestation Key certificate",
    );

    // With the AK's TPMT_PUBLIC: it must be a restricted fixedTPM signing key matching the
    // certificate.
    let ak_spki = ak_ec.spki();
    let ak_attrs = attrs | (1 << 16); // + RESTRICTED
    let ak_pub = build_tpm_pub_area(ak_attrs, &ak_spki[27..59], &ak_spki[59..91]);
    let with_ak = build_tpm_cbor_with_ak(&cert_info, &tpm_sig_ec, &pub_area, Some(&ak_pub));
    let out = super::tpm::verify_tpm2_certify_with_store(
        &attested_spki,
        &nonce,
        HardwareKeyBacking::Tpm,
        &certs_b64,
        Some(&with_ak),
        &store,
    )
    .unwrap();
    assert_eq!(out.details.unwrap()["ak_public_verified"], true);
    let unrestricted = build_tpm_pub_area(attrs, &ak_spki[27..59], &ak_spki[59..91]);
    assert_refused(
        super::tpm::verify_tpm2_certify_with_store(
            &attested_spki,
            &nonce,
            HardwareKeyBacking::Tpm,
            &certs_b64,
            Some(&build_tpm_cbor_with_ak(
                &cert_info,
                &tpm_sig_ec,
                &pub_area,
                Some(&unrestricted),
            )),
            &store,
        ),
        "restricted",
    );
    let other_key = build_tpm_pub_area(ak_attrs, &attested_spki[27..59], &attested_spki[59..91]);
    assert_refused(
        super::tpm::verify_tpm2_certify_with_store(
            &attested_spki,
            &nonce,
            HardwareKeyBacking::Tpm,
            &certs_b64,
            Some(&build_tpm_cbor_with_ak(
                &cert_info,
                &tpm_sig_ec,
                &pub_area,
                Some(&other_key),
            )),
            &store,
        ),
        "does not match the AK certificate",
    );

    // An unverifiable attestation does not fail registration: no roots are configured in this
    // process, so the key is recorded as reported, with the reason.
    let attestation = HardwareKeyAttestation {
        format: "tpm2_certify".into(),
        certificate_chain_b64: certs_b64.clone(),
        attestation_object_b64: Some(obj_b64.clone()),
    };
    let reported = super::verify_attestation(
        &attested_spki,
        &nonce,
        HardwareKeyBacking::Tpm,
        Some(&attestation),
    )
    .expect("an unverifiable TPM attestation is not an error");
    assert_eq!(reported.status, HardwareKeyAttestationStatus::Reported);
    let details = reported.details.unwrap();
    assert_eq!(details["verified"], false);
    assert!(
        details["unverified_reason"]
            .as_str()
            .unwrap()
            .contains("no trusted TPM")
    );

    // PEM parser extracts root CA cleanly.
    let pem_certs = super::tpm::parse_pem_certs(&root.cert.pem()).unwrap();
    assert_eq!(pem_certs, vec![root.cert.der().to_vec()]);

    // Unconfigured TPM store fails closed.
    assert_refused(
        super::tpm::verify_tpm2_certify_with_store(
            &attested_spki,
            &nonce,
            HardwareKeyBacking::Tpm,
            &certs_b64,
            Some(&obj_b64),
            &super::tpm::TpmTrustStore::default(),
        ),
        "no trusted TPM",
    );

    // Exportable / missing FIXED_TPM attribute fails.
    let weak_pub = build_tpm_pub_area(1 << 18, &attested_spki[27..59], &attested_spki[59..91]);
    let mut weak_name = vec![0x00, 0x0B];
    weak_name.extend_from_slice(&Sha256::digest(&weak_pub));
    let weak_cert_info = build_tpms_attest_certify(extra_data.as_slice(), &weak_name);
    let weak_sig: p256::ecdsa::Signature = ak_signing.sign(&weak_cert_info);
    let weak_raw = weak_sig.to_bytes();
    let mut weak_tpm_sig = vec![0x00, 0x18, 0x00, 0x0B, 0x00, 32];
    weak_tpm_sig.extend_from_slice(&weak_raw[..32]);
    weak_tpm_sig.extend_from_slice(&[0x00, 32]);
    weak_tpm_sig.extend_from_slice(&weak_raw[32..64]);
    let weak_obj = build_tpm_cbor(&weak_cert_info, &weak_tpm_sig, &weak_pub);
    assert_refused(
        super::tpm::verify_tpm2_certify_with_store(
            &attested_spki,
            &nonce,
            HardwareKeyBacking::Tpm,
            &certs_b64,
            Some(&weak_obj),
            &store,
        ),
        "attributes",
    );

    // RSASSA and RSAPSS AK certs also verify cleanly.
    let rsa_priv = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    let rsa_pem = rsa_priv.to_pkcs8_pem(LineEnding::LF).unwrap();
    let rsa_kp = KeyPair::from_pem(rsa_pem.as_str()).unwrap();
    let ak_rsa_params = ak_params("TPM RSA AK");
    let root_issuer = Issuer::new(root.params.clone(), &root.key);
    let ak_rsa_cert = ak_rsa_params.signed_by(&rsa_kp, &root_issuer).unwrap();
    let rsa_certs = vec![BASE64.encode(ak_rsa_cert.der())];
    let cert_info_digest = rsa::sha2::Sha256::digest(&cert_info);

    let rsassa_sig = rsa_priv
        .sign_with_rng(
            &mut rand::rngs::OsRng,
            Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
            cert_info_digest.as_slice(),
        )
        .unwrap();
    let mut tpm_sig_rsassa = vec![0x00, 0x14, 0x00, 0x0B];
    tpm_sig_rsassa.extend_from_slice(&(rsassa_sig.len() as u16).to_be_bytes());
    tpm_sig_rsassa.extend_from_slice(&rsassa_sig);
    let obj_rsassa = build_tpm_cbor(&cert_info, &tpm_sig_rsassa, &pub_area);
    super::tpm::verify_tpm2_certify_with_store(
        &attested_spki,
        &nonce,
        HardwareKeyBacking::Tpm,
        &rsa_certs,
        Some(&obj_rsassa),
        &store,
    )
    .unwrap();

    let rsapss_sig = rsa_priv
        .sign_with_rng(
            &mut rand::rngs::OsRng,
            Pss::new::<rsa::sha2::Sha256>(),
            cert_info_digest.as_slice(),
        )
        .unwrap();
    let mut tpm_sig_rsapss = vec![0x00, 0x16, 0x00, 0x0B];
    tpm_sig_rsapss.extend_from_slice(&(rsapss_sig.len() as u16).to_be_bytes());
    tpm_sig_rsapss.extend_from_slice(&rsapss_sig);
    let obj_rsapss = build_tpm_cbor(&cert_info, &tpm_sig_rsapss, &pub_area);
    super::tpm::verify_tpm2_certify_with_store(
        &attested_spki,
        &nonce,
        HardwareKeyBacking::Tpm,
        &rsa_certs,
        Some(&obj_rsapss),
        &store,
    )
    .unwrap();
}
