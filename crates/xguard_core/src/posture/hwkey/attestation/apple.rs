//! Apple App Attest verification (`apple_app_attest`) for iOS Secure Enclave hardware keys.
//!
//! Verifies:
//! - the CBOR attestation object structure (`fmt == "apple-appattest"`, `authData`, `attStmt.x5c`),
//! - the X.509 certificate chain (validity windows, non-CA leaf, CA pathConstraints + `keyCertSign`,
//!   and signature chaining up to Apple's official App Attestation Root CA),
//! - leaf public key matching the registered ECDSA P-256 key,
//! - Apple nonce extension (`1.2.840.113635.100.8.2`) equal to
//!   `SHA-256(authData || SHA-256(registration_nonce))`,
//! - `authData.rpIdHash` matching an allowed `<TeamID>.<BundleID>`, `AT` flag (`0x40`) set,
//!   `signCount == 0`, AAGUID matching production (`appattest\0...`) or development (when enabled),
//!   and `credentialId == SHA-256(0x04 || X || Y)`.

use std::{
    collections::BTreeMap,
    sync::{OnceLock, RwLock},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_cbor::Value as CborValue;
use serde_json::json;
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, X509Certificate};
use xguard_common::db::models::device_hardware_key::{
    HardwareKeyAttestationStatus, HardwareKeyBacking,
};

use super::{
    AttestationOutcome, MAX_ATTESTATION_CERTS, MAX_ATTEST_OBJ_B64_LEN, MAX_ATTEST_OBJ_LEN,
    MAX_CERT_DER_LEN, invalid, read_element, read_universal, same_p256_key, verify_x509_chain,
};
use crate::{
    posture::hwkey::{HwKeyError, hex_lower},
    sso::constant_time_eq,
};

/// Official Apple App Attestation Root CA PEM (`https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem`).
/// Subject: `CN=Apple App Attestation Root CA, O=Apple Inc., ST=California`
/// SPKI SHA-256: `1ae751fd29896d0f1f13fe226c063f445d40d8938acc6245c251ecc0679330bd`
const APPLE_APP_ATTEST_ROOT_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----";

pub const DEFAULT_APPLE_APP_IDS: &[&str] = &["82GZ7KN29J.local.xguard.mobile"];

/// OID `1.2.840.113635.100.8.2` (Apple App Attest nonce extension).
const APPLE_NONCE_OID: &[u64] = &[1, 2, 840, 113635, 100, 8, 2];

const AAGUID_PROD: &[u8; 16] = b"appattest\x00\x00\x00\x00\x00\x00\x00";
const AAGUID_DEV: &[u8; 16] = b"appattestdevelop";

#[derive(Clone, Debug)]
struct AppleConfig {
    app_ids: Vec<String>,
    allow_dev: bool,
}

static CONFIG: RwLock<Option<AppleConfig>> = RwLock::new(None);
static APPLE_ROOT_DER: OnceLock<Vec<u8>> = OnceLock::new();

/// Initializes runtime Apple App Attest configuration from CLI/environment settings.
pub fn init_config(app_ids: Vec<String>, allow_dev: bool) {
    let cleaned: Vec<String> = app_ids
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let app_ids = if cleaned.is_empty() {
        DEFAULT_APPLE_APP_IDS
            .iter()
            .map(|&s| s.to_owned())
            .collect()
    } else {
        cleaned
    };
    let mut guard = CONFIG
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Some(AppleConfig { app_ids, allow_dev });
}

fn current_config() -> AppleConfig {
    let guard = CONFIG
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match guard.as_ref() {
        Some(cfg) => cfg.clone(),
        None => AppleConfig {
            app_ids: DEFAULT_APPLE_APP_IDS
                .iter()
                .map(|&s| s.to_owned())
                .collect(),
            allow_dev: false,
        },
    }
}

/// Returns the DER-encoded embedded Apple App Attestation Root CA certificate.
pub fn apple_root_der() -> &'static [u8] {
    APPLE_ROOT_DER.get_or_init(|| {
        super::tpm::parse_pem_certs(APPLE_APP_ATTEST_ROOT_CA_PEM)
            .expect("embedded Apple App Attestation Root CA PEM must decode")
            .into_iter()
            .next()
            .expect("embedded Apple App Attestation Root CA missing")
    })
}

/// Verifies an Apple App Attest object using configured App IDs and Apple's embedded root CA.
pub fn verify_apple_app_attest(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    obj_b64: Option<&str>,
) -> Result<AttestationOutcome, HwKeyError> {
    let cfg = current_config();
    let root = apple_root_der().to_vec();
    verify_apple_app_attest_with_config(
        spki_der,
        nonce,
        backing,
        obj_b64,
        &[root],
        &cfg.app_ids,
        cfg.allow_dev,
    )
}

/// Parses Apple's `1.2.840.113635.100.8.2` DER extension (`SEQUENCE { [1] EXPLICIT OCTET STRING }`).
fn parse_apple_nonce_extension(bytes: &[u8]) -> Result<Vec<u8>, HwKeyError> {
    let (seq, trailing) = read_universal(bytes, 0x30, "Apple nonce extension SEQUENCE")?;
    if !trailing.is_empty() {
        return Err(invalid("trailing bytes after Apple nonce extension"));
    }
    let elem = read_element(seq)?;
    if !elem.rest.is_empty() || elem.class_bits != 0xa0 || elem.tag != 1 {
        return Err(invalid("expected [1] EXPLICIT tag in Apple nonce extension"));
    }
    let (nonce_bytes, inner_tail) = read_universal(elem.value, 0x04, "Apple nonce OCTET STRING")?;
    if !inner_tail.is_empty() || nonce_bytes.len() != 32 {
        return Err(invalid("Apple nonce extension must hold a 32-byte digest"));
    }
    Ok(nonce_bytes.to_vec())
}

/// Parameterized Apple App Attest verifier (used in production and unit tests with ephemeral roots).
pub fn verify_apple_app_attest_with_config(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    obj_b64: Option<&str>,
    trusted_root_ders: &[Vec<u8>],
    allowed_app_ids: &[String],
    allow_dev: bool,
) -> Result<AttestationOutcome, HwKeyError> {
    if backing != HardwareKeyBacking::SecureEnclave {
        return Err(invalid("apple_app_attest requires secure_enclave backing"));
    }
    let Some(obj_b64) = obj_b64 else {
        return Err(invalid("apple_app_attest requires attestation_object_b64"));
    };
    if obj_b64.is_empty() || obj_b64.len() > MAX_ATTEST_OBJ_B64_LEN {
        return Err(invalid("attestation object size out of range"));
    }
    let raw = BASE64
        .decode(obj_b64.trim())
        .map_err(|_| invalid("invalid attestation object base64"))?;
    if raw.len() > MAX_ATTEST_OBJ_LEN {
        return Err(invalid("attestation object exceeds 32 KiB"));
    }

    let cbor: CborValue =
        serde_cbor::from_slice(&raw).map_err(|_| invalid("malformed Apple App Attest CBOR"))?;
    let CborValue::Map(map) = cbor else {
        return Err(invalid("Apple App Attest object must be a CBOR map"));
    };
    let mut fields = BTreeMap::new();
    for (k, v) in &map {
        if let CborValue::Text(key) = k {
            fields.insert(key.as_str(), v);
        }
    }

    let fmt = match fields.get("fmt") {
        Some(CborValue::Text(s)) if s == "apple-appattest" => s.as_str(),
        Some(CborValue::Text(other)) => {
            return Err(invalid(format!(
                "unexpected Apple App Attest fmt '{other}'"
            )));
        }
        _ => return Err(invalid("Apple App Attest missing fmt")),
    };

    let auth_data = match fields.get("authData") {
        Some(CborValue::Bytes(bytes)) => bytes.as_slice(),
        _ => return Err(invalid("Apple App Attest missing authData bytes")),
    };
    if auth_data.len() < 87 {
        return Err(invalid("Apple App Attest authData is truncated"));
    }

    let att_stmt = match fields.get("attStmt") {
        Some(CborValue::Map(m)) => m,
        _ => return Err(invalid("Apple App Attest missing attStmt map")),
    };
    let x5c_val = att_stmt
        .iter()
        .find_map(|(k, v)| matches!(k, CborValue::Text(s) if s == "x5c").then_some(v))
        .ok_or_else(|| invalid("Apple App Attest attStmt missing x5c"))?;
    let CborValue::Array(x5c_items) = x5c_val else {
        return Err(invalid("Apple App Attest x5c must be a CBOR array"));
    };
    if x5c_items.len() < 2 || x5c_items.len() > MAX_ATTESTATION_CERTS {
        return Err(invalid(
            "Apple App Attest x5c certificate chain length out of range",
        ));
    }
    let mut x5c_ders = Vec::with_capacity(x5c_items.len());
    for item in x5c_items {
        let CborValue::Bytes(cert_der) = item else {
            return Err(invalid("Apple App Attest x5c entries must be byte strings"));
        };
        if cert_der.is_empty() || cert_der.len() > MAX_CERT_DER_LEN {
            return Err(invalid("Apple App Attest certificate DER length out of range"));
        }
        x5c_ders.push(cert_der.clone());
    }

    let verified_chain = verify_x509_chain(&x5c_ders, &[], trusted_root_ders, true)?;
    let (_, leaf) =
        X509Certificate::from_der(&x5c_ders[0])
            .map_err(|_| invalid("malformed Apple App Attest leaf certificate"))?;
    if !same_p256_key(leaf.public_key().raw, spki_der) {
        return Err(invalid(
            "Apple App Attest leaf public key does not match registered key",
        ));
    }

    let nonce_oid = x509_parser::der_parser::oid::Oid::from(APPLE_NONCE_OID)
        .map_err(|_| invalid("invalid Apple nonce OID"))?;
    let nonce_ext = leaf
        .get_extension_unique(&nonce_oid)
        .map_err(|_| invalid("duplicate Apple App Attest nonce extension"))?
        .ok_or_else(|| invalid("missing Apple App Attest nonce extension"))?;
    let cert_nonce = parse_apple_nonce_extension(nonce_ext.value)?;

    let client_data_hash = Sha256::digest(nonce.as_bytes());
    let mut nonce_input = Vec::with_capacity(auth_data.len() + 32);
    nonce_input.extend_from_slice(auth_data);
    nonce_input.extend_from_slice(&client_data_hash);
    let expected_nonce = Sha256::digest(&nonce_input);
    if !constant_time_eq(&cert_nonce, expected_nonce.as_slice()) {
        return Err(invalid("Apple App Attest challenge nonce mismatch"));
    }

    // Parse WebAuthn authenticatorData:
    // rpIdHash (32) || flags (1) || signCount (4) || aaguid (16) || credIdLen (2) || credId (32)
    let rp_id_hash = &auth_data[..32];
    let matched_app_id = allowed_app_ids
        .iter()
        .find(|app_id| {
            let candidate_hash = Sha256::digest(app_id.as_bytes());
            constant_time_eq(rp_id_hash, candidate_hash.as_slice())
        })
        .cloned()
        .ok_or_else(|| invalid("Apple App Attest rpIdHash does not match an allowed App ID"))?;

    let flags = auth_data[32];
    if (flags & 0x40) == 0 {
        return Err(invalid(
            "Apple App Attest authData missing attested credential data",
        ));
    }
    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if sign_count != 0 {
        return Err(invalid("Apple App Attest initial signCount must be zero"));
    }

    let aaguid = &auth_data[37..53];
    let environment = if constant_time_eq(aaguid, AAGUID_PROD) {
        "production"
    } else if allow_dev && constant_time_eq(aaguid, AAGUID_DEV) {
        "development"
    } else if constant_time_eq(aaguid, AAGUID_DEV) {
        return Err(invalid(
            "Apple App Attest development environment is not enabled",
        ));
    } else {
        return Err(invalid("unrecognized Apple App Attest AAGUID"));
    };

    let cred_id_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    if cred_id_len != 32 || auth_data.len() < 55 + cred_id_len {
        return Err(invalid("Apple App Attest credentialId length must be 32"));
    }
    let cred_id = &auth_data[55..87];
    if spki_der.len() != 91 || spki_der[26] != 0x04 {
        return Err(invalid("expected canonical 91-byte P-256 SPKI"));
    }
    let expected_key_id = Sha256::digest(&spki_der[26..91]);
    if !constant_time_eq(cred_id, expected_key_id.as_slice()) {
        return Err(invalid(
            "Apple App Attest credentialId does not match registered key",
        ));
    }

    Ok(AttestationOutcome {
        status: HardwareKeyAttestationStatus::Verified,
        format: Some("apple_app_attest".into()),
        details: Some(json!({
            "fmt": fmt,
            "environment": environment,
            "app_id": matched_app_id,
            "rp_id_hash": hex_lower(rp_id_hash),
            "root_spki_sha256": verified_chain.root_spki_sha256,
            "chain_length": x5c_ders.len(),
            "cert_serials": verified_chain.cert_serials,
            "object_sha256": hex_lower(&Sha256::digest(&raw)),
            "verified": true,
        })),
    })
}
