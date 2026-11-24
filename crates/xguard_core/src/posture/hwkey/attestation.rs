//! Platform hardware key attestation parsing and verification (Wave B).
//!
//! - Android Key Attestation (`android_key_attestation`): validates the X.509 chain, leaf
//!   public key, validity windows, KeyDescription extension (`1.3.6.1.4.1.11129.2.1.17`)
//!   challenge + security level (`TEE` = 1, `StrongBox` = 2), and pins the root SPKI against
//!   Google's Hardware Attestation Roots (`android.googleapis.com/attestation/root`).
//! - TPM EK certificates (`tpm_ek_cert`) and Apple App Attest (`apple_app_attest`): parsed and
//!   recorded cleanly with status `Reported` until vendor CA roots are enabled.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_cbor::Value as CborValue;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use x509_parser::{
    der_parser::oid::Oid,
    prelude::{ASN1Time, FromDer, X509Certificate},
};
use xguard_common::db::models::device_hardware_key::{
    HardwareKeyAttestationStatus, HardwareKeyBacking,
};
use xguard_proto::client_types::HardwareKeyAttestation;

use super::{HwKeyError, hex_lower, spki_fingerprint};
use crate::sso::constant_time_eq;

const MAX_ATTESTATION_CERTS: usize = 8;
const MAX_CERT_DER_LEN: usize = 16 * 1024;
const MAX_CERT_B64_LEN: usize = 24 * 1024;
const MAX_ATTEST_OBJ_B64_LEN: usize = 48 * 1024;
const MAX_ATTEST_OBJ_LEN: usize = 32 * 1024;

/// OID `1.3.6.1.4.1.11129.2.1.17` (Android Key Attestation extension).
const ANDROID_KEY_ATTESTATION_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17];

/// SHA-256 digests of Google's active Hardware Attestation Root SPKIs
/// (retrieved from https://android.googleapis.com/attestation/root).
pub const GOOGLE_HARDWARE_ATTESTATION_ROOT_SPKI_SHA256: &[&str] = &[
    // serialNumber=f92009e853b6b045 (RSA-4096 root)
    "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
    // CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US (ECDSA P-384 RKP root)
    "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationOutcome {
    pub status: HardwareKeyAttestationStatus,
    pub format: Option<String>,
    pub details: Option<Value>,
}

/// Verifies an optional hardware attestation against pinned production roots.
pub fn verify_attestation(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    attestation: Option<&HardwareKeyAttestation>,
) -> Result<AttestationOutcome, HwKeyError> {
    verify_attestation_with_roots(
        spki_der,
        nonce,
        backing,
        attestation,
        GOOGLE_HARDWARE_ATTESTATION_ROOT_SPKI_SHA256,
    )
}

/// Same as [`verify_attestation`], parameterized over trusted root SPKI SHA-256 hex strings
/// so tests can supply ephemeral CA chains.
pub fn verify_attestation_with_roots(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    attestation: Option<&HardwareKeyAttestation>,
    trusted_android_roots: &[&str],
) -> Result<AttestationOutcome, HwKeyError> {
    let Some(att) = attestation else {
        return Ok(AttestationOutcome {
            status: HardwareKeyAttestationStatus::Reported,
            format: None,
            details: None,
        });
    };
    let fmt = att.format.trim();
    match fmt {
        "android_key_attestation" => verify_android_attestation(
            spki_der,
            nonce,
            backing,
            &att.certificate_chain_b64,
            trusted_android_roots,
        ),
        "tpm_ek_cert" => parse_tpm_ek_cert(&att.certificate_chain_b64),
        "apple_app_attest" => parse_apple_app_attest(att.attestation_object_b64.as_deref()),
        "" => Err(HwKeyError::InvalidAttestation(
            "attestation format must not be empty".into(),
        )),
        other => Err(HwKeyError::InvalidAttestation(format!(
            "unsupported attestation format '{other}'"
        ))),
    }
}

fn decode_cert_chain(certs_b64: &[String]) -> Result<Vec<Vec<u8>>, HwKeyError> {
    if certs_b64.is_empty() || certs_b64.len() > MAX_ATTESTATION_CERTS {
        return Err(HwKeyError::InvalidAttestation(
            "certificate chain length out of range".into(),
        ));
    }
    let mut ders = Vec::with_capacity(certs_b64.len());
    for entry in certs_b64 {
        if entry.is_empty() || entry.len() > MAX_CERT_B64_LEN {
            return Err(HwKeyError::InvalidAttestation(
                "certificate entry too large".into(),
            ));
        }
        let raw = BASE64
            .decode(entry.trim())
            .map_err(|_| HwKeyError::InvalidAttestation("invalid certificate base64".into()))?;
        if raw.len() > MAX_CERT_DER_LEN {
            return Err(HwKeyError::InvalidAttestation(
                "certificate DER exceeds 16 KiB".into(),
            ));
        }
        ders.push(raw);
    }
    Ok(ders)
}

fn verify_android_attestation(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    certs_b64: &[String],
    trusted_roots: &[&str],
) -> Result<AttestationOutcome, HwKeyError> {
    if !matches!(
        backing,
        HardwareKeyBacking::Tee | HardwareKeyBacking::Strongbox
    ) {
        return Err(HwKeyError::InvalidAttestation(
            "android_key_attestation requires TEE or StrongBox backing".into(),
        ));
    }
    let ders = decode_cert_chain(certs_b64)?;
    if ders.len() < 2 {
        return Err(HwKeyError::InvalidAttestation(
            "android key attestation requires at least 2 certificates".into(),
        ));
    }
    let mut parsed: Vec<X509Certificate<'_>> = Vec::with_capacity(ders.len());
    for der in &ders {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|_| HwKeyError::InvalidAttestation("malformed X.509 certificate".into()))?;
        parsed.push(cert);
    }

    let now = ASN1Time::now();
    for (idx, cert) in parsed.iter().enumerate() {
        if !cert.validity().is_valid_at(now) {
            return Err(HwKeyError::InvalidAttestation(format!(
                "certificate {idx} is expired or not yet valid"
            )));
        }
        if idx + 1 < parsed.len() {
            let issuer = &parsed[idx + 1];
            if cert.issuer() != issuer.subject() {
                return Err(HwKeyError::InvalidAttestation(format!(
                    "certificate {idx} issuer does not match parent subject"
                )));
            }
            cert.verify_signature(Some(issuer.public_key())).map_err(|_| {
                HwKeyError::InvalidAttestation(format!(
                    "certificate {idx} signature verification failed"
                ))
            })?;
        }
    }

    let leaf = &parsed[0];
    if leaf.public_key().raw != spki_der {
        return Err(HwKeyError::InvalidAttestation(
            "leaf certificate public key does not match registered key".into(),
        ));
    }

    let oid = Oid::from(ANDROID_KEY_ATTESTATION_OID)
        .map_err(|_| HwKeyError::InvalidAttestation("invalid OID".into()))?;
    let ext = leaf
        .get_extension_unique(&oid)
        .map_err(|_| HwKeyError::InvalidAttestation("duplicate key attestation extension".into()))?
        .ok_or_else(|| {
            HwKeyError::InvalidAttestation("missing Android Key Attestation extension".into())
        })?;
    let key_desc = parse_android_key_description(ext.value)?;
    if !constant_time_eq(&key_desc.challenge, nonce.as_bytes()) {
        return Err(HwKeyError::InvalidAttestation(
            "attestation challenge does not match nonce".into(),
        ));
    }
    let min_level = match backing {
        HardwareKeyBacking::Strongbox => 2,
        HardwareKeyBacking::Tee => 1,
        _ => unreachable!(),
    };
    if key_desc.attestation_security_level < min_level
        || key_desc.keymaster_security_level < min_level
    {
        return Err(HwKeyError::InvalidAttestation(format!(
            "security level (att={}, km={}) does not meet backing {}",
            key_desc.attestation_security_level,
            key_desc.keymaster_security_level,
            backing.as_str()
        )));
    }

    let root = parsed.last().expect("non-empty chain");
    root.verify_signature(Some(root.public_key())).map_err(|_| {
        HwKeyError::InvalidAttestation("root self-signature verification failed".into())
    })?;
    let root_spki_fp = spki_fingerprint(root.public_key().raw);
    let root_pinned = trusted_roots
        .iter()
        .any(|pinned| constant_time_eq(pinned.as_bytes(), root_spki_fp.as_bytes()));
    let status = if root_pinned {
        HardwareKeyAttestationStatus::Verified
    } else {
        return Err(HwKeyError::InvalidAttestation(format!(
            "untrusted attestation root {root_spki_fp}"
        )));
    };

    Ok(AttestationOutcome {
        status,
        format: Some("android_key_attestation".into()),
        details: Some(json!({
            "attestation_version": key_desc.attestation_version,
            "attestation_security_level": key_desc.attestation_security_level,
            "keymaster_security_level": key_desc.keymaster_security_level,
            "root_spki_sha256": root_spki_fp,
            "chain_length": parsed.len(),
        })),
    })
}

fn parse_tpm_ek_cert(certs_b64: &[String]) -> Result<AttestationOutcome, HwKeyError> {
    let ders = decode_cert_chain(certs_b64)?;
    let (_, leaf) = X509Certificate::from_der(&ders[0])
        .map_err(|_| HwKeyError::InvalidAttestation("malformed TPM EK certificate".into()))?;
    let cert_sha256 = hex_lower(&Sha256::digest(&ders[0]));
    Ok(AttestationOutcome {
        status: HardwareKeyAttestationStatus::Reported,
        format: Some("tpm_ek_cert".into()),
        details: Some(json!({
            "subject": leaf.subject().to_string(),
            "issuer": leaf.issuer().to_string(),
            "serial_hex": leaf.raw_serial_as_string(),
            "cert_sha256": cert_sha256,
            "chain_length": ders.len(),
        })),
    })
}

fn parse_apple_app_attest(obj_b64: Option<&str>) -> Result<AttestationOutcome, HwKeyError> {
    let Some(obj_b64) = obj_b64 else {
        return Err(HwKeyError::InvalidAttestation(
            "apple_app_attest requires attestation_object_b64".into(),
        ));
    };
    if obj_b64.is_empty() || obj_b64.len() > MAX_ATTEST_OBJ_B64_LEN {
        return Err(HwKeyError::InvalidAttestation(
            "attestation object size out of range".into(),
        ));
    }
    let raw = BASE64
        .decode(obj_b64.trim())
        .map_err(|_| HwKeyError::InvalidAttestation("invalid attestation object base64".into()))?;
    if raw.len() > MAX_ATTEST_OBJ_LEN {
        return Err(HwKeyError::InvalidAttestation(
            "attestation object exceeds 32 KiB".into(),
        ));
    }
    let cbor: CborValue = serde_cbor::from_slice(&raw)
        .map_err(|_| HwKeyError::InvalidAttestation("malformed Apple App Attest CBOR".into()))?;
    let CborValue::Map(map) = cbor else {
        return Err(HwKeyError::InvalidAttestation(
            "Apple App Attest object must be a CBOR map".into(),
        ));
    };
    let mut fields = BTreeMap::new();
    for (k, v) in &map {
        if let CborValue::Text(key) = k {
            fields.insert(key.as_str(), v);
        }
    }
    let fmt = match fields.get("fmt") {
        Some(CborValue::Text(s)) => s.clone(),
        _ => {
            return Err(HwKeyError::InvalidAttestation(
                "Apple App Attest missing fmt".into(),
            ));
        }
    };
    if !fields.contains_key("attStmt") || !fields.contains_key("authData") {
        return Err(HwKeyError::InvalidAttestation(
            "Apple App Attest missing attStmt or authData".into(),
        ));
    }
    Ok(AttestationOutcome {
        status: HardwareKeyAttestationStatus::Reported,
        format: Some("apple_app_attest".into()),
        details: Some(json!({
            "fmt": fmt,
            "object_sha256": hex_lower(&Sha256::digest(&raw)),
        })),
    })
}

struct AndroidKeyDescription {
    attestation_version: i64,
    attestation_security_level: i64,
    keymaster_security_level: i64,
    challenge: Vec<u8>,
}

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), HwKeyError> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| HwKeyError::InvalidAttestation("truncated DER element".into()))?;
    let (&len_byte, rest) = rest
        .split_first()
        .ok_or_else(|| HwKeyError::InvalidAttestation("truncated DER length".into()))?;
    let (len, body_start) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return Err(HwKeyError::InvalidAttestation("invalid DER length".into()));
        }
        let mut val = 0usize;
        for &b in &rest[..count] {
            val = (val << 8) | usize::from(b);
        }
        (val, &rest[count..])
    };
    if body_start.len() < len {
        return Err(HwKeyError::InvalidAttestation("truncated DER value".into()));
    }
    Ok((tag, &body_start[..len], &body_start[len..]))
}

fn read_der_int(bytes: &[u8]) -> Result<i64, HwKeyError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(HwKeyError::InvalidAttestation("invalid DER integer".into()));
    }
    let mut val: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in bytes {
        val = (val << 8) | i64::from(b);
    }
    Ok(val)
}

/// Parses ASN.1 `KeyDescription` from the Android Key Attestation extension bytes.
///
/// `KeyDescription ::= SEQUENCE { attestationVersion INTEGER, attestationSecurityLevel ENUMERATED,
///   keymasterVersion INTEGER, keymasterSecurityLevel ENUMERATED, attestationChallenge OCTET STRING, ... }`
fn parse_android_key_description(ext_bytes: &[u8]) -> Result<AndroidKeyDescription, HwKeyError> {
    let (tag, mut seq, trailing) = read_tlv(ext_bytes)?;
    if tag != 0x30 || !trailing.is_empty() {
        return Err(HwKeyError::InvalidAttestation(
            "KeyDescription must be a DER SEQUENCE".into(),
        ));
    }
    let (t1, v1, r1) = read_tlv(seq)?;
    if t1 != 0x02 {
        return Err(HwKeyError::InvalidAttestation("expected attestationVersion".into()));
    }
    let attestation_version = read_der_int(v1)?;
    seq = r1;

    let (t2, v2, r2) = read_tlv(seq)?;
    if t2 != 0x0a {
        return Err(HwKeyError::InvalidAttestation("expected attestationSecurityLevel".into()));
    }
    let attestation_security_level = read_der_int(v2)?;
    seq = r2;

    let (t3, _v3, r3) = read_tlv(seq)?;
    if t3 != 0x02 {
        return Err(HwKeyError::InvalidAttestation("expected keymasterVersion".into()));
    }
    seq = r3;

    let (t4, v4, r4) = read_tlv(seq)?;
    if t4 != 0x0a {
        return Err(HwKeyError::InvalidAttestation("expected keymasterSecurityLevel".into()));
    }
    let keymaster_security_level = read_der_int(v4)?;
    seq = r4;

    let (t5, v5, _r5) = read_tlv(seq)?;
    if t5 != 0x04 {
        return Err(HwKeyError::InvalidAttestation("expected attestationChallenge".into()));
    }
    Ok(AndroidKeyDescription {
        attestation_version,
        attestation_security_level,
        keymaster_security_level,
        challenge: v5.to_vec(),
    })
}
