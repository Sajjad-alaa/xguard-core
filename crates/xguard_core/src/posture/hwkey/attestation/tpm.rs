//! TPM 2.0 platform attestation verification (`tpm2_certify` and `tpm_ek_cert`).
//!
//! `tpm2_certify` verifies:
//! 1. The X.509 Attestation Key (AK) / EK certificate chain up to an admin-configured TPM root
//!    CA (PEM bundle or SPKI SHA-256 pin; fails closed when no trusted root matches).
//! 2. CBOR attestation envelope `{ "ver": "2.0", "certInfo": bytes, "sig": bytes, "pubArea": bytes }`.
//! 3. `pubArea` (`TPMT_PUBLIC`): ECC NIST P-256 signing key (`FIXED_TPM | FIXED_PARENT |
//!    SENSITIVE_DATA_ORIGIN | SIGN_ENCRYPT`, never `DECRYPT`), matching the registered SPKI key.
//! 4. `certInfo` (`TPMS_ATTEST`): `TPM_GENERATED_VALUE`, `TPM_ST_ATTEST_CERTIFY`, `extraData ==
//!    SHA-256(challenge_nonce)`, and `certifyInfo.name == 0x000B || SHA-256(pubArea)`.
//! 5. `sig` (`TPMT_SIGNATURE`): cryptographic signature (`ECDSA-SHA256`, `RSASSA-SHA256`, or
//!    `RSAPSS-SHA256`) over raw `certInfo` verified with the leaf AK certificate public key.
//! 6. The leaf is an Attestation Key certificate: it carries the TCG AK extended key usage
//!    (`tcg-kp-AIKCertificate`, 2.23.133.8.3) and the `digitalSignature` key usage, so an ordinary
//!    certificate from the same CA (a user or server certificate) cannot pose as an AK. When the
//!    client also sends the AK's `TPMT_PUBLIC` (`akPubArea`), it must be a restricted,
//!    `fixedTPM` signing key whose public key is the leaf certificate's.
//!
//! The roots should be a dedicated TPM AK CA (one that only issues AK certificates after an
//! EK-based credential activation), not a general enterprise CA.
//!
//! A `tpm2_certify` attestation that cannot be verified (no roots configured, untrusted chain,
//! malformed or forged data) does not fail registration: the key is recorded as `Reported` with
//! the reason, the same as a key sent without attestation.

use std::{collections::BTreeMap, fs, sync::RwLock};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use p256::{
    PublicKey,
    ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey, signature::Verifier as _},
    pkcs8::DecodePublicKey as _,
};
use rsa::{Pkcs1v15Sign, Pss, RsaPublicKey, sha2::Digest as RsaDigest};
use serde_cbor::Value as CborValue;
use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use x509_parser::prelude::{FromDer, X509Certificate};
use xguard_common::db::models::device_hardware_key::{
    HardwareKeyAttestationStatus, HardwareKeyBacking,
};

use super::{
    AttestationOutcome, MAX_ATTEST_OBJ_B64_LEN, MAX_ATTEST_OBJ_LEN, MAX_CERT_DER_LEN,
    decode_cert_chain, invalid, same_p256_key, verify_x509_chain,
};
use crate::{
    posture::hwkey::{HwKeyError, encode_p256_spki, hex_lower, is_valid_server_nonce, spki_fingerprint},
    sso::constant_time_eq,
};

const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;

const TPM_ALG_RSASSA: u16 = 0x0014;
const TPM_ALG_RSAPSS: u16 = 0x0016;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ECC_NIST_P256: u16 = 0x0003;

const TPM_ALG_RSA: u16 = 0x0001;
/// `tcg-kp-AIKCertificate`: the extended key usage of TPM Attestation Key certificates.
const TCG_AK_EKU_OID: &str = "2.23.133.8.3";

const ATTR_FIXED_TPM: u32 = 1 << 1;
const ATTR_RESTRICTED: u32 = 1 << 16;
const ATTR_FIXED_PARENT: u32 = 1 << 4;
const ATTR_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const ATTR_DECRYPT: u32 = 1 << 17;
const ATTR_SIGN_ENCRYPT: u32 = 1 << 18;
const REQUIRED_KEY_ATTRS: u32 =
    ATTR_FIXED_TPM | ATTR_FIXED_PARENT | ATTR_SENSITIVE_DATA_ORIGIN | ATTR_SIGN_ENCRYPT;

const MAX_PEM_CERTS: usize = 128;

#[derive(Clone, Debug, Default)]
pub struct TpmTrustStore {
    pub root_ders: Vec<Vec<u8>>,
    pub root_spki_sha256: Vec<String>,
}

static TRUST_STORE: RwLock<Option<TpmTrustStore>> = RwLock::new(None);

/// Parses all `-----BEGIN CERTIFICATE-----` PEM blocks into validated X.509 DER byte vectors.
pub fn parse_pem_certs(pem: &str) -> Result<Vec<Vec<u8>>, HwKeyError> {
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            if in_block {
                return Err(invalid("nested BEGIN CERTIFICATE marker"));
            }
            in_block = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" {
            if !in_block {
                return Err(invalid("unexpected END CERTIFICATE marker"));
            }
            in_block = false;
            if certs.len() >= MAX_PEM_CERTS {
                return Err(invalid("too many certificates in PEM bundle"));
            }
            let der = BASE64
                .decode(&b64)
                .map_err(|_| invalid("invalid base64 in PEM certificate"))?;
            if der.is_empty() || der.len() > MAX_CERT_DER_LEN {
                return Err(invalid("PEM certificate DER length out of range"));
            }
            let (rest, _) = X509Certificate::from_der(&der)
                .map_err(|_| invalid("malformed X.509 certificate in PEM bundle"))?;
            if !rest.is_empty() {
                return Err(invalid("trailing bytes after certificate in PEM bundle"));
            }
            certs.push(der);
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
    if in_block {
        return Err(invalid("unterminated PEM certificate block"));
    }
    Ok(certs)
}

/// Initializes the process-wide TPM 2.0 root store from CLI/environment configuration.
pub fn init_roots(pem_path: Option<&str>, spki_pins: &[String]) {
    let mut store = TpmTrustStore::default();
    if let Some(path) = pem_path.map(str::trim).filter(|p| !p.is_empty()) {
        match fs::read_to_string(path)
            .map_err(|err| invalid(format!("failed reading {path}: {err}")))
            .and_then(|contents| parse_pem_certs(&contents))
        {
            Ok(ders) => {
                for der in ders {
                    if let Ok((_, cert)) = X509Certificate::from_der(&der) {
                        store
                            .root_spki_sha256
                            .push(spki_fingerprint(cert.public_key().raw));
                    }
                    store.root_ders.push(der);
                }
            }
            Err(err) => {
                warn!("Failed to load TPM attestation roots from {path}: {err}");
            }
        }
    }
    for pin in spki_pins {
        let lower = pin.trim().to_ascii_lowercase();
        if is_valid_server_nonce(&lower) {
            store.root_spki_sha256.push(lower);
        } else if !lower.is_empty() {
            warn!("Ignoring malformed TPM attestation root SPKI pin '{pin}'");
        }
    }
    store.root_spki_sha256.sort_unstable();
    store.root_spki_sha256.dedup();
    if !store.root_spki_sha256.is_empty() || !store.root_ders.is_empty() {
        info!(
            "Loaded {} TPM attestation root certificate(s) and {} SPKI pin(s)",
            store.root_ders.len(),
            store.root_spki_sha256.len()
        );
    }
    let mut guard = TRUST_STORE
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Some(store);
}

fn current_store() -> TpmTrustStore {
    TRUST_STORE
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_default()
}

/// Parses a reported `tpm_ek_cert` chain without upgrading its verification status.
pub(crate) fn parse_tpm_ek_cert(certs_b64: &[String]) -> Result<AttestationOutcome, HwKeyError> {
    let ders = decode_cert_chain(certs_b64)?;
    let (rest, leaf) = X509Certificate::from_der(&ders[0])
        .map_err(|_| invalid("malformed TPM EK certificate"))?;
    if !rest.is_empty() {
        return Err(invalid("trailing data after TPM EK certificate"));
    }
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
            "verified": false,
            "unverified_reason": "TPM EK certificate alone does not bind a key without TPM2_Certify and configured TPM CA roots",
        })),
    })
}

/// The outcome for a `tpm2_certify` attestation that could not be verified: the key is
/// recorded as reported (unverified), with the reason.
pub(crate) fn unverified_tpm2_certify(err: &HwKeyError) -> AttestationOutcome {
    let reason = match err {
        HwKeyError::InvalidAttestation(reason) => reason.clone(),
        other => other.to_string(),
    };
    AttestationOutcome {
        status: HardwareKeyAttestationStatus::Reported,
        format: Some("tpm2_certify".into()),
        details: Some(json!({
            "verified": false,
            "unverified_reason": reason,
        })),
    }
}

/// Requires the leaf to be an Attestation Key certificate: the TCG AK extended key usage and
/// the `digitalSignature` key usage.
fn require_ak_certificate(leaf: &X509Certificate<'_>) -> Result<(), HwKeyError> {
    let eku = leaf
        .extended_key_usage()
        .map_err(|_| invalid("TPM AK certificate has a malformed extended key usage"))?;
    let is_ak = eku.is_some_and(|eku| {
        eku.value
            .other
            .iter()
            .any(|oid| oid.to_id_string() == TCG_AK_EKU_OID)
    });
    if !is_ak {
        return Err(invalid(format!(
            "the TPM attestation leaf certificate is not an Attestation Key certificate \
             (extended key usage {TCG_AK_EKU_OID} missing)"
        )));
    }
    let key_usage = leaf
        .key_usage()
        .map_err(|_| invalid("TPM AK certificate has a malformed key usage"))?;
    if !key_usage.is_some_and(|ku| ku.value.digital_signature()) {
        return Err(invalid(
            "the TPM attestation leaf certificate lacks the digitalSignature key usage",
        ));
    }
    Ok(())
}

/// Verifies a `tpm2_certify` attestation using the configured TPM trust store.
pub fn verify_tpm2_certify(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    certs_b64: &[String],
    obj_b64: Option<&str>,
) -> Result<AttestationOutcome, HwKeyError> {
    let store = current_store();
    verify_tpm2_certify_with_store(spki_der, nonce, backing, certs_b64, obj_b64, &store)
}

/// Parameterized `tpm2_certify` verifier (used in production and unit tests with ephemeral roots).
pub fn verify_tpm2_certify_with_store(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    certs_b64: &[String],
    obj_b64: Option<&str>,
    store: &TpmTrustStore,
) -> Result<AttestationOutcome, HwKeyError> {
    if backing != HardwareKeyBacking::Tpm {
        return Err(invalid("tpm2_certify requires tpm backing"));
    }
    if store.root_ders.is_empty() && store.root_spki_sha256.is_empty() {
        return Err(invalid(
            "no trusted TPM attestation root CAs are configured on Core",
        ));
    }
    let cert_ders = decode_cert_chain(certs_b64)?;
    let verified_chain =
        verify_x509_chain(&cert_ders, &store.root_spki_sha256, &store.root_ders, true)?;
    let (_, leaf) = X509Certificate::from_der(&cert_ders[0])
        .map_err(|_| invalid("malformed TPM attestation leaf certificate"))?;
    require_ak_certificate(&leaf)?;

    let Some(obj_b64) = obj_b64 else {
        return Err(invalid("tpm2_certify requires attestation_object_b64"));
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
        serde_cbor::from_slice(&raw).map_err(|_| invalid("malformed tpm2_certify CBOR"))?;
    let CborValue::Map(map) = cbor else {
        return Err(invalid("tpm2_certify object must be a CBOR map"));
    };
    let mut fields = BTreeMap::new();
    for (k, v) in &map {
        if let CborValue::Text(key) = k {
            fields.insert(key.as_str(), v);
        }
    }

    match fields.get("ver") {
        Some(CborValue::Text(ver)) if ver == "2.0" => {}
        _ => return Err(invalid("tpm2_certify ver must be \"2.0\"")),
    }
    let cert_info = match fields.get("certInfo") {
        Some(CborValue::Bytes(b)) if !b.is_empty() && b.len() <= 4096 => b.as_slice(),
        _ => return Err(invalid("tpm2_certify missing valid certInfo bytes")),
    };
    let sig_bytes = match fields.get("sig") {
        Some(CborValue::Bytes(b)) if !b.is_empty() && b.len() <= 1024 => b.as_slice(),
        _ => return Err(invalid("tpm2_certify missing valid sig bytes")),
    };
    let pub_area = match fields.get("pubArea") {
        Some(CborValue::Bytes(b)) if !b.is_empty() && b.len() <= 1024 => b.as_slice(),
        _ => return Err(invalid("tpm2_certify missing valid pubArea bytes")),
    };

    let ak_public_verified = match fields.get("akPubArea") {
        None => false,
        Some(CborValue::Bytes(b)) if !b.is_empty() && b.len() <= 1024 => {
            verify_ak_public(b, leaf.public_key().raw)?;
            true
        }
        Some(_) => return Err(invalid("tpm2_certify akPubArea must be bytes")),
    };

    let parsed_pub = parse_tpmt_public_p256(pub_area)?;
    if !same_p256_key(&parsed_pub.spki_der, spki_der) {
        return Err(invalid(
            "tpm2_certify pubArea public key does not match registered key",
        ));
    }

    let parsed_attest = parse_tpms_attest_certify(cert_info)?;
    let expected_extra_data = Sha256::digest(nonce.as_bytes());
    if !constant_time_eq(parsed_attest.extra_data, &expected_extra_data[..]) {
        return Err(invalid("tpm2_certify extraData challenge mismatch"));
    }

    let mut expected_name = Vec::with_capacity(34);
    expected_name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    expected_name.extend_from_slice(&Sha256::digest(pub_area));
    if !constant_time_eq(parsed_attest.certified_name, &expected_name) {
        return Err(invalid(
            "tpm2_certify certInfo name does not match pubArea digest",
        ));
    }

    verify_tpmt_signature(sig_bytes, cert_info, leaf.public_key().raw)?;

    Ok(AttestationOutcome {
        status: HardwareKeyAttestationStatus::Verified,
        format: Some("tpm2_certify".into()),
        details: Some(json!({
            "ver": "2.0",
            "root_spki_sha256": verified_chain.root_spki_sha256,
            "leaf_subject": leaf.subject().to_string(),
            "leaf_issuer": leaf.issuer().to_string(),
            "chain_length": cert_ders.len(),
            "cert_serials": verified_chain.cert_serials,
            "tpm_firmware_version": format!("0x{:016x}", parsed_attest.firmware_version),
            "key_attributes": format!("0x{:08x}", parsed_pub.object_attributes),
            "ak_eku": TCG_AK_EKU_OID,
            "ak_public_verified": ak_public_verified,
            "verified": true,
        })),
    })
}

struct ParsedTpmPublic {
    object_attributes: u32,
    spki_der: Vec<u8>,
}

struct ParsedTpmAttest<'a> {
    extra_data: &'a [u8],
    firmware_version: u64,
    certified_name: &'a [u8],
}

fn take_u16(cur: &mut &[u8]) -> Result<u16, HwKeyError> {
    if cur.len() < 2 {
        return Err(invalid("truncated TPM structure"));
    }
    let val = u16::from_be_bytes([cur[0], cur[1]]);
    *cur = &cur[2..];
    Ok(val)
}

fn take_u32(cur: &mut &[u8]) -> Result<u32, HwKeyError> {
    if cur.len() < 4 {
        return Err(invalid("truncated TPM structure"));
    }
    let val = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(val)
}

fn take_u64(cur: &mut &[u8]) -> Result<u64, HwKeyError> {
    if cur.len() < 8 {
        return Err(invalid("truncated TPM structure"));
    }
    let val = u64::from_be_bytes(cur[..8].try_into().expect("8 bytes"));
    *cur = &cur[8..];
    Ok(val)
}

fn take_tpm2b<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], HwKeyError> {
    let len = usize::from(take_u16(cur)?);
    if cur.len() < len {
        return Err(invalid("truncated TPM2B buffer"));
    }
    let slice = &cur[..len];
    *cur = &cur[len..];
    Ok(slice)
}

fn parse_tpmt_public_p256(pub_area: &[u8]) -> Result<ParsedTpmPublic, HwKeyError> {
    parse_tpmt_public_p256_with(pub_area, REQUIRED_KEY_ATTRS)
}

fn parse_tpmt_public_p256_with(
    pub_area: &[u8],
    required_attrs: u32,
) -> Result<ParsedTpmPublic, HwKeyError> {
    let mut cur = pub_area;
    let key_type = take_u16(&mut cur)?;
    if key_type != TPM_ALG_ECC {
        return Err(invalid(format!(
            "TPM pubArea key type 0x{key_type:04x} is not ECC"
        )));
    }
    let name_alg = take_u16(&mut cur)?;
    if name_alg != TPM_ALG_SHA256 {
        return Err(invalid(format!(
            "TPM pubArea nameAlg 0x{name_alg:04x} is not SHA-256"
        )));
    }
    let attrs = take_u32(&mut cur)?;
    if (attrs & required_attrs) != required_attrs {
        return Err(invalid(
            "TPM key is missing required hardware-bound signing attributes",
        ));
    }
    if (attrs & ATTR_DECRYPT) != 0 {
        return Err(invalid(
            "TPM key must be restricted to signing (decrypt attribute forbidden)",
        ));
    }
    let _auth_policy = take_tpm2b(&mut cur)?;

    let sym_alg = take_u16(&mut cur)?;
    if sym_alg != TPM_ALG_NULL {
        let _key_bits = take_u16(&mut cur)?;
        let _mode = take_u16(&mut cur)?;
    }
    let scheme_alg = take_u16(&mut cur)?;
    match scheme_alg {
        TPM_ALG_NULL => {}
        TPM_ALG_ECDSA => {
            let hash_alg = take_u16(&mut cur)?;
            if hash_alg != TPM_ALG_SHA256 {
                return Err(invalid("TPM ECDSA scheme must use SHA-256"));
            }
        }
        other => {
            return Err(invalid(format!(
                "unsupported TPM ECC signing scheme 0x{other:04x}"
            )));
        }
    }
    let curve_id = take_u16(&mut cur)?;
    if curve_id != TPM_ECC_NIST_P256 {
        return Err(invalid("TPM pubArea ECC curve must be NIST P-256"));
    }
    let kdf_alg = take_u16(&mut cur)?;
    if kdf_alg != TPM_ALG_NULL {
        let _kdf_hash = take_u16(&mut cur)?;
    }

    let x = take_tpm2b(&mut cur)?;
    let y = take_tpm2b(&mut cur)?;
    if !cur.is_empty() {
        return Err(invalid("trailing bytes in TPM pubArea"));
    }
    if x.is_empty() || x.len() > 32 || y.is_empty() || y.len() > 32 {
        return Err(invalid("invalid TPM P-256 point coordinate length"));
    }
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1 + (32 - x.len())..33].copy_from_slice(x);
    point[33 + (32 - y.len())..65].copy_from_slice(y);
    let spki_der = encode_p256_spki(&point)?;
    Ok(ParsedTpmPublic {
        object_attributes: attrs,
        spki_der,
    })
}

/// Checks the AK's `TPMT_PUBLIC`: a restricted, `fixedTPM`, `fixedParent`, TPM-generated signing
/// key (never decrypt) whose public key is the one in the AK certificate (`leaf_spki`).
fn verify_ak_public(ak_pub_area: &[u8], leaf_spki: &[u8]) -> Result<(), HwKeyError> {
    const AK_ATTRS: u32 = ATTR_FIXED_TPM
        | ATTR_FIXED_PARENT
        | ATTR_SENSITIVE_DATA_ORIGIN
        | ATTR_RESTRICTED
        | ATTR_SIGN_ENCRYPT;
    let mut cur = ak_pub_area;
    let key_type = take_u16(&mut cur)?;
    let _name_alg = take_u16(&mut cur)?;
    let attrs = take_u32(&mut cur)?;
    if (attrs & AK_ATTRS) != AK_ATTRS || (attrs & ATTR_DECRYPT) != 0 {
        return Err(invalid(
            "the TPM AK is not a restricted, fixedTPM signing key",
        ));
    }
    match key_type {
        TPM_ALG_ECC => {
            let parsed = parse_tpmt_public_p256_with(ak_pub_area, AK_ATTRS)?;
            if !same_p256_key(&parsed.spki_der, leaf_spki) {
                return Err(invalid(
                    "the TPM AK public area does not match the AK certificate",
                ));
            }
            Ok(())
        }
        TPM_ALG_RSA => {
            let _auth_policy = take_tpm2b(&mut cur)?;
            let sym_alg = take_u16(&mut cur)?;
            if sym_alg != TPM_ALG_NULL {
                let _key_bits = take_u16(&mut cur)?;
                let _mode = take_u16(&mut cur)?;
            }
            let scheme = take_u16(&mut cur)?;
            if scheme != TPM_ALG_NULL {
                let _hash = take_u16(&mut cur)?;
            }
            let _key_bits = take_u16(&mut cur)?;
            let exponent = match take_u32(&mut cur)? {
                0 => 65_537,
                other => other,
            };
            let modulus = take_tpm2b(&mut cur)?;
            if !cur.is_empty() {
                return Err(invalid("trailing bytes in TPM AK public area"));
            }
            let leaf = RsaPublicKey::from_public_key_der(leaf_spki)
                .map_err(|_| invalid("the TPM AK certificate is not an RSA key"))?;
            use rsa::traits::PublicKeyParts as _;
            let same_modulus = leaf.n().to_bytes_be() == modulus;
            let same_exponent = leaf.e().to_bytes_be() == exponent.to_be_bytes()
                [exponent.leading_zeros() as usize / 8..];
            if !(same_modulus && same_exponent) {
                return Err(invalid(
                    "the TPM AK public area does not match the AK certificate",
                ));
            }
            Ok(())
        }
        other => Err(invalid(format!(
            "unsupported TPM AK key type 0x{other:04x}"
        ))),
    }
}

fn parse_tpms_attest_certify(cert_info: &[u8]) -> Result<ParsedTpmAttest<'_>, HwKeyError> {
    let mut cur = cert_info;
    let magic = take_u32(&mut cur)?;
    if magic != TPM_GENERATED_VALUE {
        return Err(invalid("invalid TPM certInfo magic"));
    }
    let attest_type = take_u16(&mut cur)?;
    if attest_type != TPM_ST_ATTEST_CERTIFY {
        return Err(invalid(format!(
            "unexpected TPM attest type 0x{attest_type:04x}; expected TPM_ST_ATTEST_CERTIFY"
        )));
    }
    let _qualified_signer = take_tpm2b(&mut cur)?;
    let extra_data = take_tpm2b(&mut cur)?;
    // TPMS_CLOCK_INFO: clock (u64) + resetCount (u32) + restartCount (u32) + safe (u8) = 17 bytes.
    if cur.len() < 17 {
        return Err(invalid("truncated TPM clockInfo"));
    }
    cur = &cur[17..];
    let firmware_version = take_u64(&mut cur)?;
    let certified_name = take_tpm2b(&mut cur)?;
    let qualified_name = take_tpm2b(&mut cur)?;
    if qualified_name.is_empty() {
        return Err(invalid("TPM certifyInfo missing qualifiedName"));
    }
    if !cur.is_empty() {
        return Err(invalid("trailing bytes in TPM certInfo"));
    }
    Ok(ParsedTpmAttest {
        extra_data,
        firmware_version,
        certified_name,
    })
}

fn verify_tpmt_signature(sig: &[u8], cert_info: &[u8], leaf_spki: &[u8]) -> Result<(), HwKeyError> {
    let mut cur = sig;
    let sig_alg = take_u16(&mut cur)?;
    let hash_alg = take_u16(&mut cur)?;
    if hash_alg != TPM_ALG_SHA256 {
        return Err(invalid(format!(
            "TPM attestation signature hash algorithm 0x{hash_alg:04x} is not SHA-256"
        )));
    }
    match sig_alg {
        TPM_ALG_ECDSA => {
            let r = take_tpm2b(&mut cur)?;
            let s = take_tpm2b(&mut cur)?;
            if !cur.is_empty() {
                return Err(invalid("trailing bytes in TPM ECDSA signature"));
            }
            if r.is_empty() || r.len() > 32 || s.is_empty() || s.len() > 32 {
                return Err(invalid("invalid TPM ECDSA scalar length"));
            }
            let mut fixed = [0u8; 64];
            fixed[32 - r.len()..32].copy_from_slice(r);
            fixed[64 - s.len()..64].copy_from_slice(s);
            let parsed_sig = P256Signature::from_slice(&fixed)
                .map_err(|_| invalid("invalid TPM ECDSA signature scalars"))?;
            let normalized = parsed_sig.normalize_s().unwrap_or(parsed_sig);
            let pk = PublicKey::from_public_key_der(leaf_spki)
                .map_err(|_| invalid("TPM attestation leaf certificate is not a P-256 key"))?;
            let vk = P256VerifyingKey::from(&pk);
            vk.verify(cert_info, &normalized)
                .map_err(|_| invalid("TPM ECDSA attestation signature verification failed"))
        }
        TPM_ALG_RSASSA | TPM_ALG_RSAPSS => {
            let sig_bytes = take_tpm2b(&mut cur)?;
            if !cur.is_empty() {
                return Err(invalid("trailing bytes in TPM RSA signature"));
            }
            let rsa_pk = RsaPublicKey::from_public_key_der(leaf_spki)
                .map_err(|_| invalid("TPM attestation leaf certificate is not an RSA key"))?;
            let digest = rsa::sha2::Sha256::digest(cert_info);
            if sig_alg == TPM_ALG_RSASSA {
                rsa_pk
                    .verify(
                        Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                        digest.as_slice(),
                        sig_bytes,
                    )
                    .map_err(|_| invalid("TPM RSASSA attestation signature verification failed"))
            } else {
                rsa_pk
                    .verify(
                        Pss::new::<rsa::sha2::Sha256>(),
                        digest.as_slice(),
                        sig_bytes,
                    )
                    .map_err(|_| invalid("TPM RSAPSS attestation signature verification failed"))
            }
        }
        other => Err(invalid(format!(
            "unsupported TPM attestation signature algorithm 0x{other:04x}"
        ))),
    }
}
