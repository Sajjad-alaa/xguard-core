//! Platform hardware key attestation parsing and verification (Wave B + Cross-OS).
//!
//! - Android Key Attestation (`android_key_attestation`): X.509 chain to pinned Google Hardware
//!   Attestation Roots, KeyDescription (`1.3.6.1.4.1.11129.2.1.17`) challenge/level/origin/purpose,
//!   hardware-enforced RootOfTrust (locked bootloader + Verified boot), app ID, and revocation list.
//! - Apple App Attest (`apple_app_attest`): CBOR attestation object verified against Apple's App
//!   Attestation Root CA, leaf nonce extension (`1.2.840.113635.100.8.2`), `authData.rpIdHash`,
//!   production/dev AAGUID, and `credentialId == SHA-256(0x04 || X || Y)`.
//! - TPM 2.0 Certify (`tpm2_certify`): X.509 AK/EK chain to configured TPM CA roots, `TPMT_PUBLIC`
//!   non-exportable P-256 signing key, `TPMS_ATTEST` challenge/Name binding, and `TPMT_SIGNATURE`
//!   (ECDSA-SHA256 / RSASSA-SHA256 / RSAPSS-SHA256).
//! - TPM EK certificates (`tpm_ek_cert`): parsed and recorded cleanly with status `Reported` until
//!   `TPM2_Certify` + trusted roots are presented.

pub mod apple;
pub mod revocation;
#[cfg(test)]
mod tests;
pub mod tpm;

use std::collections::HashSet;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use p256::{PublicKey, pkcs8::DecodePublicKey};
use serde_json::{Value, json};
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

pub(crate) const MAX_ATTESTATION_CERTS: usize = 8;
pub(crate) const MAX_CERT_DER_LEN: usize = 16 * 1024;
const MAX_CERT_B64_LEN: usize = 24 * 1024;
pub(crate) const MAX_ATTEST_OBJ_B64_LEN: usize = 48 * 1024;
pub(crate) const MAX_ATTEST_OBJ_LEN: usize = 32 * 1024;

/// OID `1.3.6.1.4.1.11129.2.1.17` (Android Key Attestation extension).
const ANDROID_KEY_ATTESTATION_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17];

/// Package IDs permitted in Android Key Attestation `attestationApplicationId`.
pub const DEFAULT_ANDROID_ATTESTATION_APP_IDS: &[&str] = &["local.xguard.mobile"];

/// Pinned SHA-256 digests of the Android app's signing certificates (lower-case hex); empty
/// when not configured.
static ANDROID_SIGNING_DIGESTS: std::sync::RwLock<Vec<String>> =
    std::sync::RwLock::new(Vec::new());

/// Sets the Android app signing-certificate digests attestations must match (see
/// `XGUARD_ANDROID_ATTESTATION_SIGNING_CERT_SHA256`). Malformed entries are ignored.
pub fn init_android_signing_digests(digests: &[String]) {
    let mut pinned: Vec<String> = Vec::new();
    for digest in digests {
        let lower = digest.trim().replace(':', "").to_ascii_lowercase();
        if lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            pinned.push(lower);
        } else if !lower.is_empty() {
            warn!("Ignoring malformed Android signing certificate digest '{digest}'");
        }
    }
    pinned.sort_unstable();
    pinned.dedup();
    if pinned.is_empty() {
        warn!(
            "No Android app signing certificate digests are pinned \
             (XGUARD_ANDROID_ATTESTATION_SIGNING_CERT_SHA256): Android Key Attestation checks \
             the package name only"
        );
    } else {
        info!(
            "Pinned {} Android app signing certificate digest(s)",
            pinned.len()
        );
    }
    *ANDROID_SIGNING_DIGESTS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = pinned;
}

fn android_signing_digests() -> Vec<String> {
    ANDROID_SIGNING_DIGESTS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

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

/// Verifies an optional hardware attestation against pinned production roots and, when it is
/// loaded, Google's attestation revocation status list.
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
    let status_list = revocation::current();
    verify_attestation_with_status(
        spki_der,
        nonce,
        backing,
        attestation,
        trusted_android_roots,
        status_list.as_deref(),
    )
}

/// Same as [`verify_attestation_with_roots`] with an explicit revocation status list (`None`:
/// no revocation check).
pub fn verify_attestation_with_status(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    attestation: Option<&HardwareKeyAttestation>,
    trusted_android_roots: &[&str],
    status_list: Option<&revocation::StatusEntries>,
) -> Result<AttestationOutcome, HwKeyError> {
    verify_attestation_with_app_ids(
        spki_der,
        nonce,
        backing,
        attestation,
        trusted_android_roots,
        status_list,
        DEFAULT_ANDROID_ATTESTATION_APP_IDS,
    )
}

/// Same as [`verify_attestation_with_status`] with an explicit list of permitted Android
/// attestation package IDs.
pub fn verify_attestation_with_app_ids(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    attestation: Option<&HardwareKeyAttestation>,
    trusted_android_roots: &[&str],
    status_list: Option<&revocation::StatusEntries>,
    expected_app_ids: &[&str],
) -> Result<AttestationOutcome, HwKeyError> {
    verify_attestation_with_signing_digests(
        spki_der,
        nonce,
        backing,
        attestation,
        trusted_android_roots,
        status_list,
        expected_app_ids,
        &android_signing_digests(),
    )
}

/// Same as [`verify_attestation_with_app_ids`] with explicit pinned Android app signing
/// certificate digests (empty: not pinned).
#[allow(clippy::too_many_arguments)]
pub fn verify_attestation_with_signing_digests(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    attestation: Option<&HardwareKeyAttestation>,
    trusted_android_roots: &[&str],
    status_list: Option<&revocation::StatusEntries>,
    expected_app_ids: &[&str],
    expected_signing_digests: &[String],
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
            status_list,
            expected_app_ids,
            expected_signing_digests,
        ),
        "apple_app_attest" => apple::verify_apple_app_attest(
            spki_der,
            nonce,
            backing,
            att.attestation_object_b64.as_deref(),
        ),
        // An unverifiable TPM attestation is recorded as reported (with the reason) instead of
        // failing registration: the client would otherwise retry forever, and a key without
        // attestation is accepted as reported anyway.
        "tpm2_certify" => Ok(tpm::verify_tpm2_certify(
            spki_der,
            nonce,
            backing,
            &att.certificate_chain_b64,
            att.attestation_object_b64.as_deref(),
        )
        .unwrap_or_else(|err| {
            warn!("TPM2_Certify attestation not verified, recording the key as reported: {err}");
            tpm::unverified_tpm2_certify(&err)
        })),
        "tpm_ek_cert" => tpm::parse_tpm_ek_cert(&att.certificate_chain_b64),
        "" => Err(HwKeyError::InvalidAttestation(
            "attestation format must not be empty".into(),
        )),
        other => Err(HwKeyError::InvalidAttestation(format!(
            "unsupported attestation format '{other}'"
        ))),
    }
}

pub(crate) fn decode_cert_chain(certs_b64: &[String]) -> Result<Vec<Vec<u8>>, HwKeyError> {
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

pub(crate) fn invalid(message: impl Into<String>) -> HwKeyError {
    HwKeyError::InvalidAttestation(message.into())
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedChain {
    pub root_spki_sha256: String,
    pub cert_serials: Vec<String>,
}

/// Validates an X.509 certificate chain (leaf at index 0, intermediates/optional root after),
/// verifying validity windows, CA constraints, issuer signatures, and anchoring either via a
/// self-signed root in `trusted_root_spkis` / `trusted_root_ders` or via a trusted anchor
/// certificate in `trusted_root_ders` that signed the last presented certificate.
pub(crate) fn verify_x509_chain(
    ders: &[Vec<u8>],
    trusted_root_spkis: &[String],
    trusted_root_ders: &[Vec<u8>],
    check_not_ca_leaf: bool,
) -> Result<VerifiedChain, HwKeyError> {
    if ders.is_empty() || ders.len() > MAX_ATTESTATION_CERTS {
        return Err(invalid("certificate chain length out of range"));
    }
    let mut parsed: Vec<X509Certificate<'_>> = Vec::with_capacity(ders.len());
    for der in ders {
        let (rest, cert) =
            X509Certificate::from_der(der).map_err(|_| invalid("malformed X.509 certificate"))?;
        if !rest.is_empty() {
            return Err(invalid("trailing data after an X.509 certificate"));
        }
        parsed.push(cert);
    }

    let now = ASN1Time::now();
    for (idx, cert) in parsed.iter().enumerate() {
        if !cert.validity().is_valid_at(now) {
            return Err(invalid(format!(
                "certificate {idx} is expired or not yet valid"
            )));
        }
        if idx + 1 < parsed.len() {
            let issuer = &parsed[idx + 1];
            if cert.issuer() != issuer.subject() {
                return Err(invalid(format!(
                    "certificate {idx} issuer does not match parent subject"
                )));
            }
            cert.verify_signature(Some(issuer.public_key()))
                .map_err(|_| invalid(format!("certificate {idx} signature verification failed")))?;
        }
        if idx == 0 {
            if check_not_ca_leaf
                && cert
                    .basic_constraints()
                    .map_err(|_| invalid("certificate 0 has malformed basic constraints"))?
                    .is_some_and(|constraints| constraints.value.ca)
            {
                return Err(invalid("the attested leaf certificate must not be a CA"));
            }
        } else {
            require_ca(cert, idx, idx - 1)?;
        }
    }

    let mut anchor_pins: HashSet<String> = trusted_root_spkis
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut parsed_anchors: Vec<X509Certificate<'_>> = Vec::with_capacity(trusted_root_ders.len());
    for der in trusted_root_ders {
        if let Ok((rest, cert)) = X509Certificate::from_der(der)
            && rest.is_empty()
        {
            anchor_pins.insert(spki_fingerprint(cert.public_key().raw));
            parsed_anchors.push(cert);
        }
    }

    let last = parsed.last().expect("non-empty chain");
    let root_spki_sha256 = if last.issuer() == last.subject() && ders.len() >= 2 {
        last.verify_signature(Some(last.public_key()))
            .map_err(|_| invalid("root self-signature verification failed"))?;
        let root_fp = spki_fingerprint(last.public_key().raw);
        let pinned = anchor_pins
            .iter()
            .any(|pin| constant_time_eq(pin.as_bytes(), root_fp.as_bytes()));
        if !pinned {
            return Err(invalid(format!("untrusted attestation root {root_fp}")));
        }
        root_fp
    } else if let Some(anchor) = parsed_anchors.iter().find(|anchor| {
        anchor.subject() == last.issuer()
            && anchor.validity().is_valid_at(now)
            && require_ca(anchor, ders.len(), ders.len() - 1).is_ok()
            && last.verify_signature(Some(anchor.public_key())).is_ok()
    }) {
        spki_fingerprint(anchor.public_key().raw)
    } else {
        let candidate_fp = spki_fingerprint(last.public_key().raw);
        return Err(invalid(format!(
            "untrusted attestation root {candidate_fp}"
        )));
    };

    let cert_serials: Vec<String> = parsed
        .iter()
        .map(|cert| revocation::serial_from_bytes(cert.raw_serial()))
        .collect();

    Ok(VerifiedChain {
        root_spki_sha256,
        cert_serials,
    })
}

/// KeyMaster / KeyMint security levels.
const SECURITY_LEVEL_TEE: i64 = 1;
const SECURITY_LEVEL_STRONGBOX: i64 = 2;
/// `KeyPurpose::SIGN`.
const PURPOSE_SIGN: i64 = 2;
/// `KeyOrigin::GENERATED`.
const ORIGIN_GENERATED: i64 = 0;

/// Whether `cert` carries the Android Key Attestation extension.
fn has_attestation_extension(cert: &X509Certificate<'_>, oid: &Oid<'_>) -> bool {
    cert.extensions().iter().any(|ext| ext.oid == *oid)
}

/// An issuing certificate must be a CA allowed to sign certificates. `cas_below` is the number
/// of CA certificates between it and the leaf (for the path length constraint).
pub(crate) fn require_ca(
    cert: &X509Certificate<'_>,
    idx: usize,
    cas_below: usize,
) -> Result<(), HwKeyError> {
    let constraints = cert
        .basic_constraints()
        .map_err(|_| invalid(format!("certificate {idx} has malformed basic constraints")))?
        .filter(|constraints| constraints.value.ca)
        .ok_or_else(|| {
            invalid(format!(
                "certificate {idx} issues certificates but is not a CA"
            ))
        })?;
    if let Some(max) = constraints.value.path_len_constraint
        && u32::try_from(cas_below).map_or(true, |below| below > max)
    {
        return Err(invalid(format!(
            "certificate {idx} path length constraint is exceeded"
        )));
    }
    let usage = cert
        .key_usage()
        .map_err(|_| invalid(format!("certificate {idx} has a malformed key usage")))?
        .ok_or_else(|| invalid(format!("certificate {idx} has no key usage")))?;
    if !usage.value.key_cert_sign() {
        return Err(invalid(format!(
            "certificate {idx} may not sign certificates (no keyCertSign)"
        )));
    }
    Ok(())
}

/// Whether two SPKI encodings hold the same P-256 public key.
pub(crate) fn same_p256_key(a: &[u8], b: &[u8]) -> bool {
    match (
        PublicKey::from_public_key_der(a),
        PublicKey::from_public_key_der(b),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn verify_android_attestation(
    spki_der: &[u8],
    nonce: &str,
    backing: HardwareKeyBacking,
    certs_b64: &[String],
    trusted_roots: &[&str],
    status_list: Option<&revocation::StatusEntries>,
    expected_app_ids: &[&str],
    expected_signing_digests: &[String],
) -> Result<AttestationOutcome, HwKeyError> {
    let expected_level = match backing {
        HardwareKeyBacking::Tee => SECURITY_LEVEL_TEE,
        HardwareKeyBacking::Strongbox => SECURITY_LEVEL_STRONGBOX,
        _ => {
            return Err(invalid(
                "android_key_attestation requires TEE or StrongBox backing",
            ));
        }
    };
    let ders = decode_cert_chain(certs_b64)?;
    if ders.len() < 2 {
        return Err(invalid(
            "android key attestation requires at least 2 certificates",
        ));
    }
    let mut parsed: Vec<X509Certificate<'_>> = Vec::with_capacity(ders.len());
    for der in &ders {
        let (rest, cert) =
            X509Certificate::from_der(der).map_err(|_| invalid("malformed X.509 certificate"))?;
        if !rest.is_empty() {
            return Err(invalid("trailing data after an X.509 certificate"));
        }
        parsed.push(cert);
    }
    let oid = Oid::from(ANDROID_KEY_ATTESTATION_OID).map_err(|_| invalid("invalid OID"))?;

    let now = ASN1Time::now();
    for (idx, cert) in parsed.iter().enumerate() {
        if !cert.validity().is_valid_at(now) {
            return Err(invalid(format!(
                "certificate {idx} is expired or not yet valid"
            )));
        }
        if idx + 1 < parsed.len() {
            let issuer = &parsed[idx + 1];
            if cert.issuer() != issuer.subject() {
                return Err(invalid(format!(
                    "certificate {idx} issuer does not match parent subject"
                )));
            }
            cert.verify_signature(Some(issuer.public_key()))
                .map_err(|_| invalid(format!("certificate {idx} signature verification failed")))?;
        }
        if idx == 0 {
            // The leaf is the attested key, never an issuer.
            if cert
                .basic_constraints()
                .map_err(|_| invalid("certificate 0 has malformed basic constraints"))?
                .is_some_and(|constraints| constraints.value.ca)
            {
                return Err(invalid("the attested leaf certificate must not be a CA"));
            }
        } else {
            require_ca(cert, idx, idx - 1)?;
            if has_attestation_extension(cert, &oid) {
                return Err(invalid(format!(
                    "certificate {idx} is not the leaf but carries the key attestation extension"
                )));
            }
        }
    }

    let leaf = &parsed[0];
    if !same_p256_key(leaf.public_key().raw, spki_der) {
        return Err(invalid(
            "leaf certificate public key does not match registered key",
        ));
    }

    let ext = leaf
        .get_extension_unique(&oid)
        .map_err(|_| invalid("duplicate key attestation extension"))?
        .ok_or_else(|| invalid("missing Android Key Attestation extension"))?;
    let key_desc = parse_android_key_description(ext.value)?;
    if !constant_time_eq(&key_desc.challenge, nonce.as_bytes()) {
        return Err(invalid("attestation challenge does not match nonce"));
    }
    if key_desc.attestation_security_level != expected_level
        || key_desc.keymaster_security_level != expected_level
    {
        return Err(invalid(format!(
            "security level (att={}, km={}) does not match the claimed backing {}",
            key_desc.attestation_security_level,
            key_desc.keymaster_security_level,
            backing.as_str()
        )));
    }
    // A hardware-backed key's origin and purposes are enforced by the secure hardware, so they
    // must be in its list; the software-enforced list is not trusted for them.
    match key_desc.hardware_enforced.origin {
        Some(ORIGIN_GENERATED) => {}
        Some(origin) => {
            return Err(invalid(format!(
                "the key was not generated in secure hardware (origin {origin})"
            )));
        }
        None => return Err(invalid("the hardware-enforced key origin is missing")),
    }
    if !key_desc.hardware_enforced.purposes.contains(&PURPOSE_SIGN) {
        return Err(invalid("the attested key is not a signing key"));
    }

    // Bootloader lock & verified boot state must be hardware-enforced.
    let Some(rot) = &key_desc.hardware_enforced.root_of_trust else {
        return Err(invalid("missing hardware-enforced RootOfTrust"));
    };
    if !rot.device_locked {
        return Err(invalid("device bootloader is unlocked"));
    }
    if rot.verified_boot_state != VERIFIED_BOOT_STATE_VERIFIED {
        return Err(invalid(format!(
            "Android verified boot state {} is not Verified",
            rot.verified_boot_state
        )));
    }

    // Bind the attested key to our Android app package ID (Android puts this tag in
    // softwareEnforced on most implementations, or hardwareEnforced on some KeyMint devices).
    let app_id = key_desc
        .hardware_enforced
        .attestation_application_id
        .as_ref()
        .or(key_desc
            .software_enforced
            .attestation_application_id
            .as_ref())
        .ok_or_else(|| invalid("missing Android attestationApplicationId"))?;
    if app_id.package_names.is_empty()
        || !app_id.package_names.iter().any(|pkg| {
            expected_app_ids
                .iter()
                .any(|allowed| constant_time_eq(pkg.as_bytes(), allowed.as_bytes()))
        })
    {
        return Err(invalid(
            "attested key does not belong to an allowed XGuard Android app",
        ));
    }

    let root = parsed.last().expect("non-empty chain");
    root.verify_signature(Some(root.public_key()))
        .map_err(|_| invalid("root self-signature verification failed"))?;
    let root_spki_fp = spki_fingerprint(root.public_key().raw);
    let root_pinned = trusted_roots
        .iter()
        .any(|pinned| constant_time_eq(pinned.as_bytes(), root_spki_fp.as_bytes()));
    if !root_pinned {
        return Err(invalid(format!(
            "untrusted attestation root {root_spki_fp}"
        )));
    }

    let serials: Vec<String> = parsed
        .iter()
        .map(|cert| revocation::serial_from_bytes(cert.raw_serial()))
        .collect();
    if let Some((serial, status)) =
        revocation::check_serials(status_list, serials.iter().map(String::as_str))
    {
        return Err(invalid(format!(
            "attestation certificate {serial} is {} in the Android attestation status list",
            status.to_ascii_lowercase()
        )));
    }

    let sig_digests: Vec<String> = app_id
        .signature_digests
        .iter()
        .map(|d| hex_lower(d))
        .collect();
    // The package name alone can be reused by a repackaged app; with pinned digests the
    // attested app must also be signed with one of XGuard's signing certificates.
    let signing_digest_pinned = !expected_signing_digests.is_empty();
    if signing_digest_pinned
        && !sig_digests.iter().any(|digest| {
            expected_signing_digests
                .iter()
                .any(|pinned| constant_time_eq(digest.as_bytes(), pinned.as_bytes()))
        })
    {
        return Err(invalid(
            "the attested Android app is not signed with an allowed signing certificate",
        ));
    }

    Ok(AttestationOutcome {
        status: HardwareKeyAttestationStatus::Verified,
        format: Some("android_key_attestation".into()),
        details: Some(json!({
            "attestation_version": key_desc.attestation_version,
            "attestation_security_level": key_desc.attestation_security_level,
            "keymaster_security_level": key_desc.keymaster_security_level,
            "root_spki_sha256": root_spki_fp,
            "chain_length": parsed.len(),
            "cert_serials": serials,
            "revocation_list_checked": status_list.is_some(),
            "device_locked": rot.device_locked,
            "verified_boot_state": rot.verified_boot_state,
            "package_names": app_id.package_names,
            "signature_digests_sha256": sig_digests,
            "signing_digest_pinned": signing_digest_pinned,
        })),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AndroidRootOfTrust {
    device_locked: bool,
    verified_boot_state: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AndroidAttestationAppId {
    package_names: Vec<String>,
    signature_digests: Vec<Vec<u8>>,
}

/// The parts of an `AuthorizationList` Core checks.
#[derive(Debug, Default, PartialEq, Eq)]
struct AuthorizationList {
    /// `purpose [1] EXPLICIT SET OF INTEGER`.
    purposes: Vec<i64>,
    /// `origin [702] EXPLICIT INTEGER`.
    origin: Option<i64>,
    /// `rootOfTrust [704] EXPLICIT RootOfTrust`.
    root_of_trust: Option<AndroidRootOfTrust>,
    /// `attestationApplicationId [709] EXPLICIT OCTET STRING`.
    attestation_application_id: Option<AndroidAttestationAppId>,
}

#[derive(Debug)]
struct AndroidKeyDescription {
    attestation_version: i64,
    attestation_security_level: i64,
    keymaster_security_level: i64,
    challenge: Vec<u8>,
    software_enforced: AuthorizationList,
    hardware_enforced: AuthorizationList,
}

/// One DER element: the identifier octet's class and constructed bits, the tag number (also
/// in the high-tag-number form, as Android uses for tags above 30), the value and the rest.
pub(crate) struct Element<'a> {
    pub(crate) class_bits: u8,
    pub(crate) tag: u32,
    pub(crate) value: &'a [u8],
    pub(crate) rest: &'a [u8],
}

pub(crate) fn read_element(input: &[u8]) -> Result<Element<'_>, HwKeyError> {
    let (&first, mut rest) = input
        .split_first()
        .ok_or_else(|| invalid("truncated DER element"))?;
    let mut tag = u32::from(first & 0x1f);
    if tag == 0x1f {
        tag = 0;
        let mut octets = 0;
        loop {
            let (&byte, next) = rest
                .split_first()
                .ok_or_else(|| invalid("truncated DER tag"))?;
            rest = next;
            octets += 1;
            if octets > 4 || (octets == 1 && byte == 0x80) {
                return Err(invalid("invalid DER tag"));
            }
            tag = (tag << 7) | u32::from(byte & 0x7f);
            if byte & 0x80 == 0 {
                break;
            }
        }
    }
    let (&len_byte, rest) = rest
        .split_first()
        .ok_or_else(|| invalid("truncated DER length"))?;
    let (len, body) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return Err(invalid("invalid DER length"));
        }
        let mut val = 0usize;
        for &b in &rest[..count] {
            val = (val << 8) | usize::from(b);
        }
        (val, &rest[count..])
    };
    if body.len() < len {
        return Err(invalid("truncated DER value"));
    }
    Ok(Element {
        class_bits: first & 0xe0,
        tag,
        value: &body[..len],
        rest: &body[len..],
    })
}

/// Reads one universal element with identifier octet `expected`.
pub(crate) fn read_universal<'a>(
    input: &'a [u8],
    expected: u8,
    what: &str,
) -> Result<(&'a [u8], &'a [u8]), HwKeyError> {
    let element = read_element(input)?;
    let identifier = u8::try_from(element.tag)
        .ok()
        .filter(|tag| *tag <= 30)
        .map(|tag| element.class_bits | tag);
    if identifier != Some(expected) {
        return Err(invalid(format!("expected {what}")));
    }
    Ok((element.value, element.rest))
}

fn read_der_int(bytes: &[u8]) -> Result<i64, HwKeyError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(invalid("invalid DER integer"));
    }
    let mut val: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in bytes {
        val = (val << 8) | i64::from(b);
    }
    Ok(val)
}

fn read_der_bool(bytes: &[u8]) -> Result<bool, HwKeyError> {
    match bytes {
        [0x00] => Ok(false),
        [0xff] => Ok(true),
        _ => Err(invalid("invalid DER boolean")),
    }
}

fn parse_root_of_trust(bytes: &[u8]) -> Result<AndroidRootOfTrust, HwKeyError> {
    let (rot_seq, rest) = read_universal(bytes, 0x30, "RootOfTrust SEQUENCE")?;
    if !rest.is_empty() {
        return Err(invalid("trailing data after RootOfTrust"));
    }
    let (_verified_boot_key, rot_seq) = read_universal(rot_seq, 0x04, "verifiedBootKey")?;
    let (device_locked_bytes, rot_seq) = read_universal(rot_seq, 0x01, "deviceLocked")?;
    let device_locked = read_der_bool(device_locked_bytes)?;
    let (boot_state_bytes, _rot_seq) = read_universal(rot_seq, 0x0a, "verifiedBootState")?;
    let verified_boot_state = read_der_int(boot_state_bytes)?;
    Ok(AndroidRootOfTrust {
        device_locked,
        verified_boot_state,
    })
}

fn parse_attestation_application_id(bytes: &[u8]) -> Result<AndroidAttestationAppId, HwKeyError> {
    let (inner, rest) = read_universal(bytes, 0x04, "attestationApplicationId OCTET STRING")?;
    if !rest.is_empty() {
        return Err(invalid("trailing data after attestationApplicationId"));
    }
    let (seq, seq_rest) = read_universal(inner, 0x30, "AttestationApplicationId SEQUENCE")?;
    if !seq_rest.is_empty() {
        return Err(invalid("trailing data in AttestationApplicationId"));
    }
    let (mut pkg_set, seq) = read_universal(seq, 0x31, "packageInfos SET")?;
    let (mut sig_set, tail) = read_universal(seq, 0x31, "signatureDigests SET")?;
    if !tail.is_empty() {
        return Err(invalid("trailing fields in AttestationApplicationId"));
    }
    let mut package_names = Vec::new();
    while !pkg_set.is_empty() {
        let (pkg_seq, next) = read_universal(pkg_set, 0x30, "AttestationPackageInfo SEQUENCE")?;
        pkg_set = next;
        let (name_bytes, pkg_seq) = read_universal(pkg_seq, 0x04, "packageName")?;
        let (_, pkg_tail) = read_universal(pkg_seq, 0x02, "package version")?;
        if !pkg_tail.is_empty() {
            return Err(invalid("trailing data in AttestationPackageInfo"));
        }
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| invalid("invalid UTF-8 in attestation packageName"))?;
        package_names.push(name.to_owned());
    }
    let mut signature_digests = Vec::new();
    while !sig_set.is_empty() {
        let (sig_bytes, next) = read_universal(sig_set, 0x04, "signatureDigest")?;
        sig_set = next;
        signature_digests.push(sig_bytes.to_vec());
    }
    Ok(AndroidAttestationAppId {
        package_names,
        signature_digests,
    })
}

/// Context-specific, constructed (`[n] EXPLICIT`).
const CONTEXT_CONSTRUCTED: u8 = 0xa0;
const TAG_PURPOSE: u32 = 1;
const TAG_ORIGIN: u32 = 702;
const TAG_ROOT_OF_TRUST: u32 = 704;
const TAG_ATTESTATION_APPLICATION_ID: u32 = 709;
const VERIFIED_BOOT_STATE_VERIFIED: i64 = 0;

/// Parses the fields Core checks from an `AuthorizationList` (a SEQUENCE of explicitly tagged,
/// optional fields; unknown fields are skipped).
fn parse_authorization_list(mut list: &[u8]) -> Result<AuthorizationList, HwKeyError> {
    let mut parsed = AuthorizationList::default();
    while !list.is_empty() {
        let element = read_element(list)?;
        list = element.rest;
        if element.class_bits != CONTEXT_CONSTRUCTED {
            return Err(invalid("malformed AuthorizationList entry"));
        }
        match element.tag {
            TAG_PURPOSE => {
                let (mut set, rest) = read_universal(element.value, 0x31, "purpose SET")?;
                if !rest.is_empty() {
                    return Err(invalid("trailing data after purpose"));
                }
                while !set.is_empty() {
                    let (value, next) = read_universal(set, 0x02, "purpose INTEGER")?;
                    parsed.purposes.push(read_der_int(value)?);
                    set = next;
                }
            }
            TAG_ORIGIN => {
                let (value, rest) = read_universal(element.value, 0x02, "origin INTEGER")?;
                if !rest.is_empty() || parsed.origin.is_some() {
                    return Err(invalid("malformed origin"));
                }
                parsed.origin = Some(read_der_int(value)?);
            }
            TAG_ROOT_OF_TRUST => {
                if parsed.root_of_trust.is_some() {
                    return Err(invalid("duplicate RootOfTrust"));
                }
                parsed.root_of_trust = Some(parse_root_of_trust(element.value)?);
            }
            TAG_ATTESTATION_APPLICATION_ID => {
                if parsed.attestation_application_id.is_some() {
                    return Err(invalid("duplicate attestationApplicationId"));
                }
                parsed.attestation_application_id =
                    Some(parse_attestation_application_id(element.value)?);
            }
            _ => {}
        }
    }
    Ok(parsed)
}

/// Parses ASN.1 `KeyDescription` from the Android Key Attestation extension bytes.
///
/// `KeyDescription ::= SEQUENCE { attestationVersion INTEGER, attestationSecurityLevel
///   ENUMERATED, keyMintVersion INTEGER, keyMintSecurityLevel ENUMERATED, attestationChallenge
///   OCTET STRING, uniqueId OCTET STRING, softwareEnforced AuthorizationList,
///   hardwareEnforced AuthorizationList, ... }`
fn parse_android_key_description(ext_bytes: &[u8]) -> Result<AndroidKeyDescription, HwKeyError> {
    let (seq, trailing) = read_universal(ext_bytes, 0x30, "KeyDescription SEQUENCE")?;
    if !trailing.is_empty() {
        return Err(invalid("KeyDescription must be a DER SEQUENCE"));
    }
    let (value, seq) = read_universal(seq, 0x02, "attestationVersion")?;
    let attestation_version = read_der_int(value)?;
    let (value, seq) = read_universal(seq, 0x0a, "attestationSecurityLevel")?;
    let attestation_security_level = read_der_int(value)?;
    let (_, seq) = read_universal(seq, 0x02, "keymasterVersion")?;
    let (value, seq) = read_universal(seq, 0x0a, "keymasterSecurityLevel")?;
    let keymaster_security_level = read_der_int(value)?;
    let (challenge, seq) = read_universal(seq, 0x04, "attestationChallenge")?;
    let (_, seq) = read_universal(seq, 0x04, "uniqueId")?;
    let (software, seq) = read_universal(seq, 0x30, "softwareEnforced")?;
    let (hardware, _) = read_universal(seq, 0x30, "hardwareEnforced")?;
    Ok(AndroidKeyDescription {
        attestation_version,
        attestation_security_level,
        keymaster_security_level,
        challenge: challenge.to_vec(),
        software_enforced: parse_authorization_list(software)?,
        hardware_enforced: parse_authorization_list(hardware)?,
    })
}
