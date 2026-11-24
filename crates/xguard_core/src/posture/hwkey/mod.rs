//! Hardware-bound device identity (Wave B): P-256 keys, canonical signing payloads, challenge &
//! replay stores, and platform attestation verification.

pub mod attestation;
#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use p256::{
    PublicKey,
    ecdsa::{DerSignature, Signature, VerifyingKey, signature::Verifier},
    pkcs8::{DecodePublicKey, EncodePublicKey},
};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use thiserror::Error;
use xguard_common::db::{Id, models::device_hardware_key::HardwareKeyBacking};

use crate::sso::constant_time_eq;

/// Maximum encoded sizes accepted on the wire before decoding.
pub const MAX_SPKI_B64_LEN: usize = 512;
pub const MAX_SPKI_DER_LEN: usize = 256;
pub const MIN_SPKI_DER_LEN: usize = 64;
pub const MAX_SIG_B64_LEN: usize = 256;
pub const MAX_SIG_DER_LEN: usize = 128;
pub const NONCE_HEX_LEN: usize = 64;
pub const CHALLENGE_TTL: Duration = Duration::from_secs(300);
pub const CONNECT_TIMESTAMP_SKEW_SECS: i64 = 120;
pub const CONNECT_REPLAY_TTL: Duration = Duration::from_secs(240);
const MAX_CHALLENGES: usize = 50_000;
const MAX_CONNECT_NONCES: usize = 100_000;
const CHALLENGE_COOLDOWN: Duration = Duration::from_secs(2);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HwKeyError {
    #[error("invalid public key: {0}")]
    InvalidPublicKey(&'static str),
    #[error("invalid signature: {0}")]
    InvalidSignature(&'static str),
    #[error("invalid challenge or nonce: {0}")]
    InvalidNonce(&'static str),
    #[error("too many hardware key challenges requested")]
    RateLimited,
    #[error("timestamp outside allowed skew")]
    TimestampSkew,
    #[error("replayed request nonce")]
    Replay,
    #[error("invalid attestation: {0}")]
    InvalidAttestation(String),
}

/// Validates and parses a base64-encoded ECDSA P-256 SPKI DER public key.
/// Returns `(canonical_spki_der, verifying_key, lowercase_hex_fingerprint)`.
pub fn parse_spki_p256(spki_b64: &str) -> Result<(Vec<u8>, VerifyingKey, String), HwKeyError> {
    if spki_b64.is_empty() || spki_b64.len() > MAX_SPKI_B64_LEN {
        return Err(HwKeyError::InvalidPublicKey("bad length"));
    }
    let raw = BASE64
        .decode(spki_b64.trim())
        .map_err(|_| HwKeyError::InvalidPublicKey("bad base64"))?;
    if raw.len() < MIN_SPKI_DER_LEN || raw.len() > MAX_SPKI_DER_LEN {
        return Err(HwKeyError::InvalidPublicKey("unexpected DER length"));
    }
    let pk = PublicKey::from_public_key_der(&raw)
        .map_err(|_| HwKeyError::InvalidPublicKey("expected P-256 SPKI DER"))?;
    let canonical = pk
        .to_public_key_der()
        .map_err(|_| HwKeyError::InvalidPublicKey("failed to encode SPKI DER"))?
        .as_bytes()
        .to_vec();
    let vk = VerifyingKey::from(&pk);
    let fp = spki_fingerprint(&canonical);
    Ok((canonical, vk, fp))
}

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Computes lowercase hex SHA-256 fingerprint of SPKI DER bytes.
#[must_use]
pub fn spki_fingerprint(spki_der: &[u8]) -> String {
    hex_lower(&Sha256::digest(spki_der))
}

/// Verifies a base64-encoded ASN.1 DER ECDSA P-256 signature over `message`, normalizing high-S
/// signatures to low-S so all hardware keystores (Android, Windows NCrypt, Apple SE, TPM) pass.
pub fn verify_signature(spki_der: &[u8], message: &[u8], sig_b64: &str) -> Result<(), HwKeyError> {
    if sig_b64.is_empty() || sig_b64.len() > MAX_SIG_B64_LEN {
        return Err(HwKeyError::InvalidSignature("bad signature length"));
    }
    let sig_bytes = BASE64
        .decode(sig_b64.trim())
        .map_err(|_| HwKeyError::InvalidSignature("bad base64"))?;
    if sig_bytes.len() > MAX_SIG_DER_LEN {
        return Err(HwKeyError::InvalidSignature("DER too long"));
    }
    let pk = PublicKey::from_public_key_der(spki_der)
        .map_err(|_| HwKeyError::InvalidPublicKey("corrupt stored SPKI"))?;
    let vk = VerifyingKey::from(&pk);
    let der_sig =
        DerSignature::from_bytes(&sig_bytes).map_err(|_| HwKeyError::InvalidSignature("bad DER"))?;
    let sig = Signature::from_der(der_sig.as_bytes())
        .map_err(|_| HwKeyError::InvalidSignature("invalid ECDSA scalar"))?;
    let normalized = sig.normalize_s().unwrap_or(sig);
    vk.verify(message, &normalized)
        .map_err(|_| HwKeyError::InvalidSignature("signature verification failed"))
}

/// Domain-separated canonical registration proof message.
#[must_use]
pub fn register_message(
    device_pubkey: &str,
    nonce: &str,
    backing: HardwareKeyBacking,
    fingerprint: &str,
) -> Vec<u8> {
    format!(
        "xguard-hwkey-register-v1\n{device_pubkey}\n{nonce}\n{}\n{fingerprint}",
        backing.as_str()
    )
    .into_bytes()
}

/// Domain-separated canonical continuous posture report message.
#[must_use]
pub fn report_message(
    location_id: Id,
    device_pubkey: &str,
    nonce: &str,
    sequence: u64,
    effective_digest: &str,
) -> Vec<u8> {
    format!(
        "xguard-posture-report-v1\n{location_id}\n{device_pubkey}\n{nonce}\n{sequence}\n{effective_digest}"
    )
    .into_bytes()
}

/// Domain-separated canonical posture-only connect message.
#[must_use]
pub fn connect_message(
    location_id: Id,
    device_pubkey: &str,
    timestamp: i64,
    nonce: &str,
    facts_digest: &str,
) -> Vec<u8> {
    format!(
        "xguard-posture-connect-v1\n{location_id}\n{device_pubkey}\n{timestamp}\n{nonce}\n{facts_digest}"
    )
    .into_bytes()
}

/// Domain-separated canonical MFA start message (`facts_digest` is empty when no posture).
#[must_use]
pub fn mfa_start_message(
    location_id: Id,
    device_pubkey: &str,
    timestamp: i64,
    nonce: &str,
    facts_digest: &str,
) -> Vec<u8> {
    format!(
        "xguard-mfa-start-v1\n{location_id}\n{device_pubkey}\n{timestamp}\n{nonce}\n{facts_digest}"
    )
    .into_bytes()
}

fn is_valid_client_nonce(nonce: &str) -> bool {
    (16..=128).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Debug)]
struct PendingChallenge {
    nonce: String,
    issued_at: Instant,
}

#[derive(Debug, Default)]
struct StoreState {
    challenges: HashMap<Id, PendingChallenge>,
    connect_nonces: HashMap<(Id, String), Instant>,
}

/// Bounded in-memory nonces for hardware key registration and connect/MFA replay protection.
#[derive(Debug)]
pub struct HwKeyChallengeStore {
    inner: Mutex<StoreState>,
    rate_limit: AtomicBool,
}

impl Default for HwKeyChallengeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl HwKeyChallengeStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(StoreState::default()),
            rate_limit: AtomicBool::new(true),
        }
    }

    pub fn set_rate_limit(&self, enabled: bool) {
        self.rate_limit.store(enabled, Ordering::Relaxed);
    }

    /// Issues a fresh single-use 256-bit hex challenge nonce for `device_id` registration.
    pub fn issue_challenge(&self, device_id: Id, now: Instant) -> Result<String, HwKeyError> {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let nonce = hex_lower(&bytes);

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.rate_limit.load(Ordering::Relaxed)
            && let Some(prev) = guard.challenges.get(&device_id)
            && now.saturating_duration_since(prev.issued_at) < CHALLENGE_COOLDOWN
        {
            return Err(HwKeyError::RateLimited);
        }
        if !guard.challenges.contains_key(&device_id) && guard.challenges.len() >= MAX_CHALLENGES {
            guard
                .challenges
                .retain(|_, c| now.saturating_duration_since(c.issued_at) < CHALLENGE_TTL);
            if guard.challenges.len() >= MAX_CHALLENGES {
                return Err(HwKeyError::RateLimited);
            }
        }
        guard.challenges.insert(
            device_id,
            PendingChallenge {
                nonce: nonce.clone(),
                issued_at: now,
            },
        );
        Ok(nonce)
    }

    /// Consumes a registration challenge nonce in constant time (always removes pending nonce).
    pub fn consume_challenge(
        &self,
        device_id: Id,
        nonce: &str,
        now: Instant,
    ) -> Result<(), HwKeyError> {
        if nonce.len() != NONCE_HEX_LEN || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HwKeyError::InvalidNonce("malformed challenge nonce"));
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pending) = guard.challenges.remove(&device_id) else {
            return Err(HwKeyError::InvalidNonce("no pending challenge"));
        };
        if now.saturating_duration_since(pending.issued_at) > CHALLENGE_TTL {
            return Err(HwKeyError::InvalidNonce("challenge expired"));
        }
        if !constant_time_eq(pending.nonce.as_bytes(), nonce.as_bytes()) {
            return Err(HwKeyError::InvalidNonce("challenge mismatch"));
        }
        Ok(())
    }

    /// Verifies timestamp skew and rejects replayed connect/MFA nonces for `(device_id, nonce)`.
    pub fn check_and_record_connect_nonce(
        &self,
        device_id: Id,
        nonce: &str,
        timestamp: i64,
        now_unix: i64,
        now: Instant,
    ) -> Result<(), HwKeyError> {
        if (now_unix - timestamp).abs() > CONNECT_TIMESTAMP_SKEW_SECS {
            return Err(HwKeyError::TimestampSkew);
        }
        if !is_valid_client_nonce(nonce) {
            return Err(HwKeyError::InvalidNonce("malformed connect nonce"));
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .connect_nonces
            .retain(|_, seen| now.saturating_duration_since(*seen) < CONNECT_REPLAY_TTL);
        if guard.connect_nonces.len() >= MAX_CONNECT_NONCES {
            return Err(HwKeyError::RateLimited);
        }
        let key = (device_id, nonce.to_owned());
        if guard.connect_nonces.contains_key(&key) {
            return Err(HwKeyError::Replay);
        }
        guard.connect_nonces.insert(key, now);
        Ok(())
    }

    /// Drops any pending challenge for a device (e.g., on revoke).
    pub fn clear_device(&self, device_id: Id) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.challenges.remove(&device_id);
        guard.connect_nonces.retain(|(id, _), _| *id != device_id);
    }
}
