//! Hardware-bound device identity (Wave B): P-256 keys, canonical signing payloads, Core-issued
//! single-use challenges, and platform attestation verification.

pub mod attestation;
#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, VecDeque},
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
const MAX_CHALLENGES: usize = 50_000;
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

/// What a Core-issued signing challenge is for. A nonce is refused for any other purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignPurpose {
    PostureConnect,
    MfaStart,
    KeyRotate,
}

/// Domain-separated canonical posture-only connect message, signed over a Core-issued nonce.
#[must_use]
pub fn connect_message(
    location_id: Id,
    device_pubkey: &str,
    nonce: &str,
    facts_digest: &str,
) -> Vec<u8> {
    format!("xguard-posture-connect-v2\n{location_id}\n{device_pubkey}\n{nonce}\n{facts_digest}")
        .into_bytes()
}

/// Domain-separated canonical MFA start message (`facts_digest` is empty when no posture),
/// signed over a Core-issued nonce.
#[must_use]
pub fn mfa_start_message(
    location_id: Id,
    device_pubkey: &str,
    nonce: &str,
    facts_digest: &str,
) -> Vec<u8> {
    format!("xguard-mfa-start-v2\n{location_id}\n{device_pubkey}\n{nonce}\n{facts_digest}")
        .into_bytes()
}

/// Domain-separated key rotation message, signed by the old (registered) key.
#[must_use]
pub fn rotate_message(
    device_pubkey: &str,
    nonce: &str,
    old_fingerprint: &str,
    new_fingerprint: &str,
    new_backing: HardwareKeyBacking,
) -> Vec<u8> {
    format!(
        "xguard-hwkey-rotate-v1\n{device_pubkey}\n{nonce}\n{old_fingerprint}\n{new_fingerprint}\n{}",
        new_backing.as_str()
    )
    .into_bytes()
}

/// Lifetime of a connect / MFA start / rotation challenge.
pub const SIGN_CHALLENGE_TTL: Duration = Duration::from_secs(120);
/// Outstanding sign challenges per device; issuing another evicts the oldest.
pub const MAX_SIGN_CHALLENGES_PER_DEVICE: usize = 4;
/// Sign challenges one device may obtain per [`SIGN_CHALLENGE_WINDOW`].
pub const SIGN_CHALLENGES_PER_WINDOW: u32 = 20;
pub const SIGN_CHALLENGE_WINDOW: Duration = Duration::from_secs(60);
/// Devices with sign-challenge state held at once (each holds at most 4 nonces).
const MAX_SIGN_DEVICES: usize = 50_000;
/// A repeated hardware-key signature failure of one device is logged at most this often.
pub const SIGNATURE_FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(600);
const MAX_FAILURE_LOG_DEVICES: usize = 50_000;

fn is_valid_server_nonce(nonce: &str) -> bool {
    nonce.len() == NONCE_HEX_LEN && nonce.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug)]
struct PendingChallenge {
    nonce: String,
    issued_at: Instant,
}

#[derive(Debug)]
struct SignChallenge {
    nonce: String,
    purpose: SignPurpose,
    location_id: Id,
    issued_at: Instant,
}

#[derive(Debug)]
struct DeviceSignState {
    pending: VecDeque<SignChallenge>,
    window_start: Instant,
    issued_in_window: u32,
}

impl DeviceSignState {
    fn is_idle(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.window_start) >= SIGN_CHALLENGE_WINDOW
            && self
                .pending
                .iter()
                .all(|c| now.saturating_duration_since(c.issued_at) > SIGN_CHALLENGE_TTL)
    }
}

#[derive(Debug)]
struct FailureLog {
    /// The latest reason, for debugging.
    #[allow(dead_code)]
    reason: String,
    logged_at: Instant,
    suppressed: u32,
}

#[derive(Debug, Default)]
struct StoreState {
    challenges: HashMap<Id, PendingChallenge>,
    sign: HashMap<Id, DeviceSignState>,
    failures: HashMap<Id, FailureLog>,
}

/// Bounded in-memory single-use nonces for hardware key registration, connect, MFA start and
/// key rotation, plus the per-device rate limit of signature-failure events.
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

fn random_nonce() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex_lower(&bytes)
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

    fn lock(&self) -> std::sync::MutexGuard<'_, StoreState> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Issues a fresh single-use 256-bit hex challenge nonce for `device_id` registration.
    pub fn issue_challenge(&self, device_id: Id, now: Instant) -> Result<String, HwKeyError> {
        let nonce = random_nonce();
        let mut guard = self.lock();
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
        let mut guard = self.lock();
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

    /// Issues a single-use nonce for a connect, MFA start or key rotation signature, bound to
    /// `device_id`, `purpose` and `location_id` (0 for rotation).
    ///
    /// A device holds at most [`MAX_SIGN_CHALLENGES_PER_DEVICE`] nonces (a new one evicts the
    /// oldest) and obtains at most [`SIGN_CHALLENGES_PER_WINDOW`] per minute, so one device can
    /// neither fill the store nor keep many valid nonces.
    pub fn issue_sign_challenge(
        &self,
        device_id: Id,
        purpose: SignPurpose,
        location_id: Id,
        now: Instant,
    ) -> Result<String, HwKeyError> {
        let nonce = random_nonce();
        let rate_limit = self.rate_limit.load(Ordering::Relaxed);
        let mut guard = self.lock();
        if !guard.sign.contains_key(&device_id) && guard.sign.len() >= MAX_SIGN_DEVICES {
            guard.sign.retain(|_, state| !state.is_idle(now));
            if guard.sign.len() >= MAX_SIGN_DEVICES {
                return Err(HwKeyError::RateLimited);
            }
        }
        let state = guard.sign.entry(device_id).or_insert_with(|| DeviceSignState {
            pending: VecDeque::new(),
            window_start: now,
            issued_in_window: 0,
        });
        if now.saturating_duration_since(state.window_start) >= SIGN_CHALLENGE_WINDOW {
            state.window_start = now;
            state.issued_in_window = 0;
        }
        if rate_limit && state.issued_in_window >= SIGN_CHALLENGES_PER_WINDOW {
            return Err(HwKeyError::RateLimited);
        }
        state.issued_in_window = state.issued_in_window.saturating_add(1);
        state
            .pending
            .retain(|c| now.saturating_duration_since(c.issued_at) <= SIGN_CHALLENGE_TTL);
        while state.pending.len() >= MAX_SIGN_CHALLENGES_PER_DEVICE {
            state.pending.pop_front();
        }
        state.pending.push_back(SignChallenge {
            nonce: nonce.clone(),
            purpose,
            location_id,
            issued_at: now,
        });
        Ok(nonce)
    }

    /// Consumes a sign challenge: the nonce must have been issued to `device_id` for `purpose`
    /// and `location_id` and not have expired. A matching nonce is removed whatever the
    /// outcome, so it can never be used twice.
    pub fn consume_sign_challenge(
        &self,
        device_id: Id,
        purpose: SignPurpose,
        location_id: Id,
        nonce: &str,
        now: Instant,
    ) -> Result<(), HwKeyError> {
        if !is_valid_server_nonce(nonce) {
            return Err(HwKeyError::InvalidNonce("malformed challenge nonce"));
        }
        let mut guard = self.lock();
        let Some(state) = guard.sign.get_mut(&device_id) else {
            return Err(HwKeyError::InvalidNonce("unknown challenge"));
        };
        // Compare against every pending nonce in constant time, without an early exit.
        let mut found = None;
        for (index, challenge) in state.pending.iter().enumerate() {
            if constant_time_eq(challenge.nonce.as_bytes(), nonce.as_bytes()) {
                found = Some(index);
            }
        }
        let Some(challenge) = found.and_then(|index| state.pending.remove(index)) else {
            return Err(HwKeyError::InvalidNonce("unknown challenge"));
        };
        if now.saturating_duration_since(challenge.issued_at) > SIGN_CHALLENGE_TTL {
            return Err(HwKeyError::InvalidNonce("challenge expired"));
        }
        if challenge.purpose != purpose || challenge.location_id != location_id {
            return Err(HwKeyError::InvalidNonce(
                "challenge issued for another purpose or location",
            ));
        }
        Ok(())
    }

    /// Whether a hardware-key signature failure of `device_id` should be written to the
    /// activity log: the first failure after a success (a change of state), then at most once
    /// per [`SIGNATURE_FAILURE_LOG_INTERVAL`] whatever the reason. Returns the number of
    /// failures not logged since the last event. Callers that do not hold the key can therefore
    /// not flood the activity log.
    pub fn should_log_signature_failure(
        &self,
        device_id: Id,
        reason: &str,
        now: Instant,
    ) -> Option<u32> {
        let mut guard = self.lock();
        if let Some(entry) = guard.failures.get_mut(&device_id) {
            if now.saturating_duration_since(entry.logged_at) < SIGNATURE_FAILURE_LOG_INTERVAL {
                entry.suppressed = entry.suppressed.saturating_add(1);
                entry.reason = reason.to_owned();
                return None;
            }
            let suppressed = entry.suppressed;
            *entry = FailureLog {
                reason: reason.to_owned(),
                logged_at: now,
                suppressed: 0,
            };
            return Some(suppressed);
        }
        if guard.failures.len() >= MAX_FAILURE_LOG_DEVICES {
            guard.failures.retain(|_, entry| {
                now.saturating_duration_since(entry.logged_at) < SIGNATURE_FAILURE_LOG_INTERVAL
            });
            if guard.failures.len() >= MAX_FAILURE_LOG_DEVICES {
                return None;
            }
        }
        guard.failures.insert(
            device_id,
            FailureLog {
                reason: reason.to_owned(),
                logged_at: now,
                suppressed: 0,
            },
        );
        Some(0)
    }

    /// A valid signature ends the failing state: the next failure is logged again.
    pub fn signature_succeeded(&self, device_id: Id) {
        self.lock().failures.remove(&device_id);
    }

    /// Drops any pending challenge for a device (e.g., on revoke).
    pub fn clear_device(&self, device_id: Id) {
        let mut guard = self.lock();
        guard.challenges.remove(&device_id);
        guard.sign.remove(&device_id);
        guard.failures.remove(&device_id);
    }
}
