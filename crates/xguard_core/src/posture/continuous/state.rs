//! The in-memory state of continuous posture: one entry per monitored session, keyed by device
//! and location, plus one sorted deadline set for all of them.
//!
//! Everything here is synchronous and takes the current time as an argument, so it can be
//! tested without a clock or a database. [`super::ContinuousPosture`] wraps it in a mutex that
//! is never held across an `await`.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::IpAddr,
    time::{Duration, Instant},
};

use rand::{RngCore, rngs::OsRng};
use xguard_common::db::{
    Id,
    models::device_posture::{LocationScanSettings, PostureAction},
};

use super::{digest::is_digest, enforce::enforced_action};
use crate::sso::constant_time_eq;

/// Device and location.
pub type Key = (Id, Id);

/// Jitter around the interval, in percent.
pub const JITTER_PERCENT: u32 = 10;
/// Full facts are required at least this often.
pub const FULL_REPORT_PERIOD: Duration = Duration::from_mins(15);
/// A nonce is valid for this many intervals.
const NONCE_INTERVALS: u32 = 2;
/// Time for scanning the device and reaching Core, added to every deadline.
const DEADLINE_ALLOWANCE: Duration = Duration::from_secs(30);
/// Rate limit: at most this many requests per interval on average...
const BUCKET_PER_INTERVAL: f64 = 2.0;
/// ...with one more allowed in a burst (recovering from an expired nonce takes a challenge and
/// a report right after a refused report).
const BUCKET_CAPACITY: f64 = 3.0;
/// Quarantined devices without a session are forgotten after this long without a request (the
/// quarantine itself stays in the database; a new challenge brings the state back).
const QUARANTINE_IDLE: Duration = Duration::from_hours(24);
/// Upper bound on tracked sessions, so a flood of sessions cannot exhaust memory.
pub const MAX_SESSIONS: usize = 250_000;
/// The failure recorded when a device stops reporting.
pub const REPORTS_STOPPED: &str = "posture reports stopped";
/// First delay before retrying an enforcement that failed (a database or gateway error); it
/// doubles with every attempt...
const RETRY_BASE: Duration = Duration::from_secs(5);
/// ...up to this.
pub const RETRY_MAX: Duration = Duration::from_mins(5);

/// The delay before enforcement attempt `attempts + 1` (`attempts` failed so far, at least 1).
#[must_use]
pub fn retry_delay(attempts: u32) -> Duration {
    let doublings = attempts.saturating_sub(1).min(16);
    RETRY_BASE.saturating_mul(1 << doublings).min(RETRY_MAX)
}

/// The continuous posture settings of a location.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub interval: Duration,
    pub grace: u32,
    pub action: PostureAction,
}

impl Settings {
    #[must_use]
    pub fn new(interval_minutes: i32, grace: i32, action: PostureAction) -> Self {
        // Validated on input and by database constraints; clamp anyway.
        let minutes = u64::try_from(interval_minutes.clamp(1, 15)).unwrap_or(5);
        Self {
            interval: Duration::from_mins(minutes),
            grace: u32::try_from(grace.clamp(1, 10)).unwrap_or(2),
            action,
        }
    }

    #[must_use]
    pub fn from_db(settings: &LocationScanSettings) -> Self {
        Self::new(
            settings.scan_interval,
            settings.grace_reports,
            settings.action,
        )
    }

    #[must_use]
    pub fn nonce_ttl(&self) -> Duration {
        self.interval * NONCE_INTERVALS
    }

    /// When a device that last reported at `from` has missed `grace` reports.
    #[must_use]
    pub fn deadline(&self, from: Instant) -> Instant {
        from + self.interval * self.grace + self.interval / 10 + DEADLINE_ALLOWANCE
    }
}

/// A token bucket refilled at [`BUCKET_PER_INTERVAL`] tokens per interval.
#[derive(Clone, Debug)]
struct TokenBucket {
    tokens: f64,
    updated: Instant,
}

impl TokenBucket {
    fn new(now: Instant) -> Self {
        Self {
            tokens: BUCKET_CAPACITY,
            updated: now,
        }
    }

    fn take(&mut self, now: Instant, interval: Duration) -> bool {
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        let rate = BUCKET_PER_INTERVAL / interval.as_secs_f64().max(1.0);
        self.tokens = (self.tokens + elapsed * rate).min(BUCKET_CAPACITY);
        self.updated = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Whether a monitored session complies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Compliance {
    Compliant,
    Failing {
        checks: Vec<String>,
        reports_stopped: bool,
    },
}

/// A failure that is not enforced yet. The session's compliance only becomes `Failing` once
/// the action was applied, so a failed enforcement (a database error, say) is retried from
/// the deadline set instead of leaving a failing device connected.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingEnforcement {
    checks: Vec<String>,
    reports_stopped: bool,
    /// Whether enforcing it writes the activity log event (false when the device was already
    /// failing and only the action is applied).
    log: bool,
    /// Failed attempts so far.
    attempts: u32,
}

#[derive(Clone, Debug)]
struct Nonce {
    value: String,
    expires: Instant,
}

/// Cached active hardware key material for verifying continuous posture heartbeats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedHardwareKey {
    pub public_key_spki: Vec<u8>,
    pub fingerprint: String,
    pub attestation_format: Option<String>,
    pub attestation_details: Option<serde_json::Value>,
}

/// One monitored session (or a quarantined device without a session).
#[derive(Clone, Debug)]
pub struct SessionState {
    /// The VPN session; `None` for a quarantined device that is not connected.
    pub session_id: Option<Id>,
    pub settings: Settings,
    /// Digests of the device's polling tokens, once a challenge authenticated the device.
    token_digests: Vec<String>,
    /// Active hardware-bound P-256 public key SPKI DER, SHA-256 hex fingerprint, and attestation
    /// metadata, if enrolled.
    pub(crate) hardware_key: Option<CachedHardwareKey>,
    nonce: Option<Nonce>,
    pub last_sequence: u64,
    /// Digest of the facts last evaluated.
    digest: Option<String>,
    last_full: Option<Instant>,
    /// The policy generation of the last full report.
    generation: u64,
    deadline: Option<Instant>,
    pub compliance: Compliance,
    /// A failure whose enforcement has not completed.
    pending: Option<PendingEnforcement>,
    pub quarantined: bool,
    bucket: TokenBucket,
    last_seen: Instant,
    /// Last evaluated client IP address, used to detect IP roaming on heartbeats.
    pub last_ip: Option<IpAddr>,
}

impl SessionState {
    fn new(
        session_id: Option<Id>,
        settings: Settings,
        quarantined: bool,
        generation: u64,
        now: Instant,
    ) -> Self {
        Self {
            session_id,
            settings,
            token_digests: Vec::new(),
            hardware_key: None,
            nonce: None,
            last_sequence: 0,
            digest: None,
            last_full: None,
            generation,
            deadline: None,
            // A session exists only after the connection-time check passed.
            compliance: if quarantined {
                Compliance::Failing {
                    checks: vec![xguard_proto::POSTURE_QUARANTINED_REASON.to_owned()],
                    reports_stopped: false,
                }
            } else {
                Compliance::Compliant
            },
            pending: None,
            quarantined,
            bucket: TokenBucket::new(now),
            last_seen: now,
            last_ip: None,
        }
    }

    /// Whether the next report must carry full facts.
    fn full_report_due(&self, generation: u64, now: Instant) -> bool {
        self.digest.is_none()
            || self.generation != generation
            || self
                .last_full
                .is_none_or(|at| now.saturating_duration_since(at) >= FULL_REPORT_PERIOD)
    }

    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    /// Whether a failure of this session still waits for its enforcement.
    #[must_use]
    pub fn enforcement_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// When the session's next deadline (heartbeat or enforcement retry) falls.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
}

/// A challenge to send to the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub nonce: String,
    pub interval: Duration,
    pub full_report_required: bool,
    pub expires_in: Duration,
    pub last_sequence: u64,
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// No state for the device, or a wrong token: the caller must authenticate through the
    /// database (challenge) or is refused (report).
    Unauthenticated,
    NonceInvalid(&'static str),
    RateLimited,
}

/// What a report needs after its nonce and sequence number were accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportPlan {
    /// Full facts: evaluate them.
    Evaluate,
    /// The digest matched and full facts are not due: the report counted as a heartbeat.
    Heartbeat,
    /// A digest-only report that was not accepted: ask for full facts now.
    FullRequired,
}

/// A change of compliance, to log and enforce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transition {
    Failed {
        checks: Vec<String>,
        reports_stopped: bool,
    },
    Restored {
        was_quarantined: bool,
    },
}

/// A session whose deadline passed: its device stopped reporting, or the enforcement of a
/// failure is retried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expired {
    pub key: Key,
    pub session_id: Option<Id>,
    pub action: PostureAction,
    pub checks: Vec<String>,
    pub reports_stopped: bool,
    /// Whether this is a change to log (the session was compliant). Already failing sessions
    /// are not reported again.
    pub transition: bool,
}

/// An active session seen in the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveSession {
    pub key: Key,
    pub session_id: Id,
    /// When the session was created, or when Core started if later.
    pub started: Instant,
}

/// All monitored sessions.
#[derive(Debug, Default)]
pub struct Store {
    sessions: HashMap<Key, SessionState>,
    /// Device public key to device ID, for reports.
    by_pubkey: HashMap<String, Id>,
    /// The other way round, so forgetting a device does not scan every key.
    pubkey_of: HashMap<Id, String>,
    /// The tracked locations of each device, so removals do not scan every session.
    locations_of: HashMap<Id, HashSet<Id>>,
    deadlines: BTreeSet<(Instant, Key)>,
}

/// A fresh random nonce (256 bits, hex).
fn new_nonce() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

impl Store {
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    #[must_use]
    pub fn get(&self, key: &Key) -> Option<&SessionState> {
        self.sessions.get(key)
    }

    /// The earliest deadline, if any.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.deadlines.first().map(|(at, _)| *at)
    }

    fn set_deadline(&mut self, key: Key, deadline: Option<Instant>) {
        let Some(state) = self.sessions.get_mut(&key) else {
            return;
        };
        if let Some(old) = state.deadline.take() {
            self.deadlines.remove(&(old, key));
        }
        if let Some(new) = deadline {
            state.deadline = Some(new);
            self.deadlines.insert((new, key));
        }
    }

    /// Starts tracking a session (or a quarantined device), or updates it. A different session
    /// for the same device and location replaces the old state. Returns `false` when the store
    /// is full.
    pub fn upsert(
        &mut self,
        key: Key,
        session_id: Option<Id>,
        settings: Settings,
        quarantined: bool,
        generation: u64,
        started: Instant,
        now: Instant,
    ) -> bool {
        if let Some(state) = self.sessions.get_mut(&key)
            && state.session_id == session_id
        {
            let interval_changed = state.settings.interval != settings.interval
                || state.settings.grace != settings.grace;
            state.settings = settings;
            if interval_changed && state.deadline.is_some() {
                let deadline = settings.deadline(now);
                self.set_deadline(key, Some(deadline));
            }
            return true;
        }
        let replaced = self.sessions.get(&key).cloned();
        if replaced.is_none() && self.sessions.len() >= MAX_SESSIONS {
            return false;
        }
        self.set_deadline(key, None);
        let mut state = SessionState::new(session_id, settings, quarantined, generation, now);
        if let Some(old) = replaced {
            // Same device: keep its credentials and never let the sequence go back.
            state.token_digests = old.token_digests;
            state.hardware_key = old.hardware_key;
            state.last_sequence = old.last_sequence;
        }
        self.sessions.insert(key, state);
        self.locations_of.entry(key.0).or_default().insert(key.1);
        if session_id.is_some() && !quarantined {
            self.set_deadline(key, Some(settings.deadline(started)));
        }
        true
    }

    /// Stops tracking a session. Constant time: the per-device index tells whether the device
    /// has other sessions.
    pub fn remove(&mut self, key: &Key) -> Option<SessionState> {
        self.set_deadline(*key, None);
        let state = self.sessions.remove(key)?;
        let device_gone = match self.locations_of.get_mut(&key.0) {
            Some(locations) => {
                locations.remove(&key.1);
                locations.is_empty()
            }
            None => true,
        };
        if device_gone {
            self.locations_of.remove(&key.0);
            self.forget_pubkey(key.0);
        }
        Some(state)
    }

    fn forget_pubkey(&mut self, device_id: Id) {
        if let Some(pubkey) = self.pubkey_of.remove(&device_id)
            && self.by_pubkey.get(&pubkey) == Some(&device_id)
        {
            self.by_pubkey.remove(&pubkey);
        }
    }

    /// Records the device's public key and token digests after it authenticated against the
    /// database.
    pub fn set_credentials(&mut self, key: Key, pubkey: &str, token_digests: Vec<String>) {
        if let Some(state) = self.sessions.get_mut(&key) {
            state.token_digests = token_digests;
            // A device whose WireGuard key changed is found by its new key only.
            if let Some(old) = self.pubkey_of.insert(key.0, pubkey.to_owned())
                && old != pubkey
                && self.by_pubkey.get(&old) == Some(&key.0)
            {
                self.by_pubkey.remove(&old);
            }
            self.by_pubkey.insert(pubkey.to_owned(), key.0);
        }
    }

    /// Replaces the token digests after the tokens were reloaded from the database.
    pub fn set_tokens(&mut self, key: &Key, token_digests: Vec<String>) {
        if let Some(state) = self.sessions.get_mut(key) {
            state.token_digests = token_digests;
        }
    }

    /// Stores or clears the cached active hardware key material for `key`.
    pub fn set_hardware_key(&mut self, key: &Key, hardware_key: Option<CachedHardwareKey>) {
        if let Some(state) = self.sessions.get_mut(key) {
            state.hardware_key = hardware_key;
        }
    }

    /// Last evaluated client IP address for `key`.
    #[must_use]
    pub fn last_ip(&self, key: &Key) -> Option<IpAddr> {
        self.sessions.get(key).and_then(|state| state.last_ip)
    }

    /// Updates `last_ip` for `key`.
    pub fn set_last_ip(&mut self, key: &Key, ip: Option<IpAddr>) {
        if let Some(state) = self.sessions.get_mut(key) {
            state.last_ip = ip;
        }
    }

    /// Forces the next challenge/report to carry full facts (e.g. after IP roaming on challenge).
    pub fn invalidate_digest(&mut self, key: &Key) {
        if let Some(state) = self.sessions.get_mut(key) {
            state.digest = None;
        }
    }

    /// Removes all tracked sessions and identity mappings for `device_id`.
    pub fn remove_device(&mut self, device_id: Id) {
        let locations: Vec<Id> = self
            .locations_of
            .get(&device_id)
            .map(|locations| locations.iter().copied().collect())
            .unwrap_or_default();
        for location_id in locations {
            self.remove(&(device_id, location_id));
        }
        self.locations_of.remove(&device_id);
        self.forget_pubkey(device_id);
    }

    /// The number of tracked devices (for tests and metrics).
    #[must_use]
    pub fn device_count(&self) -> usize {
        self.locations_of.len()
    }

    /// The tracked session of `pubkey` in `location_id` when `token_digest` is one of its
    /// tokens (constant-time comparison).
    #[must_use]
    pub fn authenticate(&self, pubkey: &str, location_id: Id, token_digest: &str) -> Option<Key> {
        let device_id = *self.by_pubkey.get(pubkey)?;
        let key = (device_id, location_id);
        let state = self.sessions.get(&key)?;
        state
            .token_digests
            .iter()
            .any(|digest| constant_time_eq(digest.as_bytes(), token_digest.as_bytes()))
            .then_some(key)
    }

    /// Takes one request from the session's rate limit.
    pub fn take_rate(&mut self, key: &Key, now: Instant) -> Result<(), Rejection> {
        let state = self
            .sessions
            .get_mut(key)
            .ok_or(Rejection::Unauthenticated)?;
        state.last_seen = now;
        let interval = state.settings.interval;
        if state.bucket.take(now, interval) {
            Ok(())
        } else {
            Err(Rejection::RateLimited)
        }
    }

    /// Issues a fresh nonce, replacing any outstanding one.
    pub fn challenge(&mut self, key: &Key, generation: u64, now: Instant) -> Option<Challenge> {
        let state = self.sessions.get_mut(key)?;
        let nonce = new_nonce();
        let ttl = state.settings.nonce_ttl();
        state.nonce = Some(Nonce {
            value: nonce.clone(),
            expires: now + ttl,
        });
        Some(Challenge {
            nonce,
            interval: state.settings.interval,
            full_report_required: state.full_report_due(generation, now),
            expires_in: ttl,
            last_sequence: state.last_sequence,
        })
    }

    /// Checks and consumes a report's nonce and sequence number, and decides what the report
    /// needs. The caller authenticated and rate-limited the request.
    pub fn begin_report(
        &mut self,
        key: &Key,
        nonce: &str,
        sequence: u64,
        digest: Option<&str>,
        generation: u64,
        now: Instant,
    ) -> Result<ReportPlan, Rejection> {
        self.begin_report_from_ip(key, nonce, sequence, digest, generation, None, now)
    }

    /// Like [`Self::begin_report`], also checking whether the client's IP changed since the last
    /// full evaluation. On IP change, digest-only heartbeats return [`ReportPlan::FullRequired`].
    #[allow(clippy::too_many_arguments)]
    pub fn begin_report_from_ip(
        &mut self,
        key: &Key,
        nonce: &str,
        sequence: u64,
        digest: Option<&str>,
        generation: u64,
        incoming_ip: Option<IpAddr>,
        now: Instant,
    ) -> Result<ReportPlan, Rejection> {
        let state = self
            .sessions
            .get_mut(key)
            .ok_or(Rejection::Unauthenticated)?;
        // Single use: whatever happens next, this nonce is gone.
        let Some(expected) = state.nonce.take() else {
            return Err(Rejection::NonceInvalid("no outstanding nonce"));
        };
        if !constant_time_eq(expected.value.as_bytes(), nonce.as_bytes()) {
            return Err(Rejection::NonceInvalid("unknown nonce"));
        }
        if now > expected.expires {
            return Err(Rejection::NonceInvalid("expired nonce"));
        }
        if sequence <= state.last_sequence {
            return Err(Rejection::NonceInvalid("sequence number did not increase"));
        }
        state.last_sequence = sequence;
        let Some(digest) = digest else {
            return Ok(ReportPlan::Evaluate);
        };
        let ip_changed = incoming_ip.is_some_and(|ip| state.last_ip != Some(ip));
        let accepted = is_digest(digest)
            && !ip_changed
            && !state.full_report_due(generation, now)
            && state
                .digest
                .as_deref()
                .is_some_and(|held| constant_time_eq(held.as_bytes(), digest.as_bytes()));
        if !accepted {
            return Ok(ReportPlan::FullRequired);
        }
        let deadline = (state.session_id.is_some() && !state.quarantined)
            .then(|| state.settings.deadline(now));
        self.set_deadline(*key, deadline);
        Ok(ReportPlan::Heartbeat)
    }

    /// Records the evaluation of a full report. Returns the change of compliance, if any.
    ///
    /// The change is not committed yet: the caller enforces it and then calls
    /// [`Self::commit_failure`] or [`Self::commit_restored`], or [`Self::enforcement_failed`]
    /// when the enforcement did not complete (the change is then retried).
    pub fn apply_evaluation(
        &mut self,
        key: &Key,
        failures: &[String],
        digest: String,
        generation: u64,
        now: Instant,
    ) -> Option<Transition> {
        let state = self.sessions.get_mut(key)?;
        state.digest = Some(digest);
        state.last_full = Some(now);
        state.generation = generation;
        let deadline = (state.session_id.is_some() && !state.quarantined)
            .then(|| state.settings.deadline(now));
        let compliant = state.compliance == Compliance::Compliant;
        let transition = match (compliant, failures.is_empty()) {
            (true, false) => {
                let attempts = state.pending.as_ref().map_or(0, |pending| pending.attempts);
                state.pending = Some(PendingEnforcement {
                    checks: failures.to_vec(),
                    reports_stopped: false,
                    log: true,
                    attempts,
                });
                Some(Transition::Failed {
                    checks: failures.to_vec(),
                    reports_stopped: false,
                })
            }
            (true, true) => {
                // Complies again before a pending failure was enforced: nothing to enforce.
                state.pending = None;
                None
            }
            (false, false) => {
                let previous = match &state.compliance {
                    Compliance::Failing { checks, .. } => checks.as_slice(),
                    Compliance::Compliant => &[],
                };
                // Still failing, but now with a stricter action (a forbidden process started
                // on an `alert` location): enforce it as a new failure.
                let action = state.settings.action;
                if enforced_action(action, failures) > enforced_action(action, previous)
                    && state.session_id.is_some()
                    && !state.quarantined
                {
                    let attempts = state.pending.as_ref().map_or(0, |pending| pending.attempts);
                    state.pending = Some(PendingEnforcement {
                        checks: failures.to_vec(),
                        reports_stopped: false,
                        log: true,
                        attempts,
                    });
                    self.set_deadline(*key, deadline);
                    return Some(Transition::Failed {
                        checks: failures.to_vec(),
                        reports_stopped: false,
                    });
                }
                if let Some(pending) = &mut state.pending {
                    pending.checks = failures.to_vec();
                }
                state.compliance = Compliance::Failing {
                    checks: failures.to_vec(),
                    reports_stopped: false,
                };
                None
            }
            (false, true) => Some(Transition::Restored {
                was_quarantined: state.quarantined,
            }),
        };
        self.set_deadline(*key, deadline);
        transition
    }

    /// The failure was enforced: the session is failing now, and gone (or quarantined) when the
    /// action ended it.
    pub fn commit_failure(&mut self, key: &Key, session_ended: bool, quarantined: bool) {
        if let Some(state) = self.sessions.get_mut(key) {
            let pending = state.pending.take();
            state.compliance = match pending {
                Some(pending) => Compliance::Failing {
                    checks: pending.checks,
                    reports_stopped: pending.reports_stopped,
                },
                // Complied again meanwhile; a quarantine still needs a compliant report.
                None if quarantined => Compliance::Failing {
                    checks: vec![xguard_proto::POSTURE_QUARANTINED_REASON.to_owned()],
                    reports_stopped: false,
                },
                None => state.compliance.clone(),
            };
        }
        if quarantined {
            self.set_quarantined(key, true);
        } else if session_ended {
            self.remove(key);
        }
    }

    /// The device complies again and its quarantine (if any) was lifted.
    pub fn commit_restored(&mut self, key: &Key, session_ended: bool) {
        if let Some(state) = self.sessions.get_mut(key) {
            state.compliance = Compliance::Compliant;
            state.pending = None;
        }
        if session_ended {
            self.remove(key);
        }
    }

    /// The enforcement of a change did not complete. The next report must carry full facts
    /// (so the change is evaluated and enforced again); a pending failure is also retried from
    /// the deadline set after [`retry_delay`]. Returns that delay.
    pub fn enforcement_failed(&mut self, key: &Key, now: Instant) -> Option<Duration> {
        let state = self.sessions.get_mut(key)?;
        state.digest = None;
        state.session_id?;
        let pending = state.pending.as_mut()?;
        pending.attempts = pending.attempts.saturating_add(1);
        let delay = retry_delay(pending.attempts);
        self.set_deadline(*key, Some(now + delay));
        Some(delay)
    }

    /// Marks the device quarantined (no deadline: it is not connected any more).
    pub fn set_quarantined(&mut self, key: &Key, quarantined: bool) {
        if let Some(state) = self.sessions.get_mut(key) {
            state.quarantined = quarantined;
            if quarantined {
                state.session_id = None;
                state.pending = None;
            }
        }
        if quarantined {
            self.set_deadline(*key, None);
        }
    }

    /// Takes the sessions whose deadline passed: a session with a failure whose enforcement did
    /// not complete is retried; any other session stopped reporting. Nothing is committed here:
    /// the caller enforces and then calls [`Self::commit_failure`] or
    /// [`Self::enforcement_failed`].
    pub fn expire(&mut self, now: Instant) -> Vec<Expired> {
        let mut expired = Vec::new();
        while let Some(&(at, key)) = self.deadlines.first() {
            if at > now {
                break;
            }
            self.deadlines.pop_first();
            let Some(state) = self.sessions.get_mut(&key) else {
                continue;
            };
            state.deadline = None;
            // The next report must re-evaluate full facts.
            state.digest = None;
            if state.pending.is_none() {
                let (checks, log) = match &state.compliance {
                    Compliance::Compliant => (vec![REPORTS_STOPPED.to_owned()], true),
                    // Already failing and only alerting: nothing new to do.
                    Compliance::Failing { checks, .. }
                        if enforced_action(state.settings.action, checks)
                            == PostureAction::Alert =>
                    {
                        continue;
                    }
                    // Already failing (and logged): apply the action again, keeping the
                    // checks that decide it.
                    Compliance::Failing { checks, .. } => {
                        let mut checks = checks.clone();
                        if !checks.iter().any(|check| check == REPORTS_STOPPED) {
                            checks.push(REPORTS_STOPPED.to_owned());
                        }
                        (checks, false)
                    }
                };
                state.pending = Some(PendingEnforcement {
                    checks,
                    reports_stopped: true,
                    log,
                    attempts: 0,
                });
            }
            let pending = state.pending.as_ref().expect("set above");
            expired.push(Expired {
                key,
                session_id: state.session_id,
                action: state.settings.action,
                checks: pending.checks.clone(),
                reports_stopped: pending.reports_stopped,
                transition: pending.log,
            });
        }
        expired
    }

    /// Brings the store in line with the database: tracks new sessions, refreshes settings,
    /// and forgets ended sessions, released quarantines and idle quarantined devices.
    /// `quarantines` are the quarantined device and location pairs.
    pub fn reconcile(
        &mut self,
        active: &[ActiveSession],
        settings: &HashMap<Id, Settings>,
        quarantines: &HashSet<Key>,
        generation: u64,
        now: Instant,
    ) {
        let mut seen = HashSet::with_capacity(active.len());
        for session in active {
            let Some(location_settings) = settings.get(&session.key.1) else {
                continue;
            };
            seen.insert(session.key);
            let ahead = self
                .sessions
                .get(&session.key)
                .is_some_and(|state| state.session_id.is_some_and(|id| id > session.session_id));
            if ahead {
                // A challenge already moved the state to a newer session.
                continue;
            }
            self.upsert(
                session.key,
                Some(session.session_id),
                *location_settings,
                false,
                generation,
                session.started,
                now,
            );
        }
        let stale: Vec<Key> = self
            .sessions
            .iter()
            .filter(|(key, state)| {
                if state.quarantined {
                    !quarantines.contains(key)
                        || !settings.contains_key(&key.1)
                        || now.saturating_duration_since(state.last_seen) > QUARANTINE_IDLE
                } else {
                    !seen.contains(key)
                }
            })
            .map(|(key, _)| *key)
            .collect();
        for key in stale {
            self.remove(&key);
        }
        // Failing sessions whose enforcement did not complete: retry now. A failing session
        // that is still connected although its action ends sessions (the enforcement failed,
        // or the action became stricter than `alert`) is enforced too.
        let mut retry = Vec::new();
        for key in &seen {
            let Some(state) = self.sessions.get_mut(key) else {
                continue;
            };
            if state.quarantined || state.session_id.is_none() {
                continue;
            }
            if state.pending.is_none()
                && let Compliance::Failing {
                    checks,
                    reports_stopped,
                } = &state.compliance
                && enforced_action(state.settings.action, checks) != PostureAction::Alert
            {
                state.pending = Some(PendingEnforcement {
                    checks: checks.clone(),
                    reports_stopped: *reports_stopped,
                    log: false,
                    attempts: 0,
                });
                retry.push(*key);
            } else if state.pending.is_some() && state.deadline.is_none() {
                retry.push(*key);
            }
        }
        for key in retry {
            self.set_deadline(key, Some(now));
        }
    }
}
