//! The in-memory state of continuous posture: one entry per monitored session, keyed by device
//! and location, plus one sorted deadline set for all of them.
//!
//! Everything here is synchronous and takes the current time as an argument, so it can be
//! tested without a clock or a database. [`super::ContinuousPosture`] wraps it in a mutex that
//! is never held across an `await`.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    time::{Duration, Instant},
};

use rand::{RngCore, rngs::OsRng};
use xguard_common::db::{
    Id,
    models::device_posture::{LocationScanSettings, PostureAction},
};

use super::digest::is_digest;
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

#[derive(Clone, Debug)]
struct Nonce {
    value: String,
    expires: Instant,
}

/// One monitored session (or a quarantined device without a session).
#[derive(Clone, Debug)]
pub struct SessionState {
    /// The VPN session; `None` for a quarantined device that is not connected.
    pub session_id: Option<Id>,
    pub settings: Settings,
    /// Digests of the device's polling tokens, once a challenge authenticated the device.
    token_digests: Vec<String>,
    /// Active hardware-bound P-256 public key SPKI DER and SHA-256 hex fingerprint, if enrolled.
    pub(crate) hardware_key: Option<(Vec<u8>, String)>,
    nonce: Option<Nonce>,
    pub last_sequence: u64,
    /// Digest of the facts last evaluated.
    digest: Option<String>,
    last_full: Option<Instant>,
    /// The policy generation of the last full report.
    generation: u64,
    deadline: Option<Instant>,
    pub compliance: Compliance,
    pub quarantined: bool,
    bucket: TokenBucket,
    last_seen: Instant,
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
            quarantined,
            bucket: TokenBucket::new(now),
            last_seen: now,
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

/// A session whose device stopped reporting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expired {
    pub key: Key,
    pub session_id: Option<Id>,
    pub action: PostureAction,
    /// Whether this is a change (the session was compliant). Already failing sessions are
    /// not reported again.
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
        if session_id.is_some() && !quarantined {
            self.set_deadline(key, Some(settings.deadline(started)));
        }
        true
    }

    /// Stops tracking a session.
    pub fn remove(&mut self, key: &Key) -> Option<SessionState> {
        self.set_deadline(*key, None);
        let state = self.sessions.remove(key)?;
        if !self.sessions.keys().any(|(device, _)| *device == key.0) {
            self.by_pubkey.retain(|_, device| *device != key.0);
        }
        Some(state)
    }

    /// Records the device's public key and token digests after it authenticated against the
    /// database.
    pub fn set_credentials(&mut self, key: Key, pubkey: &str, token_digests: Vec<String>) {
        if let Some(state) = self.sessions.get_mut(&key) {
            state.token_digests = token_digests;
            self.by_pubkey.insert(pubkey.to_owned(), key.0);
        }
    }

    /// Replaces the token digests after the tokens were reloaded from the database.
    pub fn set_tokens(&mut self, key: &Key, token_digests: Vec<String>) {
        if let Some(state) = self.sessions.get_mut(key) {
            state.token_digests = token_digests;
        }
    }

    /// Stores or clears the cached active hardware key `(spki_der, fingerprint)` for `key`.
    pub fn set_hardware_key(&mut self, key: &Key, hardware_key: Option<(Vec<u8>, String)>) {
        if let Some(state) = self.sessions.get_mut(key) {
            state.hardware_key = hardware_key;
        }
    }

    /// Removes all tracked sessions and identity mappings for `device_id`.
    pub fn remove_device(&mut self, device_id: Id) {
        let keys: Vec<Key> = self
            .sessions
            .keys()
            .copied()
            .filter(|(id, _)| *id == device_id)
            .collect();
        for key in keys {
            self.remove(&key);
        }
        self.by_pubkey.retain(|_, id| *id != device_id);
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
        let accepted = is_digest(digest)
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
        let previous = std::mem::replace(
            &mut state.compliance,
            if failures.is_empty() {
                Compliance::Compliant
            } else {
                Compliance::Failing {
                    checks: failures.to_vec(),
                    reports_stopped: false,
                }
            },
        );
        let was_quarantined = state.quarantined;
        let transition = match (&previous, failures.is_empty()) {
            (Compliance::Compliant, false) => Some(Transition::Failed {
                checks: failures.to_vec(),
                reports_stopped: false,
            }),
            (Compliance::Failing { .. }, true) => Some(Transition::Restored { was_quarantined }),
            _ => None,
        };
        self.set_deadline(*key, deadline);
        transition
    }

    /// Marks the device quarantined (no deadline: it is not connected any more).
    pub fn set_quarantined(&mut self, key: &Key, quarantined: bool) {
        if let Some(state) = self.sessions.get_mut(key) {
            state.quarantined = quarantined;
            if quarantined {
                state.session_id = None;
            }
        }
        if quarantined {
            self.set_deadline(*key, None);
        }
    }

    /// Takes the sessions whose deadline passed and marks them as having stopped reporting.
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
            let transition = state.compliance == Compliance::Compliant;
            state.compliance = Compliance::Failing {
                checks: vec![REPORTS_STOPPED.to_owned()],
                reports_stopped: true,
            };
            // The next report must re-evaluate full facts.
            state.digest = None;
            expired.push(Expired {
                key,
                session_id: state.session_id,
                action: state.settings.action,
                transition,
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
    }
}
