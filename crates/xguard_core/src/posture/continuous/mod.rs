//! Continuous device posture: connected devices report their posture every scan interval and
//! Core acts when they stop complying.
//!
//! Protocol (through Edge, see `PostureChallengeRequest` and `PostureReportRequest` in the
//! proto):
//! - After connecting, the client asks for a challenge: a single-use nonce (valid for two
//!   intervals), the interval (1, 5 or 15 minutes per policy), the jitter (±10%), the
//!   full-report period (15 minutes) and the last sequence number Core accepted.
//! - Each report answers the last nonce with a larger sequence number and either the full
//!   facts or, when they are unchanged, the digest Core returned for them ([`digest`]). Core
//!   refuses a used, unknown or expired nonce and a sequence number that did not increase.
//!   Every response carries the next nonce.
//! - Full facts are required every full-report period, after a policy change
//!   ([`request_full_reports`]), and when the digest does not match.
//! - A session that misses `grace_reports` consecutive reports fails with
//!   [`REPORTS_STOPPED`](state::REPORTS_STOPPED).
//!
//! Scale: the state of every monitored session is in memory ([`state::Store`]); a digest-only
//! report touches no database. The database is written only when compliance changes and on
//! full reports (the snapshot). One background task ([`ContinuousPosture::run`]) handles all
//! deadlines from one sorted set and reconciles the state with the active sessions once a
//! minute. Requests are rate-limited per device and location, after authentication, so a
//! caller without the device's token cannot use up the device's budget.
//!
//! Posture facts stay an opaque structure here: they are validated by
//! [`PostureFacts::from_proto`] and evaluated by [`evaluate`](super::evaluate), whatever facts
//! they contain.

pub mod digest;
pub mod enforce;
pub mod state;
pub mod throttle;

#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use chrono::Utc;
use sqlx::PgPool;
use tonic::Status;
use xguard_common::db::{
    Id,
    models::{
        Device, User, WireguardNetwork,
        device_hardware_key::DeviceHardwareKey,
        device_posture::{
            DevicePosture, DevicePosturePolicyStatus, LocationPostures, LocationScanSettings,
            MonitoredSession, PostureAction, PostureQuarantine, PostureSnapshot,
        },
        polling_token::polling_token_digest,
    },
};
use xguard_proto::{
    client_types::{
        PostureChallenge, PostureChallengeRequest, PostureEnforcementAction, PostureReportRequest,
        PostureReportResponse, PostureReportStatus,
    },
    device_revoked_status, posture_nonce_invalid_status, posture_rate_limited_status,
    posture_signature_invalid_status,
};

use self::{
    digest::{facts_digest, is_digest},
    enforce::{Failure, Outcome},
    state::{
        ActiveSession, Challenge, Compliance, FULL_REPORT_PERIOD, JITTER_PERCENT, Key, Rejection,
        ReportPlan, Settings, Store, Transition,
    },
};
use super::{PostureFacts, PostureResult, evaluate_with_hwkey, geoip::GeoIpService, hwkey};
use crate::{
    events::{BidiRequestContext, BidiStreamEvent, BidiStreamEventType, DesktopClientMfaEvent},
    mfa_engine::authorize::EventChannels,
    sso::constant_time_eq,
};

/// How often the background task reconciles the state with the database.
pub const RECONCILE_PERIOD: Duration = Duration::from_mins(1);
/// The background task wakes at least this often.
const MAX_TICK: Duration = Duration::from_secs(5);
const MAX_TOKEN_LEN: usize = 256;
const MAX_PUBKEY_LEN: usize = 128;
const NONCE_LEN: usize = 64;
/// Challenges that need the database (a device Core does not track yet, or a wrong token),
/// per device public key: a burst of 5, then one every 10 seconds...
const DB_CHALLENGE_BURST: u32 = 5;
const DB_CHALLENGE_PER: Duration = Duration::from_secs(10);
/// ...and per client IP address (when Edge passed it): a burst of 60, then 2 a second.
const DB_CHALLENGE_IP_BURST: u32 = 60;
const DB_CHALLENGE_IP_PER: Duration = Duration::from_millis(500);
/// Most keys each throttle remembers.
const DB_CHALLENGE_MAX_KEYS: usize = 100_000;

/// Bumped on every policy change, so every session sends full facts next.
static POLICY_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Requires full facts in the next report of every session (after a policy change).
pub fn request_full_reports() {
    POLICY_GENERATION.fetch_add(1, Ordering::Relaxed);
}

fn generation() -> u64 {
    POLICY_GENERATION.load(Ordering::Relaxed)
}

fn action_to_proto(action: PostureAction) -> PostureEnforcementAction {
    match action {
        PostureAction::Alert => PostureEnforcementAction::Alert,
        PostureAction::Disconnect => PostureEnforcementAction::Disconnect,
        PostureAction::Quarantine => PostureEnforcementAction::Quarantine,
    }
}

fn challenge_to_proto(
    challenge: Challenge,
    probes: Option<xguard_proto::client_types::PostureProbeConfig>,
) -> PostureChallenge {
    let secs = |duration: Duration| u32::try_from(duration.as_secs()).unwrap_or(u32::MAX);
    PostureChallenge {
        nonce: challenge.nonce,
        interval_secs: secs(challenge.interval),
        jitter_percent: JITTER_PERCENT,
        full_report_period_secs: secs(FULL_REPORT_PERIOD),
        full_report_required: challenge.full_report_required,
        expires_in_secs: secs(challenge.expires_in),
        last_sequence: challenge.last_sequence,
        probes,
    }
}

fn rejection_status(rejection: Rejection) -> Status {
    match rejection {
        // A report from a device Core does not track (Core restarted, the session changed) or
        // with a wrong token: the client asks for a challenge, which authenticates it.
        Rejection::Unauthenticated => {
            posture_nonce_invalid_status("unknown session; request a new challenge")
        }
        Rejection::NonceInvalid(reason) => posture_nonce_invalid_status(reason),
        Rejection::RateLimited => posture_rate_limited_status(),
    }
}

fn internal(err: &dyn std::fmt::Display) -> Status {
    error!("Continuous posture: {err}");
    Status::internal("unexpected error")
}

/// When a session created at `created` started, as an [`Instant`], but not before Core started,
/// so devices get a full grace period to reach a restarted Core.
fn started_at(created: chrono::NaiveDateTime, now: Instant, engine_started: Instant) -> Instant {
    let age = (Utc::now().naive_utc() - created)
        .to_std()
        .unwrap_or_default();
    now.checked_sub(age).unwrap_or(now).max(engine_started)
}

/// Continuous posture state shared by every Edge connection and the background task.
#[derive(Debug)]
pub struct ContinuousPosture {
    store: Mutex<Store>,
    started: Instant,
    rate_limit: AtomicBool,
    hwkey_store: hwkey::HwKeyChallengeStore,
    geoip: Arc<GeoIpService>,
    /// Throttles challenges before their database lookup.
    db_challenges: Mutex<(
        throttle::KeyedThrottle<String>,
        throttle::KeyedThrottle<IpAddr>,
    )>,
}

impl Default for ContinuousPosture {
    fn default() -> Self {
        Self::new()
    }
}

impl ContinuousPosture {
    #[must_use]
    pub fn new() -> Self {
        Self {
            store: Mutex::new(Store::default()),
            started: Instant::now(),
            rate_limit: AtomicBool::new(true),
            hwkey_store: hwkey::HwKeyChallengeStore::new(),
            geoip: Arc::new(GeoIpService::empty()),
            db_challenges: Mutex::new((
                throttle::KeyedThrottle::new(
                    DB_CHALLENGE_BURST,
                    DB_CHALLENGE_PER,
                    DB_CHALLENGE_MAX_KEYS,
                ),
                throttle::KeyedThrottle::new(
                    DB_CHALLENGE_IP_BURST,
                    DB_CHALLENGE_IP_PER,
                    DB_CHALLENGE_MAX_KEYS,
                ),
            )),
        }
    }

    /// Attaches a shared [`GeoIpService`] used for IP enrichment and Geo-IP evaluation.
    #[must_use]
    pub fn with_geoip(mut self, geoip: Arc<GeoIpService>) -> Self {
        self.geoip = geoip;
        self
    }

    /// Shared [`GeoIpService`].
    #[must_use]
    pub fn geoip(&self) -> &Arc<GeoIpService> {
        &self.geoip
    }

    /// Last evaluated client IP for `(device_id, location_id)` if tracked.
    #[must_use]
    pub fn last_ip(&self, device_id: Id, location_id: Id) -> Option<IpAddr> {
        self.store().last_ip(&(device_id, location_id))
    }

    /// Challenge and connect replay store for hardware-bound device keys.
    #[must_use]
    pub fn hwkey_store(&self) -> &hwkey::HwKeyChallengeStore {
        &self.hwkey_store
    }

    /// Purges all continuous posture and hardware-key challenge state for `device_id`.
    pub fn remove_device(&self, device_id: Id) {
        self.store().remove_device(device_id);
        self.hwkey_store.clear_device(device_id);
    }

    /// Turns the per-device rate limit on or off (on by default; off only for tests that send
    /// many requests at once).
    pub fn set_rate_limit(&self, enabled: bool) {
        self.rate_limit.store(enabled, Ordering::Relaxed);
        self.hwkey_store.set_rate_limit(enabled);
    }

    /// Takes one request from the device's budget, when the rate limit is on.
    fn take_rate(&self, store: &mut Store, key: &Key, now: Instant) -> Result<(), Status> {
        if self.rate_limit.load(Ordering::Relaxed) {
            store.take_rate(key, now).map_err(rejection_status)
        } else {
            Ok(())
        }
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        // A panic while holding the lock leaves consistent data (every method finishes its
        // changes before returning); keep serving.
        self.store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Number of monitored sessions (for tests and metrics).
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.store().len()
    }

    /// The compliance Core holds for a device in a location.
    #[must_use]
    pub fn compliance(&self, device_id: Id, location_id: Id) -> Option<Compliance> {
        self.store()
            .get(&(device_id, location_id))
            .map(|state| state.compliance.clone())
    }

    /// Authenticates a device against the database: its public key and one of its polling
    /// tokens. Returns the device and the digests of all its tokens.
    async fn authenticate_db(
        pool: &PgPool,
        pubkey: &str,
        token_digest: &str,
    ) -> Result<(Device<xguard_common::db::Id>, Vec<String>), Status> {
        let device = Device::find_by_pubkey(pool, pubkey)
            .await
            .map_err(|err| internal(&err))?
            .ok_or_else(|| Status::unauthenticated("unauthorized"))?;
        let tokens: Vec<String> =
            sqlx::query_scalar("SELECT token FROM pollingtoken WHERE device_id = $1")
                .bind(device.id)
                .fetch_all(pool)
                .await
                .map_err(|err| internal(&err))?;
        if !tokens
            .iter()
            .any(|digest| constant_time_eq(digest.as_bytes(), token_digest.as_bytes()))
        {
            warn!("Posture challenge for device {device} with a wrong token");
            return Err(Status::unauthenticated("unauthorized"));
        }
        Ok((device, tokens))
    }

    /// Throttles a challenge that needs the database, per device public key and client IP,
    /// before any query (when the rate limit is on).
    fn take_db_challenge(&self, pubkey: &str, ip: Option<IpAddr>, now: Instant) -> bool {
        if !self.rate_limit.load(Ordering::Relaxed) {
            return true;
        }
        let mut throttles = self
            .db_challenges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (by_pubkey, by_ip) = &mut *throttles;
        ip.is_none_or(|ip| by_ip.take(&ip, now)) && by_pubkey.take(&pubkey.to_owned(), now)
    }

    /// Answers a challenge request: authenticates the device, starts (or continues) tracking
    /// its session and issues a fresh nonce.
    pub async fn challenge(
        &self,
        pool: &PgPool,
        request: &PostureChallengeRequest,
    ) -> Result<PostureChallenge, Status> {
        self.challenge_from(pool, request, None).await
    }

    /// [`Self::challenge`] with the client's IP address, which the database throttle also
    /// limits.
    pub async fn challenge_from(
        &self,
        pool: &PgPool,
        request: &PostureChallengeRequest,
        ip: Option<IpAddr>,
    ) -> Result<PostureChallenge, Status> {
        if request.token.is_empty()
            || request.token.len() > MAX_TOKEN_LEN
            || request.pubkey.is_empty()
            || request.pubkey.len() > MAX_PUBKEY_LEN
        {
            return Err(Status::unauthenticated("unauthorized"));
        }
        let token_digest = polling_token_digest(&request.token);
        let now = Instant::now();
        // A device already tracked is authenticated from memory and rate-limited before any
        // database work.
        let cached = {
            let mut store = self.store();
            match store.authenticate(&request.pubkey, request.location_id, &token_digest) {
                Some(key) => {
                    self.take_rate(&mut store, &key, now)?;
                    true
                }
                None => false,
            }
        };
        if !cached && !self.take_db_challenge(&request.pubkey, ip, now) {
            debug!("Throttled a posture challenge before its database lookup");
            return Err(posture_rate_limited_status());
        }
        let (device, tokens) = Self::authenticate_db(pool, &request.pubkey, &token_digest).await?;
        let hwkey = DeviceHardwareKey::find_by_device(pool, device.id)
            .await
            .map_err(|err| internal(&err))?;
        if hwkey.as_ref().is_some_and(|k| !k.is_active()) {
            self.remove_device(device.id);
            return Err(device_revoked_status());
        }
        let active_hwkey = hwkey.filter(|k| k.is_active()).map(|k| state::CachedHardwareKey {
            public_key_spki: k.public_key_spki,
            fingerprint: k.fingerprint,
            attestation_format: k.attestation_format,
            attestation_details: k.attestation_details,
        });
        let key = (device.id, request.location_id);
        let user = User::find_by_id(pool, device.user_id)
            .await
            .map_err(|err| internal(&err))?
            .ok_or_else(|| Status::unauthenticated("unauthorized"))?;
        if !user.is_active {
            return Err(Status::permission_denied("user is inactive"));
        }
        let Some(settings) = LocationScanSettings::find(pool, request.location_id)
            .await
            .map_err(|err| internal(&err))?
        else {
            return Err(Status::failed_precondition(
                "the location has no posture policies",
            ));
        };
        let quarantined = PostureQuarantine::find(pool, device.id, request.location_id)
            .await
            .map_err(|err| internal(&err))?
            .is_some();
        let session = MonitoredSession::find(pool, device.id, request.location_id)
            .await
            .map_err(|err| internal(&err))?;
        let session_id = if quarantined {
            None
        } else {
            Some(
                session
                    .as_ref()
                    .ok_or_else(|| {
                        Status::failed_precondition("no active session in the location")
                    })?
                    .session_id,
            )
        };
        let started = session.map_or(now, |session| {
            started_at(session.created_at, now, self.started)
        });
        let challenge = {
            let mut store = self.store();
            if !store.upsert(
                key,
                session_id,
                Settings::from_db(&settings),
                quarantined,
                generation(),
                started,
                now,
            ) {
                error!("Continuous posture is tracking too many sessions; refusing {device}");
                return Err(Status::resource_exhausted("too many monitored sessions"));
            }
            store.set_credentials(key, &request.pubkey, tokens);
            store.set_hardware_key(&key, active_hwkey);
            if let Some(addr) = ip {
                match store.last_ip(&key) {
                    None => store.set_last_ip(&key, Some(addr)),
                    Some(prev) if prev != addr => store.invalidate_digest(&key),
                    Some(_) => {}
                }
            }
            if !cached {
                self.take_rate(&mut store, &key, now)?;
            }
            store
                .challenge(&key, generation(), now)
                .ok_or_else(|| Status::internal("unexpected error"))?
        };
        let probes = {
            let Ok(mut conn) = pool.acquire().await else {
                return Ok(challenge_to_proto(challenge, None));
            };
            super::probe_config_for_location(&mut conn, request.location_id)
                .await
                .ok()
                .flatten()
        };
        debug!(
            "Issued a posture challenge to device {device} for location {}",
            request.location_id
        );
        Ok(challenge_to_proto(challenge, probes))
    }

    /// Handles a report: checks its nonce and sequence number, evaluates full facts, and
    /// enforces the policy when compliance changes.
    pub async fn report(
        &self,
        pool: &PgPool,
        channels: &EventChannels,
        request: PostureReportRequest,
        ip: Option<IpAddr>,
    ) -> Result<PostureReportResponse, Status> {
        if request.token.is_empty()
            || request.token.len() > MAX_TOKEN_LEN
            || request.pubkey.len() > MAX_PUBKEY_LEN
        {
            return Err(Status::unauthenticated("unauthorized"));
        }
        if request.nonce.len() != NONCE_LEN || request.sequence == 0 {
            return Err(Status::invalid_argument("malformed posture report"));
        }
        let digest = if request.facts.is_some() {
            None
        } else if is_digest(&request.digest) {
            Some(request.digest.as_str())
        } else {
            return Err(Status::invalid_argument(
                "a posture report needs facts or a digest",
            ));
        };
        let effective_digest = request
            .facts
            .as_ref()
            .map(facts_digest)
            .unwrap_or_else(|| request.digest.clone());
        let token_digest = polling_token_digest(&request.token);
        let now = Instant::now();
        let generation = generation();
        // Authenticate from memory and take one request from the device's budget.
        let (key, cached_hwkey) = {
            let mut store = self.store();
            let Some(key) = store.authenticate(&request.pubkey, request.location_id, &token_digest)
            else {
                return Err(rejection_status(Rejection::Unauthenticated));
            };
            self.take_rate(&mut store, &key, now)?;
            let cached = store.get(&key).and_then(|state| state.hardware_key.clone());
            (key, cached)
        };
        // A digest-only report is accepted from memory, so it must not be accepted unsigned only
        // because the cache has no key (the device may have registered one since): reload it.
        // Full reports reload the key anyway.
        let hwkey = match cached_hwkey {
            Some(pair) => Some(pair),
            None if digest.is_some() => {
                match DeviceHardwareKey::find_by_device(pool, key.0)
                    .await
                    .map_err(|err| internal(&err))?
                {
                    Some(row) if !row.is_active() => {
                        self.remove_device(key.0);
                        return Err(device_revoked_status());
                    }
                    Some(row) => {
                        let cached = state::CachedHardwareKey {
                            public_key_spki: row.public_key_spki,
                            fingerprint: row.fingerprint,
                            attestation_format: row.attestation_format,
                            attestation_details: row.attestation_details,
                        };
                        self.store().set_hardware_key(&key, Some(cached.clone()));
                        Some(cached)
                    }
                    None => None,
                }
            }
            None => None,
        };
        let mut cached_verified_fp = None;
        if let Some(cached) = hwkey {
            let checked = match verify_report_signature(
                &cached.public_key_spki,
                &cached.fingerprint,
                cached.attestation_format.as_deref(),
                cached.attestation_details.as_ref(),
                request.location_id,
                &request.pubkey,
                &request.nonce,
                request.sequence,
                &effective_digest,
                request.hardware_key_signature.as_deref(),
                request.hardware_key_fingerprint.as_deref(),
            ) {
                Ok(counter) => {
                    hwkey::advance_assertion_counter(pool, key.0, &cached.fingerprint, counter)
                        .await
                }
                Err(reason) => Err(reason),
            };
            if let Err(reason) = checked {
                self.emit_report_sig_failure(
                    pool,
                    channels,
                    key,
                    Some(cached.fingerprint),
                    ip,
                    reason.clone(),
                    now,
                )
                .await;
                return Err(posture_signature_invalid_status(&reason));
            }
            self.hwkey_store.signature_succeeded(key.0);
            cached_verified_fp = Some(cached.fingerprint);
        }
        let plan = self
            .store()
            .begin_report_from_ip(
                &key,
                &request.nonce,
                request.sequence,
                digest,
                generation,
                ip,
                now,
            )
            .map_err(|rejection| {
                debug!("Refused a posture report for {key:?}: {rejection:?}");
                rejection_status(rejection)
            })?;
        let probes = match pool.acquire().await {
            Ok(mut conn) => super::probe_config_for_location(&mut conn, key.1)
                .await
                .ok()
                .flatten(),
            Err(_) => None,
        };
        match plan {
            ReportPlan::Heartbeat => {
                Ok(self.respond(&key, None, Outcome::default(), None, probes, now))
            }
            ReportPlan::FullRequired => {
                let mut store = self.store();
                let challenge = store.challenge(&key, generation, now).map(|mut challenge| {
                    challenge.full_report_required = true;
                    challenge_to_proto(challenge, probes)
                });
                Ok(PostureReportResponse {
                    status: PostureReportStatus::FullReportRequired.into(),
                    digest: store
                        .get(&key)
                        .and_then(|state| state.digest())
                        .unwrap_or_default()
                        .to_owned(),
                    next: challenge,
                    ..Default::default()
                })
            }
            ReportPlan::Evaluate => {
                let sig_ctx = ReportSigContext {
                    pubkey: &request.pubkey,
                    nonce: &request.nonce,
                    sequence: request.sequence,
                    signature: request.hardware_key_signature.as_deref(),
                    fingerprint: request.hardware_key_fingerprint.as_deref(),
                    cached_verified_fp: cached_verified_fp.as_deref(),
                };
                let raw = request.facts.unwrap_or_default();
                self.evaluate_full(
                    pool,
                    channels,
                    key,
                    &raw,
                    &token_digest,
                    &sig_ctx,
                    probes,
                    ip,
                    now,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn evaluate_full(
        &self,
        pool: &PgPool,
        channels: &EventChannels,
        key: Key,
        raw: &xguard_proto::client_types::DevicePostureFacts,
        token_digest: &str,
        sig_ctx: &ReportSigContext<'_>,
        probes: Option<xguard_proto::client_types::PostureProbeConfig>,
        ip: Option<IpAddr>,
        now: Instant,
    ) -> Result<PostureReportResponse, Status> {
        let (device_id, location_id) = key;
        let digest = facts_digest(raw);
        let mut facts = PostureFacts::from_proto(raw);
        facts.stamp_geoip(ip, &self.geoip);
        let mut conn = pool.acquire().await.map_err(|err| internal(&err))?;
        // The tokens may have changed since the challenge (device removed or re-enrolled).
        let tokens: Vec<String> =
            sqlx::query_scalar("SELECT token FROM pollingtoken WHERE device_id = $1")
                .bind(device_id)
                .fetch_all(&mut *conn)
                .await
                .map_err(|err| internal(&err))?;
        if !tokens
            .iter()
            .any(|stored| constant_time_eq(stored.as_bytes(), token_digest.as_bytes()))
        {
            self.store().remove(&key);
            return Err(Status::unauthenticated("unauthorized"));
        }
        let hwkey = DeviceHardwareKey::find_by_device(&mut *conn, device_id)
            .await
            .map_err(|err| internal(&err))?;
        if hwkey.as_ref().is_some_and(|k| !k.is_active()) {
            self.remove_device(device_id);
            return Err(device_revoked_status());
        }
        if let Some(ref key_row) = hwkey {
            let checked = if sig_ctx.cached_verified_fp == Some(key_row.fingerprint.as_str()) {
                Ok(())
            } else {
                match verify_report_signature(
                    &key_row.public_key_spki,
                    &key_row.fingerprint,
                    key_row.attestation_format.as_deref(),
                    key_row.attestation_details.as_ref(),
                    location_id,
                    sig_ctx.pubkey,
                    sig_ctx.nonce,
                    sig_ctx.sequence,
                    &digest,
                    sig_ctx.signature,
                    sig_ctx.fingerprint,
                ) {
                    Ok(counter) => {
                        hwkey::advance_assertion_counter(
                            pool,
                            device_id,
                            &key_row.fingerprint,
                            counter,
                        )
                        .await
                    }
                    Err(reason) => Err(reason),
                }
            };
            if let Err(reason) = checked {
                let fp = key_row.fingerprint.clone();
                drop(conn);
                self.emit_report_sig_failure(
                    pool,
                    channels,
                    key,
                    Some(fp),
                    ip,
                    reason.clone(),
                    now,
                )
                .await;
                return Err(posture_signature_invalid_status(&reason));
            }
            self.hwkey_store.signature_succeeded(key.0);
            if let Err(err) = DeviceHardwareKey::touch_verified(&mut *conn, device_id).await {
                warn!(
                    "Continuous posture: failed to update last_verified_at for device {device_id}: {err}"
                );
            }
        }
        let location_policies = DevicePosture::find_for_location(&mut conn, location_id)
            .await
            .map_err(|err| internal(&err))?;
        let firewall_policies =
            DevicePosture::find_for_location_firewall_rules(&mut conn, location_id)
                .await
                .map_err(|err| internal(&err))?;
        if location_policies.is_empty() && firewall_policies.is_empty() {
            // The policies were removed: nothing to monitor any more.
            self.store().remove(&key);
            return Ok(PostureReportResponse {
                status: PostureReportStatus::Compliant.into(),
                digest,
                session_ended: true,
                ..Default::default()
            });
        }
        let today = Utc::now().date_naive();
        let result = if location_policies.is_empty() {
            PostureResult::Pass
        } else {
            evaluate_with_hwkey(&location_policies, Some(&facts), hwkey.as_ref(), today)
        };
        let all_policies = super::merge_unique_policies(&location_policies, &firewall_policies);
        let (firewall_changed, all_failures) = super::evaluate_and_record_policy_statuses(
            &mut conn,
            device_id,
            &all_policies,
            Some(&facts),
            hwkey.as_ref(),
            today,
        )
        .await
        .map_err(|err| internal(&err))?;
        let (snapshot_compliant, snapshot_failures) = if !location_policies.is_empty() {
            (result.is_pass(), result.failures().to_vec())
        } else {
            (all_failures.is_empty(), all_failures)
        };
        PostureSnapshot {
            device_id,
            facts: facts.to_json(),
            reported_at: Utc::now().naive_utc(),
            location_id: Some(location_id),
            compliant: snapshot_compliant,
            failed_checks: snapshot_failures,
        }
        .upsert(&mut *conn)
        .await
        .map_err(|err| internal(&err))?;
        let settings = LocationScanSettings::find(&mut *conn, location_id)
            .await
            .map_err(|err| internal(&err))?;
        drop(conn);

        if !firewall_policies.is_empty() && firewall_changed {
            channels.send_gateway_command(crate::grpc::GatewayCommand::FirewallRulesChanged);
        }

        let active_hwkey_pair = hwkey
            .as_ref()
            .filter(|k| k.is_active())
            .map(|k| state::CachedHardwareKey {
                public_key_spki: k.public_key_spki.clone(),
                fingerprint: k.fingerprint.clone(),
                attestation_format: k.attestation_format.clone(),
                attestation_details: k.attestation_details.clone(),
            });
        let active_hwkey_fp = active_hwkey_pair.as_ref().map(|k| k.fingerprint.clone());

        let (transition, action) = {
            let mut store = self.store();
            if let Some(settings) = settings
                && let Some(state) = store.get(&key)
            {
                let (session_id, quarantined) = (state.session_id, state.quarantined);
                store.upsert(
                    key,
                    session_id,
                    Settings::from_db(&settings),
                    quarantined,
                    generation(),
                    now,
                    now,
                );
            }
            store.set_tokens(&key, tokens);
            store.set_hardware_key(&key, active_hwkey_pair);
            store.set_last_ip(&key, ip);
            let transition =
                store.apply_evaluation(&key, result.failures(), digest.clone(), generation(), now);
            let Some(state) = store.get(&key) else {
                return Err(rejection_status(Rejection::Unauthenticated));
            };
            (transition, state.settings.action)
        };
        let outcome = match transition {
            None => Outcome::default(),
            Some(Transition::Failed {
                checks,
                reports_stopped,
            }) => {
                let enforced = enforce::failed(
                    pool,
                    channels,
                    Failure {
                        device_id,
                        location_id,
                        checks: &checks,
                        action,
                        reports_stopped,
                        log: true,
                        facts: Some(facts),
                        ip,
                        hardware_key_fingerprint: active_hwkey_fp,
                    },
                )
                .await;
                match enforced {
                    Ok(outcome) => {
                        self.store().commit_failure(
                            &key,
                            outcome.session_ended,
                            outcome.quarantined,
                        );
                        outcome
                    }
                    Err(err) => {
                        self.enforcement_failed(&key, now, &err);
                        return Err(internal(&err));
                    }
                }
            }
            Some(Transition::Restored { was_quarantined }) => {
                let restored = enforce::restored(
                    pool,
                    channels,
                    device_id,
                    location_id,
                    was_quarantined,
                    ip,
                    active_hwkey_fp,
                )
                .await;
                match restored {
                    Ok(outcome) => {
                        self.store().commit_restored(&key, outcome.session_ended);
                        outcome
                    }
                    Err(err) => {
                        self.enforcement_failed(&key, now, &err);
                        return Err(internal(&err));
                    }
                }
            }
        };
        let action = if outcome.escalated {
            PostureAction::Disconnect
        } else {
            action
        };
        Ok(self.respond(
            &key,
            Some(digest),
            outcome,
            Some((result.failures(), action)),
            probes,
            now,
        ))
    }

    /// An enforcement did not complete: it is retried (see [`Store::enforcement_failed`]).
    fn enforcement_failed(&self, key: &Key, now: Instant, err: &dyn std::fmt::Display) {
        let retry = self.store().enforcement_failed(key, now);
        match retry {
            Some(delay) => error!(
                "Continuous posture: failed to enforce the policy for device {} in location {}: \
                 {err}; retrying in {}s",
                key.0,
                key.1,
                delay.as_secs()
            ),
            None => error!(
                "Continuous posture: failed to apply a compliance change for device {} in \
                 location {}: {err}; the next report retries it",
                key.0, key.1
            ),
        }
    }

    /// The response to an accepted report, with the next challenge unless the client should
    /// stop.
    /// `evaluated` is the result of this report (failed checks and action), used when the
    /// session ended.
    fn respond(
        &self,
        key: &Key,
        digest: Option<String>,
        outcome: Outcome,
        evaluated: Option<(&[String], PostureAction)>,
        probes: Option<xguard_proto::client_types::PostureProbeConfig>,
        now: Instant,
    ) -> PostureReportResponse {
        let mut store = self.store();
        let Some(state) = store.get(key) else {
            let (failed_checks, action) = evaluated.unwrap_or((&[], PostureAction::Disconnect));
            return PostureReportResponse {
                status: if failed_checks.is_empty() {
                    PostureReportStatus::Compliant
                } else {
                    PostureReportStatus::NonCompliant
                }
                .into(),
                failed_checks: failed_checks.to_vec(),
                action: action_to_proto(action).into(),
                digest: digest.unwrap_or_default(),
                session_ended: true,
                ..Default::default()
            };
        };
        let (status, failed_checks) = match &state.compliance {
            Compliance::Compliant => (PostureReportStatus::Compliant, Vec::new()),
            Compliance::Failing { checks, .. } => {
                (PostureReportStatus::NonCompliant, checks.clone())
            }
        };
        let action = action_to_proto(state.settings.action);
        let quarantined = state.quarantined;
        let held_digest = digest.or_else(|| state.digest().map(str::to_owned));
        let session_ended = outcome.session_ended || state.session_id.is_none();
        let next = store
            .challenge(key, generation(), now)
            .map(|challenge| challenge_to_proto(challenge, probes));
        PostureReportResponse {
            status: status.into(),
            failed_checks,
            action: action.into(),
            digest: held_digest.unwrap_or_default(),
            next,
            session_ended,
            quarantined,
        }
    }

    /// Brings the in-memory state in line with the database (three queries): active sessions
    /// in locations with posture policies, their settings and the quarantines.
    pub async fn reconcile(&self, pool: &PgPool) -> sqlx::Result<()> {
        let sessions = MonitoredSession::all_active(pool).await?;
        let settings: HashMap<Id, Settings> = LocationScanSettings::all(pool)
            .await?
            .iter()
            .map(|settings| (settings.location_id, Settings::from_db(settings)))
            .collect();
        let quarantines: HashSet<Key> =
            sqlx::query_as("SELECT device_id, location_id FROM device_posture_quarantine")
                .fetch_all(pool)
                .await?
                .into_iter()
                .collect();
        let now = Instant::now();
        let active: Vec<ActiveSession> = sessions
            .into_iter()
            .map(|session| ActiveSession {
                key: (session.device_id, session.location_id),
                session_id: session.session_id,
                started: started_at(session.created_at, now, self.started),
            })
            .collect();
        self.store()
            .reconcile(&active, &settings, &quarantines, generation(), now);
        Ok(())
    }

    /// Enforces the sessions whose deadline passed by `now`. Returns how many were enforced.
    pub async fn enforce_expired(
        &self,
        pool: &PgPool,
        channels: &EventChannels,
        now: Instant,
    ) -> usize {
        let expired = self.store().expire(now);
        let mut enforced = 0;
        for entry in expired {
            let (device_id, location_id) = entry.key;
            // Do not act on a session that was replaced since the state was recorded.
            match MonitoredSession::find(pool, device_id, location_id).await {
                Ok(Some(session)) if Some(session.session_id) == entry.session_id => {}
                Ok(_) => {
                    self.store().remove(&entry.key);
                    continue;
                }
                Err(err) => {
                    self.enforcement_failed(&entry.key, now, &err);
                    continue;
                }
            }
            let (hardware_key_fingerprint, last_ip) = {
                let store = self.store();
                let state = store.get(&entry.key);
                (
                    state.and_then(|s| s.hardware_key.as_ref().map(|k| k.fingerprint.clone())),
                    state.and_then(|s| s.last_ip),
                )
            };
            match DevicePosturePolicyStatus::mark_all_failed_for_device(
                pool,
                device_id,
                state::REPORTS_STOPPED,
            )
            .await
            {
                Ok(true) => {
                    channels
                        .send_gateway_command(crate::grpc::GatewayCommand::FirewallRulesChanged);
                }
                Ok(false) => {}
                Err(err) => {
                    error!(
                        "Continuous posture: failed to mark policy statuses failed for device {device_id}: {err}"
                    );
                }
            }
            let has_location_policy = !LocationPostures::find(pool, location_id)
                .await
                .unwrap_or_default()
                .is_empty();
            if !has_location_policy {
                // Firewall-only location: revoke posture-gated firewall rules above without
                // disconnecting or quarantining the base VPN tunnel.
                warn!(
                    "Device {device_id} in firewall-only posture location {location_id} stopped reporting; revoked posture-gated firewall rules"
                );
                self.store().commit_failure(&entry.key, false, false);
                enforced += 1;
                continue;
            }
            match enforce::failed(
                pool,
                channels,
                Failure {
                    device_id,
                    location_id,
                    checks: &entry.checks,
                    action: entry.action,
                    reports_stopped: entry.reports_stopped,
                    log: entry.transition,
                    facts: None,
                    ip: last_ip,
                    hardware_key_fingerprint,
                },
            )
            .await
            {
                Ok(outcome) => {
                    self.store().commit_failure(
                        &entry.key,
                        outcome.session_ended,
                        outcome.quarantined,
                    );
                    enforced += 1;
                }
                Err(err) => self.enforcement_failed(&entry.key, now, &err),
            }
        }
        enforced
    }

    /// The background task: one loop for every deadline, plus a reconciliation with the
    /// database every [`RECONCILE_PERIOD`]. Runs until the process ends.
    pub async fn run(&self, pool: PgPool, channels: EventChannels) {
        info!("Continuous posture deadline task started");
        let mut last_reconcile: Option<Instant> = None;
        loop {
            if last_reconcile.is_none_or(|at| at.elapsed() >= RECONCILE_PERIOD) {
                if let Err(err) = self.reconcile(&pool).await {
                    error!("Continuous posture: failed to load active sessions: {err}");
                }
                // Compliance nobody refreshed (or of a device without a session) stops opening
                // posture-gated firewall rules.
                match DevicePosturePolicyStatus::expire_stale(&pool).await {
                    Ok(true) => {
                        info!("Continuous posture: expired stale posture compliance");
                        channels.send_gateway_command(
                            crate::grpc::GatewayCommand::FirewallRulesChanged,
                        );
                    }
                    Ok(false) => {}
                    Err(err) => {
                        error!("Continuous posture: failed to expire posture statuses: {err}");
                    }
                }
                last_reconcile = Some(Instant::now());
            }
            let enforced = self.enforce_expired(&pool, &channels, Instant::now()).await;
            if enforced > 0 {
                info!("Continuous posture: {enforced} device(s) stopped reporting");
            }
            let now = Instant::now();
            let wake = self
                .store()
                .next_deadline()
                .map_or(now + MAX_TICK, |deadline| deadline.min(now + MAX_TICK));
            tokio::time::sleep_until(tokio::time::Instant::from_std(wake.max(now))).await;
        }
    }
}

/// The refusal for a device quarantined in a location, `None` when it is not.
pub async fn quarantine_failure<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    device_id: Id,
    location_id: Id,
) -> sqlx::Result<Option<PostureResult>> {
    Ok(PostureQuarantine::find(executor, device_id, location_id)
        .await?
        .map(|_| PostureResult::Fail(vec![xguard_proto::POSTURE_QUARANTINED_REASON.to_owned()])))
}

struct ReportSigContext<'a> {
    pubkey: &'a str,
    nonce: &'a str,
    sequence: u64,
    signature: Option<&'a str>,
    fingerprint: Option<&'a str>,
    cached_verified_fp: Option<&'a str>,
}

#[allow(clippy::too_many_arguments)]
fn verify_report_signature(
    spki_der: &[u8],
    expected_fp: &str,
    attestation_format: Option<&str>,
    attestation_details: Option<&serde_json::Value>,
    location_id: Id,
    pubkey: &str,
    nonce: &str,
    sequence: u64,
    effective_digest: &str,
    sig_b64: Option<&str>,
    presented_fp: Option<&str>,
) -> Result<Option<u32>, String> {
    if let Some(presented) = presented_fp
        && !presented.is_empty()
        && !constant_time_eq(presented.as_bytes(), expected_fp.as_bytes())
    {
        return Err("hardware key fingerprint mismatch".to_owned());
    }
    let Some(sig_b64) = sig_b64.filter(|s| !s.is_empty()) else {
        return Err("missing hardware key signature".to_owned());
    };
    let msg = hwkey::report_message(location_id, pubkey, nonce, sequence, effective_digest);
    hwkey::verify_device_signature_counted(
        spki_der,
        attestation_format,
        attestation_details,
        &msg,
        sig_b64,
    )
    .map_err(|err| err.to_string())
}

impl ContinuousPosture {
    async fn emit_report_sig_failure(
        &self,
        pool: &PgPool,
        channels: &EventChannels,
        (device_id, location_id): Key,
        key_fingerprint: Option<String>,
        ip: Option<IpAddr>,
        reason: String,
        now: Instant,
    ) {
        let Some(suppressed) = self
            .hwkey_store
            .should_log_signature_failure(device_id, &reason, now)
        else {
            debug!(
                "Continuous posture signature failure for device {device_id} repeated: {reason}"
            );
            return;
        };
        let reason = if suppressed > 0 {
            format!("{reason} ({suppressed} similar failures not logged)")
        } else {
            reason
        };
        let Ok(Some(device)) = Device::find_by_id(pool, device_id).await else {
            return;
        };
        let Ok(Some(user)) = User::find_by_id(pool, device.user_id).await else {
            return;
        };
        let location = WireguardNetwork::find_by_id(pool, location_id)
            .await
            .ok()
            .flatten();
        let context = BidiRequestContext::new(user.id, user.username, ip, device.name.clone());
        if let Err(err) = channels.emit_event(BidiStreamEvent {
            context,
            event: BidiStreamEventType::DesktopClientMfa(Box::new(
                DesktopClientMfaEvent::HardwareKeySignatureFailed {
                    device,
                    location,
                    key_fingerprint,
                    reason,
                },
            )),
        }) {
            error!("Failed to emit hardware key signature failure event: {err}");
        }
    }
}
