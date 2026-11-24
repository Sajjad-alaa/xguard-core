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

#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Mutex, MutexGuard,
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
        Device, User,
        device_posture::{
            DevicePosture, LocationScanSettings, MonitoredSession, PostureAction,
            PostureQuarantine, PostureSnapshot,
        },
        polling_token::polling_token_digest,
    },
};
use xguard_proto::{
    client_types::{
        PostureChallenge, PostureChallengeRequest, PostureEnforcementAction, PostureReportRequest,
        PostureReportResponse, PostureReportStatus,
    },
    posture_nonce_invalid_status, posture_rate_limited_status,
};

use self::{
    digest::{facts_digest, is_digest},
    enforce::{Failure, Outcome},
    state::{
        ActiveSession, Challenge, Compliance, FULL_REPORT_PERIOD, JITTER_PERCENT, Key, Rejection,
        ReportPlan, Settings, Store, Transition,
    },
};
use super::{PostureFacts, PostureResult, evaluate};
use crate::{mfa_engine::authorize::EventChannels, sso::constant_time_eq};

/// How often the background task reconciles the state with the database.
pub const RECONCILE_PERIOD: Duration = Duration::from_mins(1);
/// The background task wakes at least this often.
const MAX_TICK: Duration = Duration::from_secs(5);
const MAX_TOKEN_LEN: usize = 256;
const MAX_PUBKEY_LEN: usize = 128;
const NONCE_LEN: usize = 64;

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

fn challenge_to_proto(challenge: Challenge) -> PostureChallenge {
    let secs = |duration: Duration| u32::try_from(duration.as_secs()).unwrap_or(u32::MAX);
    PostureChallenge {
        nonce: challenge.nonce,
        interval_secs: secs(challenge.interval),
        jitter_percent: JITTER_PERCENT,
        full_report_period_secs: secs(FULL_REPORT_PERIOD),
        full_report_required: challenge.full_report_required,
        expires_in_secs: secs(challenge.expires_in),
        last_sequence: challenge.last_sequence,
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
        }
    }

    /// Turns the per-device rate limit on or off (on by default; off only for tests that send
    /// many requests at once).
    pub fn set_rate_limit(&self, enabled: bool) {
        self.rate_limit.store(enabled, Ordering::Relaxed);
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

    /// Answers a challenge request: authenticates the device, starts (or continues) tracking
    /// its session and issues a fresh nonce.
    pub async fn challenge(
        &self,
        pool: &PgPool,
        request: &PostureChallengeRequest,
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
        let (device, tokens) = Self::authenticate_db(pool, &request.pubkey, &token_digest).await?;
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
        if !cached {
            self.take_rate(&mut store, &key, now)?;
        }
        let challenge = store
            .challenge(&key, generation(), now)
            .ok_or_else(|| Status::internal("unexpected error"))?;
        debug!(
            "Issued a posture challenge to device {device} for location {}",
            request.location_id
        );
        Ok(challenge_to_proto(challenge))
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
        let token_digest = polling_token_digest(&request.token);
        let now = Instant::now();
        let generation = generation();
        let (key, plan) = {
            let mut store = self.store();
            let key = store
                .authenticate(&request.pubkey, request.location_id, &token_digest)
                .ok_or_else(|| rejection_status(Rejection::Unauthenticated))?;
            self.take_rate(&mut store, &key, now)?;
            let plan = store
                .begin_report(
                    &key,
                    &request.nonce,
                    request.sequence,
                    digest,
                    generation,
                    now,
                )
                .map_err(|rejection| {
                    debug!("Refused a posture report for {key:?}: {rejection:?}");
                    rejection_status(rejection)
                })?;
            (key, plan)
        };
        match plan {
            ReportPlan::Heartbeat => Ok(self.respond(&key, None, Outcome::default(), None, now)),
            ReportPlan::FullRequired => {
                let mut store = self.store();
                let challenge = store.challenge(&key, generation, now).map(|mut challenge| {
                    challenge.full_report_required = true;
                    challenge_to_proto(challenge)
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
                let raw = request.facts.unwrap_or_default();
                self.evaluate_full(pool, channels, key, &raw, &token_digest, ip, now)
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
        ip: Option<IpAddr>,
        now: Instant,
    ) -> Result<PostureReportResponse, Status> {
        let (device_id, location_id) = key;
        let digest = facts_digest(raw);
        let facts = PostureFacts::from_proto(raw);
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
        let policies = DevicePosture::find_for_location(&mut conn, location_id)
            .await
            .map_err(|err| internal(&err))?;
        if policies.is_empty() {
            // The policies were removed: nothing to monitor any more.
            self.store().remove(&key);
            return Ok(PostureReportResponse {
                status: PostureReportStatus::Compliant.into(),
                digest,
                session_ended: true,
                ..Default::default()
            });
        }
        let result = evaluate(&policies, Some(&facts), Utc::now().date_naive());
        PostureSnapshot {
            device_id,
            facts: facts.to_json(),
            reported_at: Utc::now().naive_utc(),
            location_id: Some(location_id),
            compliant: result.is_pass(),
            failed_checks: result.failures().to_vec(),
        }
        .upsert(&mut *conn)
        .await
        .map_err(|err| internal(&err))?;
        let settings = LocationScanSettings::find(&mut *conn, location_id)
            .await
            .map_err(|err| internal(&err))?;
        drop(conn);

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
                let outcome = enforce::failed(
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
                    },
                )
                .await
                .map_err(|err| internal(&err))?;
                self.after_enforcement(&key, outcome);
                outcome
            }
            Some(Transition::Restored { was_quarantined }) => {
                let outcome =
                    enforce::restored(pool, channels, device_id, location_id, was_quarantined, ip)
                        .await
                        .map_err(|err| internal(&err))?;
                self.after_enforcement(&key, outcome);
                outcome
            }
        };
        Ok(self.respond(
            &key,
            Some(digest),
            outcome,
            Some((result.failures(), action)),
            now,
        ))
    }

    /// Updates the state after enforcement: an ended session is forgotten, a quarantined
    /// device keeps reporting without a session.
    fn after_enforcement(&self, key: &Key, outcome: Outcome) {
        let mut store = self.store();
        if outcome.quarantined {
            store.set_quarantined(key, true);
        } else if outcome.session_ended {
            store.remove(key);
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
            .map(challenge_to_proto);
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
            if !entry.transition && entry.action == PostureAction::Alert {
                continue;
            }
            let (device_id, location_id) = entry.key;
            // Do not act on a session that was replaced since the state was recorded.
            match MonitoredSession::find(pool, device_id, location_id).await {
                Ok(Some(session)) if Some(session.session_id) == entry.session_id => {}
                Ok(_) => {
                    self.store().remove(&entry.key);
                    continue;
                }
                Err(err) => {
                    error!("Continuous posture: failed to load the session of {device_id}: {err}");
                    continue;
                }
            }
            let checks = [state::REPORTS_STOPPED.to_owned()];
            match enforce::failed(
                pool,
                channels,
                Failure {
                    device_id,
                    location_id,
                    checks: &checks,
                    action: entry.action,
                    reports_stopped: true,
                    log: entry.transition,
                    facts: None,
                    ip: None,
                },
            )
            .await
            {
                Ok(outcome) => {
                    self.after_enforcement(&entry.key, outcome);
                    enforced += 1;
                }
                Err(err) => error!(
                    "Continuous posture: failed to enforce the policy for device {device_id} in \
                     location {location_id}: {err}"
                ),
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
