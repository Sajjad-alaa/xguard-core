//! Unit tests of the continuous posture state: pure, no database, explicit time.

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use xguard_common::db::models::device_posture::PostureAction;

use super::state::{
    ActiveSession, Compliance, Expired, FULL_REPORT_PERIOD, Key, REPORTS_STOPPED, RETRY_MAX,
    Rejection, ReportPlan, Settings, Store, Transition, retry_delay,
};

const KEY: Key = (7, 3);
const PUBKEY: &str = "device-public-key";
const TOKEN: &str = "token-digest";
const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OTHER_DIGEST: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn settings(action: PostureAction) -> Settings {
    Settings::new(5, 2, action)
}

/// A store tracking session 11 of [`KEY`], started at `t0`.
fn store(t0: Instant, action: PostureAction) -> Store {
    let mut store = Store::default();
    assert!(store.upsert(KEY, Some(11), settings(action), false, 0, t0, t0));
    store.set_credentials(KEY, PUBKEY, vec![TOKEN.into()]);
    store
}

fn nonce(store: &mut Store, now: Instant) -> String {
    store.challenge(&KEY, 0, now).unwrap().nonce
}

/// Accepts one full report with [`DIGEST`] at `now`.
fn full_report(store: &mut Store, sequence: u64, now: Instant) {
    let nonce = nonce(store, now);
    assert_eq!(
        store.begin_report(&KEY, &nonce, sequence, None, 0, now),
        Ok(ReportPlan::Evaluate)
    );
    assert_eq!(
        store.apply_evaluation(&KEY, &[], DIGEST.into(), 0, now),
        None
    );
}

#[test]
fn settings_and_deadlines() {
    let settings = Settings::new(5, 2, PostureAction::Disconnect);
    assert_eq!(settings.interval, Duration::from_mins(5));
    assert_eq!(settings.nonce_ttl(), Duration::from_mins(10));
    let t0 = Instant::now();
    // Two intervals, plus 10% for jitter, plus 30 s for scanning and the network.
    assert_eq!(
        settings.deadline(t0) - t0,
        Duration::from_secs(600 + 30 + 30)
    );
    // Out-of-range values are clamped.
    let clamped = Settings::new(0, 99, PostureAction::Alert);
    assert_eq!(clamped.interval, Duration::from_mins(1));
    assert_eq!(clamped.grace, 10);
}

#[test]
fn nonce_is_single_use_and_expires() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    // Without a challenge there is nothing to answer.
    assert_eq!(
        store.begin_report(&KEY, &"0".repeat(64), 1, None, 0, t0),
        Err(Rejection::NonceInvalid("no outstanding nonce"))
    );
    let challenge = store.challenge(&KEY, 0, t0).unwrap();
    assert_eq!(challenge.nonce.len(), 64);
    assert_eq!(challenge.expires_in, Duration::from_mins(10));
    assert!(challenge.full_report_required);
    assert_eq!(challenge.last_sequence, 0);
    assert_eq!(
        store.begin_report(&KEY, &challenge.nonce, 1, None, 0, t0),
        Ok(ReportPlan::Evaluate)
    );
    // Replaying the same report: the nonce is gone.
    assert_eq!(
        store.begin_report(&KEY, &challenge.nonce, 2, None, 0, t0),
        Err(Rejection::NonceInvalid("no outstanding nonce"))
    );
    // A wrong nonce consumes the outstanding one too.
    let fresh = nonce(&mut store, t0);
    assert_eq!(
        store.begin_report(&KEY, &"f".repeat(64), 2, None, 0, t0),
        Err(Rejection::NonceInvalid("unknown nonce"))
    );
    assert!(store.begin_report(&KEY, &fresh, 2, None, 0, t0).is_err());
    // A new challenge replaces the outstanding nonce.
    let old = nonce(&mut store, t0);
    let new = nonce(&mut store, t0);
    assert_ne!(old, new);
    assert_eq!(
        store.begin_report(&KEY, &old, 2, None, 0, t0),
        Err(Rejection::NonceInvalid("unknown nonce"))
    );
    // Expired after two intervals.
    let late = nonce(&mut store, t0);
    assert_eq!(
        store.begin_report(&KEY, &late, 2, None, 0, t0 + Duration::from_secs(601)),
        Err(Rejection::NonceInvalid("expired nonce"))
    );
    let in_time = nonce(&mut store, t0);
    assert_eq!(
        store.begin_report(&KEY, &in_time, 2, None, 0, t0 + Duration::from_secs(599)),
        Ok(ReportPlan::Evaluate)
    );
}

#[test]
fn sequence_must_increase() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    full_report(&mut store, 5, t0);
    for stale in [5, 4, 1] {
        let nonce = nonce(&mut store, t0);
        assert_eq!(
            store.begin_report(&KEY, &nonce, stale, None, 0, t0),
            Err(Rejection::NonceInvalid("sequence number did not increase")),
            "{stale}"
        );
    }
    // The challenge tells a restarted client where to continue.
    assert_eq!(store.challenge(&KEY, 0, t0).unwrap().last_sequence, 5);
    let nonce = nonce(&mut store, t0);
    assert!(store.begin_report(&KEY, &nonce, 9, None, 0, t0).is_ok());
    // A new session of the same device keeps the sequence: it never goes back.
    assert!(store.upsert(
        KEY,
        Some(12),
        settings(PostureAction::Disconnect),
        false,
        0,
        t0,
        t0
    ));
    assert_eq!(store.get(&KEY).unwrap().last_sequence, 9);
}

#[test]
fn digest_reports_versus_full_reports() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    // No digest held yet: a digest-only report is not accepted.
    let n = nonce(&mut store, t0);
    assert_eq!(
        store.begin_report(&KEY, &n, 1, Some(DIGEST), 0, t0),
        Ok(ReportPlan::FullRequired)
    );
    full_report(&mut store, 2, t0);
    assert_eq!(store.get(&KEY).unwrap().digest(), Some(DIGEST));
    let at = t0 + Duration::from_mins(5);
    let challenge = store.challenge(&KEY, 0, at).unwrap();
    assert!(!challenge.full_report_required);
    assert_eq!(
        store.begin_report(&KEY, &challenge.nonce, 3, Some(DIGEST), 0, at),
        Ok(ReportPlan::Heartbeat)
    );
    // Changed facts: full facts needed.
    let n = nonce(&mut store, at);
    assert_eq!(
        store.begin_report(&KEY, &n, 4, Some(OTHER_DIGEST), 0, at),
        Ok(ReportPlan::FullRequired)
    );
    // Malformed digest.
    let n = nonce(&mut store, at);
    assert_eq!(
        store.begin_report(&KEY, &n, 5, Some("abc"), 0, at),
        Ok(ReportPlan::FullRequired)
    );
    // After the full-report period, a digest is not enough.
    let later = t0 + FULL_REPORT_PERIOD;
    let challenge = store.challenge(&KEY, 0, later).unwrap();
    assert!(challenge.full_report_required);
    assert_eq!(
        store.begin_report(&KEY, &challenge.nonce, 6, Some(DIGEST), 0, later),
        Ok(ReportPlan::FullRequired)
    );
    // After a policy change (new generation) neither.
    full_report(&mut store, 7, later);
    let challenge = store.challenge(&KEY, 1, later).unwrap();
    assert!(challenge.full_report_required);
    assert_eq!(
        store.begin_report(&KEY, &challenge.nonce, 8, Some(DIGEST), 1, later),
        Ok(ReportPlan::FullRequired)
    );
}

#[test]
fn deadline_expires_once_and_reports_rearm_it() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Quarantine);
    let deadline = settings(PostureAction::Quarantine).deadline(t0);
    assert_eq!(store.next_deadline(), Some(deadline));
    assert!(store.expire(deadline - Duration::from_secs(1)).is_empty());

    // A heartbeat at 5 minutes moves the deadline.
    let t5 = t0 + Duration::from_mins(5);
    full_report(&mut store, 1, t5);
    assert_eq!(
        store.next_deadline(),
        Some(settings(PostureAction::Quarantine).deadline(t5))
    );
    assert!(store.expire(deadline).is_empty());
    let t10 = t0 + Duration::from_mins(10);
    let n = nonce(&mut store, t10);
    assert_eq!(
        store.begin_report(&KEY, &n, 2, Some(DIGEST), 0, t10),
        Ok(ReportPlan::Heartbeat)
    );
    let deadline = settings(PostureAction::Quarantine).deadline(t10);
    assert_eq!(store.next_deadline(), Some(deadline));

    // A digest that is not accepted does not count as a report.
    let t15 = t0 + Duration::from_mins(15);
    let n = nonce(&mut store, t15);
    assert_eq!(
        store.begin_report(&KEY, &n, 3, Some(OTHER_DIGEST), 0, t15),
        Ok(ReportPlan::FullRequired)
    );
    assert_eq!(store.next_deadline(), Some(deadline));

    // Missed reports: expires once, as a change from compliant, committed once enforced.
    let expired = store.expire(deadline);
    assert_eq!(
        expired,
        vec![Expired {
            key: KEY,
            session_id: Some(11),
            action: PostureAction::Quarantine,
            checks: vec![REPORTS_STOPPED.into()],
            reports_stopped: true,
            transition: true,
        }]
    );
    assert_eq!(store.get(&KEY).unwrap().compliance, Compliance::Compliant);
    assert!(store.get(&KEY).unwrap().enforcement_pending());
    store.commit_failure(&KEY, false, false);
    assert_eq!(
        store.get(&KEY).unwrap().compliance,
        Compliance::Failing {
            checks: vec![REPORTS_STOPPED.into()],
            reports_stopped: true,
        }
    );
    assert_eq!(store.next_deadline(), None);
    assert!(store.expire(deadline + Duration::from_hours(1)).is_empty());
    // Reports resumed: the digest is not trusted any more, full facts are required.
    let n = nonce(&mut store, deadline);
    assert_eq!(
        store.begin_report(&KEY, &n, 4, Some(DIGEST), 0, deadline),
        Ok(ReportPlan::FullRequired)
    );
}

#[test]
fn transitions_are_reported_only_on_change() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Alert);
    let failing = vec!["disk encryption is required".to_owned()];
    assert_eq!(
        store.apply_evaluation(&KEY, &[], DIGEST.into(), 0, t0),
        None
    );
    assert_eq!(
        store.apply_evaluation(&KEY, &failing, OTHER_DIGEST.into(), 0, t0),
        Some(Transition::Failed {
            checks: failing.clone(),
            reports_stopped: false,
        })
    );
    store.commit_failure(&KEY, false, false);
    // Still failing (even for another reason): no new event.
    assert_eq!(
        store.apply_evaluation(&KEY, &failing, OTHER_DIGEST.into(), 0, t0),
        None
    );
    assert_eq!(
        store.apply_evaluation(&KEY, &["firewall is required".into()], DIGEST.into(), 0, t0),
        None
    );
    assert_eq!(
        store.apply_evaluation(&KEY, &[], DIGEST.into(), 0, t0),
        Some(Transition::Restored {
            was_quarantined: false
        })
    );
    store.commit_restored(&KEY, false);
    assert_eq!(
        store.apply_evaluation(&KEY, &[], DIGEST.into(), 0, t0),
        None
    );

    // An alert-only session that stopped reporting while already failing is not reported (or
    // enforced) again.
    assert!(
        store
            .apply_evaluation(&KEY, &failing, OTHER_DIGEST.into(), 0, t0)
            .is_some()
    );
    store.commit_failure(&KEY, false, false);
    assert!(store.expire(t0 + Duration::from_hours(1)).is_empty());
}

#[test]
fn already_failing_session_is_enforced_again_without_an_event() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    let failing = vec!["firewall is required".to_owned()];
    // Failed while the location only alerted, then the action became `disconnect`.
    store.upsert(
        KEY,
        Some(11),
        settings(PostureAction::Alert),
        false,
        0,
        t0,
        t0,
    );
    assert!(
        store
            .apply_evaluation(&KEY, &failing, DIGEST.into(), 0, t0)
            .is_some()
    );
    store.commit_failure(&KEY, false, false);
    store.upsert(
        KEY,
        Some(11),
        settings(PostureAction::Disconnect),
        false,
        0,
        t0,
        t0,
    );
    let expired = store.expire(t0 + Duration::from_hours(1));
    assert_eq!(expired.len(), 1);
    assert!(!expired[0].transition);
    assert_eq!(
        expired[0].checks,
        vec![failing[0].clone(), REPORTS_STOPPED.to_owned()]
    );
}

#[test]
fn failed_enforcement_is_retried_with_bounded_backoff() {
    assert_eq!(retry_delay(1), Duration::from_secs(5));
    assert_eq!(retry_delay(2), Duration::from_secs(10));
    assert_eq!(retry_delay(4), Duration::from_secs(40));
    assert_eq!(retry_delay(10), RETRY_MAX);
    assert_eq!(retry_delay(u32::MAX), RETRY_MAX);

    // A failing full report whose enforcement fails (say, a database error).
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    full_report(&mut store, 1, t0);
    let failing = vec!["disk encryption is required".to_owned()];
    assert!(
        store
            .apply_evaluation(&KEY, &failing, OTHER_DIGEST.into(), 0, t0)
            .is_some()
    );
    assert_eq!(
        store.enforcement_failed(&KEY, t0),
        Some(Duration::from_secs(5))
    );
    let state = store.get(&KEY).unwrap();
    // Not committed: still compliant, the digest is dropped, a retry is armed soon.
    assert_eq!(state.compliance, Compliance::Compliant);
    assert!(state.enforcement_pending());
    assert_eq!(state.digest(), None);
    assert_eq!(store.next_deadline(), Some(t0 + Duration::from_secs(5)));
    // The retry carries the original checks and logs the change.
    let t5 = t0 + Duration::from_secs(5);
    let expired = store.expire(t5);
    assert_eq!(
        expired,
        vec![Expired {
            key: KEY,
            session_id: Some(11),
            action: PostureAction::Disconnect,
            checks: failing.clone(),
            reports_stopped: false,
            transition: true,
        }]
    );
    // It fails again: the delay doubles.
    assert_eq!(
        store.enforcement_failed(&KEY, t5),
        Some(Duration::from_secs(10))
    );
    assert_eq!(store.next_deadline(), Some(t5 + Duration::from_secs(10)));
    // A digest-only report cannot hide the pending failure.
    let n = nonce(&mut store, t5);
    assert_eq!(
        store.begin_report(&KEY, &n, 2, Some(OTHER_DIGEST), 0, t5),
        Ok(ReportPlan::FullRequired)
    );
    // A full report with the same failure re-reports the change (and keeps the backoff).
    assert!(
        store
            .apply_evaluation(&KEY, &failing, OTHER_DIGEST.into(), 0, t5)
            .is_some()
    );
    assert_eq!(
        store.enforcement_failed(&KEY, t5),
        Some(Duration::from_secs(20))
    );
    // Finally enforced: committed and the ended session is forgotten.
    let t30 = t5 + Duration::from_secs(25);
    assert_eq!(store.expire(t30).len(), 1);
    store.commit_failure(&KEY, true, false);
    assert!(store.get(&KEY).is_none());
    assert_eq!(store.next_deadline(), None);
    assert_eq!(store.authenticate(PUBKEY, 3, TOKEN), None);
}

#[test]
fn missed_reports_enforcement_failure_is_retried() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    let deadline = settings(PostureAction::Disconnect).deadline(t0);
    assert_eq!(store.expire(deadline).len(), 1);
    // The database was down: still compliant, retried.
    assert_eq!(
        store.enforcement_failed(&KEY, deadline),
        Some(Duration::from_secs(5))
    );
    let retry = store.expire(deadline + Duration::from_secs(5));
    assert_eq!(retry.len(), 1);
    assert!(retry[0].transition);
    assert!(retry[0].reports_stopped);
    assert_eq!(retry[0].checks, vec![REPORTS_STOPPED.to_owned()]);
    // A device that complies again before the retry needs nothing.
    assert_eq!(
        store.enforcement_failed(&KEY, deadline),
        Some(Duration::from_secs(10))
    );
    assert_eq!(
        store.apply_evaluation(&KEY, &[], DIGEST.into(), 0, deadline),
        None
    );
    assert!(!store.get(&KEY).unwrap().enforcement_pending());
    assert_eq!(
        store.next_deadline(),
        Some(settings(PostureAction::Disconnect).deadline(deadline))
    );
}

#[test]
fn reconcile_rearms_failing_sessions_whose_enforcement_did_not_complete() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    let location_settings = HashMap::from([(3, settings(PostureAction::Disconnect))]);
    let active = [ActiveSession {
        key: KEY,
        session_id: 11,
        started: t0,
    }];
    // A pending failure that lost its deadline (expired, enforcement interrupted).
    let deadline = settings(PostureAction::Disconnect).deadline(t0);
    assert_eq!(store.expire(deadline).len(), 1);
    assert_eq!(store.next_deadline(), None);
    store.reconcile(&active, &location_settings, &HashSet::new(), 0, deadline);
    assert_eq!(store.next_deadline(), Some(deadline));
    assert!(store.get(&KEY).unwrap().enforcement_pending());

    // A committed failure on an alert location, still connected, after the action became
    // `disconnect`: enforced at the next reconciliation.
    let mut store = self::store(t0, PostureAction::Alert);
    let failing = vec!["firewall is required".to_owned()];
    assert!(
        store
            .apply_evaluation(&KEY, &failing, DIGEST.into(), 0, t0)
            .is_some()
    );
    store.commit_failure(&KEY, false, false);
    let alert_settings = HashMap::from([(3, settings(PostureAction::Alert))]);
    store.reconcile(&active, &alert_settings, &HashSet::new(), 0, t0);
    assert!(!store.get(&KEY).unwrap().enforcement_pending());
    store.reconcile(&active, &location_settings, &HashSet::new(), 0, t0);
    assert!(store.get(&KEY).unwrap().enforcement_pending());
    assert_eq!(store.next_deadline(), Some(t0));
    let expired = store.expire(t0);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].action, PostureAction::Disconnect);
    assert!(!expired[0].transition);
}

#[test]
fn forbidden_process_on_an_alert_location_is_a_new_failure() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Alert);
    let firewall = vec!["firewall is required".to_owned()];
    assert!(
        store
            .apply_evaluation(&KEY, &firewall, DIGEST.into(), 0, t0)
            .is_some()
    );
    store.commit_failure(&KEY, false, false);
    // Still failing, now with a forbidden process: enforced (and logged) as a change.
    let forbidden = vec![
        format!(
            "{}ngrok",
            crate::posture::evaluate::FORBIDDEN_PROCESS_PREFIX
        ),
        firewall[0].clone(),
    ];
    assert_eq!(
        store.apply_evaluation(&KEY, &forbidden, OTHER_DIGEST.into(), 0, t0),
        Some(Transition::Failed {
            checks: forbidden.clone(),
            reports_stopped: false,
        })
    );
    assert_eq!(
        super::enforce::enforced_action(PostureAction::Alert, &forbidden),
        PostureAction::Disconnect
    );
    assert_eq!(
        super::enforce::enforced_action(PostureAction::Quarantine, &forbidden),
        PostureAction::Quarantine
    );
    assert_eq!(
        super::enforce::enforced_action(PostureAction::Alert, &firewall),
        PostureAction::Alert
    );
}

#[test]
fn removing_sessions_keeps_the_device_index() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    let second = (KEY.0, 4);
    assert!(store.upsert(
        second,
        Some(12),
        settings(PostureAction::Disconnect),
        false,
        0,
        t0,
        t0
    ));
    store.set_credentials(second, PUBKEY, vec![TOKEN.into()]);
    assert_eq!(store.device_count(), 1);
    // One of two sessions ends: the device is still found by its key.
    store.remove(&KEY);
    assert_eq!(store.authenticate(PUBKEY, 4, TOKEN), Some(second));
    store.remove(&second);
    assert_eq!(store.authenticate(PUBKEY, 4, TOKEN), None);
    assert_eq!(store.device_count(), 0);
    // A changed WireGuard key replaces the old mapping.
    let mut store = self::store(t0, PostureAction::Disconnect);
    store.set_credentials(KEY, "new-public-key", vec![TOKEN.into()]);
    assert_eq!(store.authenticate(PUBKEY, 3, TOKEN), None);
    assert_eq!(store.authenticate("new-public-key", 3, TOKEN), Some(KEY));
    store.remove_device(KEY.0);
    assert!(store.is_empty());
    assert_eq!(store.device_count(), 0);
    assert_eq!(store.authenticate("new-public-key", 3, TOKEN), None);
}

#[test]
fn quarantine_keeps_reporting_without_deadline() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Quarantine);
    let failing = vec!["firewall is required".to_owned()];
    assert!(
        store
            .apply_evaluation(&KEY, &failing, DIGEST.into(), 0, t0)
            .is_some()
    );
    store.commit_failure(&KEY, true, true);
    let state = store.get(&KEY).unwrap();
    assert!(state.quarantined);
    assert_eq!(state.session_id, None);
    assert_eq!(store.next_deadline(), None);
    // The device keeps reporting; heartbeats do not arm a deadline.
    let t5 = t0 + Duration::from_mins(5);
    let n = nonce(&mut store, t5);
    assert_eq!(
        store.begin_report(&KEY, &n, 1, Some(DIGEST), 0, t5),
        Ok(ReportPlan::Heartbeat)
    );
    assert_eq!(store.next_deadline(), None);
    // A compliant full report lifts it.
    let n = nonce(&mut store, t5);
    assert_eq!(
        store.begin_report(&KEY, &n, 2, None, 0, t5),
        Ok(ReportPlan::Evaluate)
    );
    assert_eq!(
        store.apply_evaluation(&KEY, &[], OTHER_DIGEST.into(), 0, t5),
        Some(Transition::Restored {
            was_quarantined: true
        })
    );
    assert_eq!(store.next_deadline(), None);
}

#[test]
fn rate_limit_per_session() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    // A burst of three, then refused.
    for _ in 0..3 {
        assert_eq!(store.take_rate(&KEY, t0), Ok(()));
    }
    assert_eq!(store.take_rate(&KEY, t0), Err(Rejection::RateLimited));
    // Two per interval: one more after half an interval, not before.
    assert_eq!(
        store.take_rate(&KEY, t0 + Duration::from_secs(140)),
        Err(Rejection::RateLimited)
    );
    assert_eq!(store.take_rate(&KEY, t0 + Duration::from_secs(160)), Ok(()));
    // A steady report every interval (with jitter) is never limited.
    let mut at = t0 + Duration::from_secs(160);
    for step in 0..50u64 {
        at += Duration::from_secs(if step % 2 == 0 { 270 } else { 330 });
        assert_eq!(store.take_rate(&KEY, at), Ok(()), "{step}");
    }
    // Another session has its own budget.
    let other = (8, 3);
    assert!(store.upsert(
        other,
        Some(12),
        settings(PostureAction::Disconnect),
        false,
        0,
        t0,
        t0
    ));
    assert_eq!(store.take_rate(&other, t0), Ok(()));
    assert_eq!(
        store.take_rate(&(99, 99), t0),
        Err(Rejection::Unauthenticated)
    );
}

#[test]
fn authentication_uses_cached_token_digests() {
    let t0 = Instant::now();
    let store = store(t0, PostureAction::Disconnect);
    assert_eq!(store.authenticate(PUBKEY, 3, TOKEN), Some(KEY));
    assert_eq!(store.authenticate(PUBKEY, 3, "other-digest"), None);
    assert_eq!(store.authenticate(PUBKEY, 4, TOKEN), None);
    assert_eq!(store.authenticate("someone-else", 3, TOKEN), None);
    let mut store = store;
    store.set_tokens(&KEY, Vec::new());
    assert_eq!(store.authenticate(PUBKEY, 3, TOKEN), None);
}

#[test]
fn reconcile_follows_the_database() {
    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    let mut location_settings = HashMap::from([(3, settings(PostureAction::Disconnect))]);
    let quarantines = HashSet::new();
    // A new session elsewhere is tracked with a deadline from its start.
    let new = ActiveSession {
        key: (9, 3),
        session_id: 20,
        started: t0,
    };
    let current = ActiveSession {
        key: KEY,
        session_id: 11,
        started: t0,
    };
    store.reconcile(&[current, new], &location_settings, &quarantines, 0, t0);
    assert_eq!(store.len(), 2);
    assert_eq!(store.get(&(9, 3)).unwrap().session_id, Some(20));
    // Settings follow the policies: a stricter action applies at once.
    location_settings.insert(3, Settings::new(1, 1, PostureAction::Quarantine));
    store.reconcile(&[current, new], &location_settings, &quarantines, 0, t0);
    assert_eq!(
        store.get(&KEY).unwrap().settings.action,
        PostureAction::Quarantine
    );
    assert_eq!(
        store.get(&KEY).unwrap().settings.interval,
        Duration::from_mins(1)
    );
    // A replaced session resets the state; an older snapshot does not undo it.
    full_report(&mut store, 3, t0);
    let replaced = ActiveSession {
        session_id: 15,
        ..current
    };
    store.reconcile(&[replaced, new], &location_settings, &quarantines, 0, t0);
    let state = store.get(&KEY).unwrap();
    assert_eq!(state.session_id, Some(15));
    assert_eq!(state.digest(), None);
    assert_eq!(state.last_sequence, 3);
    store.reconcile(&[current, new], &location_settings, &quarantines, 0, t0);
    assert_eq!(store.get(&KEY).unwrap().session_id, Some(15));
    // Ended sessions are forgotten, and with them the device's key.
    store.reconcile(&[new], &location_settings, &quarantines, 0, t0);
    assert!(store.get(&KEY).is_none());
    assert_eq!(store.authenticate(PUBKEY, 3, TOKEN), None);
    // A location without policies is not monitored.
    store.reconcile(&[new], &HashMap::new(), &quarantines, 0, t0);
    assert!(store.is_empty());
    assert_eq!(store.next_deadline(), None);
}

#[test]
fn reconcile_keeps_quarantines_until_released() {
    let t0 = Instant::now();
    let mut store = Store::default();
    let location_settings = HashMap::from([(3, settings(PostureAction::Quarantine))]);
    assert!(store.upsert(
        KEY,
        None,
        settings(PostureAction::Quarantine),
        true,
        0,
        t0,
        t0
    ));
    let mut quarantines = HashSet::from([KEY]);
    store.reconcile(&[], &location_settings, &quarantines, 0, t0);
    assert!(store.get(&KEY).unwrap().quarantined);
    // Idle for a day: forgotten in memory (the database keeps the quarantine).
    store.reconcile(
        &[],
        &location_settings,
        &quarantines,
        0,
        t0 + Duration::from_hours(25),
    );
    assert!(store.is_empty());
    // Released by an admin: forgotten at once.
    assert!(store.upsert(
        KEY,
        None,
        settings(PostureAction::Quarantine),
        true,
        0,
        t0,
        t0
    ));
    quarantines.clear();
    store.reconcile(&[], &location_settings, &quarantines, 0, t0);
    assert!(store.is_empty());
}

#[test]
fn db_challenge_ip_throttle_and_sig_failure_log_throttle_work() {
    use std::net::{IpAddr, Ipv4Addr};

    let continuous = super::ContinuousPosture::new();
    let now = Instant::now();
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

    // Exhaust the per-IP burst using distinct device pubkeys so per-pubkey doesn't trip first.
    for i in 0..super::DB_CHALLENGE_IP_BURST {
        assert!(
            continuous.take_db_challenge(&format!("pubkey-{i}"), Some(ip), now),
            "attempt {i} should fit within IP burst"
        );
    }
    assert!(
        !continuous.take_db_challenge("pubkey-over-limit", Some(ip), now),
        "exceeding per-IP burst must throttle even a fresh device pubkey"
    );
    // A different client IP still gets its own budget.
    let other_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
    assert!(continuous.take_db_challenge("pubkey-other", Some(other_ip), now));

    // Signature failure log throttle suppresses repeats until signature_succeeded or interval.
    assert_eq!(
        continuous
            .hwkey_store()
            .should_log_signature_failure(42, "bad sig", now),
        Some(0)
    );
    assert_eq!(
        continuous.hwkey_store().should_log_signature_failure(
            42,
            "bad sig",
            now + Duration::from_secs(1)
        ),
        None
    );
    continuous.hwkey_store().signature_succeeded(42);
    assert_eq!(
        continuous.hwkey_store().should_log_signature_failure(
            42,
            "bad sig",
            now + Duration::from_secs(2)
        ),
        Some(0)
    );
}

#[test]
fn ip_roaming_forces_full_report_instead_of_heartbeat() {
    use std::net::{IpAddr, Ipv4Addr};

    let t0 = Instant::now();
    let mut store = store(t0, PostureAction::Disconnect);
    let initial_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let roamed_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 25));

    // Initial full report establishes digest and last_ip.
    let nonce1 = store.challenge(&KEY, 0, t0).unwrap().nonce;
    assert_eq!(
        store.begin_report_from_ip(&KEY, &nonce1, 1, None, 0, Some(initial_ip), t0),
        Ok(ReportPlan::Evaluate)
    );
    assert_eq!(
        store.apply_evaluation(&KEY, &[], DIGEST.into(), 0, t0),
        None
    );
    store.set_last_ip(&KEY, Some(initial_ip));
    assert_eq!(store.last_ip(&KEY), Some(initial_ip));

    // Same IP + matching digest can take fast heartbeat path.
    let t1 = t0 + Duration::from_secs(60);
    let c2 = store.challenge(&KEY, 0, t1).unwrap();
    assert!(!c2.full_report_required);
    assert_eq!(
        store.begin_report_from_ip(&KEY, &c2.nonce, 2, Some(DIGEST), 0, Some(initial_ip), t1),
        Ok(ReportPlan::Heartbeat)
    );

    // Different IP + matching digest must force full report so Geo-IP re-evaluates cleanly.
    let t2 = t1 + Duration::from_secs(60);
    let c3 = store.challenge(&KEY, 0, t2).unwrap();
    assert_eq!(
        store.begin_report_from_ip(&KEY, &c3.nonce, 3, Some(DIGEST), 0, Some(roamed_ip), t2),
        Ok(ReportPlan::FullRequired)
    );
}
