//! Step-up authentication for changes to a user's own second factors.
//!
//! Disabling MFA or a factor, and adding a factor, needs a recent proof of a credential in the
//! same session: the sign-in itself, or `POST /api/v1/auth/reauth` with the current password or
//! an authenticator code, within [`STEP_UP_WINDOW`]. A stolen session cookie alone can then not
//! remove the account's MFA or plant the attacker's own factor.

use chrono::TimeDelta;
use sqlx::{PgExecutor, PgPool};
use xguard_common::db::models::Session;

use crate::error::WebError;

/// How long a sign-in or re-authentication counts as recent.
pub const STEP_UP_WINDOW: TimeDelta = TimeDelta::minutes(10);

/// Whether `session` proved a credential within [`STEP_UP_WINDOW`].
pub async fn recently_authenticated<'e, E: PgExecutor<'e>>(
    executor: E,
    session: &Session,
) -> Result<bool, sqlx::Error> {
    let fresh: Option<bool> = sqlx::query_scalar(
        "SELECT GREATEST(created, COALESCE(reauthenticated_at, created)) \
             > (now() AT TIME ZONE 'utc') - make_interval(secs => $2) \
         FROM session WHERE id = $1",
    )
    .bind(&session.id)
    .bind(STEP_UP_WINDOW.as_seconds_f64())
    .fetch_optional(executor)
    .await?;
    Ok(fresh.unwrap_or(false))
}

/// Refuses with [`WebError::ReauthRequired`] unless the session authenticated recently.
pub async fn require_recent_auth(pool: &PgPool, session: &Session) -> Result<(), WebError> {
    if recently_authenticated(pool, session).await? {
        Ok(())
    } else {
        Err(WebError::ReauthRequired)
    }
}

/// Records a successful re-authentication in `session`.
pub async fn mark_reauthenticated<'e, E: PgExecutor<'e>>(
    executor: E,
    session: &Session,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE session SET reauthenticated_at = (now() AT TIME ZONE 'utc') WHERE id = $1")
        .bind(&session.id)
        .execute(executor)
        .await?;
    Ok(())
}
