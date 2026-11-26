use chrono::Utc;
use model_derive::Model;
use sqlx::{FromRow, PgExecutor};

use crate::{
    db::{Id, NoId},
    random::gen_alphanumeric,
};

/// Maximum lifetime of an OAuth2 authorization code in seconds.
pub const AUTH_CODE_TTL_SECS: i64 = 60;

#[derive(FromRow, Model)]
#[table(authorization_code)]
pub struct AuthCode<I = NoId> {
    #[allow(dead_code)]
    id: I,
    pub user_id: Id,
    pub client_id: String,
    pub code: String,
    pub redirect_uri: String,
    pub scope: String,
    pub auth_time: i64,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
}

impl AuthCode {
    #[must_use]
    pub fn new(
        user_id: Id,
        client_id: String,
        redirect_uri: String,
        scope: String,
        nonce: Option<String>,
        code_challenge: Option<String>,
    ) -> Self {
        let code = gen_alphanumeric(24);
        Self {
            id: NoId,
            user_id,
            client_id,
            code,
            redirect_uri,
            scope,
            auth_time: Utc::now().timestamp(),
            nonce,
            code_challenge,
        }
    }
}

impl From<AuthCode<Id>> for AuthCode<NoId> {
    fn from(value: AuthCode<Id>) -> Self {
        Self {
            id: NoId,
            user_id: value.user_id,
            client_id: value.client_id,
            code: value.code,
            redirect_uri: value.redirect_uri,
            scope: value.scope,
            auth_time: value.auth_time,
            nonce: value.nonce,
            code_challenge: value.code_challenge,
        }
    }
}

impl<I> AuthCode<I> {
    /// Returns whether this authorization code has exceeded [`AUTH_CODE_TTL_SECS`].
    #[must_use]
    pub fn is_expired(&self) -> bool {
        Utc::now().timestamp() >= self.auth_time + AUTH_CODE_TTL_SECS
    }
}

impl AuthCode<Id> {
    /// Find and atomically consume an authorization code bound to `client_id`.
    pub async fn find_code_for_client<'e, E>(
        executor: E,
        code: &str,
        client_id: &str,
    ) -> sqlx::Result<Option<AuthCode<NoId>>>
    where
        E: PgExecutor<'e>,
    {
        sqlx::query_as::<_, Self>(
            "DELETE FROM authorization_code WHERE code = $1 AND client_id = $2 \
             RETURNING id, user_id, client_id, code, redirect_uri, scope, auth_time, nonce, \
             code_challenge",
        )
        .bind(code)
        .bind(client_id)
        .fetch_optional(executor)
        .await
        .map(|inner_option| inner_option.map(Into::into))
    }

    /// Delete all pending authorization codes belonging to `user_id`.
    pub async fn delete_all_for_user<'e, E>(executor: E, user_id: Id) -> sqlx::Result<u64>
    where
        E: PgExecutor<'e>,
    {
        sqlx::query("DELETE FROM authorization_code WHERE user_id = $1")
            .bind(user_id)
            .execute(executor)
            .await
            .map(|result| result.rows_affected())
    }
}
