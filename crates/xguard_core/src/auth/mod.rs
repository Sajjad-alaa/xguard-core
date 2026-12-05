pub mod login_throttle;
pub mod step_up;

use axum::{
    Extension,
    extract::FromRequestParts,
    http::{Method, header::AUTHORIZATION, request::Parts},
};
use axum_extra::extract::cookie::CookieJar;
use chrono::Utc;
use sqlx::PgPool;
use xguard_common::db::{
    Id,
    models::{
        ApiToken, OAuth2Token, Session, SessionState,
        api_token::TokenAuth,
        group::{Group, Permission},
        oauth2client::OAuth2Client,
        user::User,
    },
};

use crate::{
    error::WebError,
    handlers::{ClientIpAddr, SESSION_COOKIE_NAME},
};

/// The session from the session cookie. API tokens are not accepted here, so endpoints that
/// finish a login or change the session itself stay cookie-only.
pub struct SessionExtractor(pub Session);

impl<S> FromRequestParts<S> for SessionExtractor
where
    S: Send + Sync,
{
    type Rejection = WebError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // let appstate = AppState::from_ref(state);
        let pool = extract_pool(parts, state).await?;

        let Ok(cookies) = CookieJar::from_request_parts(parts, state).await;
        if let Some(session_cookie) = cookies.get(SESSION_COOKIE_NAME) {
            return {
                match Session::find_by_id(&pool, session_cookie.value()).await {
                    Ok(Some(session)) => {
                        if session.expired() {
                            let _result = session.delete(&pool).await;
                            Err(WebError::Authorization("Session expired".into()))
                        } else {
                            Ok(Self(session))
                        }
                    }
                    Ok(None) => Err(WebError::Authorization("Session not found".into())),
                    Err(err) => Err(err.into()),
                }
            };
        }

        Err(WebError::Authorization("Session is required".into()))
    }
}

// Extension of base user session that contains user data fetched from database.
// This represents a session for a user who completed the login process (including MFA, if enabled).
#[derive(Clone)]
pub struct SessionInfo {
    pub session: Session,
    pub user: User<Id>,
    pub is_admin: bool,
    groups: Vec<Group<Id>>,
}

impl SessionInfo {
    #[must_use]
    pub const fn new(session: Session, user: User<Id>, is_admin: bool) -> Self {
        Self {
            session,
            user,
            is_admin,
            groups: Vec::new(),
        }
    }

    fn contains_any_group(&self, group_names: &[&str]) -> bool {
        self.groups
            .iter()
            .any(|group| group_names.contains(&group.name.as_str()))
    }

    #[must_use]
    pub const fn is_api_token(&self) -> bool {
        matches!(self.session.state, SessionState::ApiTokenVerified)
    }
}

impl<S> FromRequestParts<S> for SessionInfo
where
    S: Send + Sync,
{
    type Rejection = WebError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // Role checks and handlers both ask for the session; look it up once per request.
        if let Some(cached) = parts.extensions.get::<Self>() {
            return Ok(cached.clone());
        }
        let pool = extract_pool(parts, state).await?;
        let (session, token) = match bearer_token(parts)? {
            Some(token) => {
                let (session, auth) = token_session(parts, state, &pool, &token).await?;
                (session, Some(auth))
            }
            None => (
                SessionExtractor::from_request_parts(parts, state).await?.0,
                None,
            ),
        };
        let user = User::find_by_id(&pool, session.user_id).await?;

        if let Some(user) = user {
            if user.mfa_enabled
                && (session.state != SessionState::MultiFactorVerified
                    && session.state != SessionState::ApiTokenVerified)
            {
                return Err(WebError::Authorization("MFA not verified".into()));
            }
            let Ok(groups) = user.member_of(&pool).await else {
                return Err(WebError::DbError("cannot fetch groups".into()));
            };
            let is_admin = user.is_admin(&pool).await?;

            if let Some(auth) = token {
                // Only active admins may use tokens. Tokens of anyone else are revoked, so
                // they do not come back to life if the user is enabled or promoted again.
                if !user.is_active || !is_admin {
                    let revoked = ApiToken::delete_all_for_user(&pool, user.id).await?;
                    warn!(
                        "Revoked {revoked} API token(s) of {}, who is no longer an active admin",
                        user.username
                    );
                    return Err(WebError::Forbidden(
                        "API tokens can only be used by active admins",
                    ));
                }
                let ClientIpAddr(ip) = ClientIpAddr::from_request_parts(parts, state).await?;
                ApiToken::record_use(&pool, &auth, ip).await?;
            }

            // Store session info into request extensions so future extractors can use it
            let session_info = Self {
                session,
                user,
                is_admin,
                groups,
            };
            parts.extensions.insert(session_info.clone());
            Ok(session_info)
        } else {
            Err(WebError::Authorization("User not found".into()))
        }
    }
}

/// Marks a request authenticated with an API token.
#[derive(Clone, Copy, Debug)]
pub struct ApiTokenAuth {
    pub token_id: Id,
    pub read_only: bool,
}

/// The token from an `Authorization: Bearer` header, if there is one.
fn bearer_token(parts: &Parts) -> Result<Option<String>, WebError> {
    let Some(value) = parts.headers.get(AUTHORIZATION) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| WebError::Authorization("Invalid authorization header".into()))?;
    match value.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => {
            Ok(Some(token.trim().to_owned()))
        }
        _ => Ok(None),
    }
}

/// A short-lived session for a request carrying an API token. It is never stored.
async fn token_session<S: Send + Sync>(
    parts: &mut Parts,
    state: &S,
    pool: &PgPool,
    token: &str,
) -> Result<(Session, TokenAuth), WebError> {
    let Some(auth) = ApiToken::authenticate(pool, token).await? else {
        return Err(WebError::Authorization("Invalid API token".into()));
    };
    if auth.is_expired(Utc::now().naive_utc()) {
        return Err(WebError::Authorization("API token has expired".into()));
    }
    if auth.read_only && !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Err(WebError::Forbidden("This API token is read-only"));
    }
    let ClientIpAddr(ip) = ClientIpAddr::from_request_parts(parts, state).await?;
    parts.extensions.insert(ApiTokenAuth {
        token_id: auth.id,
        read_only: auth.read_only,
    });
    let session = Session::new(
        auth.user_id,
        SessionState::ApiTokenVerified,
        ip.to_string(),
        None,
    );
    Ok((session, auth))
}

#[macro_export]
macro_rules! role {
    ($name:ident, $($permission:path)*) => {
        pub struct $name;

        impl<S> FromRequestParts<S> for $name
        where
            S: Send + Sync,
        {
            type Rejection = WebError;

            async fn from_request_parts(
                parts: &mut Parts,
                state: &S,
            ) -> Result<Self, Self::Rejection> {
                let session_info = SessionInfo::from_request_parts(parts, state).await?;
                if !session_info.user.is_active {
                    return Err(WebError::Forbidden("user is disabled".into()));
                }
                let pool = extract_pool(parts, state).await?;
                $(
                let groups_with_permission = Group::find_by_permission(
                    &pool,
                    $permission,
                ).await?;
                let group_names = groups_with_permission.iter().map(|group| group.name.as_str()).collect::<Vec<_>>();
                if session_info.contains_any_group(&group_names) {
                    return Ok(Self {});
                }
                )*
                Err(WebError::Forbidden("access denied".into()))
            }
        }
    };
}

role!(AdminRole, Permission::IsAdmin);

async fn extract_pool<S>(parts: &mut Parts, state: &S) -> Result<PgPool, WebError>
where
    S: Send + Sync,
{
    let Extension(pool) =
        <Extension<PgPool> as FromRequestParts<S>>::from_request_parts(parts, state)
            .await
            .map_err(|err| {
                error!("Failed to extract database pool: {err:?}");
                WebError::ObjectNotFound("Database pool not found".into())
            })?;
    Ok(pool)
}

#[derive(Debug)]
pub(crate) struct UserClaims {
    pub email: Option<String>,
    pub family_name: Option<String>,
    pub given_name: Option<String>,
    pub name: Option<String>,
    pub phone_number: Option<String>,
    pub preferred_username: Option<String>,
    pub sub: String,
}

fn get_available_scopes<'a>(
    all_scopes: &'a [String],
    requested_scopes: &'a [String],
) -> Vec<&'a str> {
    let mut scopes = Vec::new();
    for scope in requested_scopes {
        if all_scopes.contains(scope) {
            scopes.push(scope.as_str());
        }
    }
    scopes
}

impl UserClaims {
    pub fn from_user(
        user: &User<Id>,
        oauth_client: &OAuth2Client<Id>,
        oauth_token: &OAuth2Token,
    ) -> Self {
        let token_scopes = oauth_token
            .scope
            .split_whitespace()
            .map(String::from)
            .collect::<Vec<String>>();
        let scopes = get_available_scopes(&oauth_client.scope, &token_scopes);
        Self {
            email: if scopes.contains(&"email") {
                Some(user.email.clone())
            } else {
                None
            },
            family_name: if scopes.contains(&"profile") {
                Some(user.last_name.clone())
            } else {
                None
            },
            given_name: if scopes.contains(&"profile") {
                Some(user.first_name.clone())
            } else {
                None
            },
            name: if scopes.contains(&"profile") {
                Some(user.name())
            } else {
                None
            },
            phone_number: if scopes.contains(&"phone") {
                user.phone.clone()
            } else {
                None
            },
            preferred_username: if scopes.contains(&"profile") {
                Some(user.username.clone())
            } else {
                None
            },
            sub: user.username.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_available_scopes() {
        // All requested scopes are available
        let all_scopes = vec!["email".to_owned(), "profile".to_owned(), "phone".to_owned()];
        let requested_scopes = vec!["email".to_owned(), "profile".to_owned()];
        let result = get_available_scopes(&all_scopes, &requested_scopes);
        assert_eq!(result, ["email", "profile"]);

        // Some requested scopes are not available
        let all_scopes = vec!["email".to_owned(), "profile".to_owned()];
        let requested_scopes = vec!["email".to_owned(), "phone".to_owned(), "profile".to_owned()];
        let result = get_available_scopes(&all_scopes, &requested_scopes);
        assert_eq!(result, ["email", "profile"]);

        // No requested scopes
        let all_scopes = vec!["email".to_owned(), "profile".to_owned()];
        let requested_scopes = Vec::new();
        let result = get_available_scopes(&all_scopes, &requested_scopes);
        assert_eq!(result, Vec::<&str>::new());

        // No available scopes
        let all_scopes = Vec::new();
        let requested_scopes = vec!["email".to_owned(), "profile".to_owned()];
        let result = get_available_scopes(&all_scopes, &requested_scopes);
        assert_eq!(result, Vec::<&str>::new());

        // Both empty
        let all_scopes = Vec::new();
        let requested_scopes = Vec::new();
        let result = get_available_scopes(&all_scopes, &requested_scopes);
        assert_eq!(result, Vec::<&str>::new());

        // Duplicate requested scopes
        let all_scopes = vec!["email".to_owned(), "profile".to_owned()];
        let requested_scopes = vec!["email".to_owned(), "email".to_owned(), "profile".to_owned()];
        let result = get_available_scopes(&all_scopes, &requested_scopes);
        assert_eq!(result, ["email", "email", "profile"]);

        // Case sensitivity
        let all_scopes = vec!["email".to_owned(), "profile".to_owned()];
        let requested_scopes = vec!["Email".to_owned(), "PROFILE".to_owned()];
        let result = get_available_scopes(&all_scopes, &requested_scopes);
        assert_eq!(result, Vec::<&str>::new());

        // Single scope match
        let all_scopes = vec!["email".to_owned()];
        let requested_scopes = vec!["email".to_owned()];
        let result = get_available_scopes(&all_scopes, &requested_scopes);
        assert_eq!(result, ["email"]);
    }
}
