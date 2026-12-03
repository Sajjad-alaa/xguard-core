//! Sign-in with an external OpenID Connect provider (Google, Microsoft, Okta, Keycloak, …).
//! New code, AGPL-3.0.
//!
//! - [`provider`]: the provider settings (one at a time).
//! - [`flow`]: the authorization code flow with PKCE and full ID token verification.
//! - [`resolve_user`]: which XGuard account the verified identity belongs to.
//! - [`edge`]: the same flow through Edge, for the enrollment portal and the desktop client's
//!   OpenID MFA steps.
//!
//! Account linking is deliberately strict:
//! - An identity is linked by its subject identifier.
//! - An account is linked by email only when the provider says the email is verified, and only
//!   if the account is not already linked to another identity.
//! - New accounts are created only when the "create accounts" setting is on.
//! - XGuard's own MFA still applies after an external sign-in.

pub mod edge;
pub mod flow;
pub mod provider;
#[cfg(test)]
mod tests;

use sqlx::PgPool;
use xguard_common::db::{
    Id,
    models::{Settings, User},
};

use self::flow::Identity;
use crate::handlers::user::{MAX_USERNAME_CHARS, check_username};

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error(
        "No XGuard account matches this identity, and new accounts are not created automatically"
    )]
    NoAccount,
    #[error(
        "The provider did not confirm this email address, so it cannot be linked to an account"
    )]
    UnverifiedEmail,
    #[error("This XGuard account is already linked to another identity")]
    LinkedElsewhere,
    #[error("This account is disabled")]
    Disabled,
    #[error("The provider did not give an email address, which a new account needs")]
    NoEmail,
    #[error("No free username could be derived from this identity")]
    NoUsername,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Compares secrets without leaking where they differ through timing.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A username from `source`: lowercase, only letters, digits, `.`, `-` and `_`, starting with a
/// letter or digit.
pub(crate) fn username_base(source: &str) -> Option<String> {
    let local = source.split('@').next().unwrap_or_default();
    let cleaned: String = local
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let mut base: String = trimmed.chars().take(MAX_USERNAME_CHARS - 5).collect();
    while base.ends_with(['.', '-', '_']) {
        base.pop();
    }
    (!base.is_empty()).then_some(base)
}

async fn free_username(pool: &PgPool, identity: &Identity) -> Result<String, LinkError> {
    let base = identity
        .preferred_username
        .as_deref()
        .and_then(username_base)
        .or_else(|| identity.email.as_deref().and_then(username_base))
        .ok_or(LinkError::NoUsername)?;
    for n in 0..100 {
        let candidate = if n == 0 {
            base.clone()
        } else {
            format!("{base}-{n}")
        };
        if check_username(&candidate).is_ok()
            && User::find_by_username(pool, &candidate).await?.is_none()
        {
            return Ok(candidate);
        }
    }
    Err(LinkError::NoUsername)
}

/// Scopes an OpenID subject identifier to its issuer so identical `sub` values from different
/// identity providers cannot collide.
#[must_use]
pub fn scoped_subject(issuer: &str, subject: &str) -> String {
    if issuer.is_empty() {
        subject.to_owned()
    } else {
        format!("{issuer}\n{subject}")
    }
}

/// Returns the bare subject portion from a potentially issuer-scoped `openid_sub`.
#[must_use]
pub fn bare_subject(stored: &str) -> &str {
    stored.rsplit_once('\n').map_or(stored, |(_, sub)| sub)
}

/// Links stored before subjects were scoped to their issuer hold the bare `sub`. Migration
/// 20261202010400 scopes them when one provider is configured; this catches any left (for
/// example an issuer spelled differently): the one account with the bare subject is upgraded
/// to the scoped form, if the identity comes from the configured provider. Changing or deleting
/// the provider clears all links, so a bare link always belongs to the current provider.
async fn upgrade_legacy_link(
    pool: &PgPool,
    identity: &Identity,
    scoped: &str,
) -> Result<Option<User<Id>>, LinkError> {
    if identity.issuer.is_empty() || identity.subject.contains('\n') {
        return Ok(None);
    }
    let current_issuer = provider::ProviderConfig::current(pool)
        .await
        .ok()
        .flatten()
        .map(|config| config.provider.issuer);
    if current_issuer.as_deref() != Some(identity.issuer.as_str()) {
        return Ok(None);
    }
    let upgraded: Option<Id> = sqlx::query_scalar(
        r#"UPDATE "user" SET openid_sub = $1
           WHERE openid_sub = $2
             AND (SELECT count(*) FROM "user" WHERE openid_sub = $2) = 1
           RETURNING id"#,
    )
    .bind(scoped)
    .bind(&identity.subject)
    .fetch_optional(pool)
    .await?;
    let Some(id) = upgraded else {
        return Ok(None);
    };
    let user = User::find_by_id(pool, id).await?;
    if let Some(user) = &user {
        info!(
            "Upgraded the legacy OpenID link of {} to the issuer-scoped form",
            user.username
        );
    }
    Ok(user)
}

/// Finds, links or creates the XGuard account for a verified identity.
pub async fn resolve_user(pool: &PgPool, identity: &Identity) -> Result<User<Id>, LinkError> {
    let scoped = scoped_subject(&identity.issuer, &identity.subject);
    let linked: Option<Id> = sqlx::query_scalar(r#"SELECT id FROM "user" WHERE openid_sub = $1"#)
        .bind(&scoped)
        .fetch_optional(pool)
        .await?;
    if let Some(id) = linked
        && let Some(user) = User::find_by_id(pool, id).await?
    {
        return Ok(user);
    }
    if let Some(user) = upgrade_legacy_link(pool, identity, &scoped).await? {
        return Ok(user);
    }

    if let Some(email) = identity.email.as_deref()
        && let Some(mut user) = User::find_by_email(pool, email).await?
    {
        if !user.is_active {
            return Err(LinkError::Disabled);
        }
        if !identity.email_verified {
            return Err(LinkError::UnverifiedEmail);
        }
        if user.openid_sub.is_some() {
            return Err(LinkError::LinkedElsewhere);
        }
        let updated = sqlx::query(
            r#"UPDATE "user" SET openid_sub = $1 WHERE id = $2 AND openid_sub IS NULL AND is_active = true"#,
        )
        .bind(&scoped)
        .bind(user.id)
        .execute(pool)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(LinkError::LinkedElsewhere);
        }
        user.openid_sub = Some(scoped);
        info!("Linked {} to their OpenID identity", user.username);
        return Ok(user);
    }

    if !Settings::get_current_settings().openid_create_account {
        return Err(LinkError::NoAccount);
    }
    let email = identity.email.clone().ok_or(LinkError::NoEmail)?;
    if !identity.email_verified {
        return Err(LinkError::UnverifiedEmail);
    }
    let username = free_username(pool, identity).await?;
    let mut user = User::new(
        username.clone(),
        None,
        identity
            .last_name
            .clone()
            .unwrap_or_else(|| username.clone()),
        identity.first_name.clone().unwrap_or_default(),
        email,
        identity.phone.clone(),
    );
    user.openid_sub = Some(scoped);
    let user = user.save(pool).await?;
    info!("Added {} through OpenID sign-in", user.username);
    Ok(user)
}
