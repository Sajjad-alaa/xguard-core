use std::net::IpAddr;

use chrono::TimeDelta;
use sqlx::PgConnection;
use xguard_common::db::{
    Id,
    models::{ThrottleScope, User},
};

use crate::{error::WebError, handlers::ip_bucket};

/// The longest a sustained attack keeps one account locked (see
/// [`ThrottleScope::hit_with_backoff`]).
const ACCOUNT_MAX_LOCK: TimeDelta = TimeDelta::hours(1);

/// The throttle buckets one login attempt is charged to.
///
/// - Per client address and account ([`ThrottleScope::WebLogin`], 5 per 5 minutes): IPv6 clients
///   are grouped by /64, so rotating addresses within a /64 does not reset it.
/// - Per account ([`ThrottleScope::WebLoginAccount`], 20 per 15 minutes, then every further
///   attempt extends the lock, up to an hour): guessing spread over many addresses is capped.
///   The higher limit keeps one address from locking an account out quickly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginThrottleKey {
    address_account: String,
    account: String,
}

/// A known account uses its stored username, otherwise the lower-cased name that was typed.
#[must_use]
pub fn login_key(user: Option<&User<Id>>, username_or_email: &str, ip: IpAddr) -> LoginThrottleKey {
    let account = user.map_or_else(
        || username_or_email.to_lowercase(),
        |user| user.username.clone(),
    );
    LoginThrottleKey {
        address_account: format!("{}:{account}", ip_bucket(ip)),
        account,
    }
}

/// Call before the credential is examined, and [`refund_login_attempt`] a correct one.
pub async fn charge_login_attempt(
    conn: &mut PgConnection,
    key: &LoginThrottleKey,
) -> Result<(), WebError> {
    let account_ok = ThrottleScope::WebLoginAccount
        .hit_with_backoff(&mut *conn, &key.account, ACCOUNT_MAX_LOCK)
        .await?;
    let address_ok = ThrottleScope::WebLogin
        .hit(&mut *conn, &key.address_account)
        .await?;
    if account_ok && address_ok {
        Ok(())
    } else {
        info!(
            "Preventing login for {}: too many failed attempts{}",
            key.address_account,
            if account_ok { "" } else { " for this account" }
        );
        Err(WebError::TooManyLoginAttempts)
    }
}

pub async fn refund_login_attempt(
    conn: &mut PgConnection,
    key: &LoginThrottleKey,
) -> Result<(), WebError> {
    ThrottleScope::WebLoginAccount
        .refund(&mut *conn, &key.account)
        .await?;
    ThrottleScope::WebLogin
        .refund(&mut *conn, &key.address_account)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use xguard_common::db::{models::ThrottleScope, setup_pool};

    use super::{charge_login_attempt, login_key, refund_login_attempt};
    use crate::error::WebError;

    /// Attack: password guessing against one account spread over many addresses. Each
    /// address stays under its own limit, but the account bucket stops the attack.
    #[sqlx::test]
    async fn guessing_from_many_addresses_hits_the_account_limit(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = setup_pool(options).await;
        let mut conn = pool.acquire().await.unwrap();
        let limit = ThrottleScope::WebLoginAccount.limit();
        for i in 0..limit {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, u8::try_from(i).unwrap()));
            charge_login_attempt(&mut conn, &login_key(None, "Admin", ip))
                .await
                .unwrap();
        }
        let fresh = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert!(matches!(
            charge_login_attempt(&mut conn, &login_key(None, "admin", fresh)).await,
            Err(WebError::TooManyLoginAttempts)
        ));

        // Backoff: every attempt past the limit pushes the end of the lock further out.
        const EXPIRY: &str =
            "SELECT expires_at FROM throttle WHERE scope = 'web_login_account' AND key = 'admin'";
        let before: chrono::NaiveDateTime = sqlx::query_scalar(EXPIRY)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        let _ = charge_login_attempt(&mut conn, &login_key(None, "admin", fresh)).await;
        let after: chrono::NaiveDateTime = sqlx::query_scalar(EXPIRY)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert!(after > before, "{before} -> {after}");
        assert!(after <= chrono::Utc::now().naive_utc() + chrono::TimeDelta::hours(1));
    }

    /// Attack: rotating IPv6 addresses inside one /64 to reset the per-address limit.
    #[sqlx::test]
    async fn ipv6_addresses_share_their_64(_: PgPoolOptions, options: PgConnectOptions) {
        let pool = setup_pool(options).await;
        let mut conn = pool.acquire().await.unwrap();
        let limit = ThrottleScope::WebLogin.limit();
        for i in 0..limit {
            let ip = IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0xdb8,
                1,
                2,
                u16::try_from(i).unwrap(),
                0,
                0,
                1,
            ));
            charge_login_attempt(&mut conn, &login_key(None, "bob", ip))
                .await
                .unwrap();
        }
        let same_64 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0xffff, 9, 9, 9));
        assert!(matches!(
            charge_login_attempt(&mut conn, &login_key(None, "bob", same_64)).await,
            Err(WebError::TooManyLoginAttempts)
        ));
        // Another /64 is another client.
        let other_64 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1));
        let key = login_key(None, "bob", other_64);
        charge_login_attempt(&mut conn, &key).await.unwrap();
        // A correct credential is refunded in both buckets.
        refund_login_attempt(&mut conn, &key).await.unwrap();
        assert_eq!(
            ThrottleScope::WebLoginAccount.attempts(&pool, "bob").await,
            Some(limit + 1)
        );
    }
}
