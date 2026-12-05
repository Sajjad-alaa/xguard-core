use serde::{Deserialize, Serialize};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tracing::info;

pub mod models;
pub mod wireguard_key;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Eq, Default, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NoId;
pub type Id = i64;

// helper for easier migration handling with a custom `migration` folder location
// reference: https://docs.rs/sqlx/latest/sqlx/attr.test.html#automatic-migrations-requires-migrate-feature
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Initializes and migrates postgres database. Returns DB pool object.
pub async fn init_db(
    host: &str,
    port: u16,
    name: &str,
    user: &str,
    password: &str,
    pool_size: u32,
) -> PgPool {
    info!("Initializing DB pool");
    let opts = PgConnectOptions::new()
        .host(host)
        .port(port)
        .username(user)
        .password(password)
        .database(name);
    let pool = PgPoolOptions::new()
        .max_connections(pool_size)
        .connect_with(opts)
        .await
        .expect("Database connection failed");
    MIGRATOR
        .run(&pool)
        .await
        .expect("Cannot run database migrations.");
    pool
}

// Helper function to instantiate pool manually as a workaround for issues with `sqlx::test` macro
// reference: https://github.com/launchbadge/sqlx/issues/2567#issuecomment-2009849261
pub async fn setup_pool(options: PgConnectOptions) -> PgPool {
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .unwrap();
    MIGRATOR
        .run(&pool)
        .await
        .expect("Cannot run database migrations.");
    pool
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TriggerOperation {
    Insert,
    Update,
    Delete,
}

#[derive(Deserialize)]
pub struct ChangeNotification {
    pub operation: TriggerOperation,
    pub id: Id,
}

#[cfg(test)]
mod pubkey_migration_tests {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

    use super::{MIGRATOR, setup_pool};

    const PLACEHOLDERS: &str =
        include_str!("../../../../migrations/20261125125900_[xguard]_device_pubkey_placeholders.up.sql");
    const UNIQUE: &str =
        include_str!("../../../../migrations/20261125130000_[xguard]_device_pubkey_unique.up.sql");

    /// The unique-pubkey migration aborted when a device already stored a value it generates
    /// for another device (for example `DUPLICATE-<id>`), leaving Core unable to start. With
    /// the placeholder migration first it completes, and real keys keep their devices.
    #[sqlx::test]
    async fn unique_pubkey_migration_survives_placeholder_garbage(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = setup_pool(options).await;
        // Back to the state before 20261125130000.
        sqlx::raw_sql(
            "ALTER TABLE device DROP CONSTRAINT device_wireguard_pubkey_key;
             CREATE INDEX idx_device_wireguard_pubkey ON device (wireguard_pubkey);
             INSERT INTO \"user\" (id, username, last_name, first_name, email)
                 VALUES (900, 'mig', 'M', 'M', 'mig@example.org');",
        )
        .execute(&pool)
        .await
        .unwrap();
        let key = "jL9bRMhMs9BpFpMPCGKC5JdaAnvAzgP8tH/pS1lHbVY=";
        for (id, pubkey) in [
            (901, key),
            (902, key),                // duplicate of 901: becomes DUPLICATE-902
            (903, "DUPLICATE-902"),    // garbage that collided with it
            (904, "NOT_CONFIGURED"),   // shared placeholder: becomes NOT_CONFIGURED-904
            (905, "NOT_CONFIGURED-904"),
        ] {
            sqlx::query(
                "INSERT INTO device (id, name, wireguard_pubkey, user_id, created, device_type, \
                 configured) VALUES ($1, $2, $3, 900, now() + make_interval(secs => $1), \
                 'user', true)",
            )
            .bind(id)
            .bind(format!("d{id}"))
            .bind(pubkey)
            .execute(&pool)
            .await
            .unwrap();
        }

        sqlx::raw_sql(PLACEHOLDERS).execute(&pool).await.unwrap();
        sqlx::raw_sql(UNIQUE)
            .execute(&pool)
            .await
            .expect("the unique-pubkey migration completes");

        let rows: Vec<(i64, String, bool)> = sqlx::query_as(
            "SELECT id, wireguard_pubkey, configured FROM device WHERE user_id = 900 ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows[0], (901, key.to_owned(), true));
        assert_eq!(rows[1], (902, "DUPLICATE-902".to_owned(), false));
        assert!(rows[2].1.starts_with("INVALID-903-") && !rows[2].2, "{:?}", rows[2]);
        assert_eq!(rows[3].1, "NOT_CONFIGURED-904");
        assert!(rows[4].1.starts_with("INVALID-905-"), "{:?}", rows[4]);

        // On a database that already has both, the placeholder migration changes nothing.
        let before: Vec<(i64, String)> =
            sqlx::query_as("SELECT id, wireguard_pubkey FROM device ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        sqlx::raw_sql(PLACEHOLDERS).execute(&pool).await.unwrap();
        let after: Vec<(i64, String)> =
            sqlx::query_as("SELECT id, wireguard_pubkey FROM device ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(before, after);
    }

    /// An existing installation has 20261125130000 applied but not the earlier-numbered
    /// placeholder migration: the migrator must still apply it.
    #[sqlx::test]
    async fn earlier_numbered_migration_applies_on_existing_databases(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = setup_pool(options).await;
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 20261125125900")
            .execute(&pool)
            .await
            .unwrap();
        MIGRATOR.run(&pool).await.expect("migrations apply");
        let applied: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM _sqlx_migrations WHERE version = 20261125125900)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(applied);
    }
}
