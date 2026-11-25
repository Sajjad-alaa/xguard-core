//! `create_admin` may run once, with the setup code from Core's log, at the wizard's admin step.

use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use xguard_common::{
    config::XGuardConfig,
    db::{
        models::{
            Settings, User,
            initial_setup_wizard::{InitialSetupState, InitialSetupStep},
            settings::initialize_current_settings,
            wizard::Wizard,
        },
        setup_pool,
    },
};
use xguard_setup::setup_token::SETUP_TOKEN_HEADER;

use super::common::{TestClient, make_setup_test_client, seed_admin_user};

fn admin_payload(username: &str) -> Value {
    json!({
        "first_name": "Admin",
        "last_name": "Admin",
        "username": username,
        "email": format!("{username}@example.com"),
        "password": "Passw0rd!"
    })
}

async fn fresh_setup(options: PgConnectOptions, auto_adoption: bool) -> (sqlx::PgPool, TestClient) {
    let pool = setup_pool(options).await;
    initialize_current_settings(&pool)
        .await
        .expect("Failed to initialize settings");
    Wizard::init(&pool, auto_adoption, &XGuardConfig::new_test_config())
        .await
        .expect("Failed to initialize wizard");
    let (client, _shutdown_rx) = make_setup_test_client(pool.clone()).await;
    (pool, client)
}

/// A client without the setup code the test client sends by default.
fn client_without_code() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent("test/0.0")
        .build()
        .expect("Failed to build client")
}

#[sqlx::test]
async fn test_create_admin_requires_the_setup_code(_: PgPoolOptions, options: PgConnectOptions) {
    let (pool, client) = fresh_setup(options, false).await;
    let url = format!("{}/api/v1/initial_setup/admin", client.base_url());
    let anonymous = client_without_code();

    let missing = anonymous
        .post(&url)
        .json(&admin_payload("intruder"))
        .send()
        .await
        .expect("request failed");
    assert_eq!(missing.status(), StatusCode::FORBIDDEN);

    for wrong in ["WRONG-CODE-0000-0000-0000", "", "TEST-SETUP-CODE-0000-000"] {
        let response = anonymous
            .post(&url)
            .header(SETUP_TOKEN_HEADER, wrong)
            .json(&admin_payload("intruder"))
            .send()
            .await
            .expect("request failed");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "code {wrong:?}");
    }

    assert!(
        User::find_by_username(&pool, "intruder")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(Settings::get_current_settings().default_admin_id, None);
    let step = InitialSetupState::get(&pool)
        .await
        .unwrap()
        .map_or(InitialSetupStep::Welcome, |state| state.step);
    assert_eq!(step, InitialSetupStep::Welcome);

    // The right code, in any case and spacing, works.
    let response = anonymous
        .post(&url)
        .header(SETUP_TOKEN_HEADER, "test setup code 0000 0000")
        .json(&admin_payload("admin1"))
        .send()
        .await
        .expect("request failed");
    assert_eq!(response.status(), StatusCode::CREATED);
}

#[sqlx::test]
async fn test_second_create_admin_is_refused(_: PgPoolOptions, options: PgConnectOptions) {
    let (pool, client) = fresh_setup(options, false).await;

    let first = client
        .post("/api/v1/initial_setup/admin")
        .json(&admin_payload("admin1"))
        .send()
        .await
        .expect("request failed");
    assert_eq!(first.status(), StatusCode::CREATED);
    let admin = User::find_by_username(&pool, "admin1")
        .await
        .unwrap()
        .expect("admin created");

    // Even with the setup code, the admin step is closed now.
    let second = client
        .post("/api/v1/initial_setup/admin")
        .json(&admin_payload("attacker"))
        .send()
        .await
        .expect("request failed");
    assert_eq!(second.status(), StatusCode::FORBIDDEN);
    assert!(
        User::find_by_username(&pool, "attacker")
            .await
            .unwrap()
            .is_none()
    );
    let settings = Settings::get(&pool).await.unwrap().unwrap();
    assert_eq!(settings.default_admin_id, Some(admin.id));
}

#[sqlx::test]
async fn test_create_admin_refused_when_an_admin_exists(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let (pool, client) = fresh_setup(options, false).await;
    // The wizard still says Welcome, but an admin already exists.
    seed_admin_user(&pool, "existing", "Passw0rd!").await;

    let response = client
        .post("/api/v1/initial_setup/admin")
        .json(&admin_payload("attacker"))
        .send()
        .await
        .expect("request failed");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        User::find_by_username(&pool, "attacker")
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test]
async fn test_create_admin_refused_in_auto_adoption_after_admin_step(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let (pool, client) = fresh_setup(options, true).await;

    let first = client
        .post("/api/v1/initial_setup/admin")
        .json(&admin_payload("admin1"))
        .send()
        .await
        .expect("request failed");
    assert_eq!(first.status(), StatusCode::CREATED);
    let second = client
        .post("/api/v1/initial_setup/admin")
        .json(&admin_payload("attacker"))
        .send()
        .await
        .expect("request failed");
    assert_eq!(second.status(), StatusCode::FORBIDDEN);
    assert!(
        User::find_by_username(&pool, "attacker")
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test]
async fn test_concurrent_create_admin_creates_one_admin(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let (pool, client) = fresh_setup(options, false).await;

    let requests = (0..8).map(|i| {
        client
            .post("/api/v1/initial_setup/admin")
            .json(&admin_payload(&format!("racer{i}")))
            .send()
    });
    let responses = futures_join_all(requests).await;
    let created = responses
        .iter()
        .filter(|status| **status == StatusCode::CREATED)
        .count();
    let refused = responses
        .iter()
        .filter(|status| **status == StatusCode::FORBIDDEN)
        .count();
    assert_eq!(
        created, 1,
        "exactly one request may create the admin: {responses:?}"
    );
    assert_eq!(refused, responses.len() - 1, "{responses:?}");

    let admins = User::find_admins(&pool).await.unwrap();
    assert_eq!(admins.len(), 1);
    let settings = Settings::get(&pool).await.unwrap().unwrap();
    assert_eq!(settings.default_admin_id, Some(admins[0].id));
}

/// Run the requests at the same time and collect their status codes.
async fn futures_join_all(
    requests: impl Iterator<
        Item = impl Future<Output = reqwest::Result<reqwest::Response>> + Send + 'static,
    >,
) -> Vec<StatusCode> {
    let handles: Vec<_> = requests.map(tokio::spawn).collect();
    let mut statuses = Vec::new();
    for handle in handles {
        let response = handle
            .await
            .expect("request task panicked")
            .expect("request failed");
        statuses.push(response.status());
    }
    statuses
}
