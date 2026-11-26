use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tonic::Code;
use xguard_common::db::models::{Certificates, ProxyCertSource};
use xguard_proto::proxy::{AcmeCertificate as AcmeCertPayload, CoreRequest, core_request};

use super::support::{assert_error_response, complete_proxy_handshake};
use crate::tests::common::{
    HandlerTestContext, ManagerTestContext, MockProxyHarness, create_proxy,
};

const ATTACKER_CERT_PEM: &str =
    "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJ\n-----END CERTIFICATE-----\n";
const ATTACKER_KEY_PEM: &str =
    "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2Vw\n-----END PRIVATE KEY-----\n";
const ATTACKER_ACCOUNT_JSON: &str = r#"{"account_url":"https://acme.example/account/evil"}"#;

const ADMIN_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nQWRNSU4=\n-----END CERTIFICATE-----\n";
const ADMIN_KEY_PEM: &str =
    "-----BEGIN PRIVATE KEY-----\nQWRNSU5rZXk=\n-----END PRIVATE KEY-----\n";

/// The `CoreRequest` an Edge would send to push a certificate on its own.
fn unsolicited_acme_certificate(id: u64) -> CoreRequest {
    CoreRequest {
        id,
        device_info: None,
        payload: Some(core_request::Payload::AcmeCertificate(AcmeCertPayload {
            cert_pem: ATTACKER_CERT_PEM.to_owned(),
            key_pem: ATTACKER_KEY_PEM.to_owned(),
            account_credentials_json: ATTACKER_ACCOUNT_JSON.to_owned(),
        })),
    }
}

async fn seed_custom_certificate(pool: &sqlx::PgPool) {
    Certificates {
        proxy_http_cert_pem: Some(ADMIN_CERT_PEM.to_owned()),
        proxy_http_cert_key_pem: Some(ADMIN_KEY_PEM.to_owned()),
        proxy_http_cert_source: ProxyCertSource::Custom,
        ..Default::default()
    }
    .save(pool)
    .await
    .expect("failed to seed certificates");
}

async fn assert_custom_certificate_kept(pool: &sqlx::PgPool) {
    let certs = Certificates::get_or_default(pool)
        .await
        .expect("failed to query certificates");
    assert_eq!(certs.proxy_http_cert_source, ProxyCertSource::Custom);
    assert_eq!(certs.proxy_http_cert_pem.as_deref(), Some(ADMIN_CERT_PEM));
    assert_eq!(
        certs.proxy_http_cert_key_pem.as_deref(),
        Some(ADMIN_KEY_PEM)
    );
    assert_eq!(certs.acme_account_credentials, None);
}

async fn complete_manager_handshake(mock_proxy: &mut MockProxyHarness) {
    mock_proxy.wait_connected().await;
    mock_proxy.recv_initial_info().await;
    mock_proxy.recv_public_settings().await;
}

/// An Edge pushing a certificate over the bidi stream is refused and nothing is stored.
#[sqlx::test]
async fn test_unsolicited_acme_certificate_is_refused(_: PgPoolOptions, options: PgConnectOptions) {
    let mut context = HandlerTestContext::new(options).await;
    seed_custom_certificate(&context.pool).await;
    complete_proxy_handshake(&mut context).await;

    context
        .mock_proxy()
        .send_request(unsolicited_acme_certificate(9000));

    let response = context.mock_proxy_mut().recv_outbound().await;
    assert_eq!(response.id, 9000);
    assert_eq!(assert_error_response(&response), Code::PermissionDenied);
    assert_custom_certificate_kept(&context.pool).await;

    context.finish().await.expect_server_finished().await;
}

/// The refused certificate is not broadcast to other Edges either.
#[sqlx::test]
async fn test_unsolicited_acme_certificate_is_not_broadcast(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    let mut context = ManagerTestContext::new(options).await;
    seed_custom_certificate(&context.pool).await;

    let proxy_a = create_proxy(&context.pool).await;
    let mut mock_a = MockProxyHarness::start().await;
    context.register_proxy_mock(&proxy_a, &mock_a);

    let proxy_b = create_proxy(&context.pool).await;
    let mut mock_b = MockProxyHarness::start().await;
    context.register_proxy_mock(&proxy_b, &mock_b);

    context.start().await;
    complete_manager_handshake(&mut mock_a).await;
    // Both Edges get the admin's stored certificate on connect.
    mock_a.recv_outbound().await;
    complete_manager_handshake(&mut mock_b).await;
    mock_b.recv_outbound().await;

    mock_a.send_request(unsolicited_acme_certificate(9001));

    let response = mock_a.recv_outbound().await;
    assert_eq!(response.id, 9001);
    assert_eq!(assert_error_response(&response), Code::PermissionDenied);
    mock_b.expect_no_outbound().await;
    assert_custom_certificate_kept(&context.pool).await;

    context.finish().await;
}
