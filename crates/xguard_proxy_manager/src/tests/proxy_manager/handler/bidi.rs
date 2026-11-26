use std::sync::Arc;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::sync::Semaphore;
use tonic::Code;
use xguard_proto::{
    client_types::{AuthFlowType, AuthInfoRequest},
    proxy::{CoreRequest, core_request},
};

use super::support::{assert_error_response, clear_test_license, complete_proxy_handshake};
use crate::tests::common::{HandlerTestContext, HandlerTestLimits};

fn auth_info_request(id: u64) -> CoreRequest {
    CoreRequest {
        id,
        device_info: None,
        payload: Some(core_request::Payload::AuthInfo(AuthInfoRequest {
            auth_flow_type: AuthFlowType::Enrollment as i32,
            ..Default::default()
        })),
    }
}

#[sqlx::test]
async fn test_bidi_processes_concurrent_requests_with_their_request_ids(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    clear_test_license();
    let semaphore = Arc::new(Semaphore::new(2));
    let mut context = HandlerTestContext::new_with_semaphore(options, Arc::clone(&semaphore)).await;
    complete_proxy_handshake(&mut context).await;

    context.mock_proxy().send_request(auth_info_request(101));
    context.mock_proxy().send_request(auth_info_request(202));

    let first = context.mock_proxy_mut().recv_outbound().await;
    let second = context.mock_proxy_mut().recv_outbound().await;
    let mut ids = [first.id, second.id];
    ids.sort_unstable();
    assert_eq!(ids, [101, 202]);
    // No external OpenID provider is configured.
    assert_eq!(assert_error_response(&first), Code::NotFound);
    assert_eq!(assert_error_response(&second), Code::NotFound);

    context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_bidi_rejects_requests_when_semaphore_has_no_capacity(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    clear_test_license();
    let semaphore = Arc::new(Semaphore::new(1));
    let held_permit = semaphore
        .clone()
        .try_acquire_owned()
        .expect("test should hold the only permit");
    let mut context = HandlerTestContext::new_with_semaphore(options, Arc::clone(&semaphore)).await;
    complete_proxy_handshake(&mut context).await;

    context.mock_proxy().send_request(auth_info_request(301));
    let response = context.mock_proxy_mut().recv_outbound().await;
    assert_eq!(response.id, 301);
    assert_eq!(assert_error_response(&response), Code::ResourceExhausted);

    drop(held_permit);
    context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_bidi_request_errors_do_not_prevent_later_requests(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    clear_test_license();
    let mut context = HandlerTestContext::new(options).await;
    complete_proxy_handshake(&mut context).await;

    context.mock_proxy().send_request(auth_info_request(401));
    let failed = context.mock_proxy_mut().recv_outbound().await;
    assert_eq!(failed.id, 401);
    assert_eq!(assert_error_response(&failed), Code::NotFound);

    context.mock_proxy().send_request(auth_info_request(402));
    let subsequent = context.mock_proxy_mut().recv_outbound().await;
    assert_eq!(subsequent.id, 402);
    assert_eq!(assert_error_response(&subsequent), Code::NotFound);

    context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_bidi_stream_close_does_not_leave_waiting_tasks(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    clear_test_license();
    let semaphore = Arc::new(Semaphore::new(0));
    let mut context = HandlerTestContext::new_with_semaphore(options, Arc::clone(&semaphore)).await;
    complete_proxy_handshake(&mut context).await;

    context.mock_proxy().send_request(auth_info_request(501));
    context.mock_proxy().send_request(auth_info_request(502));
    let first = context.mock_proxy_mut().recv_outbound().await;
    let second = context.mock_proxy_mut().recv_outbound().await;
    assert_eq!(assert_error_response(&first), Code::ResourceExhausted);
    assert_eq!(assert_error_response(&second), Code::ResourceExhausted);

    context.finish().await.expect_server_finished().await;
    assert_eq!(semaphore.available_permits(), 0);
}

#[sqlx::test]
async fn test_bidi_per_edge_limit_applies_before_the_global_limit(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    clear_test_license();
    let semaphore = Arc::new(Semaphore::new(8));
    let mut context = HandlerTestContext::new_with_limits(
        options,
        Arc::clone(&semaphore),
        HandlerTestLimits {
            edge_permits: Some(0),
            ..Default::default()
        },
    )
    .await;
    complete_proxy_handshake(&mut context).await;

    context.mock_proxy().send_request(auth_info_request(601));
    let response = context.mock_proxy_mut().recv_outbound().await;
    assert_eq!(response.id, 601);
    assert_eq!(assert_error_response(&response), Code::ResourceExhausted);
    // The Edge at its own limit never touched the global permits.
    assert_eq!(semaphore.available_permits(), 8);

    context.finish().await.expect_server_finished().await;
}

#[sqlx::test]
async fn test_bidi_full_response_queue_disconnects_the_edge(
    _: PgPoolOptions,
    options: PgConnectOptions,
) {
    clear_test_license();
    let mut context = HandlerTestContext::new_with_limits(
        options,
        Arc::new(Semaphore::new(crate::BIDI_CONCURRENCY)),
        HandlerTestLimits {
            response_queue_capacity: Some(1),
            ..Default::default()
        },
    )
    .await;
    complete_proxy_handshake(&mut context).await;

    let tx = context
        .handler_tx_map
        .read()
        .expect("handler map lock poisoned")
        .get(&context.proxy.id)
        .cloned()
        .expect("handler should register its response queue");
    // Fill the queue faster than the stream drains it.
    let mut filled = false;
    for id in 0..100_000 {
        if tx
            .send(xguard_proto::proxy::CoreResponse { id, payload: None })
            .is_err()
        {
            filled = true;
            break;
        }
    }
    assert!(filled, "a one-slot queue must fill up");
    assert!(tx.has_overflowed());
    drop(tx);

    // The handler drops the connection on its own and deregisters the queue.
    let proxy_id = context.proxy.id;
    let handler_tx_map = std::sync::Arc::clone(&context.handler_tx_map);
    let mut mock = context.finish_after_error().await;
    assert!(
        !handler_tx_map
            .read()
            .expect("handler map lock poisoned")
            .contains_key(&proxy_id)
    );
    // The Edge sees its stream end (Core may reset it rather than close it cleanly).
    let _ = mock.wait_stream_end().await;
}
