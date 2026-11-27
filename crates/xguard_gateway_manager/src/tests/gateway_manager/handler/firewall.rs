// Firewall status reports from the gateway, and when the firewall is recompiled.

mod firewall_status {
    use std::time::Duration;

    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tokio::time::timeout;
    use xguard_common::db::models::gateway_firewall_status::GatewayFirewallStatus;
    use xguard_core::events::GatewayConnectionEvent;
    use xguard_proto::gateway::FirewallStatus;

    use crate::tests::common::HandlerTestContext;

    async fn stored(context: &HandlerTestContext) -> Option<GatewayFirewallStatus> {
        GatewayFirewallStatus::for_location(&context.pool, context.network.id)
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.gateway_id == context.gateway.id && s.reported_at.is_some())
    }

    async fn wait_stored(
        context: &HandlerTestContext,
        check: impl Fn(&GatewayFirewallStatus) -> bool,
    ) -> GatewayFirewallStatus {
        for _ in 0..100 {
            if let Some(status) = stored(context).await
                && check(&status)
            {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("firewall status was not stored");
    }

    fn failed(error: &str) -> FirewallStatus {
        FirewallStatus {
            applied_revision: Some("old".into()),
            requested_revision: Some("new".into()),
            error: Some(error.into()),
            management_disabled: false,
            peers_withheld: true,
        }
    }

    #[sqlx::test]
    async fn test_firewall_status_before_handshake_is_ignored(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let context = HandlerTestContext::new(options).await;
        context
            .mock_gateway()
            .send_firewall_status(failed("nft failed"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(stored(&context).await.is_none());
        context.finish().await.expect_server_finished().await;
    }

    #[sqlx::test]
    async fn test_firewall_failure_is_stored_and_raises_one_event_until_restored(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let mut context = HandlerTestContext::new(options).await;
        context.complete_config_handshake().await;
        let mut events = context.take_connection_events_rx();
        // The connect event.
        assert!(matches!(
            events.recv().await,
            Some(GatewayConnectionEvent::Connected { .. })
        ));

        context
            .mock_gateway()
            .send_firewall_status(failed("nft rejected the ruleset"));
        let status = wait_stored(&context, |s| s.error.is_some()).await;
        assert_eq!(status.applied_revision.as_deref(), Some("old"));
        assert_eq!(status.requested_revision.as_deref(), Some("new"));
        assert!(status.peers_withheld);
        assert_eq!(
            events.recv().await,
            Some(GatewayConnectionEvent::FirewallFailed {
                gateway_id: context.gateway.id,
                gateway_name: context.gateway.name.clone(),
                requested_revision: Some("new".into()),
                error: "nft rejected the ruleset".into(),
                peers_withheld: true,
            })
        );

        // The same failure again is stored but raises nothing new.
        let mut again = failed("nft rejected the ruleset");
        again.peers_withheld = false;
        context.mock_gateway().send_firewall_status(again);
        wait_stored(&context, |s| !s.peers_withheld).await;
        assert!(
            timeout(Duration::from_millis(200), events.recv())
                .await
                .is_err(),
            "a repeated failure must not raise another event"
        );

        // Applied: restored.
        context.mock_gateway().send_firewall_status(FirewallStatus {
            applied_revision: Some("new".into()),
            requested_revision: Some("new".into()),
            ..FirewallStatus::default()
        });
        let status = wait_stored(&context, |s| s.error.is_none()).await;
        assert_eq!(status.applied_revision.as_deref(), Some("new"));
        assert_eq!(
            events.recv().await,
            Some(GatewayConnectionEvent::FirewallRestored {
                gateway_id: context.gateway.id,
                gateway_name: context.gateway.name.clone(),
                applied_revision: Some("new".into()),
            })
        );

        context.finish().await.expect_server_finished().await;
    }

    #[sqlx::test]
    async fn test_gateway_text_is_bounded_before_storing(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let context_options = options;
        let mut context = HandlerTestContext::new(context_options).await;
        context.complete_config_handshake().await;
        context.mock_gateway().send_firewall_status(FirewallStatus {
            error: Some(format!("bad\u{0}{}", "x".repeat(100_000))),
            management_disabled: true,
            ..FirewallStatus::default()
        });
        let status = wait_stored(&context, |s| s.error.is_some()).await;
        let error = status.error.unwrap();
        assert!(error.len() <= 1000 && !error.contains('\u{0}'));
        assert!(status.management_disabled);
        let _ = context.take_connection_events_rx();
        context.finish().await.expect_server_finished().await;
    }
}

mod firewall_refresh {
    use std::time::Duration;

    use chrono::Utc;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tokio::time::timeout;
    use xguard_common::firewall::{FirewallRule, FirewallRuleAction, FirewallRuleInput};
    use xguard_proto::gateway::{core_response, update};

    use crate::tests::common::HandlerTestContext;

    fn temporary_deny(expires_in: chrono::Duration) -> FirewallRuleInput {
        FirewallRuleInput {
            name: "temporary".into(),
            description: String::new(),
            enabled: true,
            priority: 10,
            action: FirewallRuleAction::Deny,
            all_locations: true,
            locations: Vec::new(),
            any_source: true,
            all_users: false,
            all_network_devices: false,
            users: Vec::new(),
            groups: Vec::new(),
            devices: Vec::new(),
            any_destination: true,
            destinations: Vec::new(),
            protocols: Vec::new(),
            ports: Vec::new(),
            postures: Vec::new(),
            expires_at: Some((Utc::now() + expires_in).naive_utc()),
        }
    }

    #[sqlx::test]
    async fn test_policy_is_recompiled_when_a_rule_expires(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let mut context = HandlerTestContext::new(options).await;
        sqlx::query("UPDATE wireguard_network SET acl_enabled = true WHERE id = $1")
            .bind(context.network.id)
            .execute(&context.pool)
            .await
            .unwrap();
        let mut transaction = context.pool.begin().await.unwrap();
        FirewallRule::create(
            &mut transaction,
            &temporary_deny(chrono::Duration::seconds(2)),
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();

        context.mock_gateway().send_config_request();
        let config = context.mock_gateway_mut().recv_outbound().await;
        let Some(core_response::Payload::Config(config)) = config.payload else {
            panic!("expected the configuration first");
        };
        let first = config.firewall.expect("the location has a policy");
        assert_eq!(first.rules.len(), 1, "the temporary rule is in force");

        // Long before the 60-second periodic check, the expiry brings a new policy.
        let outbound = timeout(
            Duration::from_secs(10),
            context.mock_gateway_mut().recv_outbound(),
        )
        .await
        .expect("no firewall update after the rule expired");
        let Some(core_response::Payload::Update(update)) = outbound.payload else {
            panic!("expected an update");
        };
        let Some(update::Update::Firewall(policy)) = update.update else {
            panic!("expected a firewall update");
        };
        assert_ne!(policy.revision, first.revision);
        assert!(policy.rules.is_empty(), "the expired rule is gone");

        context.finish().await.expect_server_finished().await;
    }
}
