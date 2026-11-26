use std::sync::Arc;

use bytes::Bytes;
use description::{get_api_event_description, get_enrollment_event_description};
use error::EventLoggerError;
use message::{Event, EventContext, EventLoggerMessage};
use sqlx::PgPool;
use tokio::sync::{Notify, broadcast, mpsc};
use tracing::{debug, error, info, trace};
use xguard_common::db::NoId;
use xguard_core::{
    db::models::activity_log::{
        ActivityLogEvent, ActivityLogModule, EventType,
        metadata::{
            ActivityLogStreamMetadata, ActivityLogStreamModifiedMetadata, ApiTokenMetadata,
            ApiTokenRenamedMetadata, AuthenticationKeyMetadata, AuthenticationKeyRenamedMetadata,
            ClientConfigurationTokenMetadata, DeviceHardwareKeyRegisteredMetadata,
            DeviceHardwareKeyRevokedMetadata, DeviceHardwareKeySignatureFailedMetadata,
            DeviceMetadata, DeviceModifiedMetadata, DevicePostureCheckMetadata,
            DevicePostureComplianceMetadata, DevicePostureDuplicatedMetadata,
            DevicePostureForbiddenProcessMetadata, DevicePostureLocationsMetadata,
            DevicePostureMetadata, DevicePostureModifiedMetadata, DevicePostureQuarantineMetadata,
            DirectorySyncStartedMetadata, DirectorySyncTestedMetadata,
            EnrollmentDeviceAddedMetadata, EnrollmentTokenMetadata, FirewallRuleMetadata,
            FirewallRuleModifiedMetadata, GatewayDeletedMetadata, GatewayModifiedMetadata,
            GroupAssignedMetadata, GroupMembersModifiedMetadata, GroupMetadata,
            GroupModifiedMetadata, GroupsBulkAssignedMetadata, LocationPosturesMetadata,
            LoginFailedMetadata, MfaLoginFailedMetadata, MfaLoginMetadata, MfaSecurityKeyMetadata,
            NetworkDeviceMetadata, NetworkDeviceModifiedMetadata,
            OidcDirectorySyncGroupMemberMetadata, OidcDirectorySyncGroupMetadata,
            OidcDirectorySyncUserMetadata, OpenIdAppMetadata, OpenIdAppModifiedMetadata,
            OpenIdAppStateChangedMetadata, OpenIdProviderMetadata, PasswordChangedByAdminMetadata,
            PasswordResetMetadata, ProvisioningFileMetadata, ProxyDeletedMetadata,
            ProxyModifiedMetadata, SettingsUpdateMetadata, SmtpOAuthConnectedMetadata,
            SnatBindingMetadata, SnatBindingModifiedMetadata, UserGroupsModifiedMetadata,
            UserImportBlockedMetadata, UserMetadata, UserMfaDisabledMetadata, UserModifiedMetadata,
            VpnClientMetadata, VpnClientMfaAbortedMetadata, VpnClientMfaFailedMetadata,
            VpnClientMfaMetadata, VpnLocationMetadata, VpnLocationModifiedMetadata,
            WebHookMetadata, WebHookModifiedMetadata, WebHookStateChangedMetadata,
        },
    },
    events::{
        ApiEvent, ApiEventType, BidiStreamEvent, BidiStreamEventType, DesktopClientMfaEvent,
        DirectorySyncEvent, DirectorySyncEventType, GatewayConnectionEvent, LdapSyncEventType,
        PasswordResetEvent, ProxyConnectionEvent,
    },
};
use xguard_session_manager::events::{SessionManagerEvent, SessionManagerEventType};

pub mod description;
pub mod error;
pub mod message;

const MESSAGE_LIMIT: usize = 100;

/// Run the event logger service
#[allow(clippy::too_many_arguments)]
pub async fn run_event_logger(
    pool: PgPool,
    api_event_rx: mpsc::UnboundedReceiver<ApiEvent>,
    bidi_event_rx: mpsc::UnboundedReceiver<BidiStreamEvent>,
    session_manager_event_rx: mpsc::UnboundedReceiver<SessionManagerEvent>,
    ldap_sync_event_rx: mpsc::UnboundedReceiver<LdapSyncEventType>,
    directory_sync_event_rx: mpsc::UnboundedReceiver<DirectorySyncEvent>,
    gateway_connection_event_rx: mpsc::UnboundedReceiver<GatewayConnectionEvent>,
    proxy_connection_event_rx: mpsc::UnboundedReceiver<ProxyConnectionEvent>,
    activity_log_stream_reload_notify: Arc<Notify>,
    activity_log_messages_tx: broadcast::Sender<Bytes>,
) -> Result<(), EventLoggerError> {
    let (event_logger_tx, mut event_logger_rx) = mpsc::unbounded_channel::<EventLoggerMessage>();

    // Spawn a task that reads from all source channels and forwards
    // translated messages to the internal channel.
    tokio::spawn(translate_and_forward(
        api_event_rx,
        bidi_event_rx,
        session_manager_event_rx,
        ldap_sync_event_rx,
        directory_sync_event_rx,
        gateway_connection_event_rx,
        proxy_connection_event_rx,
        activity_log_stream_reload_notify,
        event_logger_tx,
    ));

    info!("Starting activity log event logger service");

    loop {
        let mut message_buffer = Vec::with_capacity(MESSAGE_LIMIT);
        let message_count = event_logger_rx
            .recv_many(&mut message_buffer, MESSAGE_LIMIT)
            .await;

        if message_count == 0 {
            info!("Event logger channel closed, shutting down");
            return Ok(());
        }

        debug!("Processing batch of {message_count} activity log events");

        if let Err(e) = process_batch(&pool, message_buffer, &activity_log_messages_tx).await {
            error!("Failed to process activity log event batch, batch will be discarded: {e}");
        }
    }
}

/// Reads from all three event source channels, translates each event into
/// an `EventLoggerMessage`, and forwards it to the batch processing loop.
/// When any source channel closes, the task exits and the forwarding channel
/// is dropped, causing the batch loop to shut down gracefully.
#[allow(clippy::too_many_arguments)]
async fn translate_and_forward(
    mut api_event_rx: mpsc::UnboundedReceiver<ApiEvent>,
    mut bidi_event_rx: mpsc::UnboundedReceiver<BidiStreamEvent>,
    mut session_manager_event_rx: mpsc::UnboundedReceiver<SessionManagerEvent>,
    mut ldap_sync_event_rx: mpsc::UnboundedReceiver<LdapSyncEventType>,
    mut directory_sync_event_rx: mpsc::UnboundedReceiver<DirectorySyncEvent>,
    mut gateway_connection_event_rx: mpsc::UnboundedReceiver<GatewayConnectionEvent>,
    mut proxy_connection_event_rx: mpsc::UnboundedReceiver<ProxyConnectionEvent>,
    reload_notify: Arc<Notify>,
    event_logger_tx: mpsc::UnboundedSender<EventLoggerMessage>,
) {
    loop {
        let message = tokio::select! {
            event = api_event_rx.recv() => if let Some(e) = event { EventLoggerMessage::from_api_event(e, &reload_notify) } else {
                error!("API event channel closed");
                break;
            },
            event = bidi_event_rx.recv() => if let Some(e) = event { EventLoggerMessage::from_bidi_event(e) } else {
                error!("Bidi gRPC stream event channel closed");
                break;
            },
            event = session_manager_event_rx.recv() => if let Some(e) = event { EventLoggerMessage::from_session_manager_event(e) } else {
                error!("Session manager event channel closed");
                break;
            },
            event = ldap_sync_event_rx.recv() => if let Some(e) = event { EventLoggerMessage::from_ldap_sync_event(e) } else {
                error!("LDAP sync event channel closed");
                break;
            },
            event = directory_sync_event_rx.recv() => if let Some(e) = event { EventLoggerMessage::from_directory_sync_event(e) } else {
                error!("OIDC directory sync event channel closed");
                break;
            },
            event = gateway_connection_event_rx.recv() => if let Some(e) = event { EventLoggerMessage::from_gateway_connection_event(e) } else {
                error!("Gateway connection event channel closed");
                break;
            },
            event = proxy_connection_event_rx.recv() => if let Some(e) = event { EventLoggerMessage::from_proxy_connection_event(e) } else {
                error!("Proxy connection event channel closed");
                break;
            },
        };

        if event_logger_tx.send(message).is_err() {
            debug!("Event logger channel closed, translation task shutting down");
            break;
        }
    }
}

/// Returns the activity log module for an API-derived event.
///
/// Most API events are XGuard management events and keep the historical
/// `XGuard` module. Device posture management events are categorized under
/// `Posture` so they can be filtered and exported independently.
fn api_event_module(event_type: &EventType) -> ActivityLogModule {
    match event_type {
        EventType::DevicePostureCreated
        | EventType::DevicePostureUpdated
        | EventType::DevicePostureDeleted
        | EventType::DevicePostureDuplicated
        | EventType::DevicePostureLocationsAssigned
        | EventType::LocationPosturesAssigned
        | EventType::DevicePostureQuarantineReleased
        | EventType::DeviceHardwareKeyRevoked => ActivityLogModule::Posture,
        _ => ActivityLogModule::XGuard,
    }
}

/// Returns the activity log module for a BIDI-derived event.
///
/// Desktop client MFA events default to the `Vpn` module because they describe
/// VPN authorization/session activity. Posture check pass/fail events are routed
/// to `Posture` so posture evaluation activity is not mixed with generic VPN MFA
/// activity.
fn bidi_event_module(event_type: &EventType) -> ActivityLogModule {
    match event_type {
        EventType::DevicePostureCheckPassed
        | EventType::DevicePostureCheckFailed
        | EventType::DevicePostureComplianceLost
        | EventType::DevicePostureComplianceRestored
        | EventType::DevicePostureForbiddenProcessDisconnect
        | EventType::DeviceHardwareKeyRegistered
        | EventType::DeviceHardwareKeySignatureFailed => ActivityLogModule::Posture,
        _ => ActivityLogModule::Vpn,
    }
}

/// Convert an event logger message into an activity log database row.
fn map_to_activity_log_event(message: EventLoggerMessage) -> ActivityLogEvent<NoId> {
    let EventContext {
        user_id,
        username,
        location,
        timestamp,
        ip,
        device,
    } = message.context;

    let (module, event, description, metadata) = match message.event {
        Event::Api(event) => {
            let description = get_api_event_description(&event);

            let (event_type, metadata) = match event {
                ApiEventType::UserLogin => (EventType::UserLogin, None),
                ApiEventType::UserLoginFailed { message } => (
                    EventType::UserLoginFailed,
                    serde_json::to_value(LoginFailedMetadata { message }).ok(),
                ),
                ApiEventType::UserMfaLogin { mfa_method } => (
                    EventType::UserMfaLogin,
                    serde_json::to_value(MfaLoginMetadata { mfa_method }).ok(),
                ),
                ApiEventType::UserMfaLoginFailed {
                    mfa_method,
                    message,
                } => (
                    EventType::UserMfaLoginFailed,
                    serde_json::to_value(MfaLoginFailedMetadata {
                        mfa_method,
                        message,
                    })
                    .ok(),
                ),
                ApiEventType::RecoveryCodeLoginFailed => (
                    EventType::UserMfaLoginFailed,
                    serde_json::to_value(LoginFailedMetadata {
                        message: "Recovery code verification failed".to_owned(),
                    })
                    .ok(),
                ),
                ApiEventType::UserLogout => (EventType::UserLogout, None),
                ApiEventType::UserDeviceAdded { owner, device } => (
                    EventType::DeviceAdded,
                    serde_json::to_value(DeviceMetadata {
                        owner: owner.into(),
                        device,
                    })
                    .ok(),
                ),
                ApiEventType::UserDeviceRemoved { owner, device } => (
                    EventType::DeviceRemoved,
                    serde_json::to_value(DeviceMetadata {
                        owner: owner.into(),
                        device,
                    })
                    .ok(),
                ),
                ApiEventType::UserDeviceModified {
                    owner,
                    before,
                    after,
                } => (
                    EventType::DeviceModified,
                    serde_json::to_value(DeviceModifiedMetadata {
                        owner: owner.into(),
                        before,
                        after,
                    })
                    .ok(),
                ),
                ApiEventType::UserGroupsModified {
                    user,
                    before,
                    after,
                } => (
                    EventType::UserGroupsModified,
                    serde_json::to_value(UserGroupsModifiedMetadata {
                        user: user.into(),
                        before,
                        after,
                    })
                    .ok(),
                ),
                ApiEventType::UserEnabled { user } => (
                    EventType::UserEnabled,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                ApiEventType::UserDisabled { user } => (
                    EventType::UserDisabled,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                ApiEventType::RecoveryCodeUsed => (EventType::RecoveryCodeUsed, None),
                ApiEventType::PasswordChanged => (EventType::PasswordChanged, None),
                ApiEventType::PasswordChangedByAdmin { user } => (
                    EventType::PasswordChangedByAdmin,
                    serde_json::to_value(PasswordChangedByAdminMetadata { user: user.into() }).ok(),
                ),
                ApiEventType::MfaDisabled => (EventType::MfaDisabled, None),
                ApiEventType::UserMfaDisabled { user } => (
                    EventType::UserMfaDisabled,
                    serde_json::to_value(UserMfaDisabledMetadata { user: user.into() }).ok(),
                ),
                ApiEventType::MfaTotpEnabled => (EventType::MfaTotpEnabled, None),
                ApiEventType::MfaTotpDisabled => (EventType::MfaTotpDisabled, None),
                ApiEventType::MfaEmailEnabled => (EventType::MfaEmailEnabled, None),
                ApiEventType::MfaEmailDisabled => (EventType::MfaEmailDisabled, None),
                ApiEventType::MfaSecurityKeyAdded { key } => (
                    EventType::MfaSecurityKeyAdded,
                    serde_json::to_value(MfaSecurityKeyMetadata { key: key.into() }).ok(),
                ),
                ApiEventType::MfaSecurityKeyRemoved { key } => (
                    EventType::MfaSecurityKeyRemoved,
                    serde_json::to_value(MfaSecurityKeyMetadata { key: key.into() }).ok(),
                ),
                ApiEventType::OpenIdProviderModified { provider } => (
                    EventType::OpenIdProviderModified,
                    serde_json::to_value(OpenIdProviderMetadata { provider }).ok(),
                ),
                ApiEventType::OpenIdProviderRemoved { provider } => (
                    EventType::OpenIdProviderRemoved,
                    serde_json::to_value(OpenIdProviderMetadata { provider }).ok(),
                ),
                ApiEventType::DirectorySyncTested { provider, success } => (
                    EventType::DirectorySyncTested,
                    serde_json::to_value(DirectorySyncTestedMetadata { provider, success }).ok(),
                ),
                ApiEventType::DirectorySyncStarted { provider, dry_run } => (
                    EventType::DirectorySyncStarted,
                    serde_json::to_value(DirectorySyncStartedMetadata { provider, dry_run }).ok(),
                ),
                ApiEventType::ActivityLogStreamCreated { stream } => (
                    EventType::ActivityLogStreamCreated,
                    serde_json::to_value(ActivityLogStreamMetadata { stream }).ok(),
                ),
                ApiEventType::ActivityLogStreamModified { before, after } => (
                    EventType::ActivityLogStreamModified,
                    serde_json::to_value(ActivityLogStreamModifiedMetadata { before, after }).ok(),
                ),
                ApiEventType::ActivityLogStreamRemoved { stream } => (
                    EventType::ActivityLogStreamRemoved,
                    serde_json::to_value(ActivityLogStreamMetadata { stream }).ok(),
                ),
                ApiEventType::ApiTokenAdded { owner, token } => (
                    EventType::ApiTokenAdded,
                    serde_json::to_value(ApiTokenMetadata {
                        owner: owner.into(),
                        token,
                    })
                    .ok(),
                ),
                ApiEventType::ApiTokenRemoved { owner, token } => (
                    EventType::ApiTokenRemoved,
                    serde_json::to_value(ApiTokenMetadata {
                        owner: owner.into(),
                        token,
                    })
                    .ok(),
                ),
                ApiEventType::ApiTokenRenamed {
                    owner,
                    token,
                    old_name,
                    new_name,
                } => (
                    EventType::ApiTokenRenamed,
                    serde_json::to_value(ApiTokenRenamedMetadata {
                        owner: owner.into(),
                        token,
                        old_name,
                        new_name,
                    })
                    .ok(),
                ),
                ApiEventType::AuthenticationKeyAdded { key } => (
                    EventType::AuthenticationKeyAdded,
                    serde_json::to_value(AuthenticationKeyMetadata { key: key.into() }).ok(),
                ),
                ApiEventType::AuthenticationKeyRemoved { key } => (
                    EventType::AuthenticationKeyRemoved,
                    serde_json::to_value(AuthenticationKeyMetadata { key: key.into() }).ok(),
                ),
                ApiEventType::AuthenticationKeyRenamed {
                    key,
                    old_name,
                    new_name,
                } => (
                    EventType::AuthenticationKeyRenamed,
                    serde_json::to_value(AuthenticationKeyRenamedMetadata {
                        key: key.into(),
                        old_name,
                        new_name,
                    })
                    .ok(),
                ),
                ApiEventType::UserAdded { user } => (
                    EventType::UserAdded,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                ApiEventType::UserImportBlocked {
                    username,
                    email,
                    user_count,
                    limit,
                } => (
                    EventType::UserImportBlocked,
                    serde_json::to_value(UserImportBlockedMetadata {
                        username,
                        email,
                        user_count,
                        limit,
                    })
                    .ok(),
                ),
                ApiEventType::UserRemoved { user } => (
                    EventType::UserRemoved,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                ApiEventType::UserModified { before, after } => (
                    EventType::UserModified,
                    serde_json::to_value(UserModifiedMetadata {
                        before: before.into(),
                        after: after.into(),
                    })
                    .ok(),
                ),
                ApiEventType::NetworkDeviceAdded { device, location } => (
                    EventType::NetworkDeviceAdded,
                    serde_json::to_value(NetworkDeviceMetadata { device, location }).ok(),
                ),
                ApiEventType::NetworkDeviceRemoved { device, location } => (
                    EventType::NetworkDeviceRemoved,
                    serde_json::to_value(NetworkDeviceMetadata { device, location }).ok(),
                ),
                ApiEventType::NetworkDeviceModified {
                    location,
                    before,
                    after,
                } => (
                    EventType::NetworkDeviceModified,
                    serde_json::to_value(NetworkDeviceModifiedMetadata {
                        before,
                        after,
                        location,
                    })
                    .ok(),
                ),
                ApiEventType::VpnLocationAdded { location } => (
                    EventType::VpnLocationAdded,
                    serde_json::to_value(VpnLocationMetadata { location }).ok(),
                ),
                ApiEventType::VpnLocationRemoved { location } => (
                    EventType::VpnLocationRemoved,
                    serde_json::to_value(VpnLocationMetadata { location }).ok(),
                ),
                ApiEventType::VpnLocationModified { before, after } => (
                    EventType::VpnLocationModified,
                    serde_json::to_value(VpnLocationModifiedMetadata { before, after }).ok(),
                ),
                ApiEventType::OpenIdAppAdded { app } => (
                    EventType::OpenIdAppAdded,
                    serde_json::to_value(OpenIdAppMetadata { app: app.into() }).ok(),
                ),
                ApiEventType::OpenIdAppRemoved { app } => (
                    EventType::OpenIdAppRemoved,
                    serde_json::to_value(OpenIdAppMetadata { app: app.into() }).ok(),
                ),
                ApiEventType::OpenIdAppModified { before, after } => (
                    EventType::OpenIdAppModified,
                    serde_json::to_value(OpenIdAppModifiedMetadata {
                        before: before.into(),
                        after: after.into(),
                    })
                    .ok(),
                ),
                ApiEventType::OpenIdAppStateChanged { app, enabled } => (
                    EventType::OpenIdAppStateChanged,
                    serde_json::to_value(OpenIdAppStateChangedMetadata {
                        app: app.into(),
                        enabled,
                    })
                    .ok(),
                ),
                ApiEventType::SettingsUpdatedPartial { before, after } => (
                    EventType::SettingsUpdatedPartial,
                    serde_json::to_value(SettingsUpdateMetadata::new(before, after)).ok(),
                ),
                ApiEventType::SettingsUpdated { before, after } => (
                    EventType::SettingsUpdated,
                    serde_json::to_value(SettingsUpdateMetadata::new(before, after)).ok(),
                ),
                ApiEventType::SettingsDefaultBrandingRestored => {
                    (EventType::SettingsDefaultBrandingRestored, None)
                }
                ApiEventType::SmtpOAuthConnected { provider, sender } => (
                    EventType::SmtpOAuthConnected,
                    serde_json::to_value(SmtpOAuthConnectedMetadata { provider, sender }).ok(),
                ),
                ApiEventType::GroupsBulkAssigned { users, groups } => (
                    EventType::GroupsBulkAssigned,
                    serde_json::to_value(GroupsBulkAssignedMetadata {
                        users: users.into_iter().map(Into::into).collect(),
                        groups,
                    })
                    .ok(),
                ),
                ApiEventType::GroupAdded { group } => (
                    EventType::GroupAdded,
                    serde_json::to_value(GroupMetadata { group }).ok(),
                ),
                ApiEventType::GroupModified { before, after } => (
                    EventType::GroupModified,
                    serde_json::to_value(GroupModifiedMetadata { before, after }).ok(),
                ),
                ApiEventType::GroupRemoved { group } => (
                    EventType::GroupRemoved,
                    serde_json::to_value(GroupMetadata { group }).ok(),
                ),
                ApiEventType::GroupMemberAdded { group, user } => (
                    EventType::GroupMemberAdded,
                    serde_json::to_value(GroupAssignedMetadata {
                        group,
                        user: user.into(),
                    })
                    .ok(),
                ),
                ApiEventType::GroupMemberRemoved { group, user } => (
                    EventType::GroupMemberRemoved,
                    serde_json::to_value(GroupAssignedMetadata {
                        group,
                        user: user.into(),
                    })
                    .ok(),
                ),
                ApiEventType::GroupMembersModified {
                    group,
                    added,
                    removed,
                } => (
                    EventType::GroupMembersModified,
                    serde_json::to_value(GroupMembersModifiedMetadata {
                        group,
                        added: added.into_iter().map(Into::into).collect(),
                        removed: removed.into_iter().map(Into::into).collect(),
                    })
                    .ok(),
                ),
                ApiEventType::WebHookAdded { webhook } => (
                    EventType::WebHookAdded,
                    serde_json::to_value(WebHookMetadata {
                        webhook: webhook.into(),
                    })
                    .ok(),
                ),
                ApiEventType::WebHookModified { before, after } => (
                    EventType::WebHookModified,
                    serde_json::to_value(WebHookModifiedMetadata {
                        before: before.into(),
                        after: after.into(),
                    })
                    .ok(),
                ),
                ApiEventType::WebHookRemoved { webhook } => (
                    EventType::WebHookRemoved,
                    serde_json::to_value(WebHookMetadata {
                        webhook: webhook.into(),
                    })
                    .ok(),
                ),
                ApiEventType::WebHookStateChanged { webhook, enabled } => (
                    EventType::WebHookStateChanged,
                    serde_json::to_value(WebHookStateChangedMetadata {
                        webhook: webhook.into(),
                        enabled,
                    })
                    .ok(),
                ),
                ApiEventType::FirewallRuleAdded { rule } => (
                    EventType::FirewallRuleAdded,
                    serde_json::to_value(FirewallRuleMetadata { rule }).ok(),
                ),
                ApiEventType::FirewallRuleModified { before, after } => (
                    EventType::FirewallRuleModified,
                    serde_json::to_value(FirewallRuleModifiedMetadata { before, after }).ok(),
                ),
                ApiEventType::FirewallRuleRemoved { rule } => (
                    EventType::FirewallRuleRemoved,
                    serde_json::to_value(FirewallRuleMetadata { rule }).ok(),
                ),
                ApiEventType::UserSnatBindingAdded { binding } => (
                    EventType::UserSnatBindingAdded,
                    serde_json::to_value(SnatBindingMetadata { binding }).ok(),
                ),
                ApiEventType::UserSnatBindingModified { before, after } => (
                    EventType::UserSnatBindingModified,
                    serde_json::to_value(SnatBindingModifiedMetadata { before, after }).ok(),
                ),
                ApiEventType::UserSnatBindingRemoved { binding } => (
                    EventType::UserSnatBindingRemoved,
                    serde_json::to_value(SnatBindingMetadata { binding }).ok(),
                ),
                ApiEventType::PasswordReset { user } => (
                    EventType::PasswordReset,
                    serde_json::to_value(PasswordResetMetadata { user: user.into() }).ok(),
                ),
                ApiEventType::ClientConfigurationTokenAdded { user } => (
                    EventType::ClientConfigurationTokenAdded,
                    serde_json::to_value(ClientConfigurationTokenMetadata { user: user.into() })
                        .ok(),
                ),
                ApiEventType::ProvisioningFileCreated { user, expires_at } => (
                    EventType::ProvisioningFileCreated,
                    serde_json::to_value(ProvisioningFileMetadata {
                        user: user.into(),
                        expires_at,
                    })
                    .ok(),
                ),
                ApiEventType::ProxyModified { before, after } => (
                    EventType::ProxyModified,
                    serde_json::to_value(ProxyModifiedMetadata { before, after }).ok(),
                ),
                ApiEventType::ProxyDeleted { proxy } => (
                    EventType::ProxyDeleted,
                    serde_json::to_value(ProxyDeletedMetadata { proxy }).ok(),
                ),
                ApiEventType::GatewayModified { before, after } => (
                    EventType::GatewayModified,
                    serde_json::to_value(GatewayModifiedMetadata { before, after }).ok(),
                ),
                ApiEventType::GatewayDeleted { gateway } => (
                    EventType::GatewayDeleted,
                    serde_json::to_value(GatewayDeletedMetadata { gateway }).ok(),
                ),
                ApiEventType::MfaFlowCreated { snapshot } => (
                    EventType::MfaFlowCreated,
                    serde_json::to_value(snapshot).ok(),
                ),
                ApiEventType::MfaFlowUpdated { before, after } => (
                    EventType::MfaFlowUpdated,
                    serde_json::to_value(serde_json::json!({ "before": before, "after": after }))
                        .ok(),
                ),
                ApiEventType::MfaFlowDeleted { snapshot } => (
                    EventType::MfaFlowDeleted,
                    serde_json::to_value(snapshot).ok(),
                ),
                ApiEventType::LocationMfaFlowsAssigned {
                    location_id,
                    location_name,
                    assignments,
                } => (
                    EventType::LocationMfaFlowsAssigned,
                    serde_json::to_value(serde_json::json!({
                        "location_id": location_id,
                        "location_name": location_name,
                        "assignments": assignments,
                    }))
                    .ok(),
                ),
                ApiEventType::DevicePostureCreated { posture } => (
                    EventType::DevicePostureCreated,
                    serde_json::to_value(DevicePostureMetadata { posture }).ok(),
                ),
                ApiEventType::DevicePostureUpdated { before, after } => (
                    EventType::DevicePostureUpdated,
                    serde_json::to_value(DevicePostureModifiedMetadata { before, after }).ok(),
                ),
                ApiEventType::DevicePostureDeleted { posture } => (
                    EventType::DevicePostureDeleted,
                    serde_json::to_value(DevicePostureMetadata { posture }).ok(),
                ),
                ApiEventType::DevicePostureDuplicated {
                    original,
                    duplicate,
                } => (
                    EventType::DevicePostureDuplicated,
                    serde_json::to_value(DevicePostureDuplicatedMetadata {
                        original,
                        duplicate,
                    })
                    .ok(),
                ),
                ApiEventType::DevicePostureLocationsAssigned {
                    posture_id,
                    posture_name,
                    location_ids,
                } => (
                    EventType::DevicePostureLocationsAssigned,
                    serde_json::to_value(DevicePostureLocationsMetadata {
                        posture_id,
                        posture_name,
                        location_ids,
                    })
                    .ok(),
                ),
                ApiEventType::LocationPosturesAssigned {
                    location_id,
                    location_name,
                    posture_ids,
                } => (
                    EventType::LocationPosturesAssigned,
                    serde_json::to_value(LocationPosturesMetadata {
                        location_id,
                        location_name,
                        posture_ids,
                    })
                    .ok(),
                ),
                ApiEventType::DevicePostureQuarantineReleased { device, location } => (
                    EventType::DevicePostureQuarantineReleased,
                    serde_json::to_value(DevicePostureQuarantineMetadata { location, device })
                        .ok(),
                ),
                ApiEventType::DeviceHardwareKeyRevoked {
                    device,
                    owner: _,
                    fingerprint,
                    backing,
                } => (
                    EventType::DeviceHardwareKeyRevoked,
                    serde_json::to_value(DeviceHardwareKeyRevokedMetadata {
                        device,
                        fingerprint,
                        backing,
                    })
                    .ok(),
                ),
                ApiEventType::EnrollmentTokenAdded { user } => (
                    EventType::EnrollmentTokenAdded,
                    serde_json::to_value(EnrollmentTokenMetadata { user: user.into() }).ok(),
                ),
                ApiEventType::EnrollmentTokenStoredInDirectory { user, attribute } => (
                    EventType::EnrollmentTokenStoredInDirectory,
                    serde_json::to_value(
                        xguard_core::db::models::activity_log::metadata::EnrollmentTokenStoredInDirectoryMetadata {
                            user: user.into(),
                            attribute,
                        },
                    )
                    .ok(),
                ),
                ApiEventType::ClientSettingsUpdated { before, after } => (
                    EventType::EnterpriseSettingsUpdated,
                    serde_json::to_value(
                        xguard_core::db::models::activity_log::metadata::ClientSettingsUpdateMetadata {
                            before,
                            after,
                        },
                    )
                    .ok(),
                ),
                ApiEventType::ClientDownloadsUpdated { before, after } => (
                    EventType::SettingsUpdated,
                    serde_json::to_value(
                        xguard_core::db::models::activity_log::metadata::ClientDownloadsUpdateMetadata {
                            before,
                            after,
                        },
                    )
                    .ok(),
                ),
                ApiEventType::DeviceLimitsUpdated { before, after } => (
                    EventType::EnterpriseSettingsUpdated,
                    serde_json::to_value(
                        xguard_core::db::models::activity_log::metadata::DeviceLimitsUpdateMetadata {
                            before,
                            after,
                        },
                    )
                    .ok(),
                ),
                ApiEventType::GroupDeviceLimitUpdated {
                    group_id,
                    group_name,
                    before,
                    after,
                } => (
                    EventType::EnterpriseSettingsUpdated,
                    serde_json::to_value(
                        xguard_core::db::models::activity_log::metadata::GroupDeviceLimitUpdateMetadata {
                            group_id,
                            group_name,
                            before,
                            after,
                        },
                    )
                    .ok(),
                ),
                ApiEventType::UserDeviceLimitUpdated {
                    user_id,
                    username,
                    before,
                    after,
                } => (
                    EventType::EnterpriseSettingsUpdated,
                    serde_json::to_value(
                        xguard_core::db::models::activity_log::metadata::UserDeviceLimitUpdateMetadata {
                            user_id,
                            username,
                            before,
                            after,
                        },
                    )
                    .ok(),
                ),
                ApiEventType::RadiusSettingsUpdated {
                    enabled,
                    web_login_enabled,
                    vpn_mfa_enabled,
                    primary_host,
                } => (
                    EventType::EnterpriseSettingsUpdated,
                    Some(serde_json::json!({
                        "radius": {
                            "enabled": enabled,
                            "web_login_enabled": web_login_enabled,
                            "vpn_mfa_enabled": vpn_mfa_enabled,
                            "primary_host": primary_host,
                        }
                    })),
                ),
                ApiEventType::LocationGroupMtusChanged {
                    location_id,
                    location_name,
                    before,
                    after,
                } => (
                    EventType::LocationGroupMtusChanged,
                    serde_json::to_value(
                        xguard_core::db::models::activity_log::metadata::LocationGroupMtusMetadata {
                            location_id,
                            location_name,
                            before,
                            after,
                        },
                    )
                    .ok(),
                ),
                ApiEventType::LocationAclAllowedIpsChanged {
                    location_id,
                    location_name,
                    enabled,
                } => (
                    EventType::LocationAclAllowedIpsChanged,
                    serde_json::to_value(
                        xguard_core::db::models::activity_log::metadata::LocationAclAllowedIpsMetadata {
                            location_id,
                            location_name,
                            enabled,
                        },
                    )
                    .ok(),
                ),
            };

            let module = api_event_module(&event_type);
            (module, event_type, description, metadata)
        }
        Event::Bidi(BidiStreamEventType::DesktopClientMfa(event)) => {
            let description = match &*event {
                DesktopClientMfaEvent::Success {
                    location,
                    device,
                    mobile_auth_device_name,
                    ..
                } => Some(match mobile_auth_device_name {
                    Some(auth_device) => format!(
                        "Device {device} completed MFA authorization for location {location} (approved on {auth_device})"
                    ),
                    None => format!(
                        "Device {device} completed MFA authorization for location {location}"
                    ),
                }),
                DesktopClientMfaEvent::Failed {
                    location,
                    device,
                    method,
                    message,
                } => Some(format!(
                    "Device {device} failed to connect to MFA location {location} using {method} with: {message}"
                )),
                DesktopClientMfaEvent::Aborted {
                    location, device, ..
                } => Some(format!(
                    "Device {device} failed to complete MFA authorization for location {location}: attempt limit reached"
                )),
                DesktopClientMfaEvent::Disconnected {
                    location,
                    device,
                    is_mfa_session,
                } => {
                    if *is_mfa_session {
                        Some(format!(
                            "Device {device} disconnected from MFA location {location}"
                        ))
                    } else {
                        Some(format!(
                            "Device {device} disconnected from location {location}"
                        ))
                    }
                }
                DesktopClientMfaEvent::SessionSuperseded {
                    device, location, ..
                } => Some(format!(
                    "VPN session for {device} in location {location} superseded by new authorization"
                )),
                DesktopClientMfaEvent::MfaLoginSuperseded { device, location } => Some(format!(
                    "MFA login for {device} in location {location} superseded by a new login attempt"
                )),
                DesktopClientMfaEvent::PostureCheckPassed {
                    device, location, ..
                } => Some(format!(
                    "Device {device} passed the posture check for location {location}"
                )),
                DesktopClientMfaEvent::PostureCheckFailed {
                    device,
                    location,
                    failed_checks,
                    ..
                } => Some(format!(
                    "Device {device} failed the posture check for location {location}: {}",
                    failed_checks.join("; ")
                )),
                DesktopClientMfaEvent::PostureComplianceLost {
                    device,
                    location,
                    failed_checks,
                    action,
                    ..
                } => Some(format!(
                    "Connected device {device} no longer meets the posture policies of location \
                     {location} ({}): {}",
                    match action {
                        xguard_common::db::models::device_posture::PostureAction::Alert =>
                            "alert only",
                        xguard_common::db::models::device_posture::PostureAction::Disconnect =>
                            "disconnected",
                        xguard_common::db::models::device_posture::PostureAction::Quarantine =>
                            "disconnected and quarantined",
                    },
                    failed_checks.join("; ")
                )),
                DesktopClientMfaEvent::PostureComplianceRestored {
                    device,
                    location,
                    quarantine_lifted,
                    ..
                } => Some(if *quarantine_lifted {
                    format!(
                        "Device {device} meets the posture policies of location {location} again; \
                         quarantine lifted"
                    )
                } else {
                    format!(
                        "Connected device {device} meets the posture policies of location \
                         {location} again"
                    )
                }),
                DesktopClientMfaEvent::PostureForbiddenProcessDisconnect {
                    device,
                    location,
                    processes,
                    ..
                } => Some(format!(
                    "Disconnected device {device} from location {location} because a forbidden \
                     process runs (always at least a disconnect, although the policies only \
                     alert): {}",
                    processes.join("; ")
                )),
                DesktopClientMfaEvent::HardwareKeyRegistered {
                    device,
                    fingerprint,
                    backing,
                    previous_fingerprint,
                    ..
                } => Some(match previous_fingerprint {
                    Some(previous) => format!(
                        "Rotated hardware key of device {device} from {} to {} key ({})",
                        &previous[..previous.len().min(12)],
                        backing.display_name(),
                        &fingerprint[..fingerprint.len().min(12)]
                    ),
                    None => format!(
                        "Registered {} hardware key ({}) for device {device}",
                        backing.display_name(),
                        &fingerprint[..fingerprint.len().min(12)]
                    ),
                }),
                DesktopClientMfaEvent::HardwareKeySignatureFailed {
                    device,
                    location,
                    reason,
                    ..
                } => Some(match location {
                    Some(location) => format!(
                        "Hardware key signature verification failed for device {device} in \
                         location {location}: {reason}"
                    ),
                    None => format!(
                        "Hardware key signature verification failed for device {device}: {reason}"
                    ),
                }),
            };
            let (event_type, metadata) = match *event {
                DesktopClientMfaEvent::Success {
                    location,
                    device,
                    attribution,
                    mobile_auth_device_name,
                } => (
                    EventType::VpnClientMfaSuccess,
                    serde_json::to_value(VpnClientMfaMetadata {
                        location,
                        device,
                        attribution,
                        mobile_auth_device_name,
                    })
                    .ok(),
                ),
                DesktopClientMfaEvent::Failed {
                    location,
                    device,
                    method,
                    message,
                } => (
                    EventType::VpnClientMfaFailed,
                    serde_json::to_value(VpnClientMfaFailedMetadata {
                        location,
                        device,
                        method,
                        message,
                    })
                    .ok(),
                ),
                DesktopClientMfaEvent::Aborted {
                    location,
                    device,
                    attribution,
                } => (
                    EventType::VpnClientMfaAborted,
                    serde_json::to_value(VpnClientMfaAbortedMetadata {
                        location,
                        device,
                        attribution,
                    })
                    .ok(),
                ),
                DesktopClientMfaEvent::Disconnected {
                    location,
                    device,
                    is_mfa_session,
                } => {
                    if is_mfa_session {
                        (
                            EventType::VpnClientMfaDisconnected,
                            serde_json::to_value(VpnClientMetadata { location, device }).ok(),
                        )
                    } else {
                        (
                            EventType::VpnClientDisconnected,
                            serde_json::to_value(VpnClientMetadata { location, device }).ok(),
                        )
                    }
                }
                DesktopClientMfaEvent::SessionSuperseded {
                    location,
                    device,
                    is_mfa_session,
                } => {
                    if is_mfa_session {
                        (
                            EventType::VpnClientMfaSessionSuperseded,
                            serde_json::to_value(VpnClientMetadata { location, device }).ok(),
                        )
                    } else {
                        (
                            EventType::VpnClientSessionSuperseded,
                            serde_json::to_value(VpnClientMetadata { location, device }).ok(),
                        )
                    }
                }
                DesktopClientMfaEvent::MfaLoginSuperseded { location, device } => (
                    EventType::VpnClientMfaLoginSuperseded,
                    serde_json::to_value(VpnClientMetadata { location, device }).ok(),
                ),
                DesktopClientMfaEvent::PostureCheckPassed {
                    location,
                    device,
                    facts,
                    hardware_key_fingerprint,
                } => (
                    EventType::DevicePostureCheckPassed,
                    serde_json::to_value(DevicePostureCheckMetadata {
                        location,
                        device,
                        facts,
                        failed_checks: Vec::new(),
                        hardware_key_fingerprint,
                    })
                    .ok(),
                ),
                DesktopClientMfaEvent::PostureCheckFailed {
                    location,
                    device,
                    facts,
                    failed_checks,
                    hardware_key_fingerprint,
                } => (
                    EventType::DevicePostureCheckFailed,
                    serde_json::to_value(DevicePostureCheckMetadata {
                        location,
                        device,
                        facts,
                        failed_checks,
                        hardware_key_fingerprint,
                    })
                    .ok(),
                ),
                DesktopClientMfaEvent::PostureComplianceLost {
                    device,
                    location,
                    failed_checks,
                    action,
                    reports_stopped,
                    facts,
                    hardware_key_fingerprint,
                } => (
                    EventType::DevicePostureComplianceLost,
                    serde_json::to_value(DevicePostureComplianceMetadata {
                        location,
                        device,
                        compliant: false,
                        failed_checks,
                        action: Some(action),
                        reports_stopped,
                        quarantine_lifted: false,
                        facts,
                        hardware_key_fingerprint,
                    })
                    .ok(),
                ),
                DesktopClientMfaEvent::PostureComplianceRestored {
                    device,
                    location,
                    quarantine_lifted,
                    hardware_key_fingerprint,
                } => (
                    EventType::DevicePostureComplianceRestored,
                    serde_json::to_value(DevicePostureComplianceMetadata {
                        location,
                        device,
                        compliant: true,
                        failed_checks: Vec::new(),
                        action: None,
                        reports_stopped: false,
                        quarantine_lifted,
                        facts: None,
                        hardware_key_fingerprint,
                    })
                    .ok(),
                ),
                DesktopClientMfaEvent::PostureForbiddenProcessDisconnect {
                    device,
                    location,
                    processes,
                    configured_action,
                    hardware_key_fingerprint,
                } => (
                    EventType::DevicePostureForbiddenProcessDisconnect,
                    serde_json::to_value(DevicePostureForbiddenProcessMetadata {
                        location,
                        device,
                        processes,
                        configured_action,
                        action:
                            xguard_common::db::models::device_posture::PostureAction::Disconnect,
                        hardware_key_fingerprint,
                    })
                    .ok(),
                ),
                DesktopClientMfaEvent::HardwareKeyRegistered {
                    device,
                    fingerprint,
                    backing,
                    attestation_status,
                    previous_fingerprint,
                } => (
                    EventType::DeviceHardwareKeyRegistered,
                    serde_json::to_value(DeviceHardwareKeyRegisteredMetadata {
                        device,
                        fingerprint,
                        backing,
                        attestation_status,
                        previous_fingerprint,
                    })
                    .ok(),
                ),
                DesktopClientMfaEvent::HardwareKeySignatureFailed {
                    device,
                    location,
                    key_fingerprint,
                    reason,
                } => (
                    EventType::DeviceHardwareKeySignatureFailed,
                    serde_json::to_value(DeviceHardwareKeySignatureFailedMetadata {
                        device,
                        location,
                        key_fingerprint,
                        reason,
                    })
                    .ok(),
                ),
            };
            let module = bidi_event_module(&event_type);
            (module, event_type, description, metadata)
        }
        Event::SessionManager {
            event,
            location,
            device,
        } => {
            let module = ActivityLogModule::Vpn;
            let description = match event {
                SessionManagerEventType::ClientConnected => {
                    Some(format!("Device {device} connected to location {location}"))
                }
                SessionManagerEventType::ClientDisconnected => Some(format!(
                    "Device {device} disconnected from location {location}"
                )),
                SessionManagerEventType::MfaClientConnected => Some(format!(
                    "Device {device} connected to MFA location {location}"
                )),
                SessionManagerEventType::MfaClientDisconnected => Some(format!(
                    "Device {device} disconnected from MFA location {location}"
                )),
            };
            let (event_type, metadata) = match event {
                SessionManagerEventType::ClientConnected => (
                    EventType::VpnClientConnected,
                    serde_json::to_value(VpnClientMetadata { location, device }).ok(),
                ),
                SessionManagerEventType::ClientDisconnected => (
                    EventType::VpnClientDisconnected,
                    serde_json::to_value(VpnClientMetadata { location, device }).ok(),
                ),
                SessionManagerEventType::MfaClientConnected => (
                    EventType::VpnClientMfaConnected,
                    serde_json::to_value(VpnClientMetadata { location, device }).ok(),
                ),
                SessionManagerEventType::MfaClientDisconnected => (
                    EventType::VpnClientMfaDisconnected,
                    serde_json::to_value(VpnClientMetadata { location, device }).ok(),
                ),
            };
            (module, event_type, description, metadata)
        }
        Event::LdapSync { uses_ad, event } => {
            let module = if uses_ad {
                ActivityLogModule::ActiveDirectory
            } else {
                ActivityLogModule::Ldap
            };
            let description = match &event {
                LdapSyncEventType::UserCreated { user } => {
                    Some(format!("LDAP sync created user {user}"))
                }
                LdapSyncEventType::UserDeleted { user } => {
                    Some(format!("LDAP sync deleted user {user}"))
                }
                LdapSyncEventType::UserModified { after, .. } => {
                    Some(format!("LDAP sync modified user {after}"))
                }
                LdapSyncEventType::UserEnabled { user } => {
                    Some(format!("LDAP sync enabled user {user}"))
                }
                LdapSyncEventType::UserDisabled { user } => {
                    Some(format!("LDAP sync disabled user {user}"))
                }
                LdapSyncEventType::GroupCreated { group } => {
                    Some(format!("LDAP sync created group {}", group.name))
                }
                LdapSyncEventType::GroupMemberAdded { group, user } => Some(format!(
                    "LDAP sync added user {user} to group {}",
                    group.name
                )),
                LdapSyncEventType::GroupMemberRemoved { group, user } => Some(format!(
                    "LDAP sync removed user {user} from group {}",
                    group.name
                )),
                LdapSyncEventType::OutboundUserCreated { user } => {
                    Some(format!("XGuard synced user {user} to LDAP"))
                }
                LdapSyncEventType::OutboundUserDeleted { username } => {
                    Some(format!("XGuard removed user {username} from LDAP"))
                }
                LdapSyncEventType::OutboundUserModified { user } => {
                    Some(format!("XGuard synced user {user} attributes to LDAP"))
                }
                LdapSyncEventType::OutboundUserEnabled { user } => {
                    Some(format!("XGuard enabled LDAP account for user {user}"))
                }
                LdapSyncEventType::OutboundUserDisabled { user } => {
                    Some(format!("XGuard disabled LDAP account for user {user}"))
                }
                LdapSyncEventType::OutboundGroupMemberAdded { group, username } => Some(format!(
                    "XGuard added user {username} to LDAP group {group}"
                )),
                LdapSyncEventType::OutboundGroupMemberRemoved { group, username } => Some(format!(
                    "XGuard removed user {username} from LDAP group {group}"
                )),
                LdapSyncEventType::EnrollmentInviteSent { user } => Some(format!(
                    "Sent an enrollment invitation to {user}, added by the LDAP sync"
                )),
            };
            let (event_type, metadata) = match event {
                LdapSyncEventType::UserCreated { user } => (
                    EventType::LdapSyncUserCreated,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                LdapSyncEventType::UserDeleted { user } => (
                    EventType::LdapSyncUserDeleted,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                LdapSyncEventType::UserModified { before, after } => (
                    EventType::LdapSyncUserModified,
                    serde_json::to_value(UserModifiedMetadata {
                        before: before.into(),
                        after: after.into(),
                    })
                    .ok(),
                ),
                LdapSyncEventType::UserEnabled { user } => (
                    EventType::LdapSyncUserEnabled,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                LdapSyncEventType::UserDisabled { user } => (
                    EventType::LdapSyncUserDisabled,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                LdapSyncEventType::GroupCreated { group } => (
                    EventType::LdapSyncGroupCreated,
                    serde_json::to_value(GroupMetadata { group }).ok(),
                ),
                LdapSyncEventType::GroupMemberAdded { group, user } => (
                    EventType::LdapSyncGroupMemberAdded,
                    serde_json::to_value(GroupAssignedMetadata {
                        group,
                        user: user.into(),
                    })
                    .ok(),
                ),
                LdapSyncEventType::GroupMemberRemoved { group, user } => (
                    EventType::LdapSyncGroupMemberRemoved,
                    serde_json::to_value(GroupAssignedMetadata {
                        group,
                        user: user.into(),
                    })
                    .ok(),
                ),
                LdapSyncEventType::OutboundUserCreated { user } => (
                    EventType::LdapSyncOutboundUserCreated,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                LdapSyncEventType::OutboundUserDeleted { username } => (
                    EventType::LdapSyncOutboundUserDeleted,
                    Some(serde_json::json!({ "username": username })),
                ),
                LdapSyncEventType::OutboundUserModified { user } => (
                    EventType::LdapSyncOutboundUserModified,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                LdapSyncEventType::OutboundUserEnabled { user } => (
                    EventType::LdapSyncOutboundUserEnabled,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                LdapSyncEventType::OutboundUserDisabled { user } => (
                    EventType::LdapSyncOutboundUserDisabled,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
                LdapSyncEventType::OutboundGroupMemberAdded { group, username } => (
                    EventType::LdapSyncOutboundGroupMemberAdded,
                    Some(serde_json::json!({ "group": group, "username": username })),
                ),
                LdapSyncEventType::OutboundGroupMemberRemoved { group, username } => (
                    EventType::LdapSyncOutboundGroupMemberRemoved,
                    Some(serde_json::json!({ "group": group, "username": username })),
                ),
                LdapSyncEventType::EnrollmentInviteSent { user } => (
                    EventType::LdapSyncEnrollmentInviteSent,
                    serde_json::to_value(UserMetadata { user: user.into() }).ok(),
                ),
            };
            (module, event_type, description, metadata)
        }
        Event::GatewayConnection(event) => {
            let (event_type, description) = match &event {
                GatewayConnectionEvent::Connected { gateway_name, .. } => (
                    EventType::GatewayConnected,
                    format!("Gateway {gateway_name} connected"),
                ),
                GatewayConnectionEvent::Disconnected { gateway_name, .. } => (
                    EventType::GatewayDisconnected,
                    format!("Gateway {gateway_name} disconnected"),
                ),
                GatewayConnectionEvent::FirewallFailed {
                    gateway_name,
                    error,
                    peers_withheld,
                    ..
                } => (
                    EventType::GatewayFirewallFailed,
                    if *peers_withheld {
                        format!(
                            "Gateway {gateway_name} could not apply the firewall and withholds \
                            its peers: {error}"
                        )
                    } else {
                        format!("Gateway {gateway_name} could not apply the firewall: {error}")
                    },
                ),
                GatewayConnectionEvent::FirewallRestored { gateway_name, .. } => (
                    EventType::GatewayFirewallRestored,
                    format!("Gateway {gateway_name} applied the firewall again"),
                ),
            };
            let metadata = match event {
                GatewayConnectionEvent::Connected {
                    gateway_id,
                    gateway_name,
                }
                | GatewayConnectionEvent::Disconnected {
                    gateway_id,
                    gateway_name,
                } => Some(serde_json::json!({
                    "gateway_id": gateway_id,
                    "gateway_name": gateway_name,
                })),
                GatewayConnectionEvent::FirewallFailed {
                    gateway_id,
                    gateway_name,
                    requested_revision,
                    error,
                    peers_withheld,
                } => Some(serde_json::json!({
                    "gateway_id": gateway_id,
                    "gateway_name": gateway_name,
                    "requested_revision": requested_revision,
                    "error": error,
                    "peers_withheld": peers_withheld,
                })),
                GatewayConnectionEvent::FirewallRestored {
                    gateway_id,
                    gateway_name,
                    applied_revision,
                } => Some(serde_json::json!({
                    "gateway_id": gateway_id,
                    "gateway_name": gateway_name,
                    "applied_revision": applied_revision,
                })),
            };
            (
                ActivityLogModule::XGuard,
                event_type,
                Some(description),
                metadata,
            )
        }
        Event::ProxyConnection(event) => {
            let (event_type, description) = match &event {
                ProxyConnectionEvent::Connected { proxy_name, .. } => (
                    EventType::ProxyConnected,
                    format!("Proxy {proxy_name} connected"),
                ),
                ProxyConnectionEvent::Disconnected { proxy_name, .. } => (
                    EventType::ProxyDisconnected,
                    format!("Proxy {proxy_name} disconnected"),
                ),
            };
            let metadata = match event {
                ProxyConnectionEvent::Connected {
                    proxy_id,
                    proxy_name,
                }
                | ProxyConnectionEvent::Disconnected {
                    proxy_id,
                    proxy_name,
                } => Some(serde_json::json!({
                    "proxy_id": proxy_id,
                    "proxy_name": proxy_name,
                })),
            };
            (
                ActivityLogModule::XGuard,
                event_type,
                Some(description),
                metadata,
            )
        }
        Event::OidcDirectorySync { provider, event } => {
            let module = ActivityLogModule::OidcDirectorySync;
            let description = match &event {
                DirectorySyncEventType::UserCreated { user } => {
                    Some(format!("{provider} directory sync created user {user}"))
                }
                DirectorySyncEventType::UserDeleted { user } => {
                    Some(format!("{provider} directory sync deleted user {user}"))
                }
                DirectorySyncEventType::UserModified { after, .. } => {
                    Some(format!("{provider} directory sync modified user {after}"))
                }
                DirectorySyncEventType::UserEnabled { user } => {
                    Some(format!("{provider} directory sync enabled user {user}"))
                }
                DirectorySyncEventType::UserDisabled { user } => {
                    Some(format!("{provider} directory sync disabled user {user}"))
                }
                DirectorySyncEventType::GroupCreated { group } => Some(format!(
                    "{provider} directory sync created group {}",
                    group.name
                )),
                DirectorySyncEventType::GroupMemberAdded { group, user } => Some(format!(
                    "{provider} directory sync added user {user} to group {}",
                    group.name
                )),
                DirectorySyncEventType::GroupMemberRemoved { group, user } => Some(format!(
                    "{provider} directory sync removed user {user} from group {}",
                    group.name
                )),
            };
            let (event_type, metadata) = match event {
                DirectorySyncEventType::UserCreated { user } => (
                    EventType::OidcDirectorySyncUserCreated,
                    serde_json::to_value(OidcDirectorySyncUserMetadata {
                        provider,
                        user: user.into(),
                    })
                    .ok(),
                ),
                DirectorySyncEventType::UserDeleted { user } => (
                    EventType::OidcDirectorySyncUserDeleted,
                    serde_json::to_value(OidcDirectorySyncUserMetadata {
                        provider,
                        user: user.into(),
                    })
                    .ok(),
                ),
                DirectorySyncEventType::UserModified { before, after } => (
                    EventType::OidcDirectorySyncUserModified,
                    serde_json::to_value(UserModifiedMetadata {
                        before: before.into(),
                        after: after.into(),
                    })
                    .ok(),
                ),
                DirectorySyncEventType::UserEnabled { user } => (
                    EventType::OidcDirectorySyncUserEnabled,
                    serde_json::to_value(OidcDirectorySyncUserMetadata {
                        provider,
                        user: user.into(),
                    })
                    .ok(),
                ),
                DirectorySyncEventType::UserDisabled { user } => (
                    EventType::OidcDirectorySyncUserDisabled,
                    serde_json::to_value(OidcDirectorySyncUserMetadata {
                        provider,
                        user: user.into(),
                    })
                    .ok(),
                ),
                DirectorySyncEventType::GroupCreated { group } => (
                    EventType::OidcDirectorySyncGroupCreated,
                    serde_json::to_value(OidcDirectorySyncGroupMetadata { provider, group }).ok(),
                ),
                DirectorySyncEventType::GroupMemberAdded { group, user } => (
                    EventType::OidcDirectorySyncGroupMemberAdded,
                    serde_json::to_value(OidcDirectorySyncGroupMemberMetadata {
                        provider,
                        group,
                        user: user.into(),
                    })
                    .ok(),
                ),
                DirectorySyncEventType::GroupMemberRemoved { group, user } => (
                    EventType::OidcDirectorySyncGroupMemberRemoved,
                    serde_json::to_value(OidcDirectorySyncGroupMemberMetadata {
                        provider,
                        group,
                        user: user.into(),
                    })
                    .ok(),
                ),
            };
            (module, event_type, description, metadata)
        }
        Event::Bidi(BidiStreamEventType::Enrollment(event)) => {
            let module = ActivityLogModule::Enrollment;
            let description = get_enrollment_event_description(&event);

            let (event_type, metadata) = match *event {
                xguard_core::events::EnrollmentEvent::EnrollmentStarted => {
                    (EventType::EnrollmentStarted, None)
                }
                xguard_core::events::EnrollmentEvent::DirectoryEnrollmentStarted => {
                    (EventType::DirectoryEnrollmentStarted, None)
                }
                xguard_core::events::EnrollmentEvent::DirectoryEnrollmentFailed { reason } => (
                    EventType::DirectoryEnrollmentFailed,
                    serde_json::to_value(
                        xguard_core::db::models::activity_log::metadata::DirectoryEnrollmentFailedMetadata {
                            reason,
                        },
                    )
                    .ok(),
                ),
                xguard_core::events::EnrollmentEvent::EnrollmentCompleted => {
                    (EventType::EnrollmentCompleted, None)
                }
                xguard_core::events::EnrollmentEvent::EnrollmentDeviceAdded { device } => (
                    EventType::EnrollmentDeviceAdded,
                    serde_json::to_value(EnrollmentDeviceAddedMetadata { device }).ok(),
                ),
            };
            (module, event_type, description, metadata)
        }
        Event::Bidi(BidiStreamEventType::PasswordReset(event)) => {
            let module = ActivityLogModule::Enrollment;
            let (event_type, _) = match *event {
                PasswordResetEvent::PasswordResetRequested => {
                    (EventType::PasswordResetRequested, None::<serde_json::Value>)
                }
                PasswordResetEvent::PasswordResetStarted => (EventType::PasswordResetStarted, None),
                PasswordResetEvent::PasswordResetCompleted => {
                    (EventType::PasswordResetCompleted, None)
                }
            };
            (module, event_type, None, None)
        }
    };

    ActivityLogEvent {
        id: NoId,
        timestamp,
        user_id,
        username,
        location,
        ip: ip.map(Into::into),
        event,
        module,
        device,
        description,
        metadata,
    }
}

async fn process_batch(
    pool: &PgPool,
    message_buffer: Vec<EventLoggerMessage>,
    activity_log_messages_tx: &broadcast::Sender<Bytes>,
) -> Result<(), EventLoggerError> {
    let mut transaction = pool.begin().await?;
    let mut serialized_activity_log_events = String::new();

    // Process all messages in the batch
    for message in message_buffer {
        let activity_log_event = map_to_activity_log_event(message);

        match serde_json::to_string(&activity_log_event) {
            Ok(serialized_activity_log_event) => {
                serialized_activity_log_events += &(serialized_activity_log_event + "\n");
            }
            Err(e) => {
                error!("Failed to serialize activity log event. Reason: {e}");
            }
        }

        // Store activity log event in DB
        // TODO: do batch inserts
        activity_log_event.save(&mut *transaction).await?;
    }

    // Send serialized events
    if !serialized_activity_log_events.is_empty() {
        let in_bytes = bytes::Bytes::from(serialized_activity_log_events);
        if let Err(send_err) = activity_log_messages_tx.send(in_bytes) {
            trace!(
                "Sending serialized activity log events message failed. Most likely because there is no listeners. Reason: {send_err}"
            );
        }
    }

    transaction.commit().await?;

    Ok(())
}

#[cfg(test)]
mod tests;
