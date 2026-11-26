use chrono::NaiveDateTime;
use xguard_common::db::{
    Id,
    models::{
        AuthenticationKey, AuthenticationKeyType, Device, MFAMethod, Settings, WebAuthn,
        WireguardNetwork,
        gateway::Gateway,
        group::Group,
        oauth2client::OAuth2Client,
        proxy::Proxy,
        settings::{
            LdapSyncStatus, OpenIdUsernameHandling, SecretFieldChange,
            smtp::{SmtpAuthentication, SmtpEncryption},
        },
        user::User,
        vpn_client_mfa_session::MfaAttribution,
    },
};

use crate::{db::WebHook, events::ClientMFAMethod};

#[derive(Serialize)]
pub struct LoginFailedMetadata {
    pub message: String,
}

#[derive(Serialize)]
pub struct MfaLoginMetadata {
    pub mfa_method: MFAMethod,
}

#[derive(Serialize)]
pub struct MfaLoginFailedMetadata {
    pub mfa_method: MFAMethod,
    pub message: String,
}

#[derive(Serialize)]
pub struct UserNoSecrets {
    pub id: Id,
    pub username: String,
    pub last_name: String,
    pub first_name: String,
    pub email: String,
    pub phone: Option<String>,
    pub mfa_enabled: bool,
    pub is_active: bool,
    pub from_ldap: bool,
    pub ldap_pass_randomized: bool,
    pub ldap_rdn: Option<String>,
    pub openid_sub: Option<String>,
    pub totp_enabled: bool,
    pub email_mfa_enabled: bool,
    pub mfa_method: MFAMethod,
}

impl From<User<Id>> for UserNoSecrets {
    fn from(value: User<Id>) -> Self {
        Self {
            id: value.id,
            username: value.username,
            last_name: value.last_name,
            first_name: value.first_name,
            email: value.email,
            phone: value.phone,
            mfa_enabled: value.mfa_enabled,
            is_active: value.is_active,
            from_ldap: value.from_ldap,
            ldap_pass_randomized: value.ldap_pass_randomized,
            ldap_rdn: value.ldap_rdn,
            openid_sub: value.openid_sub,
            totp_enabled: value.totp_enabled,
            email_mfa_enabled: value.email_mfa_enabled,
            mfa_method: value.mfa_method,
        }
    }
}

#[derive(Serialize)]
pub struct DeviceMetadata {
    pub owner: UserNoSecrets,
    pub device: Device<Id>,
}

#[derive(Serialize)]
pub struct DeviceModifiedMetadata {
    pub owner: UserNoSecrets,
    pub before: Device<Id>,
    pub after: Device<Id>,
}

#[derive(Serialize)]
pub struct NetworkDeviceMetadata {
    pub device: Device<Id>,
    pub location: WireguardNetwork<Id>,
}

#[derive(Serialize)]
pub struct NetworkDeviceModifiedMetadata {
    pub location: WireguardNetwork<Id>,
    pub before: Device<Id>,
    pub after: Device<Id>,
}

#[derive(Serialize)]
pub struct UserMetadata {
    pub user: UserNoSecrets,
}

#[derive(Serialize)]
pub struct UserImportBlockedMetadata {
    pub username: String,
    pub email: String,
    pub user_count: u32,
    pub limit: u32,
}

#[derive(Serialize)]
pub struct UserModifiedMetadata {
    pub before: UserNoSecrets,
    pub after: UserNoSecrets,
}

#[derive(Serialize)]
pub struct UserGroupsModifiedMetadata {
    pub user: UserNoSecrets,
    pub before: Vec<String>,
    pub after: Vec<String>,
}
#[derive(Serialize)]
pub struct MfaSecurityKeyMetadata {
    pub key: WebAuthnNoSecrets,
}

// Avoid storing secrets in metadata
#[derive(Serialize)]
pub struct WebAuthnNoSecrets {
    pub id: Id,
    pub user_id: Id,
    pub name: String,
}

impl From<WebAuthn<Id>> for WebAuthnNoSecrets {
    fn from(value: WebAuthn<Id>) -> Self {
        Self {
            id: value.id,
            user_id: value.user_id,
            name: value.name,
        }
    }
}

#[derive(Serialize)]
pub struct VpnClientMetadata {
    pub location: WireguardNetwork<Id>,
    pub device: Device<Id>,
}

#[derive(Serialize)]
pub struct VpnClientMfaMetadata {
    pub location: WireguardNetwork<Id>,
    pub device: Device<Id>,
    /// The complete challenge-and-response record plus the governing flow title. Flattened so
    /// the serialized activity-log shape stays `{ snapshot, flow_name }`.
    #[serde(flatten)]
    pub attribution: MfaAttribution,
    /// Name of the device used to approve the login when the mobile approve MFA
    /// method is used. Omitted for all other methods.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mobile_auth_device_name: Option<String>,
}

#[derive(Serialize)]
pub struct VpnClientMfaFailedMetadata {
    pub location: WireguardNetwork<Id>,
    pub device: Device<Id>,
    pub method: ClientMFAMethod,
    pub message: String,
}

#[derive(Serialize)]
pub struct VpnClientMfaAbortedMetadata {
    pub location: WireguardNetwork<Id>,
    pub device: Device<Id>,
    #[serde(flatten)]
    pub attribution: MfaAttribution,
}

#[derive(Serialize)]
pub struct EnrollmentDeviceAddedMetadata {
    pub device: Device<Id>,
}

#[derive(Serialize)]
pub struct EnrollmentTokenStoredInDirectoryMetadata {
    pub user: UserNoSecrets,
    pub attribute: String,
}

#[derive(Serialize)]
pub struct DirectoryEnrollmentFailedMetadata {
    pub reason: String,
}

#[derive(Serialize)]
pub struct EnrollmentTokenMetadata {
    pub user: UserNoSecrets,
}

#[derive(Serialize)]
pub struct VpnLocationMetadata {
    pub location: WireguardNetwork<Id>,
}

#[derive(Serialize)]
pub struct VpnLocationModifiedMetadata {
    pub before: WireguardNetwork<Id>,
    pub after: WireguardNetwork<Id>,
}

#[derive(Serialize)]
pub struct OpenIdAppMetadata {
    pub app: OAuth2ClientNoSecrets,
}

#[derive(Serialize)]
pub struct OAuth2ClientNoSecrets {
    pub id: Id,
    pub client_id: String, // unique
    pub redirect_uri: Vec<String>,
    pub scope: Vec<String>,
    pub name: String,
    pub enabled: bool,
}

impl From<OAuth2Client<Id>> for OAuth2ClientNoSecrets {
    fn from(value: OAuth2Client<Id>) -> Self {
        Self {
            id: value.id,
            client_id: value.client_id,
            redirect_uri: value.redirect_uri,
            scope: value.scope,
            name: value.name,
            enabled: value.enabled,
        }
    }
}

#[derive(Serialize)]
pub struct OpenIdAppModifiedMetadata {
    pub before: OAuth2ClientNoSecrets,
    pub after: OAuth2ClientNoSecrets,
}

#[derive(Serialize)]
pub struct OpenIdAppStateChangedMetadata {
    pub app: OAuth2ClientNoSecrets,
    pub enabled: bool,
}

#[derive(Serialize)]
pub struct SettingsUpdateMetadata {
    pub(crate) before: SettingsNoSecrets,
    pub(crate) after: SettingsNoSecrets,
    /// Changes in protected fields.
    pub protected_fields: Vec<SecretFieldChange>,
}

impl SettingsUpdateMetadata {
    #[must_use]
    pub fn new(before: Settings, after: Settings) -> Self {
        let protected_fields = Settings::secret_changes(&before, &after);

        Self {
            before: before.into(),
            after: after.into(),
            protected_fields,
        }
    }
}

#[derive(Serialize)]
pub struct SettingsNoSecrets {
    // Modules
    pub openid_enabled: bool,
    pub wireguard_enabled: bool,
    pub webhooks_enabled: bool,
    pub worker_enabled: bool,
    // MFA
    pub challenge_template: String,
    // Branding
    pub instance_name: String,
    pub main_logo_url: String,
    pub nav_logo_url: String,
    // SMTP
    pub smtp_server: Option<String>,
    pub smtp_port: Option<i32>,
    pub smtp_encryption: SmtpEncryption,
    pub smtp_user: Option<String>,
    pub smtp_password: bool, // anonymized
    pub smtp_sender: Option<String>,
    pub smtp_authentication: SmtpAuthentication,
    pub smtp_oauth_issuer_url: Option<String>,
    pub smtp_oauth_client_id: Option<String>,
    pub smtp_oauth_client_secret: bool, // anonymized
    pub smtp_oauth_refresh_token: bool, // anonymized
    pub smtp_oauth_tenant_id: Option<String>,
    pub smtp_tls_verify_cert: bool,
    // Enrollment
    pub enrollment_vpn_step_optional: bool,
    pub enrollment_welcome_message: Option<String>,
    pub enrollment_welcome_email: Option<String>,
    pub enrollment_welcome_email_subject: Option<String>,
    pub enrollment_use_welcome_message_as_email: bool,
    pub enrollment_send_welcome_email: bool,
    pub enrollment_display_welcome_message: bool, // LDAP
    pub ldap_url: Option<String>,
    pub ldap_bind_username: Option<String>,
    pub ldap_bind_password: bool, // anonymized
    pub ldap_group_search_base: Option<String>,
    pub ldap_user_search_base: Option<String>,
    // The structural user class
    pub ldap_user_obj_class: Option<String>,
    // The structural group class
    pub ldap_group_obj_class: Option<String>,
    pub ldap_username_attr: Option<String>,
    pub ldap_groupname_attr: Option<String>,
    pub ldap_group_member_attr: Option<String>,
    pub ldap_member_attr: Option<String>,
    pub ldap_use_starttls: bool,
    pub ldap_tls_verify_cert: bool,
    pub ldap_sync_status: LdapSyncStatus,
    pub ldap_enabled: bool,
    pub ldap_sync_enabled: bool,
    pub ldap_is_authoritative: bool,
    pub ldap_uses_ad: bool,
    pub ldap_sync_account_status: bool,
    pub ldap_disable_password_management: bool,
    pub ldap_sync_interval: i32,
    // Additional object classes for users which determine the added attributes
    pub ldap_user_auxiliary_obj_classes: Vec<String>,
    // The attribute which is used to map LDAP usernames to XGuard usernames
    pub ldap_user_rdn_attr: Option<String>,
    pub ldap_sync_groups: Vec<String>,
    pub ldap_remote_enrollment_enabled: bool,
    pub ldap_remote_enrollment_send_invite: bool,
    // The attribute which holds the enrollment token of a user
    pub ldap_enrollment_token_attr: Option<String>,
    // Whether to create a new account when users try to log in with external OpenID
    pub openid_create_account: bool,
    pub openid_username_handling: OpenIdUsernameHandling,
    pub license: bool, // anonymized
    // Gateway disconnect notifications
    pub gateway_disconnect_notifications_enabled: bool,
    pub gateway_disconnect_notifications_inactivity_threshold: i32,
    pub gateway_disconnect_notifications_reconnect_notification_enabled: bool,
    // General settings
    pub xguard_url: String,
    pub default_admin_group_name: String,
    pub authentication_period_days: i32,
    pub mfa_code_timeout_seconds: i32,
    pub public_proxy_url: String,
    pub default_admin_id: Option<Id>,
    pub enable_stats_purge: bool,
    pub stats_purge_frequency_hours: i32,
    pub stats_purge_threshold_days: i32,
    pub enrollment_token_timeout_hours: i32,
    pub password_reset_token_timeout_hours: i32,
    pub enrollment_session_timeout_minutes: i32,
    pub password_reset_session_timeout_minutes: i32,
}

impl From<Settings> for SettingsNoSecrets {
    fn from(value: Settings) -> Self {
        Self {
            openid_enabled: value.openid_enabled,
            wireguard_enabled: value.wireguard_enabled,
            webhooks_enabled: value.webhooks_enabled,
            worker_enabled: value.worker_enabled,
            challenge_template: value.challenge_template,
            instance_name: value.instance_name,
            main_logo_url: value.main_logo_url,
            nav_logo_url: value.nav_logo_url,
            // from `SmtpSettings`
            smtp_server: value.smtp.server,
            smtp_port: value.smtp.port,
            smtp_encryption: value.smtp.encryption,
            smtp_user: value.smtp.user,
            smtp_password: value.smtp.password.is_some(),
            smtp_sender: value.smtp.sender,
            smtp_authentication: value.smtp.authentication,
            smtp_oauth_issuer_url: value.smtp.oauth_issuer_url,
            smtp_oauth_client_id: value.smtp.oauth_client_id,
            smtp_oauth_client_secret: value.smtp.oauth_client_secret.is_some(),
            smtp_oauth_refresh_token: value.smtp.oauth_refresh_token.is_some(),
            smtp_oauth_tenant_id: value.smtp.oauth_tenant_id,
            smtp_tls_verify_cert: value.smtp.tls_verify_cert,
            enrollment_vpn_step_optional: value.enrollment_vpn_step_optional,
            enrollment_welcome_message: value.enrollment_welcome_message,
            enrollment_welcome_email: value.enrollment_welcome_email,
            enrollment_welcome_email_subject: value.enrollment_welcome_email_subject,
            enrollment_use_welcome_message_as_email: value.enrollment_use_welcome_message_as_email,
            enrollment_send_welcome_email: value.enrollment_send_welcome_email,
            enrollment_display_welcome_message: value.enrollment_display_welcome_message,
            ldap_url: value.ldap_url,
            ldap_bind_username: value.ldap_bind_username,
            ldap_bind_password: value.ldap_bind_password.is_some(),
            ldap_group_search_base: value.ldap_group_search_base,
            ldap_user_search_base: value.ldap_user_search_base,
            ldap_user_obj_class: value.ldap_user_obj_class,
            ldap_group_obj_class: value.ldap_group_obj_class,
            ldap_username_attr: value.ldap_username_attr,
            ldap_group_member_attr: value.ldap_group_member_attr,
            ldap_groupname_attr: value.ldap_groupname_attr,
            ldap_member_attr: value.ldap_member_attr,
            ldap_use_starttls: value.ldap_use_starttls,
            ldap_tls_verify_cert: value.ldap_tls_verify_cert,
            ldap_sync_status: value.ldap_sync_status,
            ldap_enabled: value.ldap_enabled,
            ldap_sync_enabled: value.ldap_sync_enabled,
            ldap_is_authoritative: value.ldap_is_authoritative,
            ldap_uses_ad: value.ldap_uses_ad,
            ldap_sync_account_status: value.ldap_sync_account_status,
            ldap_disable_password_management: value.ldap_disable_password_management,
            ldap_sync_interval: value.ldap_sync_interval,
            ldap_user_auxiliary_obj_classes: value.ldap_user_auxiliary_obj_classes,
            ldap_user_rdn_attr: value.ldap_user_rdn_attr,
            ldap_sync_groups: value.ldap_sync_groups,
            ldap_remote_enrollment_enabled: value.ldap_remote_enrollment_enabled,
            ldap_remote_enrollment_send_invite: value.ldap_remote_enrollment_send_invite,
            ldap_enrollment_token_attr: value.ldap_enrollment_token_attr,
            openid_create_account: value.openid_create_account,
            openid_username_handling: value.openid_username_handling,
            license: value.license.is_some(),
            gateway_disconnect_notifications_enabled: value
                .gateway_disconnect_notifications_enabled,
            gateway_disconnect_notifications_inactivity_threshold: value
                .gateway_disconnect_notifications_inactivity_threshold,
            gateway_disconnect_notifications_reconnect_notification_enabled: value
                .gateway_disconnect_notifications_reconnect_notification_enabled,
            xguard_url: value.xguard_url,
            default_admin_group_name: value.default_admin_group_name,
            authentication_period_days: value.authentication_period_days,
            mfa_code_timeout_seconds: value.mfa_code_timeout_seconds,
            public_proxy_url: value.public_proxy_url,
            default_admin_id: value.default_admin_id,
            enable_stats_purge: value.enable_stats_purge,
            stats_purge_frequency_hours: value.stats_purge_frequency_hours,
            stats_purge_threshold_days: value.stats_purge_threshold_days,
            enrollment_token_timeout_hours: value.enrollment_token_timeout_hours,
            password_reset_token_timeout_hours: value.password_reset_token_timeout_hours,
            enrollment_session_timeout_minutes: value.enrollment_session_timeout_minutes,
            password_reset_session_timeout_minutes: value.password_reset_session_timeout_minutes,
        }
    }
}

#[derive(Serialize)]
pub struct GroupsBulkAssignedMetadata {
    pub users: Vec<UserNoSecrets>,
    pub groups: Vec<Group<Id>>,
}

#[derive(Serialize)]
pub struct GroupMetadata {
    pub group: Group<Id>,
}

#[derive(Serialize)]
pub struct GroupModifiedMetadata {
    pub before: Group<Id>,
    pub after: Group<Id>,
}

#[derive(Serialize)]
pub struct GroupAssignedMetadata {
    pub group: Group<Id>,
    pub user: UserNoSecrets,
}

#[derive(Serialize)]
pub struct GroupMembersModifiedMetadata {
    pub group: Group<Id>,
    pub added: Vec<UserNoSecrets>,
    pub removed: Vec<UserNoSecrets>,
}
#[derive(Serialize)]
pub struct WebHookNoSecrets {
    pub id: Id,
    pub url: String,
    pub description: String,
    pub token_set: bool,
    pub enabled: bool,
    pub on_user_created: bool,
    pub on_user_deleted: bool,
    pub on_user_modified: bool,
    pub on_hwkey_provision: bool,
}

impl From<WebHook<Id>> for WebHookNoSecrets {
    fn from(value: WebHook<Id>) -> Self {
        Self {
            id: value.id,
            url: value.url,
            description: value.description,
            token_set: !value.token.is_empty(),
            enabled: value.enabled,
            on_user_created: value.on_user_created,
            on_user_deleted: value.on_user_deleted,
            on_user_modified: value.on_user_modified,
            on_hwkey_provision: value.on_hwkey_provision,
        }
    }
}

#[derive(Serialize)]
pub struct WebHookMetadata {
    pub webhook: WebHookNoSecrets,
}

#[derive(Serialize)]
pub struct OpenIdProviderMetadata {
    pub provider: crate::sso::provider::OpenIdProvider,
}

#[derive(Serialize)]
pub struct DirectorySyncTestedMetadata {
    pub provider: String,
    pub success: bool,
}

#[derive(Serialize)]
pub struct DirectorySyncStartedMetadata {
    pub provider: String,
    pub dry_run: bool,
}

#[derive(Serialize)]
pub struct ActivityLogStreamMetadata {
    pub stream: crate::log_stream::ActivityLogStream,
}

#[derive(Serialize)]
pub struct ActivityLogStreamModifiedMetadata {
    pub before: crate::log_stream::ActivityLogStream,
    pub after: crate::log_stream::ActivityLogStream,
}

#[derive(Serialize)]
pub struct ApiTokenMetadata {
    pub owner: UserNoSecrets,
    pub token: xguard_common::db::models::ApiToken,
}

#[derive(Serialize)]
pub struct ApiTokenRenamedMetadata {
    pub owner: UserNoSecrets,
    pub token: xguard_common::db::models::ApiToken,
    pub old_name: String,
    pub new_name: String,
}

#[derive(Serialize)]
pub struct FirewallRuleMetadata {
    pub rule: xguard_common::firewall::FirewallRule,
}

#[derive(Serialize)]
pub struct SnatBindingMetadata {
    pub binding: xguard_common::firewall::SnatBinding,
}

#[derive(Serialize)]
pub struct SnatBindingModifiedMetadata {
    pub before: xguard_common::firewall::SnatBinding,
    pub after: xguard_common::firewall::SnatBinding,
}

#[derive(Serialize)]
pub struct FirewallRuleModifiedMetadata {
    pub before: xguard_common::firewall::FirewallRule,
    pub after: xguard_common::firewall::FirewallRule,
}

#[derive(Serialize)]
pub struct WebHookModifiedMetadata {
    pub before: WebHookNoSecrets,
    pub after: WebHookNoSecrets,
}

#[derive(Serialize)]
pub struct WebHookStateChangedMetadata {
    pub webhook: WebHookNoSecrets,
    pub enabled: bool,
}

#[derive(Serialize)]
pub struct AuthenticationKeyMetadata {
    pub key: AuthenticationKeyNoSecrets,
}

#[derive(Serialize)]
pub struct AuthenticationKeyNoSecrets {
    pub id: Id,
    pub yubikey_id: Option<Id>,
    pub name: Option<String>,
    pub user_id: Id,
    pub key_type: AuthenticationKeyType,
}

impl From<AuthenticationKey<Id>> for AuthenticationKeyNoSecrets {
    fn from(value: AuthenticationKey<Id>) -> Self {
        Self {
            id: value.id,
            yubikey_id: value.yubikey_id,
            name: value.name,
            user_id: value.user_id,
            key_type: value.key_type,
        }
    }
}

#[derive(Serialize)]
pub struct AuthenticationKeyRenamedMetadata {
    pub key: AuthenticationKeyNoSecrets,
    pub old_name: Option<String>,
    pub new_name: Option<String>,
}

#[derive(Serialize)]
pub struct PasswordChangedByAdminMetadata {
    pub user: UserNoSecrets,
}

#[derive(Serialize)]
pub struct PasswordResetMetadata {
    pub user: UserNoSecrets,
}

#[derive(Serialize)]
pub struct UserMfaDisabledMetadata {
    pub user: UserNoSecrets,
}

#[derive(Serialize)]
pub struct ClientConfigurationTokenMetadata {
    pub user: UserNoSecrets,
}

#[derive(Serialize)]
pub struct ProvisioningFileMetadata {
    pub user: UserNoSecrets,
    pub expires_at: NaiveDateTime,
}

#[derive(Serialize)]
pub struct ProxyModifiedMetadata {
    pub before: Proxy<Id>,
    pub after: Proxy<Id>,
}

#[derive(Serialize)]
pub struct ProxyDeletedMetadata {
    pub proxy: Proxy<Id>,
}

#[derive(Serialize)]
pub struct GatewayModifiedMetadata {
    pub before: Gateway<Id>,
    pub after: Gateway<Id>,
}

#[derive(Serialize)]
pub struct GatewayDeletedMetadata {
    pub gateway: Gateway<Id>,
}

#[derive(Serialize)]
pub struct ClientDeviceMetadata {
    pub device_id: Id,
    pub device_name: String,
}

#[derive(Serialize)]
pub struct OidcDirectorySyncUserMetadata {
    pub provider: String,
    pub user: UserNoSecrets,
}

#[derive(Serialize)]
pub struct OidcDirectorySyncGroupMetadata {
    pub provider: String,
    pub group: Group<Id>,
}

#[derive(Serialize)]
pub struct OidcDirectorySyncGroupMemberMetadata {
    pub provider: String,
    pub group: Group<Id>,
    pub user: UserNoSecrets,
}

#[derive(Serialize)]
pub struct ClientSettingsUpdateMetadata {
    pub before: xguard_common::db::models::client_settings::ClientSettingsInfo,
    pub after: xguard_common::db::models::client_settings::ClientSettingsInfo,
}

#[derive(Serialize)]
pub struct ClientDownloadsUpdateMetadata {
    pub before: xguard_common::db::models::client_downloads::ClientDownloadSettings,
    pub after: xguard_common::db::models::client_downloads::ClientDownloadSettings,
}

#[derive(Serialize)]
pub struct DeviceLimitsUpdateMetadata {
    pub before: xguard_common::db::models::device_limit::DeviceLimitSettings,
    pub after: xguard_common::db::models::device_limit::DeviceLimitSettings,
}

#[derive(Serialize)]
pub struct GroupDeviceLimitUpdateMetadata {
    pub group_id: Id,
    pub group_name: String,
    pub before: xguard_common::db::models::device_limit::DeviceLimitOverride,
    pub after: xguard_common::db::models::device_limit::DeviceLimitOverride,
}

#[derive(Serialize)]
pub struct UserDeviceLimitUpdateMetadata {
    pub user_id: Id,
    pub username: String,
    pub before: xguard_common::db::models::device_limit::DeviceLimitOverride,
    pub after: xguard_common::db::models::device_limit::DeviceLimitOverride,
}

#[derive(Serialize)]
pub struct LocationGroupMtusMetadata {
    pub location_id: Id,
    pub location_name: String,
    pub before: Vec<xguard_common::db::models::wireguard::GroupClientMtu>,
    pub after: Vec<xguard_common::db::models::wireguard::GroupClientMtu>,
}

#[derive(Serialize)]
pub struct LocationAclAllowedIpsMetadata {
    pub location_id: Id,
    pub location_name: String,
    pub enabled: bool,
}

#[derive(Serialize)]
pub struct DevicePostureMetadata {
    pub posture: crate::posture::policy::ApiDevicePosture,
}

#[derive(Serialize)]
pub struct DevicePostureModifiedMetadata {
    pub before: crate::posture::policy::ApiDevicePosture,
    pub after: crate::posture::policy::ApiDevicePosture,
}

#[derive(Serialize)]
pub struct DevicePostureDuplicatedMetadata {
    pub original: crate::posture::policy::ApiDevicePosture,
    pub duplicate: crate::posture::policy::ApiDevicePosture,
}

#[derive(Serialize)]
pub struct DevicePostureLocationsMetadata {
    pub posture_id: Id,
    pub posture_name: String,
    pub location_ids: Vec<Id>,
}

#[derive(Serialize)]
pub struct LocationPosturesMetadata {
    pub location_id: Id,
    pub location_name: String,
    pub posture_ids: Vec<Id>,
}

/// A posture evaluation of a connecting device. `facts` is what the client reported.
#[derive(Serialize)]
pub struct DevicePostureCheckMetadata {
    pub location: WireguardNetwork<Id>,
    pub device: Device<Id>,
    pub facts: Option<crate::posture::PostureFacts>,
    pub failed_checks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_key_fingerprint: Option<String>,
}

/// Continuous posture: a connected device's compliance changed. `action` is what Core did
/// (`alert`, `disconnect` or `quarantine`); it is absent when the device complies again.
#[derive(Serialize)]
pub struct DevicePostureComplianceMetadata {
    pub location: WireguardNetwork<Id>,
    pub device: Device<Id>,
    pub compliant: bool,
    pub failed_checks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<xguard_common::db::models::device_posture::PostureAction>,
    pub reports_stopped: bool,
    pub quarantine_lifted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub facts: Option<crate::posture::PostureFacts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_key_fingerprint: Option<String>,
}

/// Continuous posture: a forbidden process ran on a connected device of an `alert` location,
/// so Core disconnected it (`configured_action` is what the policies chose).
#[derive(Serialize)]
pub struct DevicePostureForbiddenProcessMetadata {
    pub location: WireguardNetwork<Id>,
    pub device: Device<Id>,
    pub processes: Vec<String>,
    pub configured_action: xguard_common::db::models::device_posture::PostureAction,
    pub action: xguard_common::db::models::device_posture::PostureAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_key_fingerprint: Option<String>,
}

/// Hardware-bound P-256 identity key registered for a device.
#[derive(Serialize)]
pub struct DeviceHardwareKeyRegisteredMetadata {
    pub device: Device<Id>,
    pub fingerprint: String,
    pub backing: xguard_common::db::models::device_hardware_key::HardwareKeyBacking,
    pub attestation_status:
        xguard_common::db::models::device_hardware_key::HardwareKeyAttestationStatus,
    /// The key this one replaced (rotation signed by the old key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_fingerprint: Option<String>,
}

/// Hardware-bound device key signature verification failed during connect, MFA start, or report.
#[derive(Serialize)]
pub struct DeviceHardwareKeySignatureFailedMetadata {
    pub device: Device<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<WireguardNetwork<Id>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
    pub reason: String,
}

/// Admin revoked a device's hardware-bound identity key.
#[derive(Serialize)]
pub struct DeviceHardwareKeyRevokedMetadata {
    pub device: Device<Id>,
    pub fingerprint: String,
    pub backing: xguard_common::db::models::device_hardware_key::HardwareKeyBacking,
}

/// An admin lifted a device's continuous-posture quarantine in a location.
#[derive(Serialize)]
pub struct DevicePostureQuarantineMetadata {
    pub location: WireguardNetwork<Id>,
    pub device: Device<Id>,
}

#[derive(Serialize)]
pub struct SmtpOAuthConnectedMetadata {
    pub provider: String,
    pub sender: String,
}
