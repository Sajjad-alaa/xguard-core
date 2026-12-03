import type { MigrationWizardStepValue } from '../../pages/MigrationWizardPage/types';
import type {
  ActivityLogEventTypeValue,
  ActivityLogModuleValue,
} from './activity-log-types';

export type Resource = object & { id: number };

export type CheckResource = 'email' | 'username';

export interface CheckReservedParams {
  resource: CheckResource;
  value: string;
}

export interface CheckReservedResponse {
  available: boolean;
}

export type ResourceById<T extends object> = {
  [id: number]: T | undefined;
};

export interface ResourceDisplay {
  id: number;
  display: string;
}

export interface MigrationWizardLocationState {
  locations: number[];
  current_location: number;
}
export interface MigrationWizardProxyUrl {
  domain: string;
  port: number;
}

export interface MigrationWizardApiState {
  current_step: MigrationWizardStepValue;
  location_state: MigrationWizardLocationState | null;
  proxy_url: MigrationWizardProxyUrl | null;
}

export interface MigrationWizardStateResponse extends MigrationWizardApiState {
  ldap_migration_required: boolean;
}

export interface LdapMigrationRepairResponse {
  found: number;
  migrated: number;
  logs: string[];
}

export interface SessionInfo {
  authorized: boolean;
  is_admin: boolean;
  // if it's not null then wizard is in progress / complete = false
  active_wizard: ActiveWizardValue | null;
  username: string | null;
}

export interface GatewayTokenResponse {
  grpc_url: string;
  token: string;
}

export interface CreateCARequest {
  common_name: string;
  email: string;
  validity_period_years: number;
}

export interface GetCAResponse {
  ca_cert_pem: string;
  subject_common_name: string;
  not_before: string;
  not_after: string;
  valid_for_days: number;
  ca_expiry?: string | null;
  subject_email?: string | null;
}

export const CoreCertSource = {
  None: 'None',
  SelfSigned: 'SelfSigned',
  Custom: 'Custom',
} as const;
export type CoreCertSourceValue = (typeof CoreCertSource)[keyof typeof CoreCertSource];

export const EdgeCertSource = {
  None: 'None',
  SelfSigned: 'SelfSigned',
  LetsEncrypt: 'LetsEncrypt',
  Custom: 'Custom',
} as const;
export type EdgeCertSourceValue = (typeof EdgeCertSource)[keyof typeof EdgeCertSource];

export interface GetCertsResponse {
  core_http_cert_source: CoreCertSourceValue;
  core_http_cert_expiry: string | null;
  core_http_cert_domain: string | null;
  proxy_http_cert_source: EdgeCertSourceValue;
  proxy_http_cert_expiry: string | null;
  proxy_http_cert_domain: string | null;
}

export interface UploadCARequest {
  cert_file: string;
}

export interface CreateAdminRequest {
  first_name: string;
  last_name: string;
  username: string;
  email: string;
  password: string;
  /** The setup code from the Core log; sent as a header, never stored. */
  setup_code: string;
}

export interface SetGeneralConfigRequest {
  default_admin_group_name: string;
  default_authentication: number;
  default_mfa_code_lifetime: number;
  admin_username: string;
}

export interface MigrationGeneralConfigRequest {
  xguard_url: string;
  default_mfa_code_lifetime: number;
  public_proxy_url: string;
}

export type InternalSslType = 'none' | 'xguard_ca' | 'own_cert';

export interface SetAutoAdoptionInternalUrlSettingsRequest {
  xguard_url: string;
  ssl_type: InternalSslType;
  cert_pem?: string;
  key_pem?: string;
}

export interface CertInfo {
  common_name: string;
  valid_for_days: number;
  not_before: string;
  not_after: string;
}

export interface SetAutoAdoptionInternalUrlSettingsResponse {
  cert_info: CertInfo | null;
}

export interface SetCoreInternalUrlSettingsRequest {
  ssl_type: InternalSslType;
  cert_pem?: string;
  key_pem?: string;
}

export interface SetCoreInternalUrlSettingsResponse {
  cert_info: CertInfo | null;
}

export interface SetEdgeExternalUrlSettingsRequest {
  ssl_type: ExternalSslType;
  cert_pem?: string;
  key_pem?: string;
}

export interface SetEdgeExternalUrlSettingsResponse {
  cert_info: CertInfo | null;
}

export interface SetAutoAdoptionExternalUrlSettingsRequest {
  public_proxy_url: string;
  ssl_type: ExternalSslType;
  cert_pem?: string;
  key_pem?: string;
}

export type ExternalSslType = 'none' | 'lets_encrypt' | 'xguard_ca' | 'own_cert';

export interface SetAutoAdoptionExternalUrlSettingsResponse {
  cert_info: CertInfo | null;
}

export interface GetExternalSslInfoResponse {
  ca_cert_pem: string | null;
}

export interface GetInternalSslInfoResponse {
  ca_cert_pem: string | null;
}

export interface SetAutoAdoptionVpnSettingsRequest {
  vpn_public_ip: string;
  vpn_wireguard_port: number;
  vpn_gateway_address: string;
  vpn_allowed_ips: string;
  vpn_dns_server_ip: string;
}

export interface SetAutoAdoptionMfaSettingsRequest {
  mfa_enabled: boolean;
}

export interface ValidateDeviceIpsRequest {
  ips: string[];
  locationId: number;
  deviceId?: number;
}

export interface IpValidation {
  valid: boolean;
  available: boolean;
}
export interface AvailableLocationIP {
  ip: string;
  network_part: string;
  modifiable_part: string;
  network_prefix: string;
}

export type AvailableLocationIpResponse = AvailableLocationIP[];

export interface DeviceIps {
  device_id: number;
  device_name: string;
  wireguard_ips: AvailableLocationIP[];
}

export interface LocationDevices {
  location_id: number;
  location_name: string;
  devices: DeviceIps[];
}

export interface LocationDevicesResponse {
  locations: LocationDevices[];
}

export interface DeviceLocationIp {
  location_id: number;
  location_name: string;
  wireguard_ips: AvailableLocationIP[];
}

export interface DeviceLocationIpsResponse {
  locations: DeviceLocationIp[];
}

export interface StaticIpAssignment {
  device_id: number;
  location_id: number;
  ips: string[];
}

export type AssignStaticIpsRequest = StaticIpAssignment[];

export interface ValidateIpAssignmentRequest {
  device_id: number;
  ip: string;
  location: number;
}

export type AddUsersToGroupsRequest = {
  groups: string[];
  users: number[];
};
export interface GroupInfo {
  id: number;
  name: string;
  members: string[];
  vpn_locations: string[];
  is_admin: boolean;
}

export interface EditGroupRequest extends CreateGroupRequest {
  id: number;
}

export interface CreateGroupRequest {
  name: string;
  members?: string[];
  is_admin: boolean;
}

export const UserMfaMethod = {
  None: 'none',
  OneTimePassword: 'OneTimePassword',
  Email: 'Email',
  Webauthn: 'Webauthn',
  Radius: 'Radius',
} as const;

export type UserMfaMethodValue = (typeof UserMfaMethod)[keyof typeof UserMfaMethod];

export interface OAuth2AuthorizedApps {
  oauth2client_id: number;
  oauth2client_name: string;
}

export interface User {
  id: number;
  username: string;
  first_name: string;
  last_name: string;
  name: string;
  mfa_method: UserMfaMethodValue;
  mfa_enabled: boolean;
  totp_enabled: boolean;
  email_mfa_enabled: boolean;
  email: string;
  groups: string[];
  is_active: boolean;
  enrolled: boolean;
  is_admin: boolean;
  ldap_pass_requires_change: boolean;
  password_management_disabled: boolean;
  phone: string | null;
  authorized_apps?: OAuth2AuthorizedApps[];
  devices: Device[];
  has_non_mfa_location_access: boolean;
  has_non_posture_location_access: boolean;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface LoginMfaResponse {
  mfa_method: UserMfaMethodValue;
  totp_available: boolean;
  webauthn_available: boolean;
  email_available: boolean;
  radius_available?: boolean;
}

export interface RadiusChallengeResponse {
  status: 'challenge';
  message: string;
  push: boolean;
  poll_interval_secs: number;
}

export type RadiusUsernameFormat = 'username' | 'email';

export interface RadiusSettings {
  enabled: boolean;
  web_login_enabled: boolean;
  vpn_mfa_enabled: boolean;
  primary_host: string;
  primary_port: number;
  primary_secret_set: boolean;
  secondary_host: string | null;
  secondary_port: number;
  secondary_secret_set: boolean;
  timeout_secs: number;
  retries: number;
  nas_identifier: string;
  nas_ip_address: string | null;
  username_format: RadiusUsernameFormat;
  push_enabled: boolean;
  push_poll_interval_secs: number;
}

export interface UpdateRadiusSettingsPayload {
  enabled: boolean;
  web_login_enabled: boolean;
  vpn_mfa_enabled: boolean;
  primary_host: string;
  primary_port: number;
  primary_secret?: string;
  secondary_host?: string | null;
  secondary_port: number;
  secondary_secret?: string;
  clear_secondary_secret?: boolean;
  timeout_secs: number;
  retries: number;
  nas_identifier: string;
  nas_ip_address?: string | null;
  username_format: RadiusUsernameFormat;
  push_enabled: boolean;
  push_poll_interval_secs: number;
}

export interface TestRadiusPayload {
  username: string;
  password: string;
  primary_host?: string;
  primary_port?: number;
  primary_secret?: string;
  secondary_host?: string;
  secondary_port?: number;
  secondary_secret?: string;
  timeout_secs?: number;
  retries?: number;
  nas_identifier?: string;
  nas_ip_address?: string;
}

export interface TestRadiusResponse {
  decision: 'accept' | 'reject' | 'challenge';
  reply_message: string | null;
  challenge: boolean;
}

export interface LoginResponseBasic {
  url?: string;
  user?: User;
}

export interface MfaCompleteResponse {
  user: User;
  url?: string;
}

export type LoginResponse = LoginResponseBasic | LoginMfaResponse;

export interface DeviceNetworkInfo {
  device_wireguard_ips: string[];
  is_active: boolean;
  network_gateway_ip: string;
  network_id: number;
  network_name: string;
  last_connected_at?: string;
  last_connected_ip?: string;
  mfa_enabled: boolean;
}

export interface Device {
  id: number;
  user_id: number;
  name: string;
  wireguard_pubkey: string;
  created: string;
  networks: DeviceNetworkInfo[];
}

export const AuthenticatorKind = {
  Hardware: 'hardware',
  Unknown: 'unknown',
} as const;

export type AuthenticatorKindValue =
  (typeof AuthenticatorKind)[keyof typeof AuthenticatorKind];

export const RegistrationSource = {
  Core: 'core',
  Desktop: 'desktop',
  Mobile: 'mobile',
} as const;

export type RegistrationSourceValue =
  (typeof RegistrationSource)[keyof typeof RegistrationSource];

export interface SecurityKey {
  id: number;
  name: string;
  authenticator_name: string | null;
  authenticator_kind: AuthenticatorKindValue;
  registration_source: RegistrationSourceValue;
}

export type UserProfileResponse = {
  user: User;
  devices: Device[];
  security_keys: SecurityKey[];
  biometric_enabled_devices: number[];
};

export interface UserDevice extends Device {
  biometry_enabled: boolean;
  hardware_key?: DeviceHardwareKeyView | null;
}

export interface UserProfile {
  user: User;
  devices: UserDevice[];
  security_keys: SecurityKey[];
}

export interface UserChangePasswordRequest {
  new_password: string;
  old_password: string;
}

export interface AdminChangeUserPasswordRequest {
  new_password: string;
  username: string;
}

export interface TotpInitResponse {
  secret: string;
}

export interface EnableMfaMethodResponse {
  codes?: string[];
}

export interface MfaFinishResponse {
  url?: string;
  user?: User;
}

export const WebErrorCode = {
  NetworkFull: 'network_full',
  UserGroupsNotSynced: 'user_groups_not_synced',
  LicenseLimitReached: 'license_limit_reached',
  DeviceLimitReached: 'device_limit_reached',
  CertMissingCertPem: 'cert_missing_cert_pem',
  CertMissingKeyPem: 'cert_missing_key_pem',
  CertInvalidCertOrKey: 'cert_invalid_cert_or_key',
  CertInvalidValidityPeriod: 'cert_invalid_validity_period',
  CertExpired: 'cert_expired',
  CertNotYetValid: 'cert_not_yet_valid',
  CertParseError: 'cert_parse_error',
  SmtpNotConfigured: 'smtp_not_configured',
  MailSendFailed: 'mail_send_failed',
} as const;

export type WebErrorCode = (typeof WebErrorCode)[keyof typeof WebErrorCode];

export type ApiErrorMessageKey = `api_error_${WebErrorCode}`;

export interface ApiError {
  msg?: string;
  message?: string;
  code?: WebErrorCode;
}

export interface LdapInfo {
  enabled: boolean;
  ad: boolean;
}

export interface ApplicationInfo {
  version: string | null;
  network_present: boolean;
  smtp_enabled: boolean;
  external_openid_enabled: boolean;
  ldap_info: LdapInfo;
}

export interface VersionResponse {
  version: string;
}

export interface UpdateInfo {
  version: string;
  release_date: string;
  release_notes_url: string;
  update_url: string;
  critical: boolean;
  notes: string;
}

export type PublicKeyCredentialJSON = ReturnType<PublicKeyCredential['toJSON']>;

export interface WebauthnRegisterStartResponse {
  publicKey: PublicKeyCredentialCreationOptionsJSON;
}

export interface WebauthnRegisterFinishRequest {
  name: string;
  rpkc: PublicKeyCredentialJSON;
}

export interface WebauthnLoginStartResponse {
  publicKey: PublicKeyCredentialRequestOptionsJSON;
}

export interface StartEnrollmentRequest {
  username: string;
  send_enrollment_notification: boolean;
  email?: string;
}

export interface StartEnrollmentResponse {
  enrollment_url: string;
  enrollment_token: string;
}

export interface CreateProvisioningFileRequest {
  username: string;
  /** Hours the single-use enrollment token stays valid (1-168, default 24). */
  valid_hours?: number;
}

/** Desktop client provisioning file, deployed as `provisioning.json`. */
export interface ProvisioningFile {
  version: number;
  instance_name: string;
  enrollment_url: string;
  enrollment_token: string;
  expires_at: string;
  username: string;
}

export interface BulkStartEnrollmentRequest {
  users: number[];
  send_enrollment_notification: boolean;
}

export interface BulkStartEnrollmentResponse {
  started: number;
  skipped: number;
}

export interface BulkStoreEnrollmentTokenLdapResponse {
  stored: number;
  skipped: number;
  failed: number;
}

export interface AddDeviceRequest {
  username: string;
  name: string;
  wireguard_pubkey: string;
}

export interface AddDeviceResponseConfig {
  network_id: number;
  network_name: string;
  config: string;
  mfa_enabled: boolean;
  /** @deprecated Legacy derived mode; absent when the location's flows have no legacy
   * equivalent, which includes locations with no flows. Use `mfa_enabled` instead. */
  location_mfa_mode?: LocationMfaModeValue;
  posture_check_required: boolean;
}

export interface AddDeviceResponse {
  device: Omit<Device, 'networks'>;
  configs: AddDeviceResponseConfig[];
}

export const AuthKeyType = {
  SSH: 'ssh',
  GPG: 'gpg',
} as const;

export type AuthKeyTypeValue = (typeof AuthKeyType)[keyof typeof AuthKeyType];

export interface AddAuthKeyRequest {
  username: string;
  name: string;
  key: string;
  key_type: string;
}

export interface RenameAuthKeyRequest {
  id: number;
  username: string;
  name: string;
}

export interface DeleteAuthKeyRequest {
  username: string;
  id: number;
}

export interface AuthKey {
  id: number;
  user_id: number;
  key: string;
  key_type: AuthKeyTypeValue;
  // name is null when key was made by provisioning an yubikey
  name: string | null;
  yubikey_id: number | null;
  yubikey_name: string | null;
  yubikey_serial: string | null;
}

export interface OpenIdAuthInfo {
  url: string;
  button_display_name?: string | null;
  provider_kind: OpenIdProviderKindValue;
}

/** Directory sync settings of the provider; secrets only say whether they are set. */
export interface DirectorySyncSettings {
  directory_sync_enabled: boolean;
  directory_sync_interval: number;
  directory_sync_user_behavior: DirectorySyncBehaviorValue;
  directory_sync_admin_behavior: DirectorySyncBehaviorValue;
  directory_sync_target: DirectorySyncTargetValue;
  directory_sync_group_match: string[];
  directory_sync_user_groups: string[];
  prefetch_users: boolean;
  admin_email: string | null;
  google_service_account_email: string | null;
  google_service_account_key_set: boolean;
  okta_dirsync_client_id: string | null;
  okta_private_jwk_set: boolean;
  jumpcloud_api_key_set: boolean;
}

/** The external OpenID provider; the client secret is never returned. */
export interface ExternalOpenIdProvider extends Partial<DirectorySyncSettings> {
  id: number;
  kind: OpenIdProviderKindValue;
  issuer: string;
  client_id: string;
  enabled: boolean;
  display_name: string | null;
  disable_password_management: boolean;
  client_secret_set: boolean;
}

export interface ExternalOpenIdProviderInput {
  kind: OpenIdProviderKindValue;
  issuer: string;
  client_id: string;
  /** Leave it out to keep the stored secret. */
  client_secret?: string;
  enabled: boolean;
  display_name: string | null;
  disable_password_management: boolean;
  directory_sync_enabled?: boolean;
  directory_sync_interval?: number;
  directory_sync_user_behavior?: DirectorySyncBehaviorValue;
  directory_sync_admin_behavior?: DirectorySyncBehaviorValue;
  directory_sync_target?: DirectorySyncTargetValue;
  directory_sync_group_match?: string[];
  directory_sync_user_groups?: string[];
  prefetch_users?: boolean;
  admin_email?: string | null;
  google_service_account_email?: string | null;
  /** The JSON key file or PEM key; leave it out to keep the stored one. */
  google_service_account_key?: string;
  okta_dirsync_client_id?: string | null;
  /** Leave it out to keep the stored key. */
  okta_private_jwk?: string;
  /** Leave it out to keep the stored key. */
  jumpcloud_api_key?: string;
}

export interface DirectorySyncAccountChange {
  username: string;
  reason: string;
}

export interface DirectorySyncPlan {
  link_users: { username: string; external_id: string }[];
  create_users: {
    username: string;
    email: string;
    first_name: string;
    last_name: string;
    external_id: string;
  }[];
  update_users: {
    username: string;
    first_name: string;
    last_name: string;
    email: string;
  }[];
  enable_users: DirectorySyncAccountChange[];
  disable_users: DirectorySyncAccountChange[];
  delete_users: DirectorySyncAccountChange[];
  create_groups: string[];
  add_members: LdapMembership[];
  remove_members: LdapMembership[];
  skipped: string[];
  stats: {
    directory_users: number;
    directory_users_in_scope: number;
    directory_groups: number;
    synced_groups: number;
    matched_users: number;
    linked_users: number;
  };
}

export interface DirectorySyncReport {
  plan: DirectorySyncPlan;
  applied: boolean;
  errors: string[];
}

export interface DirectorySyncConnectionTest {
  users: number;
  groups: number;
}

export interface DirectorySyncStatus {
  enabled: boolean;
  last_run: {
    finished: string;
    success: boolean;
    message: string | null;
    changes: number;
  } | null;
}

export interface LdapMembership {
  group: string;
  username: string;
}

export interface LdapStatusChange {
  username: string;
  active: boolean;
}

/** The changes a directory sync makes; see `crates/xguard_core/src/directory/plan.rs`. */
export interface LdapSyncPlan {
  create_local: string[];
  update_local: string[];
  delete_local: string[];
  local_status: LdapStatusChange[];
  create_local_groups: string[];
  add_local_members: LdapMembership[];
  remove_local_members: LdapMembership[];
  create_remote: string[];
  update_remote: string[];
  delete_remote: string[];
  remote_status: LdapStatusChange[];
  create_remote_groups: string[];
  add_remote_members: LdapMembership[];
  remove_remote_members: LdapMembership[];
  skipped: string[];
}

export interface LdapSyncReport {
  plan: LdapSyncPlan;
  applied: boolean;
  errors: string[];
}

export interface LdapConnectionTest {
  users: number;
  groups: number;
}

export interface LdapSyncRequest {
  dry_run?: boolean;
  confirm_deletions?: boolean;
}

export interface AddApiTokenRequest {
  username: string;
  name: string;
  /** Days until the token expires; null for a token that never expires. */
  expires_in_days: number | null;
  read_only: boolean;
}

export interface AddApiTokenResponse {
  /** The token itself. It is returned only once. */
  token: string;
  api_token: ApiToken;
}

export interface ApiToken {
  id: number;
  user_id: number;
  name: string;
  /** The start of the token, such as xgt_AbCd, for telling tokens apart. */
  hint: string;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  last_used_ip: string | null;
  read_only: boolean;
}

export interface RenameApiTokenRequest {
  id: number;
  name: string;
  username: string;
}

export interface DeleteApiTokenRequest {
  id: number;
  username: string;
}

export interface AddUserRequest {
  username: string;
  email: string;
  last_name: string;
  first_name: string;
  password?: string;
  phone?: string;
}

export interface ChangeAccountActiveRequest {
  username: string;
  active: boolean;
}

export interface OpenIdClient {
  id: string;
  name: string;
  client_id: string;
  client_secret: string;
  redirect_uri: string[];
  scope: OpenIdClientScopeValue[];
  enabled: boolean;
}

export type AddOpenIdClient = Omit<OpenIdClient, 'id' | 'client_id' | 'client_secret'>;

export interface EditOpenIdClientActiveStateRequest {
  client_id: string;
  enabled: boolean;
}

export const OpenIdClientScope = {
  OpenId: 'openid',
  Groups: 'groups',
  Email: 'email',
  Profile: 'profile',
  Phone: 'phone',
} as const;

export type OpenIdClientScopeValue =
  (typeof OpenIdClientScope)[keyof typeof OpenIdClientScope];

export interface Webhook {
  id: number;
  url: string;
  description: string;
  token: string;
  enabled: boolean;
  on_user_created: boolean;
  on_user_deleted: boolean;
  on_user_modified: boolean;
  on_hwkey_provision: boolean;
}

export type AddWebhookRequest = Omit<Webhook, 'id'>;

export interface ChangeWebhookStateRequest {
  id: number;
  enabled: boolean;
}

export interface NetworkDevice {
  id: number;
  name: string;
  assigned_ips: string[];
  description?: string;
  added_by: string;
  added_date: string;
  configured: boolean;
  // when configured is false this will be empty
  wireguard_pubkey?: string;
  location: {
    id: number;
    name: string;
  };
  split_ips: [
    {
      network_part: string;
      modifiable_part: string;
      network_prefix: string;
    },
  ];
}

export const LocationMfaMode = {
  Disabled: 'disabled',
  Internal: 'internal',
  External: 'external',
} as const;

export type LocationMfaModeValue = (typeof LocationMfaMode)[keyof typeof LocationMfaMode];

export type DeviceConfigResponse = {
  address: string;
  allowed_ips: string[];
  config: string;
  endpoint: string;
  keepalive_interval: number;
  network_id: number;
  network_name: string;
  pubkey: string;
  mfa_enabled: boolean;
  /** @deprecated Legacy derived mode; absent when the location's flows have no legacy
   * equivalent, which includes locations with no flows. Use `mfa_enabled` instead. */
  location_mfa_mode?: LocationMfaModeValue;
};

export type AddNetworkDeviceResponse = {
  config: DeviceConfigResponse;
  device: NetworkDevice;
};

export type EditNetworkDeviceRequest = {
  id: number;
  assigned_ips: string[];
  description?: string;
  name: string;
};

export interface AddNetworkDeviceRequest {
  name: string;
  location_id: number;
  assigned_ips: string[];
  wireguard_pubkey?: string | null;
  description?: string | null;
}

export interface NetworkLocation {
  id: number;
  name: string;
  address: string[];
  port: number;
  endpoint: string;
  gateways: GatewayInfo[];
  allowed_ips: string[];
  allow_all_groups: boolean;
  allowed_groups: string[];
  dns: string | null;
  keepalive_interval: number;
  mtu: number;
  fwmark: number;
  client_mtu: number | null;
  peer_disconnect_threshold: number;
  acl_enabled: boolean;
  acl_default_allow: boolean;
  allowed_ips_from_acl: boolean;
  mfa_enabled: boolean;
  service_location_mode: LocationServiceModeValue;
  has_devices: boolean;
  posture_checks?: number[];
  group_client_mtus: GroupClientMtu[];
}

// Client MTU for members of the listed groups.
export interface GroupClientMtu {
  client_mtu: number;
  group_ids: number[];
}

export interface EditNetworkLocation
  extends Omit<
    NetworkLocation,
    | 'gateways'
    | 'connected_at'
    | 'id'
    | 'connected'
    | 'allowed_ips'
    | 'address'
    | 'has_devices'
    | 'posture_checks'
  > {
  allowed_ips: string;
  address: string;
  posture_checks: number[];
  mfa_flows: MfaFlowAssignment[];
}

// Group MTU overrides are configured only after the location exists.
export type AddNetworkLocation = Omit<EditNetworkLocation, 'group_client_mtus'>;

export interface EditNetworkLocationRequest {
  id: number;
  data: EditNetworkLocation;
}

export interface TransferStats {
  collected_at: string;
  download: number;
  upload: number;
}

export interface LocationStats {
  active_users: number;
  active_user_devices: number;
  active_network_devices: number;
  current_active_users: number;
  current_active_user_devices: number;
  current_active_network_devices: number;
  upload: number;
  download: number;
  transfer_series: TransferStats[];
}

export interface LocationStatsRequest {
  id: number;
  // filter param
  from?: number;
}

export type LocationConnectedUsersRequest = LocationStatsRequest & PaginationParams;

export type LocationConnectedNetworkDevicesRequest = LocationStatsRequest &
  PaginationParams;

export interface DeleteGatewayRequest {
  networkId: number | string;
  gatewayId: number | string;
}

export interface DeviceStats {
  connected_at: string;
  id: number;
  name: string;
  public_ip: string;
  wireguard_ips: string[];
  stats: TransferStats[];
}

export interface LocationUserDeviceStats {
  user: User;
  devices: DeviceStats[];
}

export interface LocationDevicesStats {
  user_devices: LocationUserDeviceStats[];
  network_devices: DeviceStats[];
}

export interface LocationConnectedUser {
  user_id: number;
  first_name: string;
  last_name: string;
  full_name: string;
  connected_devices_count: number;
  public_ip: string;
  vpn_ips: string[];
  connected_at: string;
  total_upload: number;
  total_download: number;
  stats: TransferStats[];
}

export interface LocationConnectedNetworkDevice {
  device_id: number;
  device_name: string;
  public_ip: string;
  vpn_ips: string[];
  connected_at: string;
  total_upload: number;
  total_download: number;
  stats: TransferStats[];
}

export interface LocationConnectedUserDevicesRequest {
  locationId: number;
  userId: number;
  from?: number;
}

export interface LocationConnectedUserDevice {
  device_id: number;
  device_name: string;
  public_ip: string;
  vpn_ips: string[];
  connected_at: string;
  total_upload: number;
  total_download: number;
  stats: TransferStats[];
}

export const LocationServiceMode = {
  Disabled: 'disabled',
  Prelogon: 'prelogon',
  Alwayson: 'alwayson',
} as const;

export type LocationServiceModeValue =
  (typeof LocationServiceMode)[keyof typeof LocationServiceMode];

export const ClientTrafficPolicy = {
  None: 'none',
  DisableAllTraffic: 'disable_all_traffic',
  ForceAllTraffic: 'force_all_traffic',
} as const;

export type ClientTrafficPolicyValue =
  (typeof ClientTrafficPolicy)[keyof typeof ClientTrafficPolicy];

export interface GroupClientTrafficPolicies {
  none: number[];
  disable_all_traffic: number[];
  force_all_traffic: number[];
}

/** Instance-wide client and device settings (`/api/v1/client_settings`). Group overrides are
 * only filled in for admins. */
export interface SettingsEnterprise {
  admin_device_management: boolean;
  client_traffic_policy: ClientTrafficPolicyValue;
  only_client_activation: boolean;
  display_download_step: boolean;
  display_password_reset: boolean;
  disable_tunnels: boolean;
  group_client_traffic_policies: GroupClientTrafficPolicies;
}

export type ClientSettings = SettingsEnterprise;

/** A partial update; `group_client_traffic_policies` replaces every group override. */
export type ClientSettingsPatch = Partial<ClientSettings>;

/** How required AV/EDR agents in an OS rule are matched against reported agents. */
export type EdrMatchMode = 'all' | 'any' | 'any_catalog';

/** Admin-defined custom posture condition kind (`facts_revision >= 4`). */
export type CustomCheckKind =
  | 'process'
  | 'file_exists'
  | 'file_hash'
  | 'file_version'
  | 'registry'
  | 'service'
  | 'application'
  | 'config_profile';

export type CustomCheckExpect = 'present' | 'absent';
export type GroupLogic = 'all' | 'any';
export type RegistryOperator = 'exists' | 'equals' | 'contains' | 'at_least';
export type ServiceState = 'installed' | 'running';

export interface CustomCheckCondition {
  id?: string;
  kind: CustomCheckKind;
  expect?: CustomCheckExpect;
  label?: string | null;
  name?: string | null;
  path?: string | null;
  signer?: string | null;
  sha256?: string | null;
  min_version?: string | null;
  registry_value_name?: string | null;
  registry_op?: RegistryOperator | null;
  registry_expected?: string | null;
  service_state?: ServiceState | null;
  profile_id?: string | null;
}

export interface CustomCheckGroup {
  id: string;
  logic: GroupLogic;
  conditions: CustomCheckCondition[];
}

/** Enterprise probe settings of a Windows, macOS or Linux rule (facts revision 3+). */
export interface DesktopProbeRule {
  /** Named EDR agents (IDs from the catalog) that must run, signed by their vendor. */
  required_edr_agents?: string[];
  edr_match_mode?: EdrMatchMode;
  custom_check_groups?: CustomCheckGroup[];
  trust_anchor_required?: boolean | null;
  mdm_enrolled_required?: boolean | null;
  /** Expected management server host; needs `mdm_enrolled_required`. */
  mdm_server_host?: string | null;
  client_integrity_required?: boolean | null;
  no_debugger_required?: boolean | null;
  ip_forwarding_disabled_required?: boolean | null;
  /** Expected directory domain; needs `ad_domain_joined_required`. */
  ad_domain_name?: string | null;
}

/** Where a device's P-256 identity key is stored. */
export type HardwareKeyBacking =
  | 'software'
  | 'tee'
  | 'tpm'
  | 'secure_enclave'
  | 'strongbox';

export type HardwareKeyAttestationStatus = 'reported' | 'verified' | 'failed';

export interface DeviceHardwareKeyView {
  fingerprint: string;
  backing: HardwareKeyBacking;
  attestation_status: HardwareKeyAttestationStatus;
  attestation_format: string | null;
  registered_at: string;
  last_verified_at: string | null;
  revoked_at: string | null;
}

/** Requirements for one operating system. Versions are dotted numbers such as `14.5`. */
export type ApiDevicePostureOsRule =
  | ({
      os_type: 'windows';
      min_os_version: string | null;
      disk_encryption_required: boolean | null;
      firewall_required: boolean | null;
      screen_lock_required: boolean | null;
      antivirus_required: boolean | null;
      ad_domain_joined_required: boolean | null;
      windows_security_update_max_age: number | null;
      windows_security_center_required?: boolean;
      defender_realtime_required?: boolean;
      defender_signature_max_age_days?: number | null;
      hardware_key_min_backing?: HardwareKeyBacking | null;
      hardware_key_attestation_required?: boolean | null;
    } & DesktopProbeRule)
  | ({
      os_type: 'macos';
      min_os_version: string | null;
      disk_encryption_required: boolean | null;
      firewall_required: boolean | null;
      screen_lock_required: boolean | null;
      device_integrity_required: boolean | null;
      antivirus_required?: boolean | null;
      ad_domain_joined_required?: boolean | null;
      security_update_max_age?: number | null;
      hardware_key_min_backing?: HardwareKeyBacking | null;
      hardware_key_attestation_required?: boolean | null;
    } & DesktopProbeRule)
  | ({
      os_type: 'linux';
      min_kernel_version: string | null;
      disk_encryption_required: boolean | null;
      firewall_required: boolean | null;
      screen_lock_required: boolean | null;
      antivirus_required?: boolean | null;
      ad_domain_joined_required?: boolean | null;
      security_update_max_age?: number | null;
      hardware_key_min_backing?: HardwareKeyBacking | null;
      hardware_key_attestation_required?: boolean | null;
    } & DesktopProbeRule)
  | {
      os_type: 'ios';
      min_os_version: string | null;
      screen_lock_required?: boolean | null;
      disk_encryption_required?: boolean | null;
      /** Managed app configuration present. */
      mdm_enrolled_required?: boolean | null;
      custom_check_groups?: CustomCheckGroup[];
      hardware_key_min_backing?: HardwareKeyBacking | null;
      hardware_key_attestation_required?: boolean | null;
    }
  | {
      os_type: 'android';
      min_os_version: string | null;
      device_integrity_required: boolean | null;
      android_security_patch_level_max_age: number | null;
      screen_lock_required?: boolean | null;
      disk_encryption_required?: boolean | null;
      /** Work profile or device owner. */
      mdm_enrolled_required?: boolean | null;
      /** Developer options and USB debugging off. */
      developer_mode_disabled_required?: boolean | null;
      custom_check_groups?: CustomCheckGroup[];
      hardware_key_min_backing?: HardwareKeyBacking | null;
      hardware_key_attestation_required?: boolean | null;
    };

export type DevicePostureOsType = ApiDevicePostureOsRule['os_type'];

export type EditDevicePostureOsRule = ApiDevicePostureOsRule;

export interface ApiDevicePosture {
  id: number;
  name: string;
  description: string | null;
  min_desktop_client_version: string | null;
  min_mobile_client_version: string | null;
  allow_prerelease_client: boolean;
  /** Forbidden process names (desktop systems). */
  forbidden_processes?: string[];
  /** SHA-256 thumbprints of the corporate root CAs. */
  trusted_root_sha256?: string[];
  os_rules: ApiDevicePostureOsRule[];
  locations: number[];
  /** Firewall rule IDs requiring this policy. */
  firewall_rules?: number[];
  /** Continuous checking: minutes between scans (1, 5 or 15). */
  scan_interval: number;
  /** Continuous checking: consecutive reports a device may miss. */
  grace_reports: number;
  /** Continuous checking: what happens when a connected device stops complying. */
  action: DevicePostureAction;
  /** Geo-IP allowed ISO 3166-1 alpha-2 country codes. */
  geo_allowed_countries?: string[];
  /** Geo-IP blocked ISO 3166-1 alpha-2 country codes. */
  geo_blocked_countries?: string[];
  /** Geo-IP allowed ISO 3166-2 `<CC>-<SUB>` region codes. */
  geo_allowed_regions?: string[];
  /** Geo-IP blocked ISO 3166-2 `<CC>-<SUB>` region codes. */
  geo_blocked_regions?: string[];
  /** Whether private/corporate RFC1918/ULA client IPs bypass Geo-IP checks. */
  geo_allow_private_ips?: boolean;
}

export type DevicePostureAction = 'alert' | 'disconnect' | 'quarantine';

export interface EditDevicePostureRequest {
  name: string;
  description: string | null;
  min_desktop_client_version: string | null;
  min_mobile_client_version: string | null;
  allow_prerelease_client: boolean;
  forbidden_processes: string[];
  trusted_root_sha256: string[];
  os_rules: EditDevicePostureOsRule[];
  scan_interval: number;
  grace_reports: number;
  action: DevicePostureAction;
  geo_allowed_countries: string[];
  geo_blocked_countries: string[];
  geo_allowed_regions: string[];
  geo_blocked_regions: string[];
  geo_allow_private_ips: boolean;
}

export type GeoIpDatabaseSource = 'uploaded' | 'file' | 'none';

export interface GeoIpFact {
  country_code?: string;
  country_name?: string;
  region_code?: string;
  region_name?: string;
  city?: string;
  is_private: boolean;
}

export interface ApiGeoIpStatus {
  loaded: boolean;
  source: GeoIpDatabaseSource;
  filename: string | null;
  database_type: string | null;
  has_subdivisions: boolean;
  build_epoch: number | null;
  size_bytes: number | null;
  sha256: string | null;
  uploaded_at: string | null;
  /** Built more than 45 days ago (or no build date): should be replaced. */
  stale?: boolean;
}

export interface ApiGeoIpLookup {
  ip: string;
  loaded: boolean;
  found: boolean;
  geo_ip: GeoIpFact | null;
}

export interface DevicePostureVersionOption {
  value: string;
  label: string;
}

/** Version shortcuts offered by core; any dotted version is accepted. */
export interface DevicePostureVersionCatalog {
  windows: DevicePostureVersionOption[];
  macos: DevicePostureVersionOption[];
  ios: DevicePostureVersionOption[];
  android: DevicePostureVersionOption[];
  linux_kernel: DevicePostureVersionOption[];
  /** XGuard desktop client releases. */
  desktop_client?: DevicePostureVersionOption[];
  /** XGuard mobile app releases. */
  mobile_client?: DevicePostureVersionOption[];
  /** Named EDR agents and the default forbidden-process watchlist. */
  probes?: DevicePostureProbeCatalog;
}

export interface DevicePostureEdrAgent {
  id: string;
  label: string;
  vendor?: string;
  category?: string;
  platforms: DevicePostureOsType[];
}

export interface DevicePostureProbeCatalog {
  catalog_version?: string;
  catalog_updated_notes?: string;
  edr_agents: DevicePostureEdrAgent[];
  default_forbidden_processes: string[];
  remote_access_tools: string[];
}

export type CustomCheckOutcome = 'true' | 'false' | 'unknown';

export interface CustomCheckResultFact {
  id: string;
  outcome: CustomCheckOutcome;
  matched_detail?: string | null;
}

export interface WindowsAvStatusFact {
  product_name: string;
  product_state?: number | null;
  enabled: boolean;
  definitions_up_to_date: boolean;
  realtime_protection_enabled?: boolean | null;
  signature_age_days?: number | null;
}

/** Facts a client reported about its device: an attestation, not proof. */
export interface DevicePostureFacts {
  os: DevicePostureOsType | null;
  os_version: string | null;
  os_name: string | null;
  kernel_version: string | null;
  client_version: string | null;
  disk_encrypted: boolean | null;
  firewall_enabled: boolean | null;
  screen_lock_enabled: boolean | null;
  antivirus_enabled: boolean | null;
  domain_joined: boolean | null;
  device_integrity: boolean | null;
  security_update_age_days: number | null;
  security_patch_date: string | null;
  collected_at: number | null;
  /** Which set of facts the client knows how to report; missing for older clients. */
  facts_revision?: number | null;
  // Enterprise probes (facts revision 3); left out when unknown.
  edr_agents?: {
    id: string;
    running: boolean;
    vendor_signed?: boolean | null;
    signer?: string | null;
  }[];
  process_watchlist_checked?: boolean | null;
  forbidden_processes?: { name: string; path?: string | null; signer?: string | null }[];
  trust_store_checked?: boolean | null;
  trusted_roots_present?: string[];
  mdm_enrolled?: boolean | null;
  mdm_server_host?: string | null;
  client_integrity_ok?: boolean | null;
  debugger_attached?: boolean | null;
  ip_forwarding_enabled?: boolean | null;
  domain_name?: string | null;
  developer_options_enabled?: boolean | null;
  adb_enabled?: boolean | null;
  // Custom posture checks & AV/EDR catalog facts (facts revision 4).
  custom_check_results?: CustomCheckResultFact[];
  windows_av_products?: WindowsAvStatusFact[];
  catalog_version?: string | null;
  av_signature_age_days?: number | null;
  // Network & Geo-IP facts.
  client_ip?: string;
  geo_ip?: GeoIpFact;
}

export interface DevicePostureSnapshot {
  device_id: number;
  facts: Partial<DevicePostureFacts>;
  reported_at: string;
  location_id: number | null;
  compliant: boolean;
  failed_checks: string[];
}

export interface DevicePosturePolicyStatusView {
  posture_id: number;
  posture_name: string;
  compliant: boolean;
  failed_checks: string[];
  evaluated_at: string;
}

export interface DevicePostureView {
  device_id: number;
  device_name: string;
  snapshot: DevicePostureSnapshot | null;
  hardware_key?: DeviceHardwareKeyView | null;
  policy_statuses?: DevicePosturePolicyStatusView[];
}

export type InitialSetupStepValue =
  | 'welcome'
  | 'admin_user'
  | 'general_configuration'
  | 'ca'
  | 'ca_summary'
  | 'edge_component'
  | 'internal_url_settings'
  | 'internal_url_ssl_config'
  | 'external_url_settings'
  | 'external_url_ssl_config'
  | 'confirmation'
  | 'finished';

export type AutoAdoptionAdoptionStepValue =
  | 'welcome'
  | 'admin_user'
  | 'url_settings'
  | 'internal_url_settings'
  | 'internal_url_ssl_config'
  | 'external_url_settings'
  | 'external_url_ssl_config'
  | 'vpn_settings'
  | 'mfa_settings'
  | 'summary'
  | 'finished';

export interface SettingsEssentials {
  instance_name: string;
  main_logo_url: string;
  nav_logo_url: string;
  wireguard_enabled: boolean;
  webhooks_enabled: boolean;
  worker_enabled: boolean;
  openid_enabled: boolean;
}

export const ActiveWizard = {
  None: 'none',
  Initial: 'initial',
  AutoAdoption: 'auto_adoption',
  Migration: 'migration',
} as const;

export type ActiveWizardValue = (typeof ActiveWizard)[keyof typeof ActiveWizard];

export interface InitialSetupState {
  step: InitialSetupStepValue;
}

export interface AutoAdoptionWizardState {
  step: AutoAdoptionAdoptionStepValue;
  adoption_result: Record<SetupAutoAdoptionComponentValue, AutoAdoptionComponentResult>;
}

export interface WizardState {
  active_wizard: ActiveWizardValue;
  completed: boolean;
  initial_setup_state: InitialSetupState | null;
  auto_adoption_state: AutoAdoptionWizardState | null;
  migration_wizard_state: unknown;
}

export type SetupAutoAdoptionComponentValue = 'edge' | 'gateway';

export interface AutoAdoptionComponentResult {
  success: boolean;
  logs: string[];
  updated_at: string;
}

export interface SetupAutoAdoptionResponse {
  step: AutoAdoptionAdoptionStepValue;
  adoption_result: Record<SetupAutoAdoptionComponentValue, AutoAdoptionComponentResult>;
}

export interface SetupAutoAdoptionLogsItem {
  component: SetupAutoAdoptionComponentValue;
  endpoint: string;
  logs: string[];
}

export interface SetupAutoAdoptionLogsResponse {
  items: SetupAutoAdoptionLogsItem[];
}

export const SmtpEncryption = {
  None: 'None',
  StartTls: 'StartTls',
  ImplicitTls: 'ImplicitTls',
} as const;

export type SmtpEncryptionValue = (typeof SmtpEncryption)[keyof typeof SmtpEncryption];

export const SmtpAuthentication = {
  None: 'None',
  Login: 'Login',
  XOAuth2: 'XOAuth2',
} as const;

export type SmtpAuthenticationValue =
  (typeof SmtpAuthentication)[keyof typeof SmtpAuthentication];

export type SecretValue = string | null;

export interface SettingsSMTP {
  smtp_encryption: SmtpEncryptionValue;
  smtp_server: string | null;
  smtp_port: number | null;
  smtp_user: string | null;
  smtp_password?: SecretValue;
  smtp_password_set?: boolean;
  smtp_sender: string | null;
  smtp_authentication: SmtpAuthenticationValue;
  smtp_oauth_issuer_url: string | null;
  smtp_oauth_client_id: string | null;
  smtp_oauth_client_secret?: SecretValue;
  smtp_oauth_client_secret_set?: boolean;
  smtp_oauth_refresh_token?: SecretValue;
  smtp_oauth_refresh_token_set?: boolean;
  smtp_oauth_tenant_id: string | null;
  smtp_tls_verify_cert: boolean;
}

export type SmtpOAuthProvider = 'google' | 'microsoft';

export interface SmtpOAuthStartRequest {
  provider: SmtpOAuthProvider;
  client_id: string;
  client_secret?: string;
  tenant_id?: string;
  sender: string;
  tls_verify_cert: boolean;
}

export interface SmtpOAuthStartResponse {
  authorization_url: string;
}

export interface SmtpOAuthCallbackRequest {
  state: string;
  code?: string;
  error?: string;
}

export interface SmtpOAuthCallbackResponse {
  provider: SmtpOAuthProvider;
  sender: string;
}

export interface SettingsEnrollment {
  enrollment_vpn_step_optional: boolean;
  enrollment_welcome_message: string;
  enrollment_welcome_email: string;
  enrollment_welcome_email_subject: string;
  enrollment_use_welcome_message_as_email: boolean;
  enrollment_send_welcome_email: boolean;
  enrollment_display_welcome_message: boolean;
}

export interface SettingsModules {
  openid_enabled: boolean;
  wireguard_enabled: boolean;
  webhooks_enabled: boolean;
  worker_enabled: boolean;
}

export interface SettingsBranding {
  instance_name: string;
  main_logo_url: string;
  nav_logo_url: string;
}

export interface SettingsLDAP {
  ldap_bind_password?: SecretValue;
  ldap_bind_password_set?: boolean;
  ldap_bind_username: string | null;
  ldap_url: string | null;
  ldap_group_member_attr: string;
  ldap_group_obj_class: string;
  ldap_group_search_base: string;
  ldap_groupname_attr: string;
  ldap_member_attr: string;
  ldap_user_obj_class: string;
  ldap_user_auxiliary_obj_classes: string[];
  ldap_user_search_base: string;
  ldap_username_attr: string;
  ldap_enabled: boolean;
  ldap_sync_enabled: boolean;
  ldap_is_authoritative: boolean;
  ldap_use_starttls: boolean;
  ldap_tls_verify_cert: boolean;
  ldap_sync_interval: number;
  ldap_uses_ad: boolean;
  ldap_sync_account_status: boolean;
  ldap_user_rdn_attr: string | null;
  ldap_sync_groups: string[];
  ldap_remote_enrollment_enabled: boolean;
  ldap_remote_enrollment_send_invite: boolean;
  ldap_enrollment_token_attr: string | null;
  ldap_disable_password_management: boolean;
}

export type LdapDryRunAction = 'add' | 'remove';

export interface LdapDryRunUser {
  username: string;
  email: string;
  first_name: string;
  last_name: string;
  action: LdapDryRunAction;
}

export interface LdapDryRunResult {
  xguard: LdapDryRunUser[];
  ldap: LdapDryRunUser[];
}

export interface SettingsOpenID {
  openid_create_account: boolean;
}

export interface SettingsLicense {
  license: string | null;
}

export interface SettingsGatewayNotifications {
  gateway_disconnect_notifications_enabled: boolean;
  gateway_disconnect_notifications_inactivity_threshold: number;
  gateway_disconnect_notifications_reconnect_notification_enabled: boolean;
}

export interface SettingsTimeoutsAndMaintenance {
  enable_stats_purge: boolean;
  stats_purge_frequency_hours: number;
  stats_purge_threshold_days: number;
  enrollment_token_timeout_hours: number;
  password_reset_token_timeout_hours: number;
  enrollment_session_timeout_minutes: number;
  password_reset_session_timeout_minutes: number;
}

export interface SettingsGeneral {
  xguard_url: string;
  default_admin_group_name: string;
  authentication_period_days: number;
  mfa_code_timeout_seconds: number;
  public_proxy_url: string;
}

export type Settings = SettingsBranding &
  SettingsGatewayNotifications &
  SettingsLDAP &
  SettingsLicense &
  SettingsModules &
  SettingsOpenID &
  SettingsEnrollment &
  SettingsSMTP &
  SettingsTimeoutsAndMaintenance &
  SettingsGeneral;

export interface OpenIdProviderSettings {
  create_account: boolean;
  username_handling: OpenIdProviderUsernameHandlingValue;
}

export const OpenIdProviderKind = {
  Custom: 'Custom',
  Google: 'Google',
  Microsoft: 'Microsoft',
  Okta: 'Okta',
  JumpCloud: 'JumpCloud',
  Zitadel: 'Zitadel',
} as const;

export type OpenIdProviderKindValue =
  (typeof OpenIdProviderKind)[keyof typeof OpenIdProviderKind];

export const DirectorySyncBehavior = {
  Keep: 'keep',
  Disable: 'disable',
  Delete: 'delete',
} as const;

export type DirectorySyncBehaviorValue =
  (typeof DirectorySyncBehavior)[keyof typeof DirectorySyncBehavior];

export const DirectorySyncTarget = {
  All: 'all',
  Users: 'users',
  Groups: 'groups',
} as const;

export type DirectorySyncTargetValue =
  (typeof DirectorySyncTarget)[keyof typeof DirectorySyncTarget];

export const OpenIdProviderUsernameHandling = {
  RemoveForbidden: 'RemoveForbidden',
  ReplaceForbidden: 'ReplaceForbidden',
  PruneEmailDomain: 'PruneEmailDomain',
} as const;

export type OpenIdProviderUsernameHandlingValue =
  (typeof OpenIdProviderUsernameHandling)[keyof typeof OpenIdProviderUsernameHandling];

export interface OpenIdProvider {
  id: number;
  name: OpenIdProviderKindValue;
  base_url: string;
  kind: OpenIdProviderKindValue;
  client_id: string;
  client_secret?: SecretValue;
  client_secret_set?: boolean;
  display_name: string;
  google_service_account_key?: SecretValue;
  google_service_account_key_set?: boolean;
  google_service_account_email?: string | null;
  admin_email?: string | null;
  directory_sync_enabled: boolean;
  directory_sync_interval: number;
  directory_sync_user_behavior: DirectorySyncBehaviorValue;
  directory_sync_admin_behavior: DirectorySyncBehaviorValue;
  directory_sync_target: DirectorySyncTargetValue;
  okta_private_jwk?: SecretValue;
  okta_private_jwk_set?: boolean;
  okta_dirsync_client_id?: string | null;
  directory_sync_group_match?: string[] | null;
  jumpcloud_api_key?: SecretValue;
  jumpcloud_api_key_set?: boolean;
  prefetch_users: boolean;
  disable_password_management: boolean;
  directory_sync_user_groups?: string[] | null;
}

export interface OpenIdProviders {
  settings: OpenIdProviderSettings;
  provider: OpenIdProvider | null;
}

export type OpenIdProvidersResponse = OpenIdProviders | undefined;

export type AddOpenIdProvider = Omit<
  OpenIdProvider,
  'id' | 'directory_sync_group_match' | 'directory_sync_user_groups'
> &
  OpenIdProviderSettings & {
    directory_sync_group_match?: string | null;
    directory_sync_user_groups?: string | null;
  };

export interface TestDirectorySyncResponse {
  success: boolean;
  message: string | null;
}

export const AclStatus = {
  New: 'New',
  Applied: 'Applied',
  Modified: 'Modified',
  Deleted: 'Deleted',
  Expired: 'Expired',
} as const;

export type AclStatusValue = (typeof AclStatus)[keyof typeof AclStatus];

export const AclAliasStatus = {
  Applied: AclStatus.Applied,
  Modified: AclStatus.Modified,
} as const;

export type AclAliasStatusValue = (typeof AclAliasStatus)[keyof typeof AclAliasStatus];

export const AclDeploymentState = {
  Applied: AclStatus.Applied,
  Modified: AclStatus.Modified,
} as const;

export type AclDeploymentStateValue =
  (typeof AclDeploymentState)[keyof typeof AclDeploymentState];

export const AclProtocol = {
  TCP: 6,
  UDP: 17,
  ICMP: 1,
} as const;

export const aclProtocolValues = Object.values(AclProtocol);

export type AclProtocolValue = (typeof AclProtocol)[keyof typeof AclProtocol];

export const AclProtocolName: Record<AclProtocolValue, string> = {
  '1': 'ICMP',
  '6': 'TCP',
  '17': 'UDP',
};

export interface AclCount {
  applied: number;
  pending: number;
}

export interface CountResponse {
  count: number;
}

export const MfaFlowMethod = {
  Totp: 'totp',
  Email: 'email',
  OpenId: 'oidc',
  Biometric: 'biometric',
  MobileApprove: 'mobileapprove',
  Fido2: 'fido2',
  Radius: 'radius',
} as const;

export type MfaFlowMethodValue = (typeof MfaFlowMethod)[keyof typeof MfaFlowMethod];

export const MfaMethodAvailabilityReason = {
  Available: 'available',
  NotSupported: 'not_supported',
  SmtpNotConfigured: 'smtp_not_configured',
  OidcProviderMissing: 'oidc_provider_missing',
  RadiusNotConfigured: 'radius_not_configured',
} as const;

export type MfaMethodAvailabilityReasonValue =
  (typeof MfaMethodAvailabilityReason)[keyof typeof MfaMethodAvailabilityReason];

export interface MfaMethodAvailabilityResponse {
  method: MfaFlowMethodValue;
  available: boolean;
  reason: MfaMethodAvailabilityReasonValue;
}

export interface CreateMfaFlowStep {
  methods: MfaFlowMethodValue[];
}

export interface CreateMfaFlowRequest {
  title: string;
  steps: CreateMfaFlowStep[];
}

export interface UpdateMfaFlowStep {
  id?: number;
  methods: MfaFlowMethodValue[];
}

export interface UpdateMfaFlowRequest {
  title: string;
  steps: UpdateMfaFlowStep[];
}

export interface MfaFlowStep {
  id: number;
  position: number;
  methods: MfaFlowMethodValue[];
}

/** MFA step methods used in summaries and tooltips. */
export type MfaFlowStepMethods = Pick<MfaFlowStep, 'methods'>;

export interface MfaFlowAssignment {
  flow_id: number;
  is_default: boolean;
  group_ids: number[];
}

export interface LocationMfaFlowGroup {
  id: number;
  name: string;
}

export interface LocationMfaFlowResponse {
  id: number;
  title: string;
  steps: MfaFlowStepMethods[];
  is_default: boolean;
  groups: LocationMfaFlowGroup[];
}

export interface MfaFlowDetailResponse {
  id: number;
  title: string;
  steps: MfaFlowStep[];
  created_at: string;
  updated_at: string;
}

export interface MfaFlowLocation {
  id: number;
  name: string;
  is_default: boolean;
  mfa_enabled: boolean;
}

export interface MfaFlowListItemResponse {
  id: number;
  title: string;
  step_count: number;
  steps: MfaFlowStep[];
  created_at: string;
  updated_at: string;
  unavailable_reason: MfaMethodAvailabilityReasonValue | null;
  locations: MfaFlowLocation[];
}

export interface MfaFlowErrorField {
  field: string;
  code: string;
  locations?: string[];
}

export interface MfaFlowErrorResponse {
  error: string;
  fields: MfaFlowErrorField[];
}

export interface AclDestination {
  id: number;
  parent_id: number | null;
  name: string;
  state: AclDeploymentStateValue;
  addresses: string;
  ports: string;
  protocols: AclProtocolValue[];
  rules: number[];
  any_address: boolean;
  any_port: boolean;
  any_protocol: boolean;
}

export type AddAclDestination = Omit<
  AclDestination,
  'id' | 'state' | 'rules' | 'parent_id'
>;

export type EditAclDestination = Omit<AclDestination, 'state' | 'rules' | 'parent_id'>;

export interface AclAlias {
  id: number;
  parent_id: number | null;
  name: string;
  state: AclDeploymentStateValue;
  addresses: string;
  ports: string;
  protocols: AclProtocolValue[];
  rules: number[];
}

export type AddAclAliasRequest = Omit<AclAlias, 'id' | 'state' | 'rules' | 'parent_id'>;

export type EditAclAliasRequest = Omit<AclAlias, 'state' | 'rules' | 'parent_id'>;

export interface AclRule {
  id: number;
  state: AclStatusValue;
  name: string;
  modified_at: string;
  modified_by: string;
  all_locations: boolean;
  allow_all_users: boolean;
  deny_all_users: boolean;
  allow_all_groups: boolean;
  deny_all_groups: boolean;
  allow_all_network_devices: boolean;
  deny_all_network_devices: boolean;
  locations: number[];
  enabled: boolean;
  allowed_users: number[];
  denied_users: number[];
  allowed_groups: number[];
  denied_groups: number[];
  allowed_network_devices: number[];
  denied_network_devices: number[];
  addresses: string;
  ports: string;
  protocols: number[];
  expires: string | null;
  parent_id: number | null;
  any_address: boolean;
  any_port: boolean;
  any_protocol: boolean;
  use_manual_destination_settings: boolean;
  aliases: number[];
  destinations: number[];
}

export type EditAclRuleRequest = Omit<
  AclRule,
  'state' | 'parent_id' | 'modified_at' | 'modified_by'
>;

export type AddAclRuleRequest = Omit<
  AclRule,
  'state' | 'parent_id' | 'id' | 'modified_at' | 'modified_by'
>;

export interface OpenIdAuthInfo {
  url: string;
  button_display_name?: string | null;
  provider_kind: OpenIdProviderKindValue;
}

export interface ActivityLogEvent {
  id: number;
  timestamp: string;
  user_id: number | null;
  username: string;
  location?: string;
  ip: string | null;
  event: ActivityLogEventTypeValue;
  module: ActivityLogModuleValue;
  device: string;
  description?: string;
}

/** Event specific payload, its shape depends on the event type. */
export type ActivityLogEventMetadata = Record<string, unknown>;

export interface ActivityLogEventDetails extends ActivityLogEvent {
  metadata: ActivityLogEventMetadata | null;
}

export const ActivityLogStreamType = {
  VectorHttp: 'vector_http',
  LogstashHttp: 'logstash_http',
  Syslog: 'syslog',
  Http: 'http',
  SplunkHec: 'splunk_hec',
} as const;

export type ActivityLogStreamTypeValue =
  (typeof ActivityLogStreamType)[keyof typeof ActivityLogStreamType];

export type ActivityLogBodyFormat = 'ndjson' | 'json_array' | 'json';
export type SyslogFormat = 'rfc5424' | 'rfc3164';
export type SyslogFraming = 'octet_counting' | 'newline';

export interface SyslogOptions {
  format: SyslogFormat;
  framing: SyslogFraming;
  facility: number;
  app_name: string | null;
  hostname: string | null;
}

export interface SplunkOptions {
  sourcetype: string | null;
  source: string | null;
  index: string | null;
}

export interface ActivityLogHeaderView {
  name: string;
  value_set: boolean;
}

export interface ActivityLogHeaderInput {
  name: string;
  value?: string;
}

export interface ActivityLogStreamStatus {
  last_delivery: string | null;
  last_error: string | null;
  last_error_at: string | null;
  /** Bytes waiting to be sent. */
  pending_bytes: number;
  /** Entries dropped because the buffer was full. */
  dropped: number;
}

export interface ActivityLogStream {
  id: number;
  name: string;
  stream_type: ActivityLogStreamTypeValue;
  url: string;
  username: string | null;
  cert: string | null;
  password_set: boolean;
  tls_verify: boolean;
  client_cert: string | null;
  client_key_set: boolean;
  body_format: ActivityLogBodyFormat;
  headers: ActivityLogHeaderView[];
  syslog: SyslogOptions | null;
  splunk: SplunkOptions | null;
  token_set: boolean;
  status: ActivityLogStreamStatus;
}
export interface CreateActivityLogStreamRequest {
  name: string;
  stream_type: ActivityLogStreamTypeValue;
  stream_config: ActivityLogStreamConfig;
}

export interface ActivityLogStreamConfig {
  url: string;
  username?: string | null;
  password?: SecretValue;
  cert?: string | null;
  tls_verify?: boolean;
  client_cert?: string | null;
  client_key?: SecretValue;
  body_format?: ActivityLogBodyFormat;
  headers?: ActivityLogHeaderInput[];
  syslog?: SyslogOptions | null;
  splunk?: SplunkOptions | null;
  token?: SecretValue;
}

export interface DeviceLimitSettings {
  max_devices_per_user: number;
  max_connections_per_user: number;
}

export interface DeviceLimitOverride {
  max_devices: number | null;
  max_connections: number | null;
}

export interface GroupDeviceLimit {
  group_id: number;
  max_devices: number | null;
  max_connections: number | null;
}

export interface DeviceLimitsOverview extends DeviceLimitSettings {
  group_overrides: GroupDeviceLimit[];
}

export interface UserDeviceLimitInfo {
  user_id: number;
  device_count: number;
  effective_max_devices: number;
  effective_max_connections: number;
  override_max_devices: number | null;
  override_max_connections: number | null;
}

export type ActivityLogSortKey =
  | 'timestamp'
  | 'username'
  | 'location'
  | 'ip'
  | 'event'
  | 'module'
  | 'device';

export type UserSortKey = 'username' | 'name' | 'email';

export interface Edge {
  id: number;
  name: string;
  address: string | null;
  port: number | null;
  version: string | null;
  connected_at: string | null;
  disconnected_at: string | null;
  enabled: boolean;
  modified_at: string;
  modified_by: string;
}

export interface EdgeInfo extends Edge {}

export interface Gateway {
  id: number;
  location_id: number;
  name: string;
  address: string | null;
  port: number | null;
  version: string | null;
  connected_at: string | null;
  disconnected_at: string | null;
  enabled: boolean;
  modified_at: string;
  modified_by: string;
}

export interface GatewayInfo extends Gateway {
  connected: boolean;
  location_name: string;
}

export interface PaginationParams {
  page?: number;
  per_page?: number;
}

export interface DevicePostureListFilters extends PaginationParams {
  windows?: string[];
  macos?: string[];
  linux?: string[];
  ios?: string[];
  android?: string[];
  xguard_desktop?: string[];
  xguard_mobile?: string[];
  xguard?: string[];
}

export interface PaginationMeta {
  current_page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
  next_page: number | null;
}

export type PaginatedResponse<T> = {
  data: T[];
  pagination: PaginationMeta;
};

export type RequestSortParams<T> = {
  sort_by?: keyof T;
  sort_order?: SortDirectionValue;
};

export const SortDirection = {
  ASC: 'asc',
  DESC: 'desc',
} as const;

export type SortDirectionValue = (typeof SortDirection)[keyof typeof SortDirection];

export interface ActivityLogFilters {
  from: string;
  until: string;
  username: string[];
  location: string[];
  event: ActivityLogEventTypeValue[];
  module: ActivityLogModuleValue[];
  search: string;
}

export type ActivityLogRequestParams = Partial<ActivityLogFilters> & {
  sort_by?: ActivityLogSortKey;
  sort_order?: SortDirectionValue;
} & PaginationParams;

export interface UserListParams extends PaginationParams {
  groups?: string[];
  no_group?: boolean;
  search?: string;
  sort_by?: UserSortKey;
  sort_order?: SortDirectionValue;
}

export const FirewallRuleAction = {
  Allow: 'allow',
  Deny: 'deny',
  Reject: 'reject',
} as const;

export type FirewallRuleActionValue =
  (typeof FirewallRuleAction)[keyof typeof FirewallRuleAction];

/** What the API accepts when creating or replacing a firewall rule. */
export interface FirewallRuleInput {
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  action: FirewallRuleActionValue;
  all_locations: boolean;
  locations: number[];
  any_source: boolean;
  all_users: boolean;
  all_network_devices: boolean;
  users: number[];
  groups: number[];
  devices: number[];
  any_destination: boolean;
  destinations: string[];
  protocols: number[];
  ports: string[];
  /** Posture policy IDs required for a device to match this Allow rule. */
  postures?: number[];
  expires_at: string | null;
}

export interface FirewallRule extends FirewallRuleInput {
  id: number;
  created_at: string;
  updated_at: string;
}

/** Action of a compiled rule or a location's default, as the gateway applies it. */
export type FirewallPolicyAction = 'Accept' | 'Drop' | 'Reject';

/** What a location's gateways enforce right now, compiled from the stored rules. */
export interface FirewallLocationPolicy {
  revision: string;
  /** `null` when filtering is off and only SNAT applies. */
  default_action: FirewallPolicyAction | null;
  rules: {
    id: number;
    action: FirewallPolicyAction;
    source_ranges: number | null;
    destination_ranges: number | null;
    protocols: number[];
    ports: string[];
  }[];
  snat_bindings: number;
}

/** What one gateway's firewall is doing, worst first. */
export type FirewallGatewayState =
  | 'failed'
  | 'disabled'
  | 'pending'
  | 'unknown'
  | 'enforced';

export interface FirewallGatewayStatus {
  gateway_id: number;
  gateway_name: string;
  connected: boolean;
  state: FirewallGatewayState;
  applied_revision: string | null;
  requested_revision: string | null;
  error: string | null;
  management_disabled: boolean;
  peers_withheld: boolean;
  reported_at: string | null;
}

export interface FirewallLocationStatus {
  /** Revision of the location's compiled policy; `null` when the firewall is off. */
  expected_revision: string | null;
  gateways: FirewallGatewayStatus[];
}

export interface SnatBinding {
  id: number;
  user_id: number;
  location_id: number;
  public_ip: string;
}

export interface SnatBindingInput {
  user_id: number;
  location_id: number;
  public_ip: string;
}
