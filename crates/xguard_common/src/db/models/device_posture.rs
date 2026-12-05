//! XGuard device posture policies and the last posture snapshot of each device.
//!
//! - A policy ([`DevicePosture`]) is a named rule set: minimum client versions plus one
//!   [`DevicePostureOsRule`] per allowed operating system. An operating system without a rule is
//!   not allowed by the policy; a policy without any rule allows every operating system.
//! - Policies are attached to locations through `device_posture_location`. A device must pass
//!   every policy of a location to connect.
//! - [`PostureSnapshot`] keeps the last facts a device reported (one row per device), so admins
//!   can see them and policies can be re-evaluated when they change.
//!
//! All queries are static strings and load whole sets in one query per table (no N+1).

use std::collections::{HashMap, HashSet};

use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, PgExecutor, Type, query, query_as, query_scalar};

use crate::db::{Id, NoId, models::device_hardware_key::HardwareKeyBacking};

/// Operating system family, stored as the `os_type` database enum.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Type,
)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[sqlx(type_name = "os_type", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum OsType {
    Windows,
    Macos,
    #[default]
    Linux,
    Ios,
    Android,
}

impl OsType {
    pub const ALL: [Self; 5] = [
        Self::Windows,
        Self::Macos,
        Self::Linux,
        Self::Ios,
        Self::Android,
    ];

    #[must_use]
    pub const fn is_mobile(self) -> bool {
        matches!(self, Self::Ios | Self::Android)
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Windows => "Windows",
            Self::Macos => "macOS",
            Self::Linux => "Linux",
            Self::Ios => "iOS",
            Self::Android => "Android",
        }
    }
}

/// What Core does when a connected device stops complying with a policy (continuous posture).
/// Ordered by severity, so the strictest action of several policies is the maximum.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Type,
)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[sqlx(type_name = "posture_action", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum PostureAction {
    /// Activity log and SIEM event only.
    Alert,
    /// End the device's sessions in the location.
    #[default]
    Disconnect,
    /// End the sessions and refuse new connections until a compliant report arrives.
    Quarantine,
}

/// Scan intervals (minutes) a policy can choose for continuous posture.
pub const POSTURE_SCAN_INTERVALS: [i32; 3] = [1, 5, 15];
/// Default scan interval in minutes.
pub const DEFAULT_POSTURE_SCAN_INTERVAL: i32 = 5;
/// Default number of consecutive reports a device may miss.
pub const DEFAULT_POSTURE_GRACE_REPORTS: i32 = 2;
/// Largest `grace_reports` value.
pub const MAX_POSTURE_GRACE_REPORTS: i32 = 10;

const fn default_scan_interval() -> i32 {
    DEFAULT_POSTURE_SCAN_INTERVAL
}

const fn default_grace_reports() -> i32 {
    DEFAULT_POSTURE_GRACE_REPORTS
}

/// A posture policy.
#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DevicePosture<I = NoId> {
    #[cfg_attr(feature = "openapi", schema(value_type = i64))]
    pub id: I,
    pub name: String,
    pub description: Option<String>,
    /// Minimum XGuard desktop client version (semver), if any.
    pub min_desktop_client_version: Option<String>,
    /// Minimum XGuard mobile client version (semver), if any.
    pub min_mobile_client_version: Option<String>,
    /// Whether pre-release client builds (e.g. `2.3.0-beta1`) are accepted.
    pub allow_prerelease_client: bool,
    /// Forbidden process names (lowercase, without `.exe`); desktop systems only.
    pub forbidden_processes: Vec<String>,
    /// SHA-256 thumbprints (lowercase hex) of the corporate root CAs that systems with
    /// `trust_anchor_required` must have in their machine trust store.
    pub trusted_root_sha256: Vec<String>,
    /// Continuous posture: minutes between scans of a connected device (1, 5 or 15).
    #[serde(default = "default_scan_interval")]
    pub scan_interval: i32,
    /// Continuous posture: consecutive reports a connected device may miss.
    #[serde(default = "default_grace_reports")]
    pub grace_reports: i32,
    /// Continuous posture: what happens when a connected device stops complying.
    #[serde(default)]
    pub action: PostureAction,
    /// Allowed ISO 3166-1 alpha-2 country codes (uppercase).
    #[serde(default)]
    pub geo_allowed_countries: Vec<String>,
    /// Blocked ISO 3166-1 alpha-2 country codes (uppercase).
    #[serde(default)]
    pub geo_blocked_countries: Vec<String>,
    /// Allowed ISO 3166-2 region codes (`<CC>-<SUB>`, uppercase).
    #[serde(default)]
    pub geo_allowed_regions: Vec<String>,
    /// Blocked ISO 3166-2 region codes (`<CC>-<SUB>`, uppercase).
    #[serde(default)]
    pub geo_blocked_regions: Vec<String>,
    /// Whether private, loopback, link-local, CGNAT, and ULA IPs bypass Geo-IP checks.
    #[serde(default)]
    pub geo_allow_private_ips: bool,
}

/// How `required_edr_agents` is evaluated on desktop systems.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum EdrMatchMode {
    /// Every listed product must be running and vendor-signed.
    #[default]
    All,
    /// At least one product from the listed entries must be running and vendor-signed.
    Any,
    /// Any product from Core's AV/EDR catalog must be running and vendor-signed.
    AnyCatalog,
}

impl EdrMatchMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Any => "any",
            Self::AnyCatalog => "any_catalog",
        }
    }
}

impl sqlx::Type<sqlx::Postgres> for EdrMatchMode {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        <String as sqlx::Type<sqlx::Postgres>>::type_info()
    }

    fn compatible(ty: &sqlx::postgres::PgTypeInfo) -> bool {
        <&str as sqlx::Type<sqlx::Postgres>>::compatible(ty)
    }
}

impl sqlx::Encode<'_, sqlx::Postgres> for EdrMatchMode {
    fn encode_by_ref(
        &self,
        buf: &mut sqlx::postgres::PgArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        <String as sqlx::Encode<sqlx::Postgres>>::encode(self.as_str().to_owned(), buf)
    }
}

impl<'r> sqlx::Decode<'r, sqlx::Postgres> for EdrMatchMode {
    fn decode(value: sqlx::postgres::PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
        let raw = <&str as sqlx::Decode<sqlx::Postgres>>::decode(value)?;
        match raw {
            "all" => Ok(Self::All),
            "any" => Ok(Self::Any),
            "any_catalog" => Ok(Self::AnyCatalog),
            other => Err(format!("unknown edr_match_mode '{other}'").into()),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum CustomCheckKind {
    Process,
    FileExists,
    FileHash,
    FileVersion,
    Registry,
    Service,
    Application,
    ConfigProfile,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum CustomCheckExpect {
    #[default]
    Present,
    Absent,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum GroupLogic {
    #[default]
    All,
    Any,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RegistryOperator {
    #[default]
    Exists,
    Equals,
    Contains,
    AtLeast,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Installed,
    #[default]
    Running,
}

/// One custom posture condition stored on a per-OS rule (`device_posture_os_rule.custom_check_groups`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CustomCheckCondition {
    #[serde(default)]
    pub id: String,
    pub kind: CustomCheckKind,
    #[serde(default)]
    pub expect: CustomCheckExpect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_value_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_op: Option<RegistryOperator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_expected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_state: Option<ServiceState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
}

impl CustomCheckCondition {
    /// Canonical probe digest excluding `expect` and `label` so identical client probes
    /// deduplicate across policies and OS rules.
    #[must_use]
    pub fn canonical_probe_id(&self) -> String {
        let mut hasher = Sha256::new();
        let kind_str = match self.kind {
            CustomCheckKind::Process => "process",
            CustomCheckKind::FileExists => "file_exists",
            CustomCheckKind::FileHash => "file_hash",
            CustomCheckKind::FileVersion => "file_version",
            CustomCheckKind::Registry => "registry",
            CustomCheckKind::Service => "service",
            CustomCheckKind::Application => "application",
            CustomCheckKind::ConfigProfile => "config_profile",
        };
        hasher.update(kind_str.as_bytes());
        for field in [
            self.name.as_deref(),
            self.path.as_deref(),
            self.signer.as_deref(),
            self.sha256.as_deref(),
            self.min_version.as_deref(),
            self.registry_value_name.as_deref(),
            self.registry_op.map(|op| match op {
                RegistryOperator::Exists => "exists",
                RegistryOperator::Equals => "equals",
                RegistryOperator::Contains => "contains",
                RegistryOperator::AtLeast => "at_least",
            }),
            self.registry_expected.as_deref(),
            self.service_state.map(|st| match st {
                ServiceState::Installed => "installed",
                ServiceState::Running => "running",
            }),
            self.profile_id.as_deref(),
        ] {
            hasher.update(b"\x1f");
            if let Some(value) = field {
                hasher.update(value.as_bytes());
            }
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(19);
        hex.push_str("cc_");
        for byte in &digest[..8] {
            use std::fmt::Write;
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

/// An AND/OR group of custom check conditions. Every group on an OS rule must pass.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CustomCheckGroup {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub logic: GroupLogic,
    #[serde(default)]
    pub conditions: Vec<CustomCheckCondition>,
}

/// The requirements of a policy for one operating system. `None` and `Some(false)` both mean
/// "not required".
#[derive(Clone, Debug, Default, Deserialize, FromRow, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DevicePostureOsRule {
    pub posture_id: Id,
    pub os_type: OsType,
    /// Dotted numeric minimum OS version.
    pub min_os_version: Option<String>,
    /// Dotted numeric minimum kernel version (Linux).
    pub min_kernel_version: Option<String>,
    pub disk_encryption_required: Option<bool>,
    pub firewall_required: Option<bool>,
    pub screen_lock_required: Option<bool>,
    pub antivirus_required: Option<bool>,
    pub ad_domain_joined_required: Option<bool>,
    pub device_integrity_required: Option<bool>,
    /// Maximum age in days of the last OS security update (Windows, macOS, Linux).
    pub security_update_max_age: Option<i32>,
    /// Maximum age in days of the Android security patch level.
    pub android_security_patch_level_max_age: Option<i32>,
    /// EDR agents that must be running and signed by their vendor (agent IDs).
    pub required_edr_agents: Vec<String>,
    /// How `required_edr_agents` is matched (`all`, `any`, or `any_catalog`).
    #[serde(default)]
    pub edr_match_mode: EdrMatchMode,
    /// Windows: require any registered antivirus in `root/SecurityCenter2` enabled and up to date.
    #[serde(default)]
    pub windows_security_center_required: bool,
    /// Windows: require Microsoft Defender real-time protection on.
    #[serde(default)]
    pub defender_realtime_required: bool,
    /// Windows: maximum Microsoft Defender signature age in days.
    #[serde(default)]
    pub defender_signature_max_age_days: Option<i32>,
    /// Admin-defined custom check groups (`AND` across groups, `all`/`any` inside a group).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<CustomCheckGroup>))]
    pub custom_check_groups: sqlx::types::Json<Vec<CustomCheckGroup>>,
    /// The policy's root CA thumbprints must be in the machine trust store.
    pub trust_anchor_required: Option<bool>,
    /// Enrolled in device management (MDM, Fleet, work profile, managed app configuration).
    pub mdm_enrolled_required: Option<bool>,
    /// Expected management server host (lowercase), when enrollment is required.
    pub mdm_server_host: Option<String>,
    /// The XGuard binaries match the manifest embedded in the service.
    pub client_integrity_required: Option<bool>,
    /// No debugger attached to the XGuard service or UI.
    pub no_debugger_required: Option<bool>,
    /// IP forwarding (routing between interfaces) is off.
    pub ip_forwarding_disabled_required: Option<bool>,
    /// Expected directory domain (lowercase); implies domain membership.
    pub ad_domain_name: Option<String>,
    /// Android developer options and USB debugging are off.
    pub developer_mode_disabled_required: Option<bool>,
    /// Wave B: minimum hardware key backing required for this OS (never `software`).
    pub hardware_key_min_backing: Option<HardwareKeyBacking>,
    /// The device key's backing must be proven by a verified platform attestation (needs
    /// `hardware_key_min_backing`). Without it the backing is only reported by the client.
    pub hardware_key_attestation_required: Option<bool>,
}

/// Process watchlist, root CA thumbprints, custom checks, and catalog probes of a location's
/// policies, merged: what the client looks for when it collects posture facts for the location.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PostureProbeLists {
    /// Whether the location has any posture policy.
    pub has_policies: bool,
    /// Sorted, without duplicates.
    pub forbidden_processes: Vec<String>,
    /// Sorted, without duplicates.
    pub trusted_root_sha256: Vec<String>,
    /// Deduplicated custom posture checks referenced across the location's policies.
    pub custom_checks: Vec<CustomCheckCondition>,
    /// Catalog AV/EDR product IDs referenced by rules using `All` or `Any`.
    pub catalog_product_ids: Vec<String>,
    /// Whether any rule uses `EdrMatchMode::AnyCatalog` (send the full catalog).
    pub all_catalog_products: bool,
    /// Whether any Windows rule needs Security Center / Defender AV status.
    pub collect_windows_av_status: bool,
}

/// A policy together with its rules, assigned locations, and attached firewall rules.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DevicePostureWithRules {
    pub posture: DevicePosture<Id>,
    pub os_rules: Vec<DevicePostureOsRule>,
    pub locations: Vec<Id>,
    pub firewall_rules: Vec<Id>,
}

/// Columns of `device_posture`, shared by the select queries below.
macro_rules! posture_columns {
    ($prefix:literal) => {
        concat!(
            $prefix,
            "id, ",
            $prefix,
            "name, ",
            $prefix,
            "description, ",
            $prefix,
            "min_desktop_client_version, ",
            $prefix,
            "min_mobile_client_version, ",
            $prefix,
            "allow_prerelease_client, ",
            $prefix,
            "forbidden_processes, ",
            $prefix,
            "trusted_root_sha256, ",
            $prefix,
            "scan_interval, ",
            $prefix,
            "grace_reports, ",
            $prefix,
            "action, ",
            $prefix,
            "geo_allowed_countries, ",
            $prefix,
            "geo_blocked_countries, ",
            $prefix,
            "geo_allowed_regions, ",
            $prefix,
            "geo_blocked_regions, ",
            $prefix,
            "geo_allow_private_ips"
        )
    };
}

/// Columns of `device_posture_os_rule`, shared by the select queries below.
macro_rules! os_rule_columns {
    () => {
        "posture_id, os_type, min_os_version, min_kernel_version, disk_encryption_required, \
         firewall_required, screen_lock_required, antivirus_required, \
         ad_domain_joined_required, device_integrity_required, \
         security_update_max_age, android_security_patch_level_max_age, \
         required_edr_agents, edr_match_mode, windows_security_center_required, \
         defender_realtime_required, defender_signature_max_age_days, custom_check_groups, \
         trust_anchor_required, mdm_enrolled_required, mdm_server_host, \
         client_integrity_required, no_debugger_required, ip_forwarding_disabled_required, \
         ad_domain_name, developer_mode_disabled_required, hardware_key_min_backing, \
         hardware_key_attestation_required"
    };
}

impl DevicePosture<Id> {
    /// Every policy with its rules and locations, ordered by name: three queries in total.
    pub async fn list_with_rules(
        conn: &mut PgConnection,
    ) -> sqlx::Result<Vec<DevicePostureWithRules>> {
        let postures: Vec<DevicePosture<Id>> = query_as(concat!(
            "SELECT ",
            posture_columns!(""),
            " FROM device_posture ORDER BY lower(name), id"
        ))
        .fetch_all(&mut *conn)
        .await?;
        let ids: Vec<Id> = postures.iter().map(|p| p.id).collect();
        Self::attach(conn, postures, &ids).await
    }

    /// One policy with its rules and locations.
    pub async fn find_with_rules(
        conn: &mut PgConnection,
        id: Id,
    ) -> sqlx::Result<Option<DevicePostureWithRules>> {
        let Some(posture) = Self::find_by_id(&mut *conn, id).await? else {
            return Ok(None);
        };
        Ok(Self::attach(conn, vec![posture], &[id]).await?.pop())
    }

    pub async fn find_by_id<'e, E: PgExecutor<'e>>(
        executor: E,
        id: Id,
    ) -> sqlx::Result<Option<Self>> {
        query_as(concat!(
            "SELECT ",
            posture_columns!(""),
            " FROM device_posture WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(executor)
        .await
    }

    /// The policies attached to a location, with their rules (two queries).
    pub async fn find_for_location(
        conn: &mut PgConnection,
        location_id: Id,
    ) -> sqlx::Result<Vec<DevicePostureWithRules>> {
        let postures: Vec<DevicePosture<Id>> = query_as(concat!(
            "SELECT ",
            posture_columns!("p."),
            " FROM device_posture p JOIN device_posture_location l ON l.posture_id = p.id \
             WHERE l.location_id = $1 ORDER BY p.id"
        ))
        .bind(location_id)
        .fetch_all(&mut *conn)
        .await?;
        let ids: Vec<Id> = postures.iter().map(|p| p.id).collect();
        Self::attach(conn, postures, &ids).await
    }

    /// Posture policies referenced by active (enabled, unexpired) firewall rules targeting
    /// `location_id`, when the location has its firewall enabled and service mode disabled.
    pub async fn find_for_location_firewall_rules(
        conn: &mut PgConnection,
        location_id: Id,
    ) -> sqlx::Result<Vec<DevicePostureWithRules>> {
        let postures: Vec<DevicePosture<Id>> = query_as(concat!(
            "SELECT DISTINCT ON (p.id) ",
            posture_columns!("p."),
            " FROM device_posture p \
             JOIN firewall_rule_posture frp ON frp.posture_id = p.id \
             JOIN firewall_rule r ON r.id = frp.rule_id \
             JOIN wireguard_network w ON w.id = $1 \
             WHERE w.acl_enabled AND w.service_location_mode = 'disabled' \
             AND r.enabled AND (r.expires_at IS NULL OR r.expires_at > timezone('UTC', now())) \
             AND (r.all_locations OR EXISTS ( \
                 SELECT 1 FROM firewall_rule_location fl \
                 WHERE fl.rule_id = r.id AND fl.location_id = w.id \
             )) \
             ORDER BY p.id"
        ))
        .bind(location_id)
        .fetch_all(&mut *conn)
        .await?;
        let ids: Vec<Id> = postures.iter().map(|p| p.id).collect();
        Self::attach(conn, postures, &ids).await
    }

    /// Every location affected by `posture_id`: directly attached or reached through active
    /// firewall rules where the location's firewall is enabled.
    pub async fn affected_locations<'e, E: PgExecutor<'e>>(
        executor: E,
        posture_id: Id,
    ) -> sqlx::Result<Vec<Id>> {
        query_scalar(
            "SELECT location_id FROM device_posture_location WHERE posture_id = $1 \
             UNION \
             SELECT w.id AS location_id \
             FROM wireguard_network w \
             JOIN firewall_rule r ON r.enabled \
                 AND (r.expires_at IS NULL OR r.expires_at > timezone('UTC', now())) \
                 AND (r.all_locations OR EXISTS ( \
                     SELECT 1 FROM firewall_rule_location fl \
                     WHERE fl.rule_id = r.id AND fl.location_id = w.id \
                 )) \
             JOIN firewall_rule_posture frp ON frp.rule_id = r.id \
             WHERE frp.posture_id = $1 AND w.acl_enabled AND w.service_location_mode = 'disabled' \
             ORDER BY 1",
        )
        .bind(posture_id)
        .fetch_all(executor)
        .await
    }

    /// The merged probe lists of a location's policies (one query). Also tells whether the
    /// location has any policy (direct or via active firewall rules), so building a device
    /// configuration needs no extra query.
    pub async fn probe_lists_for_location<'e, E: PgExecutor<'e>>(
        executor: E,
        location_id: Id,
    ) -> sqlx::Result<PostureProbeLists> {
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            Vec<String>,
            Vec<String>,
            Option<Vec<String>>,
            Option<EdrMatchMode>,
            Option<bool>,
            Option<bool>,
            Option<i32>,
            Option<sqlx::types::Json<Vec<CustomCheckGroup>>>,
        )> = query_as(
            "WITH policy_ids AS ( \
                 SELECT posture_id FROM device_posture_location WHERE location_id = $1 \
                 UNION \
                 SELECT frp.posture_id \
                 FROM wireguard_network w \
                 JOIN firewall_rule r ON r.enabled \
                     AND (r.expires_at IS NULL OR r.expires_at > timezone('UTC', now())) \
                     AND (r.all_locations OR EXISTS ( \
                         SELECT 1 FROM firewall_rule_location fl \
                         WHERE fl.rule_id = r.id AND fl.location_id = w.id \
                     )) \
                 JOIN firewall_rule_posture frp ON frp.rule_id = r.id \
                 WHERE w.id = $1 AND w.acl_enabled AND w.service_location_mode = 'disabled' \
             ) \
             SELECT p.forbidden_processes, p.trusted_root_sha256, \
             r.required_edr_agents, r.edr_match_mode, \
             r.windows_security_center_required, r.defender_realtime_required, \
             r.defender_signature_max_age_days, r.custom_check_groups \
             FROM policy_ids pid \
             JOIN device_posture p ON p.id = pid.posture_id \
             LEFT JOIN device_posture_os_rule r ON r.posture_id = p.id",
        )
        .bind(location_id)
        .fetch_all(executor)
        .await?;
        let mut lists = PostureProbeLists {
            has_policies: !rows.is_empty(),
            ..PostureProbeLists::default()
        };
        if rows.is_empty() {
            return Ok(lists);
        }
        let mut seen_check_ids = HashSet::new();
        for (processes, roots, edr_ids, mode, wsc_req, def_rt, def_age, groups) in rows {
            lists.forbidden_processes.extend(processes);
            lists.trusted_root_sha256.extend(roots);
            if mode == Some(EdrMatchMode::AnyCatalog) {
                lists.all_catalog_products = true;
            }
            if let Some(ids) = edr_ids {
                lists.catalog_product_ids.extend(ids);
            }
            if wsc_req == Some(true) || def_rt == Some(true) || def_age.is_some() {
                lists.collect_windows_av_status = true;
            }
            if let Some(groups) = groups {
                for group in groups.0 {
                    for mut cond in group.conditions {
                        cond.id = cond.canonical_probe_id();
                        if seen_check_ids.insert(cond.id.clone()) {
                            lists.custom_checks.push(cond);
                        }
                    }
                }
            }
        }
        lists.forbidden_processes.sort_unstable();
        lists.forbidden_processes.dedup();
        lists.trusted_root_sha256.sort_unstable();
        lists.trusted_root_sha256.dedup();
        lists.catalog_product_ids.sort_unstable();
        lists.catalog_product_ids.dedup();
        Ok(lists)
    }

    async fn attach(
        conn: &mut PgConnection,
        postures: Vec<DevicePosture<Id>>,
        ids: &[Id],
    ) -> sqlx::Result<Vec<DevicePostureWithRules>> {
        if postures.is_empty() {
            return Ok(Vec::new());
        }
        let rules: Vec<DevicePostureOsRule> = query_as(concat!(
            "SELECT ",
            os_rule_columns!(),
            " FROM device_posture_os_rule WHERE posture_id = ANY($1) ORDER BY posture_id, os_type"
        ))
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
        let links: Vec<(Id, Id)> = query_as(
            "SELECT posture_id, location_id FROM device_posture_location \
             WHERE posture_id = ANY($1) ORDER BY location_id",
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
        let fw_links: Vec<(Id, Id)> = query_as(
            "SELECT posture_id, rule_id FROM firewall_rule_posture \
             WHERE posture_id = ANY($1) ORDER BY rule_id",
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;

        #[allow(clippy::type_complexity)]
        let mut by_id: HashMap<Id, (Vec<DevicePostureOsRule>, Vec<Id>, Vec<Id>)> = HashMap::new();
        for rule in rules {
            by_id.entry(rule.posture_id).or_default().0.push(rule);
        }
        for (posture_id, location_id) in links {
            by_id.entry(posture_id).or_default().1.push(location_id);
        }
        for (posture_id, rule_id) in fw_links {
            by_id.entry(posture_id).or_default().2.push(rule_id);
        }
        Ok(postures
            .into_iter()
            .map(|posture| {
                let (os_rules, locations, firewall_rules) =
                    by_id.remove(&posture.id).unwrap_or_default();
                DevicePostureWithRules {
                    posture,
                    os_rules,
                    locations,
                    firewall_rules,
                }
            })
            .collect())
    }

    /// Replaces the rules of this policy.
    pub async fn replace_rules(
        &self,
        conn: &mut PgConnection,
        rules: &[DevicePostureOsRule],
    ) -> sqlx::Result<()> {
        query("DELETE FROM device_posture_os_rule WHERE posture_id = $1")
            .bind(self.id)
            .execute(&mut *conn)
            .await?;
        for rule in rules {
            query(
                "INSERT INTO device_posture_os_rule (posture_id, os_type, min_os_version, \
                 min_kernel_version, disk_encryption_required, firewall_required, \
                 screen_lock_required, antivirus_required, ad_domain_joined_required, \
                 device_integrity_required, security_update_max_age, \
                 android_security_patch_level_max_age, required_edr_agents, edr_match_mode, \
                 windows_security_center_required, defender_realtime_required, \
                 defender_signature_max_age_days, custom_check_groups, \
                 trust_anchor_required, mdm_enrolled_required, mdm_server_host, \
                 client_integrity_required, no_debugger_required, \
                 ip_forwarding_disabled_required, ad_domain_name, \
                 developer_mode_disabled_required, hardware_key_min_backing, \
                 hardware_key_attestation_required) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
                 $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)",
            )
            .bind(self.id)
            .bind(rule.os_type)
            .bind(&rule.min_os_version)
            .bind(&rule.min_kernel_version)
            .bind(rule.disk_encryption_required)
            .bind(rule.firewall_required)
            .bind(rule.screen_lock_required)
            .bind(rule.antivirus_required)
            .bind(rule.ad_domain_joined_required)
            .bind(rule.device_integrity_required)
            .bind(rule.security_update_max_age)
            .bind(rule.android_security_patch_level_max_age)
            .bind(&rule.required_edr_agents)
            .bind(rule.edr_match_mode)
            .bind(rule.windows_security_center_required)
            .bind(rule.defender_realtime_required)
            .bind(rule.defender_signature_max_age_days)
            .bind(&rule.custom_check_groups)
            .bind(rule.trust_anchor_required)
            .bind(rule.mdm_enrolled_required)
            .bind(&rule.mdm_server_host)
            .bind(rule.client_integrity_required)
            .bind(rule.no_debugger_required)
            .bind(rule.ip_forwarding_disabled_required)
            .bind(&rule.ad_domain_name)
            .bind(rule.developer_mode_disabled_required)
            .bind(rule.hardware_key_min_backing)
            .bind(rule.hardware_key_attestation_required)
            .execute(&mut *conn)
            .await?;
        }
        Ok(())
    }

    pub async fn update(&self, conn: &mut PgConnection) -> sqlx::Result<()> {
        query(
            "UPDATE device_posture SET name = $2, description = $3, \
             min_desktop_client_version = $4, min_mobile_client_version = $5, \
             allow_prerelease_client = $6, forbidden_processes = $7, \
             trusted_root_sha256 = $8, scan_interval = $9, grace_reports = $10, \
             action = $11, geo_allowed_countries = $12, geo_blocked_countries = $13, \
             geo_allowed_regions = $14, geo_blocked_regions = $15, \
             geo_allow_private_ips = $16 WHERE id = $1",
        )
        .bind(self.id)
        .bind(&self.name)
        .bind(&self.description)
        .bind(&self.min_desktop_client_version)
        .bind(&self.min_mobile_client_version)
        .bind(self.allow_prerelease_client)
        .bind(&self.forbidden_processes)
        .bind(&self.trusted_root_sha256)
        .bind(self.scan_interval)
        .bind(self.grace_reports)
        .bind(self.action)
        .bind(&self.geo_allowed_countries)
        .bind(&self.geo_blocked_countries)
        .bind(&self.geo_allowed_regions)
        .bind(&self.geo_blocked_regions)
        .bind(self.geo_allow_private_ips)
        .execute(conn)
        .await?;
        Ok(())
    }

    /// Deletes the policy and returns the locations it was attached to.
    pub async fn delete(&self, conn: &mut PgConnection) -> sqlx::Result<Vec<Id>> {
        let locations = self.location_ids(&mut *conn).await?;
        query("DELETE FROM device_posture WHERE id = $1")
            .bind(self.id)
            .execute(conn)
            .await?;
        Ok(locations)
    }

    pub async fn location_ids<'e, E: PgExecutor<'e>>(&self, executor: E) -> sqlx::Result<Vec<Id>> {
        query_scalar(
            "SELECT location_id FROM device_posture_location WHERE posture_id = $1 \
             ORDER BY location_id",
        )
        .bind(self.id)
        .fetch_all(executor)
        .await
    }

    /// Sets the locations of this policy.
    pub async fn set_locations(
        &self,
        conn: &mut PgConnection,
        locations: &[Id],
    ) -> sqlx::Result<()> {
        query("DELETE FROM device_posture_location WHERE posture_id = $1")
            .bind(self.id)
            .execute(&mut *conn)
            .await?;
        query(
            "INSERT INTO device_posture_location (posture_id, location_id) \
             SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING",
        )
        .bind(self.id)
        .bind(locations)
        .execute(conn)
        .await?;
        Ok(())
    }
}

impl DevicePosture<NoId> {
    pub async fn save(self, conn: &mut PgConnection) -> sqlx::Result<DevicePosture<Id>> {
        let id: Id = query_scalar(
            "INSERT INTO device_posture (name, description, min_desktop_client_version, \
             min_mobile_client_version, allow_prerelease_client, forbidden_processes, \
             trusted_root_sha256, scan_interval, grace_reports, action, \
             geo_allowed_countries, geo_blocked_countries, geo_allowed_regions, \
             geo_blocked_regions, geo_allow_private_ips) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id",
        )
        .bind(&self.name)
        .bind(&self.description)
        .bind(&self.min_desktop_client_version)
        .bind(&self.min_mobile_client_version)
        .bind(self.allow_prerelease_client)
        .bind(&self.forbidden_processes)
        .bind(&self.trusted_root_sha256)
        .bind(self.scan_interval)
        .bind(self.grace_reports)
        .bind(self.action)
        .bind(&self.geo_allowed_countries)
        .bind(&self.geo_blocked_countries)
        .bind(&self.geo_allowed_regions)
        .bind(&self.geo_blocked_regions)
        .bind(self.geo_allow_private_ips)
        .fetch_one(conn)
        .await?;
        Ok(DevicePosture {
            id,
            name: self.name,
            description: self.description,
            min_desktop_client_version: self.min_desktop_client_version,
            min_mobile_client_version: self.min_mobile_client_version,
            allow_prerelease_client: self.allow_prerelease_client,
            forbidden_processes: self.forbidden_processes,
            trusted_root_sha256: self.trusted_root_sha256,
            scan_interval: self.scan_interval,
            grace_reports: self.grace_reports,
            action: self.action,
            geo_allowed_countries: self.geo_allowed_countries,
            geo_blocked_countries: self.geo_blocked_countries,
            geo_allowed_regions: self.geo_allowed_regions,
            geo_blocked_regions: self.geo_blocked_regions,
            geo_allow_private_ips: self.geo_allow_private_ips,
        })
    }
}

/// Posture assignments seen from a location.
pub struct LocationPostures;

impl LocationPostures {
    pub async fn find<'e, E: PgExecutor<'e>>(
        executor: E,
        location_id: Id,
    ) -> sqlx::Result<Vec<Id>> {
        query_scalar(
            "SELECT posture_id FROM device_posture_location WHERE location_id = $1 \
             ORDER BY posture_id",
        )
        .bind(location_id)
        .fetch_all(executor)
        .await
    }

    /// Policy IDs of every location, in one query.
    pub async fn all_by_location<'e, E: PgExecutor<'e>>(
        executor: E,
    ) -> sqlx::Result<HashMap<Id, Vec<Id>>> {
        let rows: Vec<(Id, Id)> = query_as(
            "SELECT location_id, posture_id FROM device_posture_location \
             ORDER BY location_id, posture_id",
        )
        .fetch_all(executor)
        .await?;
        let mut map: HashMap<Id, Vec<Id>> = HashMap::new();
        for (location_id, posture_id) in rows {
            map.entry(location_id).or_default().push(posture_id);
        }
        Ok(map)
    }

    /// Which of `locations` have at least one policy (direct or via active firewall rules).
    pub async fn with_postures<'e, E: PgExecutor<'e>>(
        executor: E,
        locations: &[Id],
    ) -> sqlx::Result<Vec<Id>> {
        query_scalar(
            "SELECT DISTINCT location_id FROM ( \
                 SELECT location_id FROM device_posture_location \
                 WHERE location_id = ANY($1) \
                 UNION \
                 SELECT w.id AS location_id FROM wireguard_network w \
                 JOIN firewall_rule r ON r.enabled \
                     AND (r.expires_at IS NULL OR r.expires_at > timezone('UTC', now())) \
                     AND (r.all_locations OR EXISTS ( \
                         SELECT 1 FROM firewall_rule_location fl \
                         WHERE fl.rule_id = r.id AND fl.location_id = w.id \
                     )) \
                 JOIN firewall_rule_posture frp ON frp.rule_id = r.id \
                 WHERE w.id = ANY($1) AND w.acl_enabled AND w.service_location_mode = 'disabled' \
             ) locs ORDER BY location_id",
        )
        .bind(locations)
        .fetch_all(executor)
        .await
    }

    /// All locations that have at least one posture policy (direct or via active firewall rules).
    pub async fn all_with_postures<'e, E: PgExecutor<'e>>(executor: E) -> sqlx::Result<Vec<Id>> {
        query_scalar(
            "SELECT location_id FROM device_posture_location \
             UNION \
             SELECT w.id AS location_id FROM wireguard_network w \
             JOIN firewall_rule r ON r.enabled \
                 AND (r.expires_at IS NULL OR r.expires_at > timezone('UTC', now())) \
                 AND (r.all_locations OR EXISTS ( \
                     SELECT 1 FROM firewall_rule_location fl \
                     WHERE fl.rule_id = r.id AND fl.location_id = w.id \
                 )) \
             JOIN firewall_rule_posture frp ON frp.rule_id = r.id \
             WHERE w.acl_enabled AND w.service_location_mode = 'disabled' \
             ORDER BY location_id",
        )
        .fetch_all(executor)
        .await
    }

    /// How many of `ids` exist, to validate assignments.
    pub async fn count_existing<'e, E: PgExecutor<'e>>(
        executor: E,
        ids: &[Id],
    ) -> sqlx::Result<i64> {
        query_scalar("SELECT count(*) FROM device_posture WHERE id = ANY($1)")
            .bind(ids)
            .fetch_one(executor)
            .await
    }

    /// Sets the policies of a location.
    pub async fn set(
        conn: &mut PgConnection,
        location_id: Id,
        postures: &[Id],
    ) -> sqlx::Result<()> {
        query("DELETE FROM device_posture_location WHERE location_id = $1")
            .bind(location_id)
            .execute(&mut *conn)
            .await?;
        query(
            "INSERT INTO device_posture_location (posture_id, location_id) \
             SELECT unnest($2::bigint[]), $1 ON CONFLICT DO NOTHING",
        )
        .bind(location_id)
        .bind(postures)
        .execute(conn)
        .await?;
        Ok(())
    }
}

/// The last posture facts a device reported and the result of their evaluation.
#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PostureSnapshot {
    pub device_id: Id,
    /// Validated, size-limited facts as reported by the client.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub facts: serde_json::Value,
    pub reported_at: NaiveDateTime,
    /// The location the device was connecting to.
    pub location_id: Option<Id>,
    pub compliant: bool,
    pub failed_checks: Vec<String>,
}

impl PostureSnapshot {
    /// Stores the snapshot, replacing the device's previous one.
    pub async fn upsert<'e, E: PgExecutor<'e>>(&self, executor: E) -> sqlx::Result<()> {
        query(
            "INSERT INTO device_posture_snapshot \
             (device_id, facts, reported_at, location_id, compliant, failed_checks) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (device_id) DO UPDATE SET facts = EXCLUDED.facts, \
             reported_at = EXCLUDED.reported_at, location_id = EXCLUDED.location_id, \
             compliant = EXCLUDED.compliant, failed_checks = EXCLUDED.failed_checks",
        )
        .bind(self.device_id)
        .bind(&self.facts)
        .bind(self.reported_at)
        .bind(self.location_id)
        .bind(self.compliant)
        .bind(&self.failed_checks)
        .execute(executor)
        .await?;
        Ok(())
    }

    /// Records a new evaluation result for a stored snapshot without changing its facts.
    pub async fn set_result<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
        compliant: bool,
        failed_checks: &[String],
    ) -> sqlx::Result<()> {
        query(
            "UPDATE device_posture_snapshot SET compliant = $2, failed_checks = $3 \
             WHERE device_id = $1",
        )
        .bind(device_id)
        .bind(compliant)
        .bind(failed_checks)
        .execute(executor)
        .await?;
        Ok(())
    }

    /// Updates both stored `facts` (e.g. refreshed Geo-IP enrichment) and evaluation result.
    pub async fn set_facts_and_result<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
        facts: &serde_json::Value,
        compliant: bool,
        failed_checks: &[String],
    ) -> sqlx::Result<()> {
        query(
            "UPDATE device_posture_snapshot SET facts = $2, compliant = $3, failed_checks = $4 \
             WHERE device_id = $1",
        )
        .bind(device_id)
        .bind(facts)
        .bind(compliant)
        .bind(failed_checks)
        .execute(executor)
        .await?;
        Ok(())
    }

    pub async fn find<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
    ) -> sqlx::Result<Option<Self>> {
        query_as(
            "SELECT device_id, facts, reported_at, location_id, compliant, failed_checks \
             FROM device_posture_snapshot WHERE device_id = $1",
        )
        .bind(device_id)
        .fetch_optional(executor)
        .await
    }

    /// Snapshots of all devices of a user.
    pub async fn find_for_user<'e, E: PgExecutor<'e>>(
        executor: E,
        user_id: Id,
    ) -> sqlx::Result<Vec<Self>> {
        query_as(
            "SELECT s.device_id, s.facts, s.reported_at, s.location_id, s.compliant, \
             s.failed_checks FROM device_posture_snapshot s JOIN device d ON d.id = s.device_id \
             WHERE d.user_id = $1 ORDER BY s.device_id",
        )
        .bind(user_id)
        .fetch_all(executor)
        .await
    }
}

/// An active VPN session in a posture-checked location, with the device's snapshot if any.
#[derive(Clone, Debug, FromRow)]
pub struct ActiveSessionPosture {
    pub session_id: Id,
    pub device_id: Id,
    pub facts: Option<serde_json::Value>,
}

impl ActiveSessionPosture {
    /// All active sessions of a location, joined with their device's snapshot (one query).
    pub async fn for_location<'e, E: PgExecutor<'e>>(
        executor: E,
        location_id: Id,
    ) -> sqlx::Result<Vec<Self>> {
        query_as(
            "SELECT vs.id session_id, vs.device_id, s.facts \
             FROM vpn_client_session vs \
             LEFT JOIN device_posture_snapshot s ON s.device_id = vs.device_id \
             WHERE vs.location_id = $1 AND vs.state IN ('new', 'connected') \
             ORDER BY vs.id",
        )
        .bind(location_id)
        .fetch_all(executor)
        .await
    }
}

/// The continuous posture settings of a location: the shortest interval, the smallest grace and
/// the strictest action of its policies.
#[derive(Clone, Copy, Debug, FromRow, PartialEq, Eq)]
pub struct LocationScanSettings {
    pub location_id: Id,
    /// Minutes.
    pub scan_interval: i32,
    pub grace_reports: i32,
    pub action: PostureAction,
}

impl LocationScanSettings {
    /// The settings of one location (direct baseline policies plus active firewall-rule policies),
    /// `None` when it has neither. Firewall-only locations use `Alert` for tunnel actions so
    /// strict rule failures never disconnect the base VPN tunnel.
    pub async fn find<'e, E: PgExecutor<'e>>(
        executor: E,
        location_id: Id,
    ) -> sqlx::Result<Option<Self>> {
        query_as(
            "WITH location_policies AS ( \
                 SELECT l.location_id, p.scan_interval, p.grace_reports, p.action, true AS is_location \
                 FROM device_posture_location l \
                 JOIN device_posture p ON p.id = l.posture_id \
                 WHERE l.location_id = $1 \
                 UNION ALL \
                 SELECT w.id AS location_id, p.scan_interval, p.grace_reports, p.action, false AS is_location \
                 FROM wireguard_network w \
                 JOIN firewall_rule r ON r.enabled \
                     AND (r.expires_at IS NULL OR r.expires_at > timezone('UTC', now())) \
                     AND (r.all_locations OR EXISTS ( \
                         SELECT 1 FROM firewall_rule_location fl \
                         WHERE fl.rule_id = r.id AND fl.location_id = w.id \
                     )) \
                 JOIN firewall_rule_posture frp ON frp.rule_id = r.id \
                 JOIN device_posture p ON p.id = frp.posture_id \
                 WHERE w.id = $1 AND w.acl_enabled AND w.service_location_mode = 'disabled' \
             ) \
             SELECT location_id, \
                    min(scan_interval) AS scan_interval, \
                    min(grace_reports) AS grace_reports, \
                    COALESCE(max(action) FILTER (WHERE is_location), 'alert'::posture_action) AS action \
             FROM location_policies \
             GROUP BY location_id",
        )
        .bind(location_id)
        .fetch_optional(executor)
        .await
    }

    /// The settings of every location with direct or firewall-rule posture policies (one query).
    pub async fn all<'e, E: PgExecutor<'e>>(executor: E) -> sqlx::Result<Vec<Self>> {
        query_as(
            "WITH location_policies AS ( \
                 SELECT l.location_id, p.scan_interval, p.grace_reports, p.action, true AS is_location \
                 FROM device_posture_location l \
                 JOIN device_posture p ON p.id = l.posture_id \
                 UNION ALL \
                 SELECT w.id AS location_id, p.scan_interval, p.grace_reports, p.action, false AS is_location \
                 FROM wireguard_network w \
                 JOIN firewall_rule r ON r.enabled \
                     AND (r.expires_at IS NULL OR r.expires_at > timezone('UTC', now())) \
                     AND (r.all_locations OR EXISTS ( \
                         SELECT 1 FROM firewall_rule_location fl \
                         WHERE fl.rule_id = r.id AND fl.location_id = w.id \
                     )) \
                 JOIN firewall_rule_posture frp ON frp.rule_id = r.id \
                 JOIN device_posture p ON p.id = frp.posture_id \
                 WHERE w.acl_enabled AND w.service_location_mode = 'disabled' \
             ) \
             SELECT location_id, \
                    min(scan_interval) AS scan_interval, \
                    min(grace_reports) AS grace_reports, \
                    COALESCE(max(action) FILTER (WHERE is_location), 'alert'::posture_action) AS action \
             FROM location_policies \
             GROUP BY location_id ORDER BY location_id",
        )
        .fetch_all(executor)
        .await
    }
}

/// An active VPN session in a location with posture policies (continuous posture).
#[derive(Clone, Debug, FromRow, PartialEq, Eq)]
pub struct MonitoredSession {
    pub session_id: Id,
    pub device_id: Id,
    pub location_id: Id,
    pub created_at: NaiveDateTime,
}

impl MonitoredSession {
    /// The latest active session of every device in every location with posture policies
    /// (one query).
    pub async fn all_active<'e, E: PgExecutor<'e>>(executor: E) -> sqlx::Result<Vec<Self>> {
        query_as(
            "SELECT DISTINCT ON (vs.device_id, vs.location_id) vs.id session_id, vs.device_id, \
             vs.location_id, vs.created_at FROM vpn_client_session vs \
             WHERE vs.state IN ('new', 'connected') AND vs.location_id IN ( \
                 SELECT location_id FROM device_posture_location \
                 UNION \
                 SELECT w.id FROM wireguard_network w \
                 JOIN firewall_rule r ON r.enabled \
                     AND (r.expires_at IS NULL OR r.expires_at > timezone('UTC', now())) \
                     AND (r.all_locations OR EXISTS ( \
                         SELECT 1 FROM firewall_rule_location fl \
                         WHERE fl.rule_id = r.id AND fl.location_id = w.id \
                     )) \
                 JOIN firewall_rule_posture frp ON frp.rule_id = r.id \
                 WHERE w.acl_enabled AND w.service_location_mode = 'disabled' \
             ) \
             ORDER BY vs.device_id, vs.location_id, vs.created_at DESC, vs.id DESC",
        )
        .fetch_all(executor)
        .await
    }

    /// The latest active session of a device in a location.
    pub async fn find<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
        location_id: Id,
    ) -> sqlx::Result<Option<Self>> {
        query_as(
            "SELECT id session_id, device_id, location_id, created_at FROM vpn_client_session \
             WHERE device_id = $1 AND location_id = $2 AND state IN ('new', 'connected') \
             ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(device_id)
        .bind(location_id)
        .fetch_optional(executor)
        .await
    }
}

/// A device refused new connections to a location until it sends a compliant posture report.
#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PostureQuarantine {
    pub device_id: Id,
    pub location_id: Id,
    pub since: NaiveDateTime,
    pub failed_checks: Vec<String>,
}

impl PostureQuarantine {
    /// Quarantines the device in the location (keeps the original start time).
    pub async fn upsert<'e, E: PgExecutor<'e>>(&self, executor: E) -> sqlx::Result<()> {
        query(
            "INSERT INTO device_posture_quarantine (device_id, location_id, since, failed_checks) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (device_id, location_id) \
             DO UPDATE SET failed_checks = EXCLUDED.failed_checks",
        )
        .bind(self.device_id)
        .bind(self.location_id)
        .bind(self.since)
        .bind(&self.failed_checks)
        .execute(executor)
        .await?;
        Ok(())
    }

    /// Lifts the quarantine; returns whether there was one.
    pub async fn delete<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
        location_id: Id,
    ) -> sqlx::Result<bool> {
        let result = query(
            "DELETE FROM device_posture_quarantine WHERE device_id = $1 AND location_id = $2",
        )
        .bind(device_id)
        .bind(location_id)
        .execute(executor)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn find<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
        location_id: Id,
    ) -> sqlx::Result<Option<Self>> {
        query_as(
            "SELECT device_id, location_id, since, failed_checks FROM device_posture_quarantine \
             WHERE device_id = $1 AND location_id = $2",
        )
        .bind(device_id)
        .bind(location_id)
        .fetch_optional(executor)
        .await
    }

    /// The quarantines of a device, by location.
    pub async fn for_device<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
    ) -> sqlx::Result<Vec<Self>> {
        query_as(
            "SELECT device_id, location_id, since, failed_checks FROM device_posture_quarantine \
             WHERE device_id = $1 ORDER BY location_id",
        )
        .bind(device_id)
        .fetch_all(executor)
        .await
    }
}

impl<I> DevicePosture<I> {
    /// Whether this policy defines any country or region allow/block constraints.
    #[must_use]
    pub fn has_geo_constraints(&self) -> bool {
        !self.geo_allowed_countries.is_empty()
            || !self.geo_blocked_countries.is_empty()
            || !self.geo_allowed_regions.is_empty()
            || !self.geo_blocked_regions.is_empty()
    }
}

/// Metadata for the uploaded MaxMind Geo-IP database stored in `geoip_database`.
#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Eq, Serialize)]
pub struct GeoIpDatabaseMeta {
    pub filename: String,
    pub database_type: String,
    pub has_subdivisions: bool,
    pub build_epoch: Option<i64>,
    pub size_bytes: i64,
    pub sha256: String,
    pub uploaded_at: chrono::DateTime<chrono::Utc>,
}

/// Uploaded MaxMind Geo-IP database singleton row (`id = 1`).
#[derive(Clone, Debug, FromRow, PartialEq, Eq)]
pub struct GeoIpDatabaseRecord {
    pub filename: String,
    pub database_type: String,
    pub has_subdivisions: bool,
    pub build_epoch: Option<i64>,
    pub size_bytes: i64,
    pub sha256: String,
    pub mmdb_bytes: Vec<u8>,
    pub uploaded_at: chrono::DateTime<chrono::Utc>,
}

impl GeoIpDatabaseRecord {
    /// Fetches metadata of the active uploaded database without reading the MMDB blob.
    pub async fn get_meta<'e, E: PgExecutor<'e>>(
        executor: E,
    ) -> sqlx::Result<Option<GeoIpDatabaseMeta>> {
        query_as(
            "SELECT filename, database_type, has_subdivisions, build_epoch, size_bytes, \
             sha256, uploaded_at FROM geoip_database WHERE id = 1",
        )
        .fetch_optional(executor)
        .await
    }

    /// Fetches the active uploaded database including raw MMDB bytes.
    pub async fn get_active<'e, E: PgExecutor<'e>>(executor: E) -> sqlx::Result<Option<Self>> {
        query_as(
            "SELECT filename, database_type, has_subdivisions, build_epoch, size_bytes, \
             sha256, mmdb_bytes, uploaded_at FROM geoip_database WHERE id = 1",
        )
        .fetch_optional(executor)
        .await
    }

    /// Stores or replaces the uploaded Geo-IP database singleton row.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert<'e, E: PgExecutor<'e>>(
        executor: E,
        filename: &str,
        database_type: &str,
        has_subdivisions: bool,
        build_epoch: Option<i64>,
        size_bytes: i64,
        sha256: &str,
        mmdb_bytes: &[u8],
    ) -> sqlx::Result<GeoIpDatabaseMeta> {
        query_as(
            "INSERT INTO geoip_database \
             (id, filename, database_type, has_subdivisions, build_epoch, size_bytes, sha256, \
              mmdb_bytes, uploaded_at) \
             VALUES (1, $1, $2, $3, $4, $5, $6, $7, now()) \
             ON CONFLICT (id) DO UPDATE SET \
                 filename = EXCLUDED.filename, \
                 database_type = EXCLUDED.database_type, \
                 has_subdivisions = EXCLUDED.has_subdivisions, \
                 build_epoch = EXCLUDED.build_epoch, \
                 size_bytes = EXCLUDED.size_bytes, \
                 sha256 = EXCLUDED.sha256, \
                 mmdb_bytes = EXCLUDED.mmdb_bytes, \
                 uploaded_at = now() \
             RETURNING filename, database_type, has_subdivisions, build_epoch, size_bytes, \
                 sha256, uploaded_at",
        )
        .bind(filename)
        .bind(database_type)
        .bind(has_subdivisions)
        .bind(build_epoch)
        .bind(size_bytes)
        .bind(sha256)
        .bind(mmdb_bytes)
        .fetch_one(executor)
        .await
    }

    /// Deletes the uploaded Geo-IP database row; returns whether a row was removed.
    pub async fn delete<'e, E: PgExecutor<'e>>(executor: E) -> sqlx::Result<bool> {
        let result = query("DELETE FROM geoip_database WHERE id = 1")
            .execute(executor)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

/// How long a per-policy compliance status counts for the firewall after it was evaluated.
///
/// Connects, MFA completion, continuous posture reports and policy changes refresh a status.
/// The longest continuous reporting deadline is 15 minutes x 10 missed reports (2.5 hours), so a
/// device that still reports is always refreshed well within this window. A status older than
/// this no longer opens posture-gated firewall rules (the compiler ignores it, and the continuous
/// posture task marks it failed and recompiles). A device on a client without continuous reports
/// must reconnect within this window to keep posture-gated access.
pub const POLICY_STATUS_MAX_AGE_MINUTES: i32 = 6 * 60;

/// A status of a device without an active session at any location is expired once it is older
/// than this (the grace covers the moment between evaluation and the session being created).
pub const POLICY_STATUS_SESSIONLESS_GRACE_MINUTES: i32 = 5;

/// Failure recorded when a status expires.
pub const POLICY_STATUS_EXPIRED: &str = "the device posture status expired; connect again";
/// Failure recorded when the device's VPN sessions ended.
pub const POLICY_STATUS_SESSION_ENDED: &str = "the VPN session ended; connect again";

/// Per-(device, posture policy) evaluation status used by the firewall compiler.
#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Eq, Serialize)]
pub struct DevicePosturePolicyStatus {
    pub device_id: Id,
    pub posture_id: Id,
    pub compliant: bool,
    pub failed_checks: Vec<String>,
    pub evaluated_at: chrono::DateTime<chrono::Utc>,
}

/// Device posture status broken down per policy, joined with policy name for the API.
#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DevicePosturePolicyStatusView {
    pub posture_id: Id,
    pub posture_name: String,
    pub compliant: bool,
    pub failed_checks: Vec<String>,
    pub evaluated_at: chrono::DateTime<chrono::Utc>,
}

impl DevicePosturePolicyStatus {
    /// Upserts evaluation outcomes for `(device_id, posture_id)` and returns `true` when any
    /// policy's effective compliance state for firewall matching changed.
    pub async fn upsert_many(
        conn: &mut PgConnection,
        device_id: Id,
        results: &[(Id, bool, Vec<String>)],
    ) -> sqlx::Result<bool> {
        if results.is_empty() {
            return Ok(false);
        }
        let posture_ids: Vec<Id> = results.iter().map(|(pid, _, _)| *pid).collect();
        let existing: Vec<(Id, bool)> = query_as(
            "SELECT posture_id, compliant FROM device_posture_policy_status \
             WHERE device_id = $1 AND posture_id = ANY($2)",
        )
        .bind(device_id)
        .bind(&posture_ids)
        .fetch_all(&mut *conn)
        .await?;
        let existing_map: HashMap<Id, bool> = existing.into_iter().collect();

        let mut changed = false;
        for (posture_id, compliant, failed_checks) in results {
            let prev = existing_map.get(posture_id).copied();
            if prev.unwrap_or(false) != *compliant {
                changed = true;
            }
            query(
                "INSERT INTO device_posture_policy_status \
                 (device_id, posture_id, compliant, failed_checks, evaluated_at) \
                 VALUES ($1, $2, $3, $4, now()) \
                 ON CONFLICT (device_id, posture_id) DO UPDATE SET \
                     compliant = EXCLUDED.compliant, \
                     failed_checks = EXCLUDED.failed_checks, \
                     evaluated_at = now()",
            )
            .bind(device_id)
            .bind(*posture_id)
            .bind(*compliant)
            .bind(failed_checks)
            .execute(&mut *conn)
            .await?;
        }
        Ok(changed)
    }

    /// Marks every currently-compliant policy status for `device_id` as failed (e.g. when
    /// continuous posture reports stop). Returns `true` if any policy flipped from compliant.
    pub async fn mark_all_failed_for_device<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
        reason: &str,
    ) -> sqlx::Result<bool> {
        let result = query(
            "UPDATE device_posture_policy_status \
             SET compliant = FALSE, failed_checks = ARRAY[$2::text], evaluated_at = now() \
             WHERE device_id = $1 AND compliant = TRUE",
        )
        .bind(device_id)
        .bind(reason)
        .execute(executor)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Marks the given policies failed for `device_id` (inserting a failed row where none
    /// exists). Returns `true` if any of them was compliant before.
    pub async fn mark_failed(
        conn: &mut PgConnection,
        device_id: Id,
        posture_ids: &[Id],
        reason: &str,
    ) -> sqlx::Result<bool> {
        if posture_ids.is_empty() {
            return Ok(false);
        }
        let was_compliant: bool = query_scalar(
            "SELECT EXISTS(SELECT 1 FROM device_posture_policy_status \
             WHERE device_id = $1 AND posture_id = ANY($2) AND compliant = TRUE)",
        )
        .bind(device_id)
        .bind(posture_ids)
        .fetch_one(&mut *conn)
        .await?;
        query(
            "INSERT INTO device_posture_policy_status \
                 (device_id, posture_id, compliant, failed_checks, evaluated_at) \
             SELECT $1, p, FALSE, ARRAY[$3::text], now() FROM UNNEST($2::bigint[]) p \
             ON CONFLICT (device_id, posture_id) DO UPDATE SET \
                 compliant = FALSE, failed_checks = EXCLUDED.failed_checks, evaluated_at = now()",
        )
        .bind(device_id)
        .bind(posture_ids)
        .bind(reason)
        .execute(&mut *conn)
        .await?;
        Ok(was_compliant)
    }

    /// Marks the statuses of `device_id` failed when it has no active VPN session left at any
    /// location. Returns `true` if any status flipped from compliant.
    pub async fn expire_without_session<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
    ) -> sqlx::Result<bool> {
        let result = query(
            "UPDATE device_posture_policy_status \
             SET compliant = FALSE, failed_checks = ARRAY[$2::text], evaluated_at = now() \
             WHERE device_id = $1 AND compliant = TRUE \
             AND NOT EXISTS (SELECT 1 FROM vpn_client_session vs \
                 WHERE vs.device_id = $1 AND vs.state IN ('new', 'connected'))",
        )
        .bind(device_id)
        .bind(POLICY_STATUS_SESSION_ENDED)
        .execute(executor)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Marks failed every compliant status older than [`POLICY_STATUS_MAX_AGE_MINUTES`], and
    /// those of devices without an active session (after a short grace). Returns `true` if any
    /// status flipped, so the firewall must be recompiled.
    pub async fn expire_stale<'e, E: PgExecutor<'e>>(executor: E) -> sqlx::Result<bool> {
        let result = query(
            "UPDATE device_posture_policy_status s \
             SET compliant = FALSE, failed_checks = ARRAY[$3::text], evaluated_at = now() \
             WHERE s.compliant = TRUE AND ( \
                 s.evaluated_at <= now() - make_interval(mins => $1) \
                 OR (s.evaluated_at <= now() - make_interval(mins => $2) \
                     AND NOT EXISTS (SELECT 1 FROM vpn_client_session vs \
                         WHERE vs.device_id = s.device_id AND vs.state IN ('new', 'connected'))) \
             )",
        )
        .bind(POLICY_STATUS_MAX_AGE_MINUTES)
        .bind(POLICY_STATUS_SESSIONLESS_GRACE_MINUTES)
        .bind(POLICY_STATUS_EXPIRED)
        .execute(executor)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Returns per-policy compliance rows for `device_id`, ordered by policy name.
    pub async fn for_device_view<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
    ) -> sqlx::Result<Vec<DevicePosturePolicyStatusView>> {
        query_as(
            "SELECT s.posture_id, p.name AS posture_name, s.compliant, s.failed_checks, s.evaluated_at \
             FROM device_posture_policy_status s \
             JOIN device_posture p ON p.id = s.posture_id \
             WHERE s.device_id = $1 \
             ORDER BY lower(p.name), p.id",
        )
        .bind(device_id)
        .fetch_all(executor)
        .await
    }
}
