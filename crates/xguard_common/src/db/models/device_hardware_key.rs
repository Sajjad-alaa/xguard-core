use std::{collections::HashMap, fmt};

use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgExecutor, Type, query, query_as};

use crate::db::{Id, models::device_posture::OsType};

/// Where a device's P-256 identity key is stored.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash, Serialize, Type)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[sqlx(type_name = "hardware_key_backing", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum HardwareKeyBacking {
    Software,
    Tee,
    Tpm,
    SecureEnclave,
    Strongbox,
}

impl HardwareKeyBacking {
    /// Canonical wire string used in domain-separated signing payloads.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::Tee => "tee",
            Self::Tpm => "tpm",
            Self::SecureEnclave => "secure_enclave",
            Self::Strongbox => "strongbox",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Software => "Software (not hardware-backed)",
            Self::Tee => "Android TEE",
            Self::Tpm => "TPM 2.0",
            Self::SecureEnclave => "Apple Secure Enclave",
            Self::Strongbox => "Android StrongBox",
        }
    }

    /// Whether a key with backing `self` satisfies the minimum requirement `min`.
    /// Software keys NEVER satisfy any hardware-key requirement.
    #[must_use]
    pub const fn satisfies(self, min: Self) -> bool {
        match (self, min) {
            (Self::Software, _) | (_, Self::Software) => false,
            (Self::Strongbox, Self::Tee | Self::Strongbox) => true,
            (Self::Tee, Self::Tee) => true,
            (Self::Tpm, Self::Tpm) => true,
            (Self::SecureEnclave, Self::SecureEnclave) => true,
            _ => false,
        }
    }

    /// Whether `self` is a valid hardware-key policy requirement for `os`.
    #[must_use]
    pub const fn valid_for_os(self, os: OsType) -> bool {
        matches!(
            (self, os),
            (Self::Tpm, OsType::Windows | OsType::Linux)
                | (Self::SecureEnclave, OsType::Macos | OsType::Ios)
                | (Self::Tee | Self::Strongbox, OsType::Android)
        )
    }
}

impl fmt::Display for HardwareKeyBacking {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Platform attestation status of a registered device key.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Hash, Serialize, Type)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[sqlx(type_name = "hardware_key_attestation_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum HardwareKeyAttestationStatus {
    #[default]
    Reported,
    Verified,
    Failed,
}

impl fmt::Display for HardwareKeyAttestationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Reported => "reported",
            Self::Verified => "verified",
            Self::Failed => "failed",
        })
    }
}

/// Stored hardware-bound P-256 public key for a registered device.
#[derive(Clone, Debug, FromRow)]
pub struct DeviceHardwareKey {
    pub device_id: Id,
    pub public_key_spki: Vec<u8>,
    pub fingerprint: String,
    pub backing: HardwareKeyBacking,
    pub attestation_status: HardwareKeyAttestationStatus,
    pub attestation_format: Option<String>,
    pub attestation_details: Option<serde_json::Value>,
    pub registered_at: NaiveDateTime,
    pub last_verified_at: Option<NaiveDateTime>,
    pub revoked_at: Option<NaiveDateTime>,
    pub revoked_by: Option<Id>,
}

/// Admin-facing summary of a device's registered key (omits raw SPKI bytes).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceHardwareKeyView {
    pub fingerprint: String,
    pub backing: HardwareKeyBacking,
    pub attestation_status: HardwareKeyAttestationStatus,
    pub attestation_format: Option<String>,
    pub registered_at: NaiveDateTime,
    pub last_verified_at: Option<NaiveDateTime>,
    pub revoked_at: Option<NaiveDateTime>,
}

impl From<DeviceHardwareKey> for DeviceHardwareKeyView {
    fn from(key: DeviceHardwareKey) -> Self {
        Self {
            fingerprint: key.fingerprint,
            backing: key.backing,
            attestation_status: key.attestation_status,
            attestation_format: key.attestation_format,
            registered_at: key.registered_at,
            last_verified_at: key.last_verified_at,
            revoked_at: key.revoked_at,
        }
    }
}

macro_rules! hwkey_columns {
    ($prefix:literal) => {
        concat!(
            $prefix,
            "device_id, ",
            $prefix,
            "public_key_spki, ",
            $prefix,
            "fingerprint, ",
            $prefix,
            "backing, ",
            $prefix,
            "attestation_status, ",
            $prefix,
            "attestation_format, ",
            $prefix,
            "attestation_details, ",
            $prefix,
            "registered_at, ",
            $prefix,
            "last_verified_at, ",
            $prefix,
            "revoked_at, ",
            $prefix,
            "revoked_by"
        )
    };
}

impl DeviceHardwareKey {
    /// Returns whether this key is currently active (not revoked).
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }

    pub async fn find_by_device<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
    ) -> sqlx::Result<Option<Self>> {
        query_as(concat!(
            "SELECT ",
            hwkey_columns!(""),
            " FROM device_hardware_key WHERE device_id = $1"
        ))
        .bind(device_id)
        .fetch_optional(executor)
        .await
    }

    /// Loads active or revoked hardware keys for a set of devices in a single query.
    pub async fn find_by_devices<'e, E: PgExecutor<'e>>(
        executor: E,
        device_ids: &[Id],
    ) -> sqlx::Result<HashMap<Id, Self>> {
        if device_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows: Vec<Self> = query_as(concat!(
            "SELECT ",
            hwkey_columns!(""),
            " FROM device_hardware_key WHERE device_id = ANY($1)"
        ))
        .bind(device_ids)
        .fetch_all(executor)
        .await?;
        Ok(rows.into_iter().map(|row| (row.device_id, row)).collect())
    }

    /// Batch loads all hardware keys belonging to `user_id`'s devices.
    pub async fn find_for_user<'e, E: PgExecutor<'e>>(
        executor: E,
        user_id: Id,
    ) -> sqlx::Result<HashMap<Id, Self>> {
        let rows: Vec<Self> = query_as(concat!(
            "SELECT ",
            hwkey_columns!("k."),
            " FROM device_hardware_key k JOIN device d ON d.id = k.device_id \
             WHERE d.user_id = $1"
        ))
        .bind(user_id)
        .fetch_all(executor)
        .await?;
        Ok(rows.into_iter().map(|row| (row.device_id, row)).collect())
    }

    /// Registers a hardware key for `device_id`. Uses `ON CONFLICT (device_id) DO NOTHING`
    /// so an active key cannot be silently overwritten; returns `true` when inserted.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_if_absent<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
        public_key_spki: &[u8],
        fingerprint: &str,
        backing: HardwareKeyBacking,
        attestation_status: HardwareKeyAttestationStatus,
        attestation_format: Option<&str>,
        attestation_details: Option<&serde_json::Value>,
    ) -> sqlx::Result<bool> {
        let result = query(
            "INSERT INTO device_hardware_key \
             (device_id, public_key_spki, fingerprint, backing, attestation_status, \
              attestation_format, attestation_details) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (device_id) DO NOTHING",
        )
        .bind(device_id)
        .bind(public_key_spki)
        .bind(fingerprint)
        .bind(backing)
        .bind(attestation_status)
        .bind(attestation_format)
        .bind(attestation_details)
        .execute(executor)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Replaces the active key of `device_id` whose fingerprint is `old_fingerprint` (a
    /// rotation signed by that key). Returns `false` when the key was revoked or changed
    /// meanwhile.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
        old_fingerprint: &str,
        public_key_spki: &[u8],
        fingerprint: &str,
        backing: HardwareKeyBacking,
        attestation_status: HardwareKeyAttestationStatus,
        attestation_format: Option<&str>,
        attestation_details: Option<&serde_json::Value>,
    ) -> sqlx::Result<bool> {
        let result = query(
            "UPDATE device_hardware_key SET \
             public_key_spki = $3, fingerprint = $4, backing = $5, attestation_status = $6, \
             attestation_format = $7, attestation_details = $8, \
             registered_at = (now() AT TIME ZONE 'utc'), last_verified_at = NULL, \
             assertion_counter = 0 \
             WHERE device_id = $1 AND fingerprint = $2 AND revoked_at IS NULL",
        )
        .bind(device_id)
        .bind(old_fingerprint)
        .bind(public_key_spki)
        .bind(fingerprint)
        .bind(backing)
        .bind(attestation_status)
        .bind(attestation_format)
        .bind(attestation_details)
        .execute(executor)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Records an Apple App Attest assertion counter for the active key `fingerprint` of
    /// `device_id`, only if it is larger than every counter accepted before. Returns `false`
    /// for a counter that did not increase (a replayed or cloned assertion).
    pub async fn advance_assertion_counter<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
        fingerprint: &str,
        counter: u32,
    ) -> sqlx::Result<bool> {
        let result = query(
            "UPDATE device_hardware_key SET assertion_counter = $3 \
             WHERE device_id = $1 AND fingerprint = $2 AND revoked_at IS NULL \
             AND assertion_counter < $3",
        )
        .bind(device_id)
        .bind(fingerprint)
        .bind(i64::from(counter))
        .execute(executor)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Records the most recent time a signature from `device_id` was verified.
    pub async fn touch_verified<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
    ) -> sqlx::Result<()> {
        query(
            "UPDATE device_hardware_key \
             SET last_verified_at = (now() AT TIME ZONE 'utc') \
             WHERE device_id = $1 AND revoked_at IS NULL",
        )
        .bind(device_id)
        .execute(executor)
        .await?;
        Ok(())
    }

    /// Marks the active key of `device_id` revoked; returns the updated row if unrevoked.
    pub async fn revoke<'e, E: PgExecutor<'e>>(
        executor: E,
        device_id: Id,
        revoked_by: Id,
    ) -> sqlx::Result<Option<Self>> {
        query_as(concat!(
            "UPDATE device_hardware_key \
             SET revoked_at = (now() AT TIME ZONE 'utc'), revoked_by = $2 \
             WHERE device_id = $1 AND revoked_at IS NULL RETURNING ",
            hwkey_columns!("")
        ))
        .bind(device_id)
        .bind(revoked_by)
        .fetch_optional(executor)
        .await
    }
}
