pub mod gateway_conversions;

use std::fmt;

mod generated {
    pub mod xguard {
        pub mod proxy {
            pub mod v2 {
                tonic::include_proto!("xguard.proxy.v2");
            }
        }

        pub mod gateway {
            pub mod v2 {
                tonic::include_proto!("xguard.gateway.v2");
            }
        }

        pub mod worker {
            pub mod v1 {
                tonic::include_proto!("xguard.worker.v1");
            }
        }

        pub mod client_types {
            tonic::include_proto!("xguard.client_types");
        }

        pub mod common {
            pub mod v2 {
                tonic::include_proto!("xguard.common.v2");
            }
        }
    }
}

pub mod proxy {
    pub use crate::generated::xguard::proxy::v2::*;
}

pub mod gateway {
    pub use crate::generated::xguard::gateway::v2::*;
}

pub mod worker {
    pub use crate::generated::xguard::worker::v1::*;
}

pub mod client_types {
    pub use crate::generated::xguard::client_types::*;
}

pub mod common {
    pub use crate::generated::xguard::common::v2::*;
}

use client_types::MfaMethod;
use proxy::{CoreError, CoreErrorCode};
use serde::Serialize;
use tonic::{Code, Status};
use xguard_common::{
    db::{
        Id,
        models::{
            Device, User, WireguardNetwork,
            vpn_client_session::VpnClientMfaMethod,
            wireguard::{LocationMfaMode, ServiceLocationMode},
        },
    },
    gateway_types::WireguardPeer,
};

use crate::gateway::Configuration;

// Client MFA methods
impl fmt::Display for MfaMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Totp => "TOTP",
            Self::Email => "Email",
            Self::Oidc => "OIDC",
            Self::Biometric => "Biometric",
            Self::MobileApprove => "MobileApprove",
            Self::Fido2 => "FIDO2",
            Self::Radius => "RADIUS",
        })
    }
}

impl Serialize for MfaMethod {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match *self {
            Self::Totp => serializer.serialize_unit_variant("MfaMethod", 0, "Totp"),
            Self::Email => serializer.serialize_unit_variant("MfaMethod", 1, "Email"),
            Self::Oidc => serializer.serialize_unit_variant("MfaMethod", 2, "Oidc"),
            Self::Biometric => serializer.serialize_unit_variant("MfaMethod", 3, "Biometric"),
            Self::MobileApprove => {
                serializer.serialize_unit_variant("MfaMethod", 4, "MobileApprove")
            }
            Self::Fido2 => serializer.serialize_unit_variant("MfaMethod", 5, "Fido2"),
            Self::Radius => serializer.serialize_unit_variant("MfaMethod", 6, "Radius"),
        }
    }
}

impl From<MfaMethod> for VpnClientMfaMethod {
    fn from(val: MfaMethod) -> Self {
        match val {
            MfaMethod::Totp => Self::Totp,
            MfaMethod::Email => Self::Email,
            MfaMethod::Oidc => Self::Oidc,
            MfaMethod::Biometric => Self::Biometric,
            MfaMethod::MobileApprove => Self::MobileApprove,
            MfaMethod::Fido2 => Self::Fido2,
            MfaMethod::Radius => Self::Radius,
        }
    }
}

impl From<VpnClientMfaMethod> for MfaMethod {
    fn from(val: VpnClientMfaMethod) -> Self {
        match val {
            VpnClientMfaMethod::Totp => Self::Totp,
            VpnClientMfaMethod::Email => Self::Email,
            VpnClientMfaMethod::Oidc => Self::Oidc,
            VpnClientMfaMethod::Biometric => Self::Biometric,
            VpnClientMfaMethod::MobileApprove => Self::MobileApprove,
            VpnClientMfaMethod::Fido2 => Self::Fido2,
            VpnClientMfaMethod::Radius => Self::Radius,
        }
    }
}

/// Message prefix of every device posture refusal.
pub const POSTURE_REJECTED_PREFIX: &str = "Device posture check failed: ";
/// Longest posture refusal message sent to a client.
const MAX_POSTURE_MESSAGE_LEN: usize = 1024;

/// The status core returns when a device does not meet a location's posture policies. It
/// reaches Edge as a `PERMISSION_DENIED` [`CoreError`] with [`CoreErrorCode::PostureRejected`].
#[must_use]
pub fn posture_rejected_status(failed_checks: &[String]) -> Status {
    let mut message = format!("{POSTURE_REJECTED_PREFIX}{}", failed_checks.join("; "));
    if message.len() > MAX_POSTURE_MESSAGE_LEN {
        let mut end = MAX_POSTURE_MESSAGE_LEN - 3;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
        message.push_str("...");
    }
    Status::permission_denied(message)
}

/// The failed check of a device quarantined by continuous posture.
pub const POSTURE_QUARANTINED_REASON: &str =
    "the device is quarantined until it sends a compliant posture report";
/// Message prefix of a refused continuous posture report (bad nonce or sequence number).
pub const POSTURE_REPORT_REFUSED_PREFIX: &str = "Posture report refused: ";
/// Message prefix of a refused hardware-key signature check.
pub const POSTURE_SIGNATURE_INVALID_PREFIX: &str = "Hardware key signature rejected: ";
/// Message when a device attempts to register a hardware key when one is already active.
pub const DEVICE_KEY_ALREADY_REGISTERED_MESSAGE: &str =
    "A hardware key is already registered for this device";
/// Message when a revoked device tries to connect or fetch a challenge without re-enrolling.
pub const DEVICE_REVOKED_MESSAGE: &str =
    "This device was revoked and must be re-enrolled";
/// Message of a continuous posture request over the device's rate limit.
pub const POSTURE_RATE_LIMITED_MESSAGE: &str = "Too many posture reports; retry later";

/// The refusal of a device quarantined in a location. Also a posture refusal, so older clients
/// show it as one.
#[must_use]
pub fn posture_quarantined_status() -> Status {
    posture_rejected_status(&[POSTURE_QUARANTINED_REASON.to_owned()])
}

/// A continuous posture report whose nonce or sequence number Core does not accept; the client
/// asks for a new challenge. Reaches Edge with [`CoreErrorCode::PostureNonceInvalid`].
#[must_use]
pub fn posture_nonce_invalid_status(reason: &str) -> Status {
    Status::failed_precondition(format!("{POSTURE_REPORT_REFUSED_PREFIX}{reason}"))
}

/// A missing, malformed, or invalid hardware key signature. Reaches Edge with
/// [`CoreErrorCode::PostureSignatureInvalid`].
#[must_use]
pub fn posture_signature_invalid_status(reason: &str) -> Status {
    Status::permission_denied(format!("{POSTURE_SIGNATURE_INVALID_PREFIX}{reason}"))
}

/// A duplicate hardware key registration for a device that already has an active key.
#[must_use]
pub fn device_key_already_registered_status() -> Status {
    Status::already_exists(DEVICE_KEY_ALREADY_REGISTERED_MESSAGE)
}

/// A revoked device trying to connect or report posture without re-enrollment.
#[must_use]
pub fn device_revoked_status() -> Status {
    Status::permission_denied(DEVICE_REVOKED_MESSAGE)
}

/// A continuous posture request over the device's rate limit. Reaches Edge with
/// [`CoreErrorCode::PostureRateLimited`].
#[must_use]
pub fn posture_rate_limited_status() -> Status {
    Status::resource_exhausted(POSTURE_RATE_LIMITED_MESSAGE)
}

/// Whether `status` is a posture refusal made by [`posture_rejected_status`].
#[must_use]
pub fn is_posture_rejected(status: &Status) -> bool {
    status.code() == Code::PermissionDenied && status.message().starts_with(POSTURE_REJECTED_PREFIX)
}

impl From<Status> for CoreError {
    fn from(status: Status) -> Self {
        let mut error = Self {
            status_code: status.code().into(),
            message: status.message().into(),
            ..Default::default()
        };
        if is_posture_rejected(&status) {
            if status.message().contains(POSTURE_QUARANTINED_REASON) {
                error.set_code(CoreErrorCode::PostureQuarantined);
            } else {
                error.set_code(CoreErrorCode::PostureRejected);
            }
        } else if status.code() == Code::PermissionDenied
            && status.message().starts_with(POSTURE_SIGNATURE_INVALID_PREFIX)
        {
            error.set_code(CoreErrorCode::PostureSignatureInvalid);
        } else if status.code() == Code::PermissionDenied
            && status.message() == DEVICE_REVOKED_MESSAGE
        {
            error.set_code(CoreErrorCode::DeviceRevoked);
        } else if status.code() == Code::AlreadyExists
            && status.message() == DEVICE_KEY_ALREADY_REGISTERED_MESSAGE
        {
            error.set_code(CoreErrorCode::DeviceKeyAlreadyRegistered);
        } else if status.code() == Code::FailedPrecondition
            && status.message().starts_with(POSTURE_REPORT_REFUSED_PREFIX)
        {
            error.set_code(CoreErrorCode::PostureNonceInvalid);
        } else if status.code() == Code::ResourceExhausted
            && status.message() == POSTURE_RATE_LIMITED_MESSAGE
        {
            error.set_code(CoreErrorCode::PostureRateLimited);
        }
        error
    }
}

impl CoreError {
    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self {
            status_code: Code::Unauthenticated.into(),
            message: message.into(),
            ..Default::default()
        }
    }

    /// Attaches the reason the proxy uses to pick a user-facing message.
    #[must_use]
    pub fn with_code(mut self, code: CoreErrorCode) -> Self {
        self.set_code(code);
        self
    }

    /// An `invalid_argument` error carrying a caller-facing message.
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self {
            status_code: tonic::Code::InvalidArgument.into(),
            message: message.into(),
            ..Default::default()
        }
    }

    /// An `internal` error carrying a caller-facing message.
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            status_code: tonic::Code::Internal.into(),
            message: message.into(),
            ..Default::default()
        }
    }

    /// A `not_found` error carrying a caller-facing message.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            status_code: tonic::Code::NotFound.into(),
            message: message.into(),
            ..Default::default()
        }
    }

    /// A `failed_precondition` error carrying a caller-facing message.
    pub fn failed_precondition(message: impl Into<String>) -> Self {
        Self {
            status_code: tonic::Code::FailedPrecondition.into(),
            message: message.into(),
            ..Default::default()
        }
    }
}

impl From<Device<Id>> for client_types::Device {
    fn from(device: Device<Id>) -> Self {
        Self {
            id: device.id,
            name: device.name,
            pubkey: device.wireguard_pubkey,
            user_id: device.user_id,
            created_at: device.created.and_utc().timestamp(),
        }
    }
}

impl From<User<Id>> for client_types::AdminInfo {
    fn from(admin: User<Id>) -> Self {
        Self {
            name: format!("{} {}", admin.first_name, admin.last_name),
            phone_number: admin.phone,
            email: admin.email,
        }
    }
}

impl From<LocationMfaMode> for client_types::LocationMfaMode {
    fn from(value: LocationMfaMode) -> Self {
        match value {
            LocationMfaMode::Disabled => Self::Disabled,
            LocationMfaMode::Internal => Self::Internal,
            LocationMfaMode::External => Self::External,
        }
    }
}

impl From<ServiceLocationMode> for client_types::ServiceLocationMode {
    fn from(value: ServiceLocationMode) -> Self {
        match value {
            ServiceLocationMode::Disabled => Self::Disabled,
            ServiceLocationMode::PreLogon => Self::Prelogon,
            ServiceLocationMode::AlwaysOn => Self::Alwayson,
        }
    }
}

impl Configuration {
    pub fn new(location: &WireguardNetwork<Id>, peers: Vec<WireguardPeer>) -> Self {
        Self {
            name: location.name.clone(),
            port: location.port.cast_unsigned(),
            private_key: location.prvkey.clone(),
            addresses: location.address().iter().map(ToString::to_string).collect(),
            peers: peers.into_iter().map(Into::into).collect(),
            mtu: location.mtu.cast_unsigned(),
            fwmark: location.fwmark as u32,
            // Set by callers that compiled the location's firewall policy.
            firewall: None,
        }
    }
}

#[cfg(test)]
mod posture_tests {
    use super::*;

    #[test]
    fn posture_refusal_carries_its_code() {
        let status = posture_rejected_status(&["disk encryption is required".into()]);
        assert_eq!(status.code(), Code::PermissionDenied);
        assert!(is_posture_rejected(&status));
        let error = CoreError::from(status);
        assert_eq!(error.code(), CoreErrorCode::PostureRejected);
        assert_eq!(
            error.message,
            "Device posture check failed: disk encryption is required"
        );

        let other = CoreError::from(Status::permission_denied("device is not assigned"));
        assert_eq!(other.code(), CoreErrorCode::Unspecified);
    }

    #[test]
    fn continuous_posture_errors_carry_their_codes() {
        let quarantined = CoreError::from(posture_quarantined_status());
        assert_eq!(quarantined.code(), CoreErrorCode::PostureQuarantined);
        assert_eq!(quarantined.status_code, i32::from(Code::PermissionDenied));
        // Older clients recognise it as a posture refusal by its prefix.
        assert!(quarantined.message.starts_with(POSTURE_REJECTED_PREFIX));

        let nonce = CoreError::from(posture_nonce_invalid_status("expired nonce"));
        assert_eq!(nonce.code(), CoreErrorCode::PostureNonceInvalid);
        assert_eq!(nonce.message, "Posture report refused: expired nonce");

        let limited = CoreError::from(posture_rate_limited_status());
        assert_eq!(limited.code(), CoreErrorCode::PostureRateLimited);

        let other = CoreError::from(Status::failed_precondition("no active session"));
        assert_eq!(other.code(), CoreErrorCode::Unspecified);
        let other = CoreError::from(Status::resource_exhausted("polling too often"));
        assert_eq!(other.code(), CoreErrorCode::Unspecified);

        let sig = CoreError::from(posture_signature_invalid_status("bad signature"));
        assert_eq!(sig.code(), CoreErrorCode::PostureSignatureInvalid);
        assert!(sig.message.starts_with(POSTURE_SIGNATURE_INVALID_PREFIX));

        let dup = CoreError::from(device_key_already_registered_status());
        assert_eq!(dup.code(), CoreErrorCode::DeviceKeyAlreadyRegistered);

        let revoked = CoreError::from(device_revoked_status());
        assert_eq!(revoked.code(), CoreErrorCode::DeviceRevoked);
    }

    #[test]
    fn posture_refusal_is_bounded() {
        let long = vec!["é".repeat(400); 10];
        let status = posture_rejected_status(&long);
        assert!(status.message().len() <= 1024);
        assert!(status.message().ends_with("..."));
    }
}
