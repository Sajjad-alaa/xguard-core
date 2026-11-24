//! The digest of a device's posture facts, used for digest-only reports.
//!
//! The canonical form is the protobuf encoding of [`DevicePostureFacts`] with `collected_at`
//! set to 0: prost writes fields in field-number order and leaves unset fields out, so equal
//! facts always give equal bytes, whatever new fields the message gains. The digest is the
//! lowercase hex SHA-256 of those bytes.
//!
//! The facts stay an opaque structure here: nothing in this module looks at individual facts,
//! so new facts are covered without changes.

use prost::Message;
use sha2::{Digest, Sha256};
use xguard_proto::client_types::DevicePostureFacts;

/// Length of a digest in hex characters.
pub const DIGEST_LEN: usize = 64;

/// The digest of `facts`, ignoring when they were collected.
#[must_use]
pub fn facts_digest(facts: &DevicePostureFacts) -> String {
    let mut canonical = facts.clone();
    canonical.collected_at = 0;
    let hash = Sha256::digest(canonical.encode_to_vec());
    let mut hex = String::with_capacity(DIGEST_LEN);
    for byte in hash {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Whether `value` looks like a digest (64 lowercase hex characters).
#[must_use]
pub fn is_digest(value: &str) -> bool {
    value.len() == DIGEST_LEN
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use xguard_proto::client_types::PostureOs;

    use super::*;

    fn facts() -> DevicePostureFacts {
        DevicePostureFacts {
            os: PostureOs::Linux as i32,
            os_version: Some("24.04".into()),
            client_version: "2.4.0".into(),
            disk_encrypted: Some(true),
            collected_at: 1_790_000_000,
            facts_revision: 2,
            ..Default::default()
        }
    }

    #[test]
    fn digest_ignores_collection_time_only() {
        let base = facts_digest(&facts());
        assert!(is_digest(&base));
        let mut later = facts();
        later.collected_at += 300;
        assert_eq!(facts_digest(&later), base);
        let mut changed = facts();
        changed.disk_encrypted = Some(false);
        assert_ne!(facts_digest(&changed), base);
        let mut unknown = facts();
        unknown.disk_encrypted = None;
        assert_ne!(facts_digest(&unknown), base);
        assert_ne!(facts_digest(&unknown), facts_digest(&changed));
        // The desktop client pins the same value (posture::monitor tests in xguard-client).
        let mut cross_check = facts();
        cross_check.client_version = "2.4.0".into();
        assert_eq!(
            facts_digest(&cross_check),
            "863ce04224378872d845f02747c5a19444eafef67867883ff945f6c967dd1738"
        );
    }

    #[test]
    fn digest_is_stable() {
        // The canonical form must not change between releases: clients compare against it.
        let empty = DevicePostureFacts::default();
        assert_eq!(
            facts_digest(&empty),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(!is_digest(
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        ));
        assert!(!is_digest("abc"));
        assert!(!is_digest(&"g".repeat(DIGEST_LEN)));
    }
}
