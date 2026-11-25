//! The one-time code that proves the person running the setup wizard can read Core's log.
//!
//! Until the first admin exists the wizard has no other way to tell the operator from anyone
//! else who can reach the port. Core prints the code to its log at startup and the wizard asks
//! for it before it creates the admin.

use std::{fmt, sync::Arc};

use axum::http::HeaderMap;
use rand::{Rng, rngs::OsRng};
use xguard_common::db::models::polling_token::constant_time_eq;

/// Request header the wizard sends the code in.
pub const SETUP_TOKEN_HEADER: &str = "x-xguard-setup-token";

/// Unambiguous characters (no 0/O, 1/I/L, U).
const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";
const GROUPS: usize = 5;
const GROUP_LEN: usize = 4;
/// Shortest code accepted from `XGUARD_SETUP_TOKEN`.
pub const MIN_CONFIGURED_LEN: usize = 16;

/// The setup code. `Debug` never shows it.
#[derive(Clone)]
pub struct SetupToken {
    normalized: Arc<str>,
    display: Arc<str>,
}

impl fmt::Debug for SetupToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SetupToken(<redacted>)")
    }
}

/// Codes are compared without case, spaces or dashes, so `abcd-efgh` and `ABCDEFGH` match.
fn normalize(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_uppercase)
        .collect()
}

impl SetupToken {
    /// A new random code: 5 groups of 4 characters from a 30-letter alphabet (about 98 bits).
    #[must_use]
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let groups: Vec<String> = (0..GROUPS)
            .map(|_| {
                (0..GROUP_LEN)
                    .map(|_| char::from(ALPHABET[rng.gen_range(0..ALPHABET.len())]))
                    .collect()
            })
            .collect();
        Self::from_value(&groups.join("-"))
    }

    /// The code from `XGUARD_SETUP_TOKEN`; too short a value is refused.
    pub fn configured(value: &str) -> Result<Self, String> {
        if normalize(value).chars().count() < MIN_CONFIGURED_LEN {
            return Err(format!(
                "XGUARD_SETUP_TOKEN must have at least {MIN_CONFIGURED_LEN} characters"
            ));
        }
        Ok(Self::from_value(value))
    }

    fn from_value(value: &str) -> Self {
        Self {
            normalized: normalize(value).into(),
            display: value.trim().into(),
        }
    }

    /// The code as printed to the log.
    #[must_use]
    pub fn display(&self) -> &str {
        &self.display
    }

    /// Constant-time check of a presented code.
    #[must_use]
    pub fn matches(&self, presented: &str) -> bool {
        let presented = normalize(presented);
        !presented.is_empty() && constant_time_eq(presented.as_bytes(), self.normalized.as_bytes())
    }

    /// Check the code in the request's [`SETUP_TOKEN_HEADER`].
    #[must_use]
    pub fn matches_request(&self, headers: &HeaderMap) -> bool {
        headers
            .get(SETUP_TOKEN_HEADER)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| self.matches(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_codes_are_random_and_readable() {
        let first = SetupToken::generate();
        let second = SetupToken::generate();
        assert_ne!(first.display(), second.display());
        assert_eq!(first.display().len(), GROUPS * GROUP_LEN + GROUPS - 1);
        assert!(
            first
                .display()
                .chars()
                .all(|c| c == '-' || ALPHABET.contains(&(c as u8)))
        );
        assert!(!format!("{first:?}").contains(first.display()));
    }

    #[test]
    fn matching_ignores_case_spaces_and_dashes_only() {
        let token = SetupToken::from_value("ABCD-EFGH-JKMN-PQRS-TVWX");
        assert!(token.matches("ABCD-EFGH-JKMN-PQRS-TVWX"));
        assert!(token.matches(" abcd efgh jkmn pqrs tvwx "));
        assert!(token.matches("ABCDEFGHJKMNPQRSTVWX"));
        assert!(!token.matches("ABCD-EFGH-JKMN-PQRS-TVWY"));
        assert!(!token.matches("ABCD-EFGH-JKMN-PQRS"));
        assert!(!token.matches(""));
        assert!(!token.matches("----"));
    }

    #[test]
    fn configured_codes_must_be_long_enough() {
        assert!(SetupToken::configured("short").is_err());
        let token = SetupToken::configured("a-long-enough-setup-code").unwrap();
        assert!(token.matches("A-LONG-ENOUGH-SETUP-CODE"));
    }
}
