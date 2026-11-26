//! What each gateway's firewall enforces, as the gateway last reported it.

use chrono::NaiveDateTime;
use serde::Serialize;
use sqlx::{FromRow, PgExecutor};

use crate::db::Id;

/// Longest error text kept from a gateway; the rest is cut off.
pub const MAX_ERROR_LEN: usize = 1000;
/// Longest revision kept from a gateway (Core's revisions are 32 hex digits).
pub const MAX_REVISION_LEN: usize = 128;

/// A gateway's report on its firewall.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallReport {
    pub applied_revision: Option<String>,
    pub requested_revision: Option<String>,
    pub error: Option<String>,
    pub management_disabled: bool,
    pub peers_withheld: bool,
}

/// Keeps at most `max` bytes of gateway-supplied text, on a character boundary, without
/// control characters.
fn bounded(value: Option<String>, max: usize) -> Option<String> {
    let value: String = value?.chars().filter(|c| !c.is_control()).collect();
    let mut end = value.len().min(max);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    let value = value[..end].trim().to_owned();
    (!value.is_empty()).then_some(value)
}

impl FirewallReport {
    /// Bounds the text fields, which come from the gateway.
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            applied_revision: bounded(self.applied_revision, MAX_REVISION_LEN),
            requested_revision: bounded(self.requested_revision, MAX_REVISION_LEN),
            error: bounded(self.error, MAX_ERROR_LEN),
            ..self
        }
    }
}

/// A stored report, with the gateway it belongs to.
#[derive(Clone, Debug, FromRow, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GatewayFirewallStatus {
    pub gateway_id: Id,
    pub gateway_name: String,
    pub connected: bool,
    pub applied_revision: Option<String>,
    pub requested_revision: Option<String>,
    pub error: Option<String>,
    pub management_disabled: bool,
    pub peers_withheld: bool,
    pub reported_at: Option<NaiveDateTime>,
}

impl GatewayFirewallStatus {
    /// Stores `report` for `gateway_id` and returns the error it replaced, if any, so callers
    /// can tell a new failure from a repeated one.
    pub async fn save<'e, E: PgExecutor<'e>>(
        executor: E,
        gateway_id: Id,
        report: &FirewallReport,
    ) -> Result<Option<Option<String>>, sqlx::Error> {
        // The CTE reads the old row before the upsert replaces it.
        sqlx::query_scalar(
            "WITH old AS (SELECT error FROM gateway_firewall_status WHERE gateway_id = $1), \
            saved AS (INSERT INTO gateway_firewall_status (gateway_id, applied_revision, \
                requested_revision, error, management_disabled, peers_withheld, reported_at) \
                VALUES ($1, $2, $3, $4, $5, $6, now()) \
                ON CONFLICT (gateway_id) DO UPDATE SET applied_revision = $2, \
                requested_revision = $3, error = $4, management_disabled = $5, \
                peers_withheld = $6, reported_at = now() RETURNING gateway_id) \
            SELECT (SELECT error FROM old) FROM saved WHERE EXISTS (SELECT 1 FROM old)",
        )
        .bind(gateway_id)
        .bind(&report.applied_revision)
        .bind(&report.requested_revision)
        .bind(&report.error)
        .bind(report.management_disabled)
        .bind(report.peers_withheld)
        .fetch_optional(executor)
        .await
    }

    /// Every gateway of a location, with its last report (or none yet).
    pub async fn for_location<'e, E: PgExecutor<'e>>(
        executor: E,
        location_id: Id,
    ) -> Result<Vec<Self>, sqlx::Error> {
        sqlx::query_as(
            "SELECT g.id gateway_id, g.name gateway_name, \
                (g.connected_at IS NOT NULL AND (g.disconnected_at IS NULL \
                    OR g.disconnected_at <= g.connected_at)) connected, \
                s.applied_revision, s.requested_revision, s.error, \
                coalesce(s.management_disabled, false) management_disabled, \
                coalesce(s.peers_withheld, false) peers_withheld, s.reported_at \
            FROM gateway g LEFT JOIN gateway_firewall_status s ON s.gateway_id = g.id \
            WHERE g.location_id = $1 AND g.enabled ORDER BY g.id",
        )
        .bind(location_id)
        .fetch_all(executor)
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_text_is_bounded() {
        let report = FirewallReport {
            applied_revision: Some("r".repeat(500)),
            requested_revision: Some("  ".into()),
            error: Some(format!("nft\u{1b}[31m failed {}", "é".repeat(2000))),
            ..FirewallReport::default()
        }
        .sanitized();
        assert_eq!(report.applied_revision.unwrap().len(), MAX_REVISION_LEN);
        assert_eq!(report.requested_revision, None);
        let error = report.error.unwrap();
        assert!(error.len() <= MAX_ERROR_LEN);
        assert!(error.starts_with("nft[31m failed"));
        assert!(!error.chars().any(char::is_control));
    }
}
