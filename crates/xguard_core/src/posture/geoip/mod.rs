//! Geo-IP lookup service backed by MaxMind DB v2 databases and optional CIDR overrides.
//!
//! Priority for database loading:
//! 1. Uploaded database persisted in PostgreSQL (`geoip_database`, source `"uploaded"`).
//! 2. Local MMDB file configured via `XGUARD_GEOIP_DB_PATH` (source `"file"`).
//! 3. Unloaded (`source = "none"`).
//!
//! Optional JSON CIDR overrides (`XGUARD_GEOIP_OVERRIDES_PATH`) are evaluated longest-prefix-first
//! before any MMDB lookup.

use std::{
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::{Arc, RwLock},
};

use chrono::{DateTime, Utc};
use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use xguard_common::db::models::device_posture::{GeoIpDatabaseMeta, GeoIpDatabaseRecord};

use self::mmdb::{MmdbError, MmdbReader, normalize_region_code};
use super::facts::GeoIpFact;

pub mod mmdb;

/// Maximum upload size accepted for Geo-IP MMDB files (100 MiB).
pub const MAX_GEOIP_UPLOAD_BYTES: usize = 100 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ApiGeoIpStatus {
    pub loaded: bool,
    pub source: String,
    pub filename: Option<String>,
    pub database_type: Option<String>,
    pub has_subdivisions: bool,
    pub build_epoch: Option<i64>,
    pub size_bytes: Option<i64>,
    pub sha256: Option<String>,
    pub uploaded_at: Option<DateTime<Utc>>,
    /// The database was built more than [`GEOIP_STALE_AFTER_DAYS`] days ago (or has no build
    /// date): country assignments drift, so it should be replaced.
    pub stale: bool,
}

/// MaxMind updates its databases weekly; one older than this is reported as stale.
pub const GEOIP_STALE_AFTER_DAYS: i64 = 45;

/// Whether a database built at `build_epoch` (Unix seconds) is stale at `now`.
#[must_use]
pub fn geoip_is_stale(build_epoch: Option<i64>, now: DateTime<Utc>) -> bool {
    build_epoch.is_none_or(|epoch| now.timestamp() - epoch > GEOIP_STALE_AFTER_DAYS * 86_400)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ApiGeoIpLookup {
    pub ip: String,
    pub loaded: bool,
    pub found: bool,
    pub geo_ip: Option<GeoIpFact>,
}

/// Optional JSON override entry mapping a CIDR block to Geo-IP attributes.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct GeoIpOverrideEntry {
    pub cidr: IpNetwork,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub country_name: Option<String>,
    #[serde(default)]
    pub region_code: Option<String>,
    #[serde(default)]
    pub region_name: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub is_private: Option<bool>,
}

#[derive(Clone, Debug)]
struct LoadedDatabase {
    reader: MmdbReader,
    source: &'static str,
    filename: Option<String>,
    size_bytes: i64,
    sha256: String,
    uploaded_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default)]
struct GeoIpState {
    db: Option<Arc<LoadedDatabase>>,
    overrides: Arc<Vec<GeoIpOverrideEntry>>,
    file_path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookupOutcome {
    pub loaded: bool,
    pub found: bool,
    pub geo_ip: Option<GeoIpFact>,
}

/// Thread-safe, hot-reloadable Geo-IP lookup service.
#[derive(Debug, Default)]
pub struct GeoIpService {
    state: RwLock<GeoIpState>,
}

impl GeoIpService {
    /// Creates an empty `GeoIpService` with no database or overrides loaded.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates a `GeoIpService` from local config paths (`geoip_db_path` and
    /// `geoip_overrides_path`) without querying the database.
    #[must_use]
    pub fn from_paths(db_path: Option<&str>, overrides_path: Option<&str>) -> Self {
        let service = Self::empty();
        service.configure_paths(db_path, overrides_path);
        service
    }

    /// Creates a `GeoIpService` from in-memory MMDB v2 bytes (primarily for tests).
    pub fn from_mmdb_bytes(
        filename: impl Into<String>,
        bytes: Vec<u8>,
        uploaded_at: Option<DateTime<Utc>>,
    ) -> Result<Self, MmdbError> {
        let loaded = load_from_mmdb_bytes("uploaded", Some(filename.into()), bytes, uploaded_at)?;
        let service = Self::empty();
        let mut guard = service
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.db = Some(Arc::new(loaded));
        drop(guard);
        Ok(service)
    }

    /// Creates a `GeoIpService` with synthetic CIDR overrides (primarily for tests).
    #[must_use]
    pub fn with_overrides(overrides: Vec<GeoIpOverrideEntry>) -> Self {
        let service = Self::empty();
        service.set_overrides(overrides);
        service
    }

    /// Replaces the in-memory CIDR overrides, sorted longest-prefix-first.
    pub fn set_overrides(&self, mut overrides: Vec<GeoIpOverrideEntry>) {
        sort_overrides(&mut overrides);
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.overrides = Arc::new(overrides);
    }

    /// Configures fallback file paths and loads any present fallback MMDB / overrides file.
    pub fn configure_paths(&self, db_path: Option<&str>, overrides_path: Option<&str>) {
        let normalized_db = db_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let overrides = overrides_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|path| match load_overrides_file(Path::new(path)) {
                Ok(entries) => Some(entries),
                Err(err) => {
                    warn!("Failed to load Geo-IP overrides from {path}: {err}");
                    None
                }
            });
        let file_db =
            normalized_db
                .as_deref()
                .and_then(|path| match load_file_db(Path::new(path)) {
                    Ok(db) => Some(db),
                    Err(err) => {
                        warn!("Failed to load Geo-IP database file {path}: {err}");
                        None
                    }
                });

        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.file_path = normalized_db;
        if let Some(mut entries) = overrides {
            sort_overrides(&mut entries);
            guard.overrides = Arc::new(entries);
        }
        if guard.db.as_ref().is_none_or(|db| db.source == "file") {
            guard.db = file_db.map(Arc::new);
        }
    }

    /// Loads the active Geo-IP database from PostgreSQL, falling back to `db_path`, plus
    /// optional `overrides_path`.
    pub async fn load(pool: &PgPool, db_path: Option<&str>, overrides_path: Option<&str>) -> Self {
        let service = Self::from_paths(db_path, overrides_path);
        if let Err(err) = service.reload_from_db(pool).await {
            warn!("Failed to load uploaded Geo-IP database from PostgreSQL: {err}");
        }
        service
    }

    /// Reloads the active Geo-IP database from PostgreSQL, falling back to the configured
    /// file path (or `"none"` if unavailable).
    pub async fn reload_from_db(&self, pool: &PgPool) -> Result<(), String> {
        let record = GeoIpDatabaseRecord::get_active(pool)
            .await
            .map_err(|err| err.to_string())?;
        if let Some(record) = record {
            // CPU-bound (every record is checked): run it on a blocking thread.
            let loaded = tokio::task::spawn_blocking(move || load_from_db_record(record))
                .await
                .map_err(|err| err.to_string())?
                .map_err(|err| err.to_string())?;
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.db = Some(Arc::new(loaded));
            return Ok(());
        }
        self.reload_fallback_only();
        Ok(())
    }

    /// Installs a pre-validated uploaded MMDB immediately (atomically replacing any prior DB).
    pub fn install_validated(&self, meta: &GeoIpDatabaseMeta, validated: ValidatedMmdb) {
        let loaded = LoadedDatabase {
            reader: validated.reader,
            source: "uploaded",
            filename: Some(meta.filename.clone()),
            size_bytes: meta.size_bytes,
            sha256: meta.sha256.clone(),
            uploaded_at: Some(meta.uploaded_at),
        };
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.db = Some(Arc::new(loaded));
    }

    /// Installs validated uploaded MMDB bytes immediately (atomically replacing any prior DB).
    pub fn install_uploaded(
        &self,
        meta: &GeoIpDatabaseMeta,
        mmdb_bytes: Vec<u8>,
    ) -> Result<(), MmdbError> {
        let reader = MmdbReader::from_bytes(mmdb_bytes)?;
        let loaded = LoadedDatabase {
            reader,
            source: "uploaded",
            filename: Some(meta.filename.clone()),
            size_bytes: meta.size_bytes,
            sha256: meta.sha256.clone(),
            uploaded_at: Some(meta.uploaded_at),
        };
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.db = Some(Arc::new(loaded));
        Ok(())
    }

    /// Drops any uploaded DB from memory and falls back to `file_path` (if configured & valid).
    pub fn reload_fallback_only(&self) {
        let file_path = {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.file_path.clone()
        };
        let file_db = file_path
            .as_deref()
            .and_then(|path| match load_file_db(Path::new(path)) {
                Ok(db) => Some(Arc::new(db)),
                Err(err) => {
                    warn!("Failed to load fallback Geo-IP database file {path}: {err}");
                    None
                }
            });
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.db = file_db;
    }

    /// Returns the current Geo-IP database status.
    #[must_use]
    pub fn status(&self) -> ApiGeoIpStatus {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &guard.db {
            Some(db) => {
                let meta = db.reader.metadata();
                ApiGeoIpStatus {
                    loaded: true,
                    source: db.source.to_owned(),
                    filename: db.filename.clone(),
                    database_type: Some(meta.database_type.clone()),
                    has_subdivisions: db.reader.has_subdivisions(),
                    build_epoch: meta.build_epoch,
                    size_bytes: Some(db.size_bytes),
                    sha256: Some(db.sha256.clone()),
                    uploaded_at: db.uploaded_at,
                    stale: geoip_is_stale(meta.build_epoch, Utc::now()),
                }
            }
            None => ApiGeoIpStatus {
                loaded: false,
                source: "none".to_owned(),
                filename: None,
                database_type: None,
                has_subdivisions: false,
                build_epoch: None,
                size_bytes: None,
                sha256: None,
                uploaded_at: None,
                stale: false,
            },
        }
    }

    /// Looks up `ip` against overrides first (longest-prefix-first), then the active MMDB,
    /// and classifies private/special-use IP addresses.
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> LookupOutcome {
        let (db, overrides) = {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (guard.db.clone(), Arc::clone(&guard.overrides))
        };
        let loaded = db.is_some();

        if let Some(entry) = find_override(&overrides, ip) {
            return LookupOutcome {
                loaded,
                found: true,
                geo_ip: Some(override_to_fact(entry, ip)),
            };
        }

        let is_private = is_private_ip(ip);
        if is_private {
            return LookupOutcome {
                loaded,
                found: false,
                geo_ip: Some(GeoIpFact {
                    country_code: None,
                    country_name: None,
                    region_code: None,
                    region_name: None,
                    city: None,
                    is_private: true,
                }),
            };
        }

        let Some(db) = db else {
            return LookupOutcome {
                loaded: false,
                found: false,
                geo_ip: None,
            };
        };

        match db.reader.lookup(ip) {
            Ok(Some(rec)) => LookupOutcome {
                loaded: true,
                found: true,
                geo_ip: Some(GeoIpFact {
                    country_code: rec.country_code,
                    country_name: rec.country_name,
                    region_code: rec.region_code,
                    region_name: rec.region_name,
                    city: rec.city,
                    is_private: false,
                }),
            },
            Ok(None) => LookupOutcome {
                loaded: true,
                found: false,
                geo_ip: None,
            },
            Err(err) => {
                warn!("Geo-IP MMDB lookup failed for {ip}: {err}");
                LookupOutcome {
                    loaded: true,
                    found: false,
                    geo_ip: None,
                }
            }
        }
    }

    /// Convenience helper returning only the [`GeoIpFact`] for stamping onto [`PostureFacts`].
    #[must_use]
    pub fn lookup_fact(&self, ip: IpAddr) -> Option<GeoIpFact> {
        self.lookup(ip).geo_ip
    }
}

/// Result of validating uploaded MMDB bytes before persisting to PostgreSQL.
#[derive(Debug, Clone)]
pub struct ValidatedMmdb {
    pub reader: MmdbReader,
    pub database_type: String,
    pub has_subdivisions: bool,
    pub build_epoch: Option<i64>,
    pub size_bytes: i64,
    pub sha256: String,
}

/// Validates MMDB bytes and extracts metadata + SHA-256 hex digest without installing.
pub fn validate_mmdb_upload(bytes: Vec<u8>) -> Result<ValidatedMmdb, MmdbError> {
    if bytes.is_empty() {
        return Err(MmdbError("MMDB upload body is empty".into()));
    }
    if bytes.len() > MAX_GEOIP_UPLOAD_BYTES {
        return Err(MmdbError(format!(
            "MMDB upload exceeds maximum size of {MAX_GEOIP_UPLOAD_BYTES} bytes"
        )));
    }
    let size_bytes = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
    let sha256 = sha256_hex(&bytes);
    let reader = MmdbReader::from_bytes(bytes)?;
    let has_subdivisions = reader.has_subdivisions();
    let meta = reader.metadata();
    if geoip_is_stale(meta.build_epoch, Utc::now()) {
        warn!(
            "The uploaded Geo-IP database was built more than {GEOIP_STALE_AFTER_DAYS} days ago \
             (or has no build date); Geo-IP posture decisions may use outdated data"
        );
    }
    Ok(ValidatedMmdb {
        database_type: meta.database_type.clone(),
        has_subdivisions,
        build_epoch: meta.build_epoch,
        size_bytes,
        sha256,
        reader,
    })
}

/// Returns `true` for private, loopback, link-local, CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`),
/// unspecified, broadcast, or multicast IP addresses.
#[must_use]
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_ipv4(mapped);
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 (ULA)
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 (link-local)
        }
    }
}

fn is_private_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64; // 100.64.0.0/10
    let is_this_network = octets[0] == 0; // 0.0.0.0/8
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || is_cgnat
        || is_this_network
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn load_from_db_record(record: GeoIpDatabaseRecord) -> Result<LoadedDatabase, MmdbError> {
    let reader = MmdbReader::from_bytes(record.mmdb_bytes)?;
    Ok(LoadedDatabase {
        reader,
        source: "uploaded",
        filename: Some(record.filename),
        size_bytes: record.size_bytes,
        sha256: record.sha256,
        uploaded_at: Some(record.uploaded_at),
    })
}

fn load_file_db(path: &Path) -> Result<LoadedDatabase, String> {
    let bytes = std::fs::read(path).map_err(|err| err.to_string())?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned);
    load_from_mmdb_bytes("file", filename, bytes, None).map_err(|err| err.to_string())
}

fn load_from_mmdb_bytes(
    source: &'static str,
    filename: Option<String>,
    bytes: Vec<u8>,
    uploaded_at: Option<DateTime<Utc>>,
) -> Result<LoadedDatabase, MmdbError> {
    let size_bytes = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
    let sha256 = sha256_hex(&bytes);
    let reader = MmdbReader::from_bytes(bytes)?;
    Ok(LoadedDatabase {
        reader,
        source,
        filename,
        size_bytes,
        sha256,
        uploaded_at,
    })
}

fn load_overrides_file(path: &Path) -> Result<Vec<GeoIpOverrideEntry>, String> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OverrideDoc {
        List(Vec<GeoIpOverrideEntry>),
        Wrapped { overrides: Vec<GeoIpOverrideEntry> },
    }
    let content = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
    let doc: OverrideDoc = serde_json::from_str(&content).map_err(|err| err.to_string())?;
    Ok(match doc {
        OverrideDoc::List(entries) | OverrideDoc::Wrapped { overrides: entries } => entries,
    })
}

fn sort_overrides(overrides: &mut [GeoIpOverrideEntry]) {
    overrides.sort_by(|a, b| b.cidr.prefix().cmp(&a.cidr.prefix()));
}

fn find_override(overrides: &[GeoIpOverrideEntry], ip: IpAddr) -> Option<&GeoIpOverrideEntry> {
    let mapped_v4 = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4),
        IpAddr::V4(_) => None,
    };
    overrides.iter().find(|entry| {
        entry.cidr.contains(ip) || mapped_v4.is_some_and(|v4| entry.cidr.contains(v4))
    })
}

fn override_to_fact(entry: &GeoIpOverrideEntry, ip: IpAddr) -> GeoIpFact {
    let country_code = entry
        .country_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let region_code = normalize_region_code(country_code.as_deref(), entry.region_code.as_deref());
    GeoIpFact {
        country_code,
        country_name: entry
            .country_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        region_code,
        region_name: entry
            .region_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        city: entry
            .city
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        is_private: entry.is_private.unwrap_or_else(|| is_private_ip(ip)),
    }
}

#[cfg(test)]
mod tests;
