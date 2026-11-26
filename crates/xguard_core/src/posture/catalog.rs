//! Versioned AV/EDR agent catalog embedded into Core from `av_edr_catalog.json`.
//!
//! Core compiles this catalog into the server binary so new AV/EDR products can be shipped
//! without a client release. When sending `PostureProbeConfig`, Core attaches only the
//! entries needed by the location's policies.

use std::{fmt::Write, sync::LazyLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xguard_common::db::models::device_posture::OsType;
use xguard_proto::client_types::PostureCatalogProduct;

const RAW_CATALOG: &str = include_str!("av_edr_catalog.json");

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct PlatformAgentSpec {
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub service_names: Vec<String>,
    #[serde(default)]
    pub install_paths: Vec<String>,
    #[serde(default)]
    pub bundle_ids: Vec<String>,
    #[serde(default)]
    pub package_names: Vec<String>,
    #[serde(default)]
    pub windows_signer: Option<String>,
    #[serde(default)]
    pub macos_team_id: Option<String>,
    #[serde(default)]
    pub linux_packages: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CatalogProduct {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub category: String,
    pub platforms: Vec<OsType>,
    #[serde(default)]
    pub windows: Option<PlatformAgentSpec>,
    #[serde(default)]
    pub macos: Option<PlatformAgentSpec>,
    #[serde(default)]
    pub linux: Option<PlatformAgentSpec>,
    #[serde(default)]
    pub android: Option<PlatformAgentSpec>,
}

impl CatalogProduct {
    /// Returns the platform-specific detection metadata, if present.
    #[must_use]
    pub fn spec_for(&self, os: OsType) -> Option<&PlatformAgentSpec> {
        match os {
            OsType::Windows => self.windows.as_ref(),
            OsType::Macos => self.macos.as_ref(),
            OsType::Linux => self.linux.as_ref(),
            OsType::Android => self.android.as_ref(),
            OsType::Ios => None,
        }
    }

    /// Serializes this entry into a wire `PostureCatalogProduct` across all supported platforms
    /// (so one location probe config works regardless of which OS requests it).
    #[must_use]
    pub fn to_proto(&self) -> PostureCatalogProduct {
        let mut process_names = Vec::new();
        let mut service_names = Vec::new();
        let mut install_paths = Vec::new();
        let mut bundle_ids = Vec::new();
        let mut package_names = Vec::new();
        let mut linux_packages = Vec::new();
        let mut windows_signer = None;
        let mut macos_team_id = None;

        for spec in [&self.windows, &self.macos, &self.linux, &self.android]
            .into_iter()
            .flatten()
        {
            process_names.extend(spec.process_names.iter().cloned());
            service_names.extend(spec.service_names.iter().cloned());
            install_paths.extend(spec.install_paths.iter().cloned());
            bundle_ids.extend(spec.bundle_ids.iter().cloned());
            package_names.extend(spec.package_names.iter().cloned());
            linux_packages.extend(spec.linux_packages.iter().cloned());
            if windows_signer.is_none() {
                windows_signer.clone_from(&spec.windows_signer);
            }
            if macos_team_id.is_none() {
                macos_team_id.clone_from(&spec.macos_team_id);
            }
        }

        PostureCatalogProduct {
            id: self.id.clone(),
            name: self.name.clone(),
            process_names,
            service_names,
            install_paths,
            bundle_ids,
            package_names,
            windows_signer,
            macos_team_id,
            linux_packages,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AvEdrCatalog {
    pub version: String,
    pub updated_notes: String,
    pub products: Vec<CatalogProduct>,
}

static CATALOG: LazyLock<AvEdrCatalog> = LazyLock::new(|| {
    serde_json::from_str(RAW_CATALOG).expect("embedded av_edr_catalog.json must be valid JSON")
});

/// Returns the parsed, embedded AV/EDR catalog.
#[must_use]
pub fn catalog() -> &'static AvEdrCatalog {
    &CATALOG
}

/// Finds a catalog product by stable ID.
#[must_use]
pub fn find_product(id: &str) -> Option<&'static CatalogProduct> {
    catalog().products.iter().find(|p| p.id == id)
}

/// Converts a list of catalog product IDs (or all products if `include_all` is set) into wire
/// [`PostureCatalogProduct`] entries, in catalog order without duplicates.
#[must_use]
pub fn proto_products_for(ids: &[String], include_all: bool) -> Vec<PostureCatalogProduct> {
    catalog()
        .products
        .iter()
        .filter(|product| include_all || ids.iter().any(|id| id == &product.id))
        .map(CatalogProduct::to_proto)
        .collect()
}

/// Computes the canonical lowercase hex SHA-256 digest of a slice of [`PostureCatalogProduct`]
/// definitions so Core can verify the client evaluated the exact catalog delivered to it.
#[must_use]
pub fn catalog_digest(products: &[PostureCatalogProduct]) -> String {
    let mut sorted: Vec<&PostureCatalogProduct> = products.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    sorted.dedup_by(|a, b| a.id == b.id);

    let mut hasher = Sha256::new();
    for (idx, product) in sorted.iter().enumerate() {
        if idx > 0 {
            hasher.update(b"\x1e");
        }
        hasher.update(product.id.as_bytes());
        for list in [
            &product.process_names,
            &product.service_names,
            &product.install_paths,
            &product.bundle_ids,
            &product.package_names,
            &product.linux_packages,
        ] {
            let mut items: Vec<&str> = list.iter().map(String::as_str).collect();
            items.sort_unstable();
            items.dedup();
            hasher.update(b"\x1f");
            for (j, item) in items.iter().enumerate() {
                if j > 0 {
                    hasher.update(b"\x1d");
                }
                hasher.update(item.as_bytes());
            }
        }
        for opt in [
            product.windows_signer.as_deref(),
            product.macos_team_id.as_deref(),
        ] {
            hasher.update(b"\x1f");
            if let Some(value) = opt {
                hasher.update(value.as_bytes());
            }
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn embedded_catalog_is_valid_and_has_34_products() {
        let cat = catalog();
        assert!(!cat.version.is_empty());
        assert!(!cat.updated_notes.is_empty());
        assert_eq!(cat.products.len(), 34);

        let mut seen = HashSet::new();
        for product in &cat.products {
            assert!(
                seen.insert(product.id.as_str()),
                "duplicate id {}",
                product.id
            );
            assert!(!product.name.is_empty());
            assert!(!product.platforms.is_empty());
            for &os in &product.platforms {
                let spec = product
                    .spec_for(os)
                    .unwrap_or_else(|| panic!("{} missing spec for {os:?}", product.id));
                assert!(
                    !spec.process_names.is_empty() || !spec.service_names.is_empty(),
                    "{} has empty processes and services on {os:?}",
                    product.id
                );
            }
        }
    }

    #[test]
    fn proto_selection_sends_only_needed_entries() {
        let subset = proto_products_for(&["bitdefender".into(), "trend_micro".into()], false);
        assert_eq!(subset.len(), 2);
        assert_eq!(subset[0].id, "bitdefender");
        assert_eq!(subset[1].id, "trend_micro");

        let all = proto_products_for(&[], true);
        assert_eq!(all.len(), 34);
    }

    #[test]
    fn catalog_digest_is_canonical_sensitive_and_pinned() {
        let acme = PostureCatalogProduct {
            id: "acme_edr".into(),
            name: "Acme EDR".into(),
            process_names: vec!["acmed".into(), "acme-agent".into(), "acmed".into()],
            service_names: vec!["AcmeSvc".into()],
            install_paths: vec![r"C:\Program Files\Acme".into()],
            bundle_ids: vec!["com.acme.edr".into()],
            package_names: vec!["com.acme.mobile".into()],
            windows_signer: Some("Acme Security Inc.".into()),
            macos_team_id: Some("TEAM123456".into()),
            linux_packages: vec!["acme-edr".into()],
        };
        let pinned = catalog_digest(std::slice::from_ref(&acme));
        assert_eq!(
            pinned,
            "cd06f58e89bffc7c5368e1804ed313aa9ed2b149d2fed26f6a9557f3816322df"
        );

        let mut reordered = acme.clone();
        reordered.process_names = vec!["acme-agent".into(), "acmed".into()];
        let other = PostureCatalogProduct {
            id: "zeta_av".into(),
            name: "Zeta AV".into(),
            process_names: vec!["zetad".into()],
            ..Default::default()
        };
        assert_eq!(
            catalog_digest(&[acme.clone(), other.clone()]),
            catalog_digest(&[other, reordered])
        );

        let mut tampered = acme.clone();
        tampered.process_names.clear();
        assert_ne!(catalog_digest(&[tampered]), pinned);

        let mut wrong_signer = acme;
        wrong_signer.windows_signer = None;
        assert_ne!(catalog_digest(&[wrong_signer]), pinned);
    }
}
