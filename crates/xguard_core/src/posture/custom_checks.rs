//! Validation, canonical probe digests, and proto conversion for custom posture checks.

use xguard_common::db::models::device_posture::{
    CustomCheckCondition, CustomCheckGroup, CustomCheckKind, OsType, PostureProbeLists,
    RegistryOperator, ServiceState,
};
use xguard_proto::client_types::{
    PostureCustomCheck, PostureCustomCheckKind, PostureProbeConfig, PostureRegistryOperator,
    PostureServiceState,
};

use super::{catalog, probes::canonical_thumbprint, version::DottedVersion};

pub const MAX_CUSTOM_GROUPS: usize = 10;
pub const MAX_CUSTOM_CONDITIONS: usize = 50;
pub const MAX_FIELD_BYTES: usize = 512;

fn check_printable(value: &str, field: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} is required."));
    }
    if trimmed.len() > MAX_FIELD_BYTES {
        return Err(format!("{field} must be at most {MAX_FIELD_BYTES} bytes."));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{field} contains control characters."));
    }
    Ok(trimmed.to_owned())
}

fn opt_printable(value: Option<&str>, field: &str) -> Result<Option<String>, String> {
    match value.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => check_printable(v, field).map(Some),
    }
}

fn has_parent_traversal(path: &str) -> bool {
    path.split(['/', '\\']).any(|segment| segment == "..")
}

fn is_valid_abs_path(path: &str, os: OsType) -> bool {
    match os {
        OsType::Windows => {
            if path.starts_with("\\\\") || path.starts_with("//") || path.starts_with("\\??\\") {
                return false;
            }
            let upper = path.to_ascii_uppercase();
            let env_prefixes = [
                "%PROGRAMFILES%\\",
                "%PROGRAMFILES(X86)%\\",
                "%PROGRAMDATA%\\",
                "%SYSTEMROOT%\\",
                "%WINDIR%\\",
                "%LOCALAPPDATA%\\",
                "%APPDATA%\\",
                "%USERPROFILE%\\",
            ];
            if env_prefixes.iter().any(|p| upper.starts_with(p)) {
                return true;
            }
            if path.starts_with("~/") || path.starts_with("~\\") {
                return true;
            }
            let bytes = path.as_bytes();
            bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/')
        }
        OsType::Macos | OsType::Linux => {
            path.starts_with('/') || path.starts_with("~/") || path.starts_with("$HOME/")
        }
        OsType::Android | OsType::Ios => false,
    }
}

fn validate_file_path(value: Option<&str>, os: OsType, field: &str) -> Result<String, String> {
    let path = check_printable(value.unwrap_or_default(), field)?;
    if has_parent_traversal(&path) {
        return Err(format!("{field} must not contain '..' segments."));
    }
    if !is_valid_abs_path(&path, os) {
        return Err(format!(
            "{field} must be an absolute path for {} (or start with an allowed prefix such as %ProgramFiles%, %SystemRoot%, ~, or $HOME).",
            os.display_name()
        ));
    }
    Ok(path)
}

fn canonicalize_registry_path(raw: &str) -> Result<String, String> {
    let path = check_printable(raw, "Registry key path")?;
    if has_parent_traversal(&path) {
        return Err("Registry key path must not contain '..' segments.".into());
    }
    let normalized = path.replace('/', "\\");
    let upper = normalized.to_ascii_uppercase();
    let rest = if let Some(r) = upper.strip_prefix("HKEY_LOCAL_MACHINE\\") {
        let orig_len = "HKEY_LOCAL_MACHINE\\".len();
        let _ = r;
        format!("HKLM\\{}", &normalized[orig_len..])
    } else if upper.starts_with("HKLM\\") {
        format!("HKLM\\{}", &normalized["HKLM\\".len()..])
    } else if upper.starts_with("HKEY_CURRENT_USER\\") {
        let orig_len = "HKEY_CURRENT_USER\\".len();
        format!("HKCU\\{}", &normalized[orig_len..])
    } else if upper.starts_with("HKCU\\") {
        format!("HKCU\\{}", &normalized["HKCU\\".len()..])
    } else {
        return Err("Registry paths must start with HKLM\\ or HKCU\\.".into());
    };
    if rest.ends_with('\\') || rest.len() <= 5 {
        return Err("Registry key path must name a subkey under HKLM\\ or HKCU\\.".into());
    }
    Ok(rest)
}

fn supports_kind(os: OsType, kind: CustomCheckKind) -> bool {
    match kind {
        CustomCheckKind::Process
        | CustomCheckKind::FileExists
        | CustomCheckKind::FileHash
        | CustomCheckKind::Service => {
            matches!(os, OsType::Windows | OsType::Macos | OsType::Linux)
        }
        CustomCheckKind::FileVersion => matches!(os, OsType::Windows | OsType::Macos),
        CustomCheckKind::Registry => os == OsType::Windows,
        CustomCheckKind::Application => {
            matches!(
                os,
                OsType::Windows | OsType::Macos | OsType::Linux | OsType::Android
            )
        }
        CustomCheckKind::ConfigProfile => os == OsType::Macos,
    }
}

/// Validates and canonicalizes custom check groups for one OS rule.
pub fn validate_groups(
    groups: Vec<CustomCheckGroup>,
    os: OsType,
) -> Result<Vec<CustomCheckGroup>, String> {
    if os == OsType::Ios {
        if !groups.is_empty() {
            return Err(
                "iOS does not support custom checks because apps cannot inspect processes, files outside their sandbox, or installed apps.".into(),
            );
        }
        return Ok(Vec::new());
    }
    if groups.len() > MAX_CUSTOM_GROUPS {
        return Err(format!(
            "{}: at most {MAX_CUSTOM_GROUPS} custom check groups are allowed.",
            os.display_name()
        ));
    }
    let mut total_conditions = 0usize;
    let mut out = Vec::with_capacity(groups.len());
    for (idx, group) in groups.into_iter().enumerate() {
        if group.conditions.is_empty() {
            return Err(format!(
                "{}: custom check group {} must contain at least one condition.",
                os.display_name(),
                idx + 1
            ));
        }
        total_conditions += group.conditions.len();
        if total_conditions > MAX_CUSTOM_CONDITIONS {
            return Err(format!(
                "{}: at most {MAX_CUSTOM_CONDITIONS} custom check conditions are allowed per policy rule.",
                os.display_name()
            ));
        }
        let mut conditions = Vec::with_capacity(group.conditions.len());
        for cond in group.conditions {
            conditions.push(validate_condition(cond, os)?);
        }
        let gid = if group.id.trim().is_empty() {
            format!("group_{}", idx + 1)
        } else {
            check_printable(&group.id, "Group ID")?
        };
        out.push(CustomCheckGroup {
            id: gid,
            logic: group.logic,
            conditions,
        });
    }
    Ok(out)
}

fn validate_condition(
    cond: CustomCheckCondition,
    os: OsType,
) -> Result<CustomCheckCondition, String> {
    if !supports_kind(os, cond.kind) {
        return Err(format!(
            "{}: custom check kind {:?} is not supported on this platform.",
            os.display_name(),
            cond.kind
        ));
    }

    let label = opt_printable(cond.label.as_deref(), "Condition label")?;
    let mut cleaned = CustomCheckCondition {
        id: String::new(),
        kind: cond.kind,
        expect: cond.expect,
        label,
        name: None,
        path: None,
        signer: None,
        sha256: None,
        min_version: None,
        registry_value_name: None,
        registry_op: None,
        registry_expected: None,
        service_state: None,
        profile_id: None,
    };

    match cond.kind {
        CustomCheckKind::Process => {
            let name = check_printable(cond.name.as_deref().unwrap_or_default(), "Process name")?;
            if name.contains('/') || name.contains('\\') {
                return Err(
                    "Process name must be a binary name (put folders in the optional path field)."
                        .into(),
                );
            }
            cleaned.name = Some(name);
            if let Some(raw_path) = cond
                .path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                cleaned.path = Some(validate_file_path(Some(raw_path), os, "Process path")?);
            }
            cleaned.signer = opt_printable(cond.signer.as_deref(), "Process signer / Team ID")?;
        }
        CustomCheckKind::FileExists => {
            cleaned.path = Some(validate_file_path(cond.path.as_deref(), os, "File path")?);
        }
        CustomCheckKind::FileHash => {
            cleaned.path = Some(validate_file_path(cond.path.as_deref(), os, "File path")?);
            let raw_hash =
                check_printable(cond.sha256.as_deref().unwrap_or_default(), "File SHA-256")?;
            cleaned.sha256 = Some(
                canonical_thumbprint(&raw_hash)
                    .ok_or_else(|| "File SHA-256 must be 64 hexadecimal digits.".to_string())?,
            );
        }
        CustomCheckKind::FileVersion => {
            cleaned.path = Some(validate_file_path(cond.path.as_deref(), os, "File path")?);
            let raw_ver = check_printable(
                cond.min_version.as_deref().unwrap_or_default(),
                "Minimum file version",
            )?;
            let ver = DottedVersion::parse_strict(&raw_ver).ok_or_else(|| {
                "Minimum file version must be a dotted numeric version (e.g. 4.18.24090)."
                    .to_string()
            })?;
            cleaned.min_version = Some(ver.canonical());
        }
        CustomCheckKind::Registry => {
            cleaned.path = Some(canonicalize_registry_path(
                cond.path.as_deref().unwrap_or_default(),
            )?);
            cleaned.registry_value_name =
                opt_printable(cond.registry_value_name.as_deref(), "Registry value name")?;
            let op = cond.registry_op.unwrap_or(RegistryOperator::Exists);
            cleaned.registry_op = Some(op);
            if op != RegistryOperator::Exists {
                let expected = check_printable(
                    cond.registry_expected.as_deref().unwrap_or_default(),
                    "Expected registry value",
                )?;
                if op == RegistryOperator::AtLeast
                    && DottedVersion::parse_strict(&expected).is_none()
                {
                    return Err("Registry 'at least' value must be numeric or dotted numeric (e.g. 1 or 10.0.1).".into());
                }
                cleaned.registry_expected = Some(expected);
            }
        }
        CustomCheckKind::Service => {
            cleaned.name = Some(check_printable(
                cond.name.as_deref().unwrap_or_default(),
                "Service name",
            )?);
            cleaned.service_state = Some(cond.service_state.unwrap_or(ServiceState::Running));
        }
        CustomCheckKind::Application => {
            cleaned.name = Some(check_printable(
                cond.name.as_deref().unwrap_or_default(),
                "Application name or identifier",
            )?);
            if let Some(raw_ver) = cond
                .min_version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let ver = DottedVersion::parse_strict(raw_ver).ok_or_else(|| {
                    "Minimum application version must be a dotted numeric version (e.g. 1.2.3)."
                        .to_string()
                })?;
                cleaned.min_version = Some(ver.canonical());
            }
        }
        CustomCheckKind::ConfigProfile => {
            let pid = check_printable(
                cond.profile_id
                    .as_deref()
                    .or(cond.name.as_deref())
                    .unwrap_or_default(),
                "Configuration profile identifier",
            )?;
            cleaned.profile_id = Some(pid);
        }
    }

    cleaned.id = cleaned.canonical_probe_id();
    Ok(cleaned)
}

/// Human-readable description of a condition for policy failure messages.
#[must_use]
pub fn describe_condition(cond: &CustomCheckCondition) -> String {
    if let Some(label) = cond.label.as_deref().filter(|s| !s.is_empty()) {
        return label.to_owned();
    }
    match cond.kind {
        CustomCheckKind::Process => {
            format!("process {}", cond.name.as_deref().unwrap_or("unknown"))
        }
        CustomCheckKind::FileExists => {
            format!("file {}", cond.path.as_deref().unwrap_or("unknown"))
        }
        CustomCheckKind::FileHash => {
            format!(
                "file {} SHA-256 hash",
                cond.path.as_deref().unwrap_or("unknown")
            )
        }
        CustomCheckKind::FileVersion => {
            format!(
                "file {} version >= {}",
                cond.path.as_deref().unwrap_or("unknown"),
                cond.min_version.as_deref().unwrap_or("0")
            )
        }
        CustomCheckKind::Registry => {
            let val = cond.registry_value_name.as_deref().unwrap_or("(Default)");
            format!("registry {}\\{val}", cond.path.as_deref().unwrap_or("HKLM"))
        }
        CustomCheckKind::Service => {
            format!("service {}", cond.name.as_deref().unwrap_or("unknown"))
        }
        CustomCheckKind::Application => {
            format!("application {}", cond.name.as_deref().unwrap_or("unknown"))
        }
        CustomCheckKind::ConfigProfile => {
            format!(
                "profile {}",
                cond.profile_id.as_deref().unwrap_or("unknown")
            )
        }
    }
}

/// Converts location probe lists (watchlist, root CAs, custom checks, catalog products, and
/// Windows AV flag) into the wire `PostureProbeConfig`, or `None` if nothing needs probing.
#[must_use]
pub fn build_probe_config(lists: &PostureProbeLists) -> Option<PostureProbeConfig> {
    let custom_checks: Vec<PostureCustomCheck> =
        lists.custom_checks.iter().map(condition_to_proto).collect();
    let catalog_products =
        catalog::proto_products_for(&lists.catalog_product_ids, lists.all_catalog_products);
    let any = !lists.forbidden_processes.is_empty()
        || !lists.trusted_root_sha256.is_empty()
        || !custom_checks.is_empty()
        || !catalog_products.is_empty()
        || lists.collect_windows_av_status;
    any.then(|| PostureProbeConfig {
        forbidden_processes: lists.forbidden_processes.clone(),
        trusted_root_sha256: lists.trusted_root_sha256.clone(),
        custom_checks,
        catalog_products,
        collect_windows_av_status: lists.collect_windows_av_status,
    })
}

fn condition_to_proto(cond: &CustomCheckCondition) -> PostureCustomCheck {
    PostureCustomCheck {
        id: cond.canonical_probe_id(),
        kind: match cond.kind {
            CustomCheckKind::Process => PostureCustomCheckKind::Process,
            CustomCheckKind::FileExists => PostureCustomCheckKind::FileExists,
            CustomCheckKind::FileHash => PostureCustomCheckKind::FileHash,
            CustomCheckKind::FileVersion => PostureCustomCheckKind::FileVersion,
            CustomCheckKind::Registry => PostureCustomCheckKind::Registry,
            CustomCheckKind::Service => PostureCustomCheckKind::Service,
            CustomCheckKind::Application => PostureCustomCheckKind::Application,
            CustomCheckKind::ConfigProfile => PostureCustomCheckKind::ConfigProfile,
        } as i32,
        label: cond.label.clone(),
        name: cond.name.clone(),
        path: cond.path.clone(),
        signer: cond.signer.clone(),
        sha256: cond.sha256.clone(),
        min_version: cond.min_version.clone(),
        registry_value_name: cond.registry_value_name.clone(),
        registry_op: cond.registry_op.map(|op| match op {
            RegistryOperator::Exists => PostureRegistryOperator::Exists as i32,
            RegistryOperator::Equals => PostureRegistryOperator::Equals as i32,
            RegistryOperator::Contains => PostureRegistryOperator::Contains as i32,
            RegistryOperator::AtLeast => PostureRegistryOperator::AtLeast as i32,
        }),
        registry_expected: cond.registry_expected.clone(),
        service_state: cond.service_state.map(|st| match st {
            ServiceState::Installed => PostureServiceState::Installed as i32,
            ServiceState::Running => PostureServiceState::Running as i32,
        }),
        profile_id: cond.profile_id.clone(),
    }
}

#[cfg(test)]
mod tests {
    use xguard_common::db::models::device_posture::{CustomCheckExpect, GroupLogic};

    use super::*;

    fn cond(kind: CustomCheckKind) -> CustomCheckCondition {
        CustomCheckCondition {
            id: String::new(),
            kind,
            expect: CustomCheckExpect::Present,
            label: None,
            name: None,
            path: None,
            signer: None,
            sha256: None,
            min_version: None,
            registry_value_name: None,
            registry_op: None,
            registry_expected: None,
            service_state: None,
            profile_id: None,
        }
    }

    #[test]
    fn validates_all_eight_condition_kinds_and_rejects_bad_inputs() {
        let mut proc = cond(CustomCheckKind::Process);
        proc.name = Some("MsMpEng.exe".into());
        proc.path = Some("%ProgramFiles%\\Windows Defender\\MsMpEng.exe".into());
        proc.signer = Some("Microsoft".into());

        let mut f_exists = cond(CustomCheckKind::FileExists);
        f_exists.path = Some("C:\\ProgramData\\Corp\\agent.conf".into());

        let mut f_hash = cond(CustomCheckKind::FileHash);
        f_hash.path = Some("/usr/local/bin/agent".into());
        f_hash.sha256 = Some("AA".repeat(32));

        let mut f_ver = cond(CustomCheckKind::FileVersion);
        f_ver.path = Some("~/Applications/Corp.app".into());
        f_ver.min_version = Some("2.4.1".into());

        let mut reg = cond(CustomCheckKind::Registry);
        reg.path = Some("HKEY_LOCAL_MACHINE\\SOFTWARE\\Corp\\Agent".into());
        reg.registry_value_name = Some("Enabled".into());
        reg.registry_op = Some(RegistryOperator::Equals);
        reg.registry_expected = Some("1".into());

        let mut svc = cond(CustomCheckKind::Service);
        svc.name = Some("falcon-sensor".into());
        svc.service_state = Some(ServiceState::Running);

        let mut app = cond(CustomCheckKind::Application);
        app.name = Some("com.crowdstrike.falcon.App".into());
        app.min_version = Some("7.10".into());

        let mut prof = cond(CustomCheckKind::ConfigProfile);
        prof.profile_id = Some("com.corp.mdm.edr".into());

        let win = validate_groups(
            vec![CustomCheckGroup {
                id: String::new(),
                logic: GroupLogic::All,
                conditions: vec![proc.clone(), f_exists, reg.clone()],
            }],
            OsType::Windows,
        )
        .unwrap();
        assert!(win[0].conditions[0].id.starts_with("cc_"));
        assert_eq!(
            win[0].conditions[2].path.as_deref(),
            Some("HKLM\\SOFTWARE\\Corp\\Agent")
        );

        let mac = validate_groups(
            vec![CustomCheckGroup {
                id: String::new(),
                logic: GroupLogic::Any,
                conditions: vec![f_ver, app, prof],
            }],
            OsType::Macos,
        )
        .unwrap();
        assert_eq!(mac[0].conditions.len(), 3);

        let lin = validate_groups(
            vec![CustomCheckGroup {
                id: String::new(),
                logic: GroupLogic::All,
                conditions: vec![f_hash, svc],
            }],
            OsType::Linux,
        )
        .unwrap();
        assert_eq!(
            lin[0].conditions[0].sha256.as_deref(),
            Some("aa".repeat(32).as_str())
        );

        // Bad: iOS custom check
        assert!(
            validate_groups(
                vec![CustomCheckGroup {
                    id: String::new(),
                    logic: GroupLogic::All,
                    conditions: vec![proc.clone()],
                }],
                OsType::Ios
            )
            .is_err()
        );

        // Bad: .. traversal
        let mut bad_path = cond(CustomCheckKind::FileExists);
        bad_path.path = Some("/etc/../shadow".into());
        assert!(
            validate_groups(
                vec![CustomCheckGroup {
                    id: String::new(),
                    logic: GroupLogic::All,
                    conditions: vec![bad_path],
                }],
                OsType::Linux
            )
            .is_err()
        );

        // Bad: HKCU vs HKCR
        let mut bad_reg = cond(CustomCheckKind::Registry);
        bad_reg.path = Some("HKCR\\CLSID\\foo".into());
        assert!(
            validate_groups(
                vec![CustomCheckGroup {
                    id: String::new(),
                    logic: GroupLogic::All,
                    conditions: vec![bad_reg],
                }],
                OsType::Windows
            )
            .is_err()
        );

        // Bad: non-printable
        let mut bad_ctrl = cond(CustomCheckKind::Service);
        bad_ctrl.name = Some("bad\nservice".into());
        assert!(
            validate_groups(
                vec![CustomCheckGroup {
                    id: String::new(),
                    logic: GroupLogic::All,
                    conditions: vec![bad_ctrl],
                }],
                OsType::Linux
            )
            .is_err()
        );

        // Bad: UNC, WebDAV, Win32 device namespace, and NT object paths on Windows
        for bad in [
            r"\\attacker\share\payload.exe",
            r"\\attacker@80\DavWWWRoot\payload.dll",
            r"\\?\C:\Windows\System32\cmd.exe",
            r"\\.\pipe\xguard",
            r"\??\C:\Windows\System32\cmd.exe",
            "//attacker/share/file",
        ] {
            let mut bad_win = cond(CustomCheckKind::FileExists);
            bad_win.path = Some(bad.into());
            assert!(
                validate_groups(
                    vec![CustomCheckGroup {
                        id: String::new(),
                        logic: GroupLogic::All,
                        conditions: vec![bad_win],
                    }],
                    OsType::Windows
                )
                .is_err(),
                "path {bad:?} must be rejected on Windows"
            );
        }
    }
}
