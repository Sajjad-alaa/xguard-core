import { m } from '../../../../paraglide/messages';
import type {
  CustomCheckCondition,
  CustomCheckExpect,
  CustomCheckGroup,
  CustomCheckKind,
  DevicePostureOsType,
  GroupLogic,
  RegistryOperator,
  ServiceState,
} from '../../../../shared/api/types';
import { DOTTED_VERSION } from './form';

export const MAX_CUSTOM_GROUPS = 10;
export const MAX_CUSTOM_CONDITIONS = 50;
export const MAX_CUSTOM_FIELD_LENGTH = 512;

export const CUSTOM_CHECK_KINDS_BY_OS: Record<
  DevicePostureOsType,
  readonly CustomCheckKind[]
> = {
  windows: [
    'process',
    'file_exists',
    'file_hash',
    'file_version',
    'registry',
    'service',
    'application',
  ],
  macos: [
    'process',
    'file_exists',
    'file_hash',
    'file_version',
    'service',
    'application',
    'config_profile',
  ],
  linux: [
    'process',
    'file_exists',
    'file_hash',
    'file_version',
    'service',
    'application',
  ],
  android: ['application'],
  ios: [],
};

export const customCheckKindLabel = (kind: CustomCheckKind): string => {
  switch (kind) {
    case 'process':
      return m.posture_checks_custom_kind_process();
    case 'file_exists':
      return m.posture_checks_custom_kind_file_exists();
    case 'file_hash':
      return m.posture_checks_custom_kind_file_hash();
    case 'file_version':
      return m.posture_checks_custom_kind_file_version();
    case 'registry':
      return m.posture_checks_custom_kind_registry();
    case 'service':
      return m.posture_checks_custom_kind_service();
    case 'application':
      return m.posture_checks_custom_kind_application();
    case 'config_profile':
      return m.posture_checks_custom_kind_config_profile();
  }
};

export const countCustomConditions = (groups: readonly CustomCheckGroup[]): number =>
  groups.reduce((sum, group) => sum + group.conditions.length, 0);

export const defaultConditionForOs = (
  os: DevicePostureOsType,
  kind?: CustomCheckKind,
): CustomCheckCondition => {
  const supported = CUSTOM_CHECK_KINDS_BY_OS[os];
  const resolvedKind =
    kind && supported.includes(kind) ? kind : (supported[0] ?? 'process');
  return {
    kind: resolvedKind,
    expect: 'present',
    ...(resolvedKind === 'registry' ? { registry_op: 'exists' as RegistryOperator } : {}),
    ...(resolvedKind === 'service' ? { service_state: 'running' as ServiceState } : {}),
  };
};

const hasControlChars = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
};

const hasParentTraversal = (path: string): boolean =>
  path.split(/[/\\]/).some((segment) => segment === '..');

const WINDOWS_ENV_PREFIXES = [
  '%PROGRAMFILES%\\',
  '%PROGRAMFILES(X86)%\\',
  '%PROGRAMDATA%\\',
  '%SYSTEMROOT%\\',
  '%WINDIR%\\',
  '%LOCALAPPDATA%\\',
  '%APPDATA%\\',
  '%USERPROFILE%\\',
];

export const isValidAbsolutePath = (path: string, os: DevicePostureOsType): boolean => {
  if (hasParentTraversal(path)) return false;
  if (os === 'windows') {
    const upper = path.toUpperCase();
    if (WINDOWS_ENV_PREFIXES.some((prefix) => upper.startsWith(prefix))) return true;
    if (path.startsWith('~/') || path.startsWith('~\\') || path.startsWith('\\\\'))
      return true;
    return /^[A-Za-z]:[/\\]/.test(path);
  }
  if (os === 'macos' || os === 'linux') {
    return path.startsWith('/') || path.startsWith('~/') || path.startsWith('$HOME/');
  }
  return false;
};

export const canonicalizeRegistryPath = (raw: string): string | null => {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_CUSTOM_FIELD_LENGTH || hasControlChars(trimmed)) {
    return null;
  }
  if (hasParentTraversal(trimmed)) return null;
  const normalized = trimmed.replaceAll('/', '\\');
  const upper = normalized.toUpperCase();
  let rest: string | null = null;
  if (upper.startsWith('HKEY_LOCAL_MACHINE\\')) {
    rest = `HKLM\\${normalized.slice('HKEY_LOCAL_MACHINE\\'.length)}`;
  } else if (upper.startsWith('HKLM\\')) {
    rest = `HKLM\\${normalized.slice('HKLM\\'.length)}`;
  } else if (upper.startsWith('HKEY_CURRENT_USER\\')) {
    rest = `HKCU\\${normalized.slice('HKEY_CURRENT_USER\\'.length)}`;
  } else if (upper.startsWith('HKCU\\')) {
    rest = `HKCU\\${normalized.slice('HKCU\\'.length)}`;
  }
  if (!rest || rest.endsWith('\\') || rest.length <= 5) return null;
  return rest;
};

const canonicalHexSha256 = (value: string): string | null => {
  const hex = value.replace(/[\s:-]/g, '').toLowerCase();
  return /^[0-9a-f]{64}$/.test(hex) ? hex : null;
};

const checkRequiredText = (
  value: string | null | undefined,
  label: string,
): { ok: true; value: string } | { ok: false; error: string } => {
  const trimmed = (value ?? '').trim();
  if (!trimmed) return { ok: false, error: `${label} is required.` };
  if (trimmed.length > MAX_CUSTOM_FIELD_LENGTH) {
    return {
      ok: false,
      error: `${label} must be at most ${MAX_CUSTOM_FIELD_LENGTH} characters.`,
    };
  }
  if (hasControlChars(trimmed)) {
    return { ok: false, error: `${label} contains invalid characters.` };
  }
  return { ok: true, value: trimmed };
};

const optionalText = (value: string | null | undefined): string | undefined => {
  const trimmed = (value ?? '').trim();
  return trimmed ? trimmed : undefined;
};

export const validateCustomCondition = (
  cond: CustomCheckCondition,
  os: DevicePostureOsType,
): string | null => {
  if (!CUSTOM_CHECK_KINDS_BY_OS[os].includes(cond.kind)) {
    return `Condition kind "${cond.kind}" is not supported on ${os}.`;
  }
  for (const field of [
    cond.label,
    cond.name,
    cond.path,
    cond.signer,
    cond.sha256,
    cond.min_version,
    cond.registry_value_name,
    cond.registry_expected,
    cond.profile_id,
  ]) {
    if (field && (field.length > MAX_CUSTOM_FIELD_LENGTH || hasControlChars(field))) {
      return `Fields must be printable and at most ${MAX_CUSTOM_FIELD_LENGTH} characters.`;
    }
  }

  switch (cond.kind) {
    case 'process': {
      const nameRes = checkRequiredText(cond.name, 'Process name');
      if (!nameRes.ok) return nameRes.error;
      if (nameRes.value.includes('/') || nameRes.value.includes('\\')) {
        return 'Process name must not contain path separators (use the optional path field).';
      }
      const p = optionalText(cond.path);
      if (p && !isValidAbsolutePath(p, os)) {
        return `Process path must be an absolute path for ${os}.`;
      }
      return null;
    }
    case 'file_exists': {
      const p = checkRequiredText(cond.path, 'File path');
      if (!p.ok) return p.error;
      if (!isValidAbsolutePath(p.value, os)) {
        return `File path must be an absolute path for ${os}.`;
      }
      return null;
    }
    case 'file_hash': {
      const p = checkRequiredText(cond.path, 'File path');
      if (!p.ok) return p.error;
      if (!isValidAbsolutePath(p.value, os)) {
        return `File path must be an absolute path for ${os}.`;
      }
      const h = checkRequiredText(cond.sha256, 'File SHA-256');
      if (!h.ok) return h.error;
      if (!canonicalHexSha256(h.value)) {
        return 'File SHA-256 must be 64 hexadecimal digits.';
      }
      return null;
    }
    case 'file_version': {
      const p = checkRequiredText(cond.path, 'File path');
      if (!p.ok) return p.error;
      if (!isValidAbsolutePath(p.value, os)) {
        return `File path must be an absolute path for ${os}.`;
      }
      const v = checkRequiredText(cond.min_version, 'Minimum version');
      if (!v.ok) return v.error;
      if (!DOTTED_VERSION.test(v.value)) {
        return 'Minimum file version must be a dotted numeric version (e.g. 4.18.24090).';
      }
      return null;
    }
    case 'registry': {
      const p = checkRequiredText(cond.path, 'Registry key path');
      if (!p.ok) return p.error;
      if (!canonicalizeRegistryPath(p.value)) {
        return 'Registry path must start with HKLM\\ or HKCU\\ and name a subkey.';
      }
      const op = cond.registry_op ?? 'exists';
      if (op !== 'exists') {
        const exp = checkRequiredText(cond.registry_expected, 'Expected registry value');
        if (!exp.ok) return exp.error;
        if (op === 'at_least' && !DOTTED_VERSION.test(exp.value)) {
          return 'Registry "at least" value must be numeric or dotted numeric.';
        }
      }
      return null;
    }
    case 'service': {
      const n = checkRequiredText(cond.name, 'Service name');
      return n.ok ? null : n.error;
    }
    case 'application': {
      const n = checkRequiredText(cond.name, 'Application name or identifier');
      if (!n.ok) return n.error;
      const mv = optionalText(cond.min_version);
      if (mv && !DOTTED_VERSION.test(mv)) {
        return 'Minimum application version must be a dotted numeric version (e.g. 1.2.3).';
      }
      return null;
    }
    case 'config_profile': {
      const pid = checkRequiredText(
        cond.profile_id ?? cond.name,
        'Configuration profile ID',
      );
      return pid.ok ? null : pid.error;
    }
  }
};

export const validateCustomCheckGroups = (
  groups: readonly CustomCheckGroup[],
  os: DevicePostureOsType,
): string | null => {
  if (groups.length === 0) return null;
  if (os === 'ios') {
    return m.posture_checks_custom_ios_notice();
  }
  if (groups.length > MAX_CUSTOM_GROUPS) {
    return `At most ${MAX_CUSTOM_GROUPS} custom check groups are allowed.`;
  }
  const total = countCustomConditions(groups);
  if (total > MAX_CUSTOM_CONDITIONS) {
    return `At most ${MAX_CUSTOM_CONDITIONS} custom check conditions are allowed per OS rule.`;
  }
  for (let i = 0; i < groups.length; i++) {
    const group = groups[i];
    if (group.conditions.length === 0) {
      return `Group ${i + 1} must contain at least one condition.`;
    }
    for (let j = 0; j < group.conditions.length; j++) {
      const err = validateCustomCondition(group.conditions[j], os);
      if (err) return `Group ${i + 1}, condition ${j + 1}: ${err}`;
    }
  }
  return null;
};

export const sanitizeCustomCheckGroups = (
  groups: readonly CustomCheckGroup[],
  os: DevicePostureOsType,
): CustomCheckGroup[] => {
  if (os === 'ios' || groups.length === 0) return [];
  return groups.map((group, idx) => ({
    id: group.id.trim() || `group_${idx + 1}`,
    logic: (group.logic === 'any' ? 'any' : 'all') as GroupLogic,
    conditions: group.conditions.map((cond) => {
      const expect: CustomCheckExpect = cond.expect === 'absent' ? 'absent' : 'present';
      const label = optionalText(cond.label);
      const base: CustomCheckCondition = {
        ...(cond.id ? { id: cond.id } : {}),
        kind: cond.kind,
        expect,
        ...(label ? { label } : {}),
      };
      switch (cond.kind) {
        case 'process': {
          const p = optionalText(cond.path);
          const s = optionalText(cond.signer);
          return {
            ...base,
            name: cond.name?.trim() ?? '',
            ...(p ? { path: p } : {}),
            ...(s ? { signer: s } : {}),
          };
        }
        case 'file_exists':
          return { ...base, path: cond.path?.trim() ?? '' };
        case 'file_hash':
          return {
            ...base,
            path: cond.path?.trim() ?? '',
            sha256: canonicalHexSha256(cond.sha256 ?? '') ?? cond.sha256?.trim() ?? '',
          };
        case 'file_version':
          return {
            ...base,
            path: cond.path?.trim() ?? '',
            min_version: cond.min_version?.trim() ?? '',
          };
        case 'registry': {
          const op = cond.registry_op ?? 'exists';
          const valName = optionalText(cond.registry_value_name);
          const expected =
            op !== 'exists' ? optionalText(cond.registry_expected) : undefined;
          return {
            ...base,
            path: canonicalizeRegistryPath(cond.path ?? '') ?? cond.path?.trim() ?? '',
            ...(valName ? { registry_value_name: valName } : {}),
            registry_op: op,
            ...(expected ? { registry_expected: expected } : {}),
          };
        }
        case 'service':
          return {
            ...base,
            name: cond.name?.trim() ?? '',
            service_state: cond.service_state ?? 'running',
          };
        case 'application': {
          const mv = optionalText(cond.min_version);
          return {
            ...base,
            name: cond.name?.trim() ?? '',
            ...(mv ? { min_version: mv } : {}),
          };
        }
        case 'config_profile':
          return {
            ...base,
            profile_id: (cond.profile_id ?? cond.name ?? '').trim(),
          };
        default:
          return base;
      }
    }),
  }));
};

export const describeCustomCheck = (cond: CustomCheckCondition): string => {
  const target = (() => {
    switch (cond.kind) {
      case 'process': {
        const parts = [`process "${cond.name?.trim() || '...'}"`];
        if (cond.path?.trim()) parts.push(`at ${cond.path.trim()}`);
        if (cond.signer?.trim()) parts.push(`signed by ${cond.signer.trim()}`);
        return parts.join(' ');
      }
      case 'file_exists':
        return `file ${cond.path?.trim() || '...'}`;
      case 'file_hash': {
        const shortHash = cond.sha256?.trim()
          ? `${cond.sha256.trim().slice(0, 12)}...`
          : '...';
        return `file ${cond.path?.trim() || '...'} SHA-256 = ${shortHash}`;
      }
      case 'file_version':
        return `file ${cond.path?.trim() || '...'} version >= ${cond.min_version?.trim() || '...'}`;
      case 'registry': {
        const key = cond.path?.trim() || 'HKLM\\...';
        const val = cond.registry_value_name?.trim();
        const op = cond.registry_op ?? 'exists';
        const exp = cond.registry_expected?.trim();
        const targetRef = val ? `${key}\\${val}` : key;
        if (op === 'exists') return `registry ${targetRef} exists`;
        return `registry ${targetRef} ${op.replace('_', ' ')} "${exp || '...'}"`;
      }
      case 'service':
        return `service "${cond.name?.trim() || '...'}" (${cond.service_state ?? 'running'})`;
      case 'application': {
        const name = cond.name?.trim() || '...';
        return cond.min_version?.trim()
          ? `application "${name}" >= ${cond.min_version.trim()}`
          : `application "${name}" installed`;
      }
      case 'config_profile':
        return `profile "${(cond.profile_id ?? cond.name)?.trim() || '...'}"`;
    }
  })();

  const verb = cond.expect === 'absent' ? 'is ABSENT' : 'is PRESENT';
  return cond.label?.trim()
    ? `${cond.label.trim()} (${target} ${verb})`
    : `${target} ${verb}`;
};

export const formatCustomChecksPreview = (
  groups: readonly CustomCheckGroup[],
): string => {
  if (groups.length === 0) return '';
  return groups
    .map((group) => {
      const joiner = group.logic === 'any' ? ' OR ' : ' AND ';
      const inner = group.conditions.map(describeCustomCheck).join(joiner);
      return groups.length > 1 && group.conditions.length > 1 ? `(${inner})` : inner;
    })
    .join(' AND ');
};
