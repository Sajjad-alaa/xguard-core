import z from 'zod';
import { m } from '../../../../paraglide/messages';
import type {
  ApiDevicePosture,
  ApiDevicePostureOsRule,
  CustomCheckGroup,
  DevicePostureOsType,
  DevicePostureVersionCatalog,
  DevicePostureVersionOption,
  EditDevicePostureRequest,
  EdrMatchMode,
} from '../../../../shared/api/types';
import { nameValidator } from '../../../../shared/validators';
import {
  ageToChoice,
  attestationVerifiable,
  CHOICE_ANY,
  CHOICE_CUSTOM,
  choiceToAge,
  choiceToHardwareKey,
  choiceToVersion,
  HWKEY_OFF,
  toHardwareKeyChoice,
  versionToChoice,
} from './choices';
import {
  continuousDefaults,
  continuousFromPosture,
  continuousSchema,
} from './continuous';
import { sanitizeCustomCheckGroups, validateCustomCheckGroups } from './customChecks';
import {
  geoIpDefaults,
  geoIpFromPosture,
  geoIpSchema,
  MAX_GEO_COUNTRIES,
  MAX_GEO_REGIONS,
  normalizeCountryList,
  normalizeRegionList,
  validateGeoIpFields,
} from './geoip';

export { MAX_GEO_COUNTRIES, MAX_GEO_REGIONS };

/** A dotted version: 1 to 4 numbers, e.g. `14.5` or `10.0.22631`. */
export const DOTTED_VERSION = /^\d{1,5}(\.\d{1,5}){0,3}$/;
/** A client version, e.g. `2.2.0` or `2.3.0-beta1`. */
export const CLIENT_VERSION = /^v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;
export const MAX_AGE_DAYS = 3650;

/**
 * Version dropdowns: `<field>_choice` holds the dropdown value ("any", a catalog value or
 * "custom") and `<field>` the custom text, which is only used (and validated) for "custom".
 */
const VERSION_FIELDS = {
  min_desktop_client_version: CLIENT_VERSION,
  min_mobile_client_version: CLIENT_VERSION,
  windows_version: DOTTED_VERSION,
  macos_version: DOTTED_VERSION,
  linux_kernel: DOTTED_VERSION,
  ios_version: DOTTED_VERSION,
  android_version: DOTTED_VERSION,
} as const;
export type VersionField = keyof typeof VERSION_FIELDS;

/** Day-count dropdowns, same scheme as the versions. */
const AGE_FIELDS = [
  'windows_update_age',
  'macos_update_age',
  'linux_update_age',
  'android_patch_age',
] as const;
export type AgeField = (typeof AGE_FIELDS)[number];

const choice = z.string();
const customText = z.string().max(253).nullable();
const hostText = z.string().max(253).nullable();
const customAge = z.number().nullable();

/** A process name for the watchlist: a file name, not a path (`.exe` is ignored). */
export const PROCESS_NAME = /^[A-Za-z0-9 _+-][A-Za-z0-9 ._+-]{0,63}$/;
/** A host name (or IP address) of a management server. */
export const HOST_NAME =
  /^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$/;
/** A DNS domain with at least two labels, such as `corp.example.com`. */
export const DOMAIN_NAME =
  /^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)+\.?$/;
export const MAX_FORBIDDEN_PROCESSES = 64;
export const MAX_TRUSTED_ROOTS = 16;

/** Remote-management tools, an optional group of the watchlist (mirrors Core's catalog). */
export const REMOTE_ACCESS_TOOLS = ['anydesk', 'rustdesk', 'teamviewer'] as const;
/** The default watchlist (mirrors Core's catalog). */
export const DEFAULT_FORBIDDEN_PROCESSES = [
  'chisel',
  'frpc',
  'ligolo',
  'ligolo-ng',
  'mimikatz',
  'ngrok',
] as const;

/** Splits a list typed as lines or comma-separated values. */
export const splitList = (text: string | null): string[] =>
  (text ?? '')
    .split(/[\n,;]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

/** The canonical watchlist entry: lowercase, without `.exe`. */
export const canonicalProcess = (name: string) => {
  const lower = name.trim().toLowerCase();
  return lower.endsWith('.exe') && lower.length > 4 ? lower.slice(0, -4) : lower;
};

/** A SHA-256 thumbprint without separators, lowercase; null when it is not one. */
export const canonicalThumbprint = (value: string): string | null => {
  const hex = value.replace(/[\s:-]/g, '').toLowerCase();
  return /^[0-9a-f]{64}$/.test(hex) ? hex : null;
};

const DESKTOP_SYSTEMS = ['windows', 'macos', 'linux'] as const;
type DesktopSystem = (typeof DESKTOP_SYSTEMS)[number];

const edrMatchMode = z.enum(['all', 'any', 'any_catalog']);
const customCheckGroupsSchema = z.array(z.custom<CustomCheckGroup>());
const CUSTOM_CHECK_SYSTEMS = ['windows', 'macos', 'linux', 'android'] as const;

export const formSchema = z
  .object({
    name: z.string().trim().min(1, m.form_error_required()).max(64).pipe(nameValidator),
    description: z.string().max(512).nullable(),
    min_desktop_client_version_choice: choice,
    min_desktop_client_version: customText,
    min_mobile_client_version_choice: choice,
    min_mobile_client_version: customText,
    allow_prerelease_client: z.boolean(),
    locations: z.array(z.number()),
    windows: z.boolean(),
    windows_version_choice: choice,
    windows_version: customText,
    windows_disk_encryption: z.boolean(),
    windows_firewall: z.boolean(),
    windows_screen_lock: z.boolean(),
    windows_antivirus: z.boolean(),
    windows_security_center_required: z.boolean(),
    windows_defender_realtime_required: z.boolean(),
    windows_defender_signature_max_age: customAge,
    windows_domain: z.boolean(),
    windows_update_age_choice: choice,
    windows_update_age: customAge,
    windows_edr: z.set(z.string()),
    windows_edr_match_mode: edrMatchMode,
    windows_custom_checks: customCheckGroupsSchema,
    windows_root_ca: z.boolean(),
    windows_mdm: z.boolean(),
    windows_mdm_host: customText,
    windows_client_integrity: z.boolean(),
    windows_no_debugger: z.boolean(),
    windows_no_forwarding: z.boolean(),
    windows_domain_name: hostText,
    windows_hardware_key: choice,
    windows_hardware_key_attested: z.boolean(),
    macos: z.boolean(),
    macos_version_choice: choice,
    macos_version: customText,
    macos_disk_encryption: z.boolean(),
    macos_firewall: z.boolean(),
    macos_screen_lock: z.boolean(),
    macos_integrity: z.boolean(),
    macos_antivirus: z.boolean(),
    macos_domain: z.boolean(),
    macos_update_age_choice: choice,
    macos_update_age: customAge,
    macos_edr: z.set(z.string()),
    macos_edr_match_mode: edrMatchMode,
    macos_custom_checks: customCheckGroupsSchema,
    macos_root_ca: z.boolean(),
    macos_mdm: z.boolean(),
    macos_mdm_host: customText,
    macos_client_integrity: z.boolean(),
    macos_no_debugger: z.boolean(),
    macos_no_forwarding: z.boolean(),
    macos_domain_name: hostText,
    macos_hardware_key: choice,
    macos_hardware_key_attested: z.boolean(),
    linux: z.boolean(),
    linux_kernel_choice: choice,
    linux_kernel: customText,
    linux_disk_encryption: z.boolean(),
    linux_firewall: z.boolean(),
    linux_screen_lock: z.boolean(),
    linux_antivirus: z.boolean(),
    linux_domain: z.boolean(),
    linux_update_age_choice: choice,
    linux_update_age: customAge,
    linux_edr: z.set(z.string()),
    linux_edr_match_mode: edrMatchMode,
    linux_custom_checks: customCheckGroupsSchema,
    linux_root_ca: z.boolean(),
    linux_mdm: z.boolean(),
    linux_mdm_host: customText,
    linux_client_integrity: z.boolean(),
    linux_no_debugger: z.boolean(),
    linux_no_forwarding: z.boolean(),
    linux_domain_name: hostText,
    linux_hardware_key: choice,
    linux_hardware_key_attested: z.boolean(),
    ios: z.boolean(),
    ios_version_choice: choice,
    ios_version: customText,
    ios_screen_lock: z.boolean(),
    ios_disk_encryption: z.boolean(),
    ios_mdm: z.boolean(),
    ios_hardware_key: choice,
    ios_hardware_key_attested: z.boolean(),
    android: z.boolean(),
    android_version_choice: choice,
    android_version: customText,
    android_integrity: z.boolean(),
    android_screen_lock: z.boolean(),
    android_disk_encryption: z.boolean(),
    android_patch_age_choice: choice,
    android_patch_age: customAge,
    android_mdm: z.boolean(),
    android_developer_off: z.boolean(),
    android_custom_checks: customCheckGroupsSchema,
    android_hardware_key: choice,
    android_hardware_key_attested: z.boolean(),
    watchlist_enabled: z.boolean(),
    forbidden_processes: z.string().max(4096).nullable(),
    block_remote_tools: z.boolean(),
    trusted_roots: z.string().max(4096).nullable(),
    // Continuous checking (see ./continuous.ts).
    ...continuousSchema,
    // Geo-IP location policy (see ./geoip.ts).
    ...geoIpSchema,
  })
  .superRefine((values, ctx) => {
    if (values.watchlist_enabled) {
      const names = splitList(values.forbidden_processes);
      const bad = names.find((name) => !PROCESS_NAME.test(name));
      if (bad !== undefined) {
        ctx.addIssue({
          code: 'custom',
          path: ['forbidden_processes'],
          message: m.posture_checks_form_error_process({ name: bad.slice(0, 64) }),
        });
      } else if (names.length === 0 && !values.block_remote_tools) {
        ctx.addIssue({
          code: 'custom',
          path: ['forbidden_processes'],
          message: m.form_error_required(),
        });
      } else if (names.length > MAX_FORBIDDEN_PROCESSES) {
        ctx.addIssue({
          code: 'custom',
          path: ['forbidden_processes'],
          message: m.posture_checks_form_error_process_count({
            max: MAX_FORBIDDEN_PROCESSES,
          }),
        });
      }
    }
    const roots = splitList(values.trusted_roots);
    if (roots.some((root) => canonicalThumbprint(root) === null)) {
      ctx.addIssue({
        code: 'custom',
        path: ['trusted_roots'],
        message: m.posture_checks_form_error_thumbprint(),
      });
    } else if (roots.length > MAX_TRUSTED_ROOTS) {
      ctx.addIssue({
        code: 'custom',
        path: ['trusted_roots'],
        message: m.posture_checks_form_error_thumbprint_count({ max: MAX_TRUSTED_ROOTS }),
      });
    } else if (
      roots.length === 0 &&
      DESKTOP_SYSTEMS.some((os) => values[os] && values[`${os}_root_ca`])
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['trusted_roots'],
        message: m.posture_checks_form_error_thumbprint_required(),
      });
    }
    for (const os of DESKTOP_SYSTEMS) {
      if (!values[os]) continue;
      const host = values[`${os}_mdm_host`]?.trim() ?? '';
      if (values[`${os}_mdm`] && host.length > 0 && !HOST_NAME.test(host)) {
        ctx.addIssue({
          code: 'custom',
          path: [`${os}_mdm_host`],
          message: m.posture_checks_form_error_host(),
        });
      }
      const domain = values[`${os}_domain_name`]?.trim() ?? '';
      if (values[`${os}_domain`] && domain.length > 0 && !DOMAIN_NAME.test(domain)) {
        ctx.addIssue({
          code: 'custom',
          path: [`${os}_domain_name`],
          message: m.posture_checks_form_error_domain(),
        });
      }
    }
    for (const [field, pattern] of Object.entries(VERSION_FIELDS) as [
      VersionField,
      RegExp,
    ][]) {
      if (values[`${field}_choice`] !== CHOICE_CUSTOM) continue;
      const text = values[field]?.trim() ?? '';
      if (text.length === 0) {
        ctx.addIssue({ code: 'custom', path: [field], message: m.form_error_required() });
      } else if (!pattern.test(text)) {
        ctx.addIssue({
          code: 'custom',
          path: [field],
          message: m.posture_checks_form_error_version(),
        });
      }
    }
    for (const field of AGE_FIELDS) {
      if (values[`${field}_choice`] !== CHOICE_CUSTOM) continue;
      const days = values[field];
      if (days === null || !Number.isInteger(days) || days < 1 || days > MAX_AGE_DAYS) {
        ctx.addIssue({
          code: 'custom',
          path: [field],
          message: m.posture_checks_form_error_age({ max: MAX_AGE_DAYS }),
        });
      }
    }
    if (values.windows && values.windows_defender_signature_max_age !== null) {
      const days = values.windows_defender_signature_max_age;
      if (!Number.isInteger(days) || days < 0 || days > MAX_AGE_DAYS) {
        ctx.addIssue({
          code: 'custom',
          path: ['windows_defender_signature_max_age'],
          message: m.posture_checks_form_error_defender_sig_age(),
        });
      }
    }
    for (const os of CUSTOM_CHECK_SYSTEMS) {
      if (!values[os]) continue;
      const err = validateCustomCheckGroups(values[`${os}_custom_checks`], os);
      if (err) {
        ctx.addIssue({
          code: 'custom',
          path: [`${os}_custom_checks`],
          message: err,
        });
      }
    }
    validateGeoIpFields(values, ctx);
  });

export type FormFields = z.infer<typeof formSchema>;

export const emptyForm = (): FormFields => ({
  name: '',
  description: null,
  min_desktop_client_version_choice: CHOICE_ANY,
  min_desktop_client_version: null,
  min_mobile_client_version_choice: CHOICE_ANY,
  min_mobile_client_version: null,
  allow_prerelease_client: false,
  locations: [],
  windows: false,
  windows_version_choice: CHOICE_ANY,
  windows_version: null,
  windows_disk_encryption: false,
  windows_firewall: false,
  windows_screen_lock: false,
  windows_antivirus: false,
  windows_security_center_required: false,
  windows_defender_realtime_required: false,
  windows_defender_signature_max_age: null,
  windows_domain: false,
  windows_update_age_choice: CHOICE_ANY,
  windows_update_age: null,
  windows_edr: new Set<string>(),
  windows_edr_match_mode: 'all',
  windows_custom_checks: [],
  windows_root_ca: false,
  windows_mdm: false,
  windows_mdm_host: null,
  windows_client_integrity: false,
  windows_no_debugger: false,
  windows_no_forwarding: false,
  windows_domain_name: null,
  windows_hardware_key: HWKEY_OFF,
  windows_hardware_key_attested: false,
  macos: false,
  macos_version_choice: CHOICE_ANY,
  macos_version: null,
  macos_disk_encryption: false,
  macos_firewall: false,
  macos_screen_lock: false,
  macos_integrity: false,
  macos_antivirus: false,
  macos_domain: false,
  macos_update_age_choice: CHOICE_ANY,
  macos_update_age: null,
  macos_edr: new Set<string>(),
  macos_edr_match_mode: 'all',
  macos_custom_checks: [],
  macos_root_ca: false,
  macos_mdm: false,
  macos_mdm_host: null,
  macos_client_integrity: false,
  macos_no_debugger: false,
  macos_no_forwarding: false,
  macos_domain_name: null,
  macos_hardware_key: HWKEY_OFF,
  macos_hardware_key_attested: false,
  linux: false,
  linux_kernel_choice: CHOICE_ANY,
  linux_kernel: null,
  linux_disk_encryption: false,
  linux_firewall: false,
  linux_screen_lock: false,
  linux_antivirus: false,
  linux_domain: false,
  linux_update_age_choice: CHOICE_ANY,
  linux_update_age: null,
  linux_edr: new Set<string>(),
  linux_edr_match_mode: 'all',
  linux_custom_checks: [],
  linux_root_ca: false,
  linux_mdm: false,
  linux_mdm_host: null,
  linux_client_integrity: false,
  linux_no_debugger: false,
  linux_no_forwarding: false,
  linux_domain_name: null,
  linux_hardware_key: HWKEY_OFF,
  linux_hardware_key_attested: false,
  ios: false,
  ios_version_choice: CHOICE_ANY,
  ios_version: null,
  ios_screen_lock: false,
  ios_disk_encryption: false,
  ios_mdm: false,
  ios_hardware_key: HWKEY_OFF,
  ios_hardware_key_attested: false,
  android: false,
  android_version_choice: CHOICE_ANY,
  android_version: null,
  android_integrity: false,
  android_screen_lock: false,
  android_disk_encryption: false,
  android_patch_age_choice: CHOICE_ANY,
  android_patch_age: null,
  android_mdm: false,
  android_developer_off: false,
  android_custom_checks: [],
  android_hardware_key: HWKEY_OFF,
  android_hardware_key_attested: false,
  watchlist_enabled: false,
  // Shown when the admin turns the watchlist on.
  forbidden_processes: DEFAULT_FORBIDDEN_PROCESSES.join(', '),
  block_remote_tools: false,
  trusted_roots: null,
  ...continuousDefaults(),
  ...geoIpDefaults(),
});

/** The enterprise probe settings of a stored desktop rule. */
const setDesktopProbes = (
  form: FormFields,
  os: DesktopSystem,
  rule: {
    required_edr_agents?: string[] | null;
    edr_match_mode?: EdrMatchMode | null;
    custom_check_groups?: CustomCheckGroup[] | null;
    trust_anchor_required?: boolean | null;
    mdm_enrolled_required?: boolean | null;
    mdm_server_host?: string | null;
    client_integrity_required?: boolean | null;
    no_debugger_required?: boolean | null;
    ip_forwarding_disabled_required?: boolean | null;
    ad_domain_name?: string | null;
  },
) => {
  form[`${os}_edr`] = new Set(rule.required_edr_agents ?? []);
  form[`${os}_edr_match_mode`] = rule.edr_match_mode ?? 'all';
  form[`${os}_custom_checks`] = (rule.custom_check_groups ?? []).map((group) => ({
    ...group,
    conditions: [...group.conditions],
  }));
  form[`${os}_root_ca`] = rule.trust_anchor_required === true;
  form[`${os}_mdm`] = rule.mdm_enrolled_required === true;
  form[`${os}_mdm_host`] = rule.mdm_server_host ?? null;
  form[`${os}_client_integrity`] = rule.client_integrity_required === true;
  form[`${os}_no_debugger`] = rule.no_debugger_required === true;
  form[`${os}_no_forwarding`] = rule.ip_forwarding_disabled_required === true;
  form[`${os}_domain_name`] = rule.ad_domain_name ?? null;
};

/** Puts a stored value into its dropdown: a catalog entry, or "custom" with the value. */
const setVersion = (
  form: FormFields,
  field: VersionField,
  value: string | null | undefined,
  options: readonly DevicePostureVersionOption[] | undefined,
) => {
  const { choice, custom } = versionToChoice(value, options ?? []);
  form[`${field}_choice`] = choice;
  form[field] = custom;
};

const setAge = (form: FormFields, field: AgeField, value: number | null | undefined) => {
  const { choice, custom } = ageToChoice(value);
  form[`${field}_choice`] = choice;
  form[field] = custom;
};

/**
 * The form for a stored policy. `versions` decides which stored versions show as a catalog
 * entry; any other value shows as "custom" with the value filled in.
 */
export const postureToForm = (
  posture: ApiDevicePosture,
  versions?: Partial<DevicePostureVersionCatalog>,
): FormFields => {
  const form = emptyForm();
  form.name = posture.name;
  form.description = posture.description;
  setVersion(
    form,
    'min_desktop_client_version',
    posture.min_desktop_client_version,
    versions?.desktop_client,
  );
  setVersion(
    form,
    'min_mobile_client_version',
    posture.min_mobile_client_version,
    versions?.mobile_client,
  );
  form.allow_prerelease_client = posture.allow_prerelease_client;
  form.locations = [...posture.locations];
  const watchlist = posture.forbidden_processes ?? [];
  if (watchlist.length > 0) {
    const tools: readonly string[] = REMOTE_ACCESS_TOOLS;
    form.watchlist_enabled = true;
    form.block_remote_tools = REMOTE_ACCESS_TOOLS.every((tool) =>
      watchlist.includes(tool),
    );
    form.forbidden_processes = watchlist
      .filter((name) => !form.block_remote_tools || !tools.includes(name))
      .join(', ');
  }
  const roots = posture.trusted_root_sha256 ?? [];
  form.trusted_roots = roots.length > 0 ? roots.join('\n') : null;
  Object.assign(form, continuousFromPosture(posture));
  Object.assign(form, geoIpFromPosture(posture));
  for (const rule of posture.os_rules) {
    switch (rule.os_type) {
      case 'windows':
        form.windows = true;
        setVersion(form, 'windows_version', rule.min_os_version, versions?.windows);
        form.windows_disk_encryption = rule.disk_encryption_required === true;
        form.windows_firewall = rule.firewall_required === true;
        form.windows_screen_lock = rule.screen_lock_required === true;
        form.windows_antivirus = rule.antivirus_required === true;
        form.windows_security_center_required =
          rule.windows_security_center_required === true;
        form.windows_defender_realtime_required =
          rule.defender_realtime_required === true;
        form.windows_defender_signature_max_age =
          rule.defender_signature_max_age_days ?? null;
        form.windows_domain = rule.ad_domain_joined_required === true;
        setAge(form, 'windows_update_age', rule.windows_security_update_max_age);
        form.windows_hardware_key = toHardwareKeyChoice(rule.hardware_key_min_backing);
        form.windows_hardware_key_attested =
          rule.hardware_key_attestation_required === true;
        setDesktopProbes(form, 'windows', rule);
        break;
      case 'macos':
        form.macos = true;
        setVersion(form, 'macos_version', rule.min_os_version, versions?.macos);
        form.macos_disk_encryption = rule.disk_encryption_required === true;
        form.macos_firewall = rule.firewall_required === true;
        form.macos_screen_lock = rule.screen_lock_required === true;
        form.macos_integrity = rule.device_integrity_required === true;
        form.macos_antivirus = rule.antivirus_required === true;
        form.macos_domain = rule.ad_domain_joined_required === true;
        setAge(form, 'macos_update_age', rule.security_update_max_age);
        form.macos_hardware_key = toHardwareKeyChoice(rule.hardware_key_min_backing);
        form.macos_hardware_key_attested =
          rule.hardware_key_attestation_required === true;
        setDesktopProbes(form, 'macos', rule);
        break;
      case 'linux':
        form.linux = true;
        setVersion(form, 'linux_kernel', rule.min_kernel_version, versions?.linux_kernel);
        form.linux_disk_encryption = rule.disk_encryption_required === true;
        form.linux_firewall = rule.firewall_required === true;
        form.linux_screen_lock = rule.screen_lock_required === true;
        form.linux_antivirus = rule.antivirus_required === true;
        form.linux_domain = rule.ad_domain_joined_required === true;
        setAge(form, 'linux_update_age', rule.security_update_max_age);
        form.linux_hardware_key = toHardwareKeyChoice(rule.hardware_key_min_backing);
        form.linux_hardware_key_attested =
          rule.hardware_key_attestation_required === true;
        setDesktopProbes(form, 'linux', rule);
        break;
      case 'ios':
        form.ios = true;
        setVersion(form, 'ios_version', rule.min_os_version, versions?.ios);
        form.ios_screen_lock = rule.screen_lock_required === true;
        form.ios_disk_encryption = rule.disk_encryption_required === true;
        form.ios_mdm = rule.mdm_enrolled_required === true;
        form.ios_hardware_key = toHardwareKeyChoice(rule.hardware_key_min_backing);
        form.ios_hardware_key_attested = rule.hardware_key_attestation_required === true;
        break;
      case 'android':
        form.android = true;
        setVersion(form, 'android_version', rule.min_os_version, versions?.android);
        form.android_integrity = rule.device_integrity_required === true;
        form.android_screen_lock = rule.screen_lock_required === true;
        form.android_disk_encryption = rule.disk_encryption_required === true;
        setAge(form, 'android_patch_age', rule.android_security_patch_level_max_age);
        form.android_mdm = rule.mdm_enrolled_required === true;
        form.android_developer_off = rule.developer_mode_disabled_required === true;
        form.android_custom_checks = (rule.custom_check_groups ?? []).map((group) => ({
          ...group,
          conditions: [...group.conditions],
        }));
        form.android_hardware_key = toHardwareKeyChoice(rule.hardware_key_min_backing);
        form.android_hardware_key_attested =
          rule.hardware_key_attestation_required === true;
        break;
    }
  }
  return form;
};

const text = (value: string | null) => {
  const trimmed = value?.trim() ?? '';
  return trimmed.length > 0 ? trimmed : null;
};

/** `true` only when required; `null` otherwise, so unchecked boxes are not stored. */
const flag = (value: boolean) => (value ? true : null);

const version = (values: FormFields, field: VersionField) =>
  choiceToVersion(values[`${field}_choice`], values[field]);

const age = (values: FormFields, field: AgeField) =>
  choiceToAge(values[`${field}_choice`], values[field]);

/**
 * The enterprise probe settings of a desktop rule. Only checks that are on are sent (the
 * server treats a missing one as off); a server or domain only goes with its check.
 */
const desktopProbes = (values: FormFields, os: DesktopSystem) => {
  const agents = [...values[`${os}_edr`]].sort();
  const mode = values[`${os}_edr_match_mode`];
  const customChecks = sanitizeCustomCheckGroups(values[`${os}_custom_checks`], os);
  const host = values[`${os}_mdm`] ? text(values[`${os}_mdm_host`]) : null;
  const domain = values[`${os}_domain`] ? text(values[`${os}_domain_name`]) : null;
  return {
    ...(agents.length > 0 && { required_edr_agents: agents }),
    ...(mode !== 'all' && { edr_match_mode: mode }),
    ...(customChecks.length > 0 && { custom_check_groups: customChecks }),
    ...(values[`${os}_root_ca`] && { trust_anchor_required: true }),
    ...(values[`${os}_mdm`] && { mdm_enrolled_required: true }),
    ...(host !== null && { mdm_server_host: host }),
    ...(values[`${os}_client_integrity`] && { client_integrity_required: true }),
    ...(values[`${os}_no_debugger`] && { no_debugger_required: true }),
    ...(values[`${os}_no_forwarding`] && { ip_forwarding_disabled_required: true }),
    ...(domain !== null && { ad_domain_name: domain }),
  };
};

/** The watchlist to store: the typed names plus, when chosen, the remote-management tools. */
export const watchlistFromForm = (values: FormFields): string[] => {
  if (!values.watchlist_enabled) return [];
  const names = splitList(values.forbidden_processes).map(canonicalProcess);
  if (values.block_remote_tools) names.push(...REMOTE_ACCESS_TOOLS);
  return [...new Set(names)].sort();
};

/**
 * The hardware-backed key settings of a rule. "Require verified attestation" only goes with a
 * minimum backing (the server refuses it alone).
 */
const hwKeyRule = (os: DevicePostureOsType, choiceValue: string, attested: boolean) => {
  const backing = choiceToHardwareKey(choiceValue);
  if (backing === null) return {};
  return {
    hardware_key_min_backing: backing,
    ...(attested &&
      attestationVerifiable(os) && { hardware_key_attestation_required: true }),
  };
};

export const formToRequest = (values: FormFields): EditDevicePostureRequest => {
  const os_rules: ApiDevicePostureOsRule[] = [];
  if (values.windows) {
    os_rules.push({
      os_type: 'windows',
      min_os_version: version(values, 'windows_version'),
      disk_encryption_required: flag(values.windows_disk_encryption),
      firewall_required: flag(values.windows_firewall),
      screen_lock_required: flag(values.windows_screen_lock),
      antivirus_required: flag(values.windows_antivirus),
      ...(values.windows_security_center_required && {
        windows_security_center_required: true,
      }),
      ...(values.windows_defender_realtime_required && {
        defender_realtime_required: true,
      }),
      ...(values.windows_defender_signature_max_age !== null && {
        defender_signature_max_age_days: values.windows_defender_signature_max_age,
      }),
      ad_domain_joined_required: flag(values.windows_domain),
      windows_security_update_max_age: age(values, 'windows_update_age'),
      ...hwKeyRule(
        'windows',
        values.windows_hardware_key,
        values.windows_hardware_key_attested,
      ),
      ...desktopProbes(values, 'windows'),
    });
  }
  if (values.macos) {
    os_rules.push({
      os_type: 'macos',
      min_os_version: version(values, 'macos_version'),
      disk_encryption_required: flag(values.macos_disk_encryption),
      firewall_required: flag(values.macos_firewall),
      screen_lock_required: flag(values.macos_screen_lock),
      device_integrity_required: flag(values.macos_integrity),
      antivirus_required: flag(values.macos_antivirus),
      ad_domain_joined_required: flag(values.macos_domain),
      security_update_max_age: age(values, 'macos_update_age'),
      ...hwKeyRule(
        'macos',
        values.macos_hardware_key,
        values.macos_hardware_key_attested,
      ),
      ...desktopProbes(values, 'macos'),
    });
  }
  if (values.linux) {
    os_rules.push({
      os_type: 'linux',
      min_kernel_version: version(values, 'linux_kernel'),
      disk_encryption_required: flag(values.linux_disk_encryption),
      firewall_required: flag(values.linux_firewall),
      screen_lock_required: flag(values.linux_screen_lock),
      antivirus_required: flag(values.linux_antivirus),
      ad_domain_joined_required: flag(values.linux_domain),
      security_update_max_age: age(values, 'linux_update_age'),
      ...hwKeyRule(
        'linux',
        values.linux_hardware_key,
        values.linux_hardware_key_attested,
      ),
      ...desktopProbes(values, 'linux'),
    });
  }
  if (values.ios) {
    os_rules.push({
      os_type: 'ios',
      min_os_version: version(values, 'ios_version'),
      screen_lock_required: flag(values.ios_screen_lock),
      disk_encryption_required: flag(values.ios_disk_encryption),
      ...(values.ios_mdm && { mdm_enrolled_required: true }),
      ...hwKeyRule('ios', values.ios_hardware_key, values.ios_hardware_key_attested),
    });
  }
  if (values.android) {
    const androidCustomChecks = sanitizeCustomCheckGroups(
      values.android_custom_checks,
      'android',
    );
    os_rules.push({
      os_type: 'android',
      min_os_version: version(values, 'android_version'),
      device_integrity_required: flag(values.android_integrity),
      android_security_patch_level_max_age: age(values, 'android_patch_age'),
      screen_lock_required: flag(values.android_screen_lock),
      disk_encryption_required: flag(values.android_disk_encryption),
      ...(values.android_mdm && { mdm_enrolled_required: true }),
      ...(values.android_developer_off && { developer_mode_disabled_required: true }),
      ...(androidCustomChecks.length > 0 && { custom_check_groups: androidCustomChecks }),
      ...hwKeyRule(
        'android',
        values.android_hardware_key,
        values.android_hardware_key_attested,
      ),
    });
  }
  return {
    name: values.name.trim(),
    description: text(values.description),
    min_desktop_client_version: version(values, 'min_desktop_client_version'),
    min_mobile_client_version: version(values, 'min_mobile_client_version'),
    allow_prerelease_client: values.allow_prerelease_client,
    forbidden_processes: watchlistFromForm(values),
    trusted_root_sha256: [
      ...new Set(
        splitList(values.trusted_roots)
          .map(canonicalThumbprint)
          .filter((root): root is string => root !== null),
      ),
    ].sort(),
    os_rules,
    scan_interval: values.scan_interval,
    grace_reports: values.grace_reports,
    action: values.action,
    geo_allowed_countries: normalizeCountryList(values.geo_allowed_countries),
    geo_blocked_countries: normalizeCountryList(values.geo_blocked_countries),
    geo_allowed_regions: normalizeRegionList(values.geo_allowed_regions),
    geo_blocked_regions: normalizeRegionList(values.geo_blocked_regions),
    geo_allow_private_ips: values.geo_allow_private_ips,
  };
};
