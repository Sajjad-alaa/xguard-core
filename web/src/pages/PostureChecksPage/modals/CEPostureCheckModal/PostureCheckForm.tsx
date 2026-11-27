import { useStore } from '@tanstack/react-form';
import { useMutation, useQuery } from '@tanstack/react-query';
import axios from 'axios';
import clsx from 'clsx';
import { useMemo, useState } from 'react';
import { m } from '../../../../paraglide/messages';
import api from '../../../../shared/api/api';
import type {
  ApiDevicePosture,
  ApiGeoIpStatus,
  DevicePostureEdrAgent,
  DevicePostureOsType,
  DevicePostureVersionCatalog,
  DevicePostureVersionOption,
  EdrMatchMode,
} from '../../../../shared/api/types';
import { DescriptionBlock } from '../../../../shared/components/DescriptionBlock/DescriptionBlock';
import { EditPageControls } from '../../../../shared/components/EditPageControls/EditPageControls';
import { useAppForm } from '../../../../shared/form';
import { formChangeLogic } from '../../../../shared/formLogic';
import { openModal } from '../../../../shared/hooks/modalControls/modalsSubjects';
import { ModalName } from '../../../../shared/hooks/modalControls/modalTypes';
import { getGeoIpStatusQueryOptions } from '../../../../shared/query';
import { policyOsVariantToIcon } from '../../../../shared/utils/policyPostures';
import { Badge } from '../../../../shared/xguard-ui/components/Badge/Badge';
import { Divider } from '../../../../shared/xguard-ui/components/Divider/Divider';
import { Icon } from '../../../../shared/xguard-ui/components/Icon';
import { Input } from '../../../../shared/xguard-ui/components/Input/Input';
import { ModalControls } from '../../../../shared/xguard-ui/components/ModalControls/ModalControls';
import { SizedBox } from '../../../../shared/xguard-ui/components/SizedBox/SizedBox';
import { Snackbar } from '../../../../shared/xguard-ui/providers/snackbar/snackbar';
import { ThemeSpacing } from '../../../../shared/xguard-ui/types';
import { ALL_OS_TYPES, osName } from '../../summary';
import { CustomChecksSection } from './CustomChecksSection';
import {
  ageOptions,
  CHOICE_CUSTOM,
  HWKEY_OFF,
  hardwareKeyOptions,
  versionOptions,
} from './choices';
import { actionLabel, actionOptions, graceOptions, intervalOptions } from './continuous';
import {
  type AgeField,
  emptyForm,
  type FormFields,
  formSchema,
  formToRequest,
  MAX_AGE_DAYS,
  MAX_FORBIDDEN_PROCESSES,
  postureToForm,
  splitList,
  type VersionField,
  watchlistFromForm,
} from './form';
import { GeoIpSection } from './GeoIpSection';
import { getGeoIpValidationErrors } from './geoip';

type DesktopSystem = 'windows' | 'macos' | 'linux';

/** Agents offered when the catalog is unavailable (mirrors Core's catalog). */
const FALLBACK_AGENTS: DevicePostureEdrAgent[] = [
  {
    id: 'crowdstrike_falcon',
    label: 'CrowdStrike Falcon',
    platforms: ['windows', 'macos', 'linux'],
  },
  { id: 'sentinelone', label: 'SentinelOne', platforms: ['windows', 'macos', 'linux'] },
  {
    id: 'defender_endpoint',
    label: 'Microsoft Defender for Endpoint',
    platforms: ['windows', 'macos', 'linux'],
  },
  { id: 'wazuh', label: 'Wazuh agent', platforms: ['windows', 'macos', 'linux'] },
  { id: 'osquery', label: 'osquery', platforms: ['windows', 'macos', 'linux'] },
  { id: 'clamav', label: 'ClamAV daemon', platforms: ['linux'] },
];

const errorMessage = (error: unknown) =>
  axios.isAxiosError(error) && typeof error.response?.data?.msg === 'string'
    ? error.response.data.msg
    : m.posture_checks_save_failed();

type BoolField =
  | `${DevicePostureOsType}_hardware_key_attested`
  | 'windows_disk_encryption'
  | 'windows_firewall'
  | 'windows_screen_lock'
  | 'windows_antivirus'
  | 'windows_security_center_required'
  | 'windows_defender_realtime_required'
  | 'windows_domain'
  | 'macos_disk_encryption'
  | 'macos_firewall'
  | 'macos_screen_lock'
  | 'macos_integrity'
  | 'macos_antivirus'
  | 'macos_domain'
  | 'linux_disk_encryption'
  | 'linux_firewall'
  | 'linux_screen_lock'
  | 'linux_antivirus'
  | 'linux_domain'
  | 'ios_screen_lock'
  | 'ios_disk_encryption'
  | 'android_integrity'
  | 'android_screen_lock'
  | 'android_disk_encryption'
  | 'ios_mdm'
  | 'android_mdm'
  | 'android_developer_off'
  | 'block_remote_tools'
  | `${DesktopSystem}_${'root_ca' | 'mdm' | 'client_integrity' | 'no_debugger' | 'no_forwarding'}`;

const firstIssueMessage = (
  errors: readonly unknown[] | undefined,
): string | undefined => {
  if (!errors || errors.length === 0) return undefined;
  const first = errors[0];
  if (typeof first === 'string') return first;
  if (first && typeof first === 'object' && 'message' in first) {
    return String((first as { message?: unknown }).message ?? '');
  }
  return String(first);
};

export type PostureCheckFormProps = {
  posture?: ApiDevicePosture;
  locations: { id: number; label: string }[];
  versions: DevicePostureVersionCatalog;
  mode?: 'modal' | 'editor';
  geoIpStatus?: ApiGeoIpStatus | null;
  onOpenGeoIpDb?: () => void;
  onSuccess?: (savedId: number) => void;
  onCancel?: () => void;
  onDeleted?: () => void;
};

export const PostureCheckForm = ({
  posture,
  locations,
  versions,
  mode = 'modal',
  geoIpStatus: geoIpStatusProp,
  onOpenGeoIpDb,
  onSuccess,
  onCancel,
  onDeleted,
}: PostureCheckFormProps) => {
  const [createdId, setCreatedId] = useState<number | null>(null);
  // Built once per opened form: a catalog refetch must not reset what the admin typed.
  // biome-ignore lint/correctness/useExhaustiveDependencies: see above
  const defaultValues = useMemo(
    (): FormFields => (posture ? postureToForm(posture, versions) : emptyForm()),
    [posture],
  );

  const initialOsTab = useMemo((): DevicePostureOsType => {
    const enabledOs = ALL_OS_TYPES.find((os) => defaultValues[os]);
    return enabledOs ?? 'windows';
  }, [defaultValues]);

  const [activeOsTab, setActiveOsTab] = useState<DevicePostureOsType>(initialOsTab);
  const [activeSection, setActiveSection] = useState('section-overview');

  const { data: queriedGeoIpStatus } = useQuery({
    ...getGeoIpStatusQueryOptions,
    enabled: mode === 'editor' && geoIpStatusProp === undefined,
  });
  const geoIpStatus = geoIpStatusProp ?? queriedGeoIpStatus ?? null;

  const save = useMutation({
    mutationFn: async (values: FormFields) => {
      const request = formToRequest(values);
      const existingId = posture?.id ?? createdId;
      const savedId =
        existingId !== null
          ? (
              await api.devicePosture.editDevicePosture({
                id: existingId,
                ...request,
              })
            ).data.id
          : await (async () => {
              const saved = await api.devicePosture.addDevicePosture(request);
              setCreatedId(saved.data.id);
              return saved.data.id;
            })();
      await api.devicePosture.setLocationsForDevicePosture(savedId, values.locations);
      return savedId;
    },
    meta: { invalidate: [['device-posture'], ['network']] },
    onSuccess: (savedId) => {
      Snackbar.success(m.posture_checks_save_success());
      onSuccess?.(savedId);
    },
    onError: (error: unknown) => Snackbar.error(errorMessage(error)),
  });

  const form = useAppForm({
    defaultValues,
    validationLogic: formChangeLogic,
    validators: {
      onSubmit: formSchema,
      onChange: formSchema,
    },
    onSubmit: async ({ value }) => {
      try {
        await save.mutateAsync(value);
      } catch {
        // Reported by the mutation's onError; keep the form open for corrections.
      }
    },
  });

  const isSubmitting = useStore(form.store, (s) => s.isSubmitting);
  const formValues = useStore(form.store, (s) => s.values);
  const fieldErrors = useMemo(() => getGeoIpValidationErrors(formValues), [formValues]);

  const enabled = {
    windows: formValues.windows,
    macos: formValues.macos,
    linux: formValues.linux,
    ios: formValues.ios,
    android: formValues.android,
  };
  const values = {
    min_desktop_client_version_choice: formValues.min_desktop_client_version_choice,
    min_mobile_client_version_choice: formValues.min_mobile_client_version_choice,
    windows_version_choice: formValues.windows_version_choice,
    macos_version_choice: formValues.macos_version_choice,
    linux_kernel_choice: formValues.linux_kernel_choice,
    ios_version_choice: formValues.ios_version_choice,
    android_version_choice: formValues.android_version_choice,
    windows_update_age_choice: formValues.windows_update_age_choice,
    macos_update_age_choice: formValues.macos_update_age_choice,
    linux_update_age_choice: formValues.linux_update_age_choice,
    android_patch_age_choice: formValues.android_patch_age_choice,
  };
  const shown = {
    watchlist_enabled: formValues.watchlist_enabled,
    windows_mdm: formValues.windows_mdm,
    macos_mdm: formValues.macos_mdm,
    linux_mdm: formValues.linux_mdm,
    windows_domain: formValues.windows_domain,
    macos_domain: formValues.macos_domain,
    linux_domain: formValues.linux_domain,
  };
  const hwKeys = {
    windows: formValues.windows_hardware_key,
    macos: formValues.macos_hardware_key,
    linux: formValues.linux_hardware_key,
    ios: formValues.ios_hardware_key,
    android: formValues.android_hardware_key,
  };

  const agents = versions.probes?.edr_agents ?? FALLBACK_AGENTS;
  const [edrSearch, setEdrSearch] = useState<Record<DesktopSystem, string>>({
    windows: '',
    macos: '',
    linux: '',
  });
  const edrModeOptions: { key: EdrMatchMode; label: string; value: EdrMatchMode }[] = [
    { key: 'all', label: m.posture_checks_form_edr_mode_all(), value: 'all' },
    { key: 'any', label: m.posture_checks_form_edr_mode_any(), value: 'any' },
    {
      key: 'any_catalog',
      label: m.posture_checks_form_edr_mode_any_catalog(),
      value: 'any_catalog',
    },
  ];

  const checkbox = (name: BoolField, text: string) => (
    <form.AppField name={name}>
      {(field) => <field.FormCheckbox text={text} />}
    </form.AppField>
  );
  const choiceLabels = {
    any: m.posture_checks_version_any(),
    custom: m.posture_checks_form_choice_custom(),
  };
  const ageLabels = {
    any: m.posture_checks_form_choice_any_age(),
    custom: m.posture_checks_form_choice_custom(),
    days: (days: number) => m.posture_checks_form_choice_days({ days }),
  };

  const versionSelect = (
    field: VersionField,
    label: string,
    options: DevicePostureVersionOption[] | undefined,
    customHelper: string,
  ) => (
    <div className="choice-field">
      <form.AppField name={`${field}_choice`}>
        {(choice) => (
          <choice.FormSelect
            label={label}
            options={versionOptions(options ?? [], choiceLabels)}
          />
        )}
      </form.AppField>
      {values[`${field}_choice`] === CHOICE_CUSTOM && (
        <form.AppField name={field}>
          {(custom) => (
            <custom.FormInput
              label={m.posture_checks_form_label_custom_version()}
              helper={customHelper}
            />
          )}
        </form.AppField>
      )}
    </div>
  );

  const ageSelect = (field: AgeField, label: string) => (
    <div className="choice-field">
      <form.AppField name={`${field}_choice`}>
        {(choice) => <choice.FormSelect label={label} options={ageOptions(ageLabels)} />}
      </form.AppField>
      {values[`${field}_choice`] === CHOICE_CUSTOM && (
        <form.AppField name={field}>
          {(custom) => (
            <custom.FormInput
              type="number"
              label={m.posture_checks_form_label_custom_days()}
              helper={m.posture_checks_form_helper_custom_days({ max: MAX_AGE_DAYS })}
            />
          )}
        </form.AppField>
      )}
    </div>
  );

  const help = (text: string) => <p className="os-rule-help">{text}</p>;

  const hwKeySelect = (os: DevicePostureOsType) => (
    <div className="probe-group" data-testid={`${os}-hardware-key`}>
      <form.AppField name={`${os}_hardware_key`}>
        {(field) => (
          <field.FormSelect
            label={m.posture_checks_form_label_hardware_key()}
            options={hardwareKeyOptions(os)}
          />
        )}
      </form.AppField>
      {hwKeys[os] !== HWKEY_OFF && (
        <>
          {checkbox(
            `${os}_hardware_key_attested`,
            m.posture_checks_condition_hwkey_attested(),
          )}
          {help(
            os === 'android'
              ? m.posture_checks_form_help_hwkey_android()
              : os === 'ios'
                ? m.posture_checks_form_help_hwkey_ios()
                : os === 'windows' || os === 'linux'
                  ? m.posture_checks_form_help_hwkey_tpm()
                  : m.posture_checks_form_help_hwkey_macos(),
          )}
        </>
      )}
    </div>
  );

  const desktopProbes = (os: DesktopSystem, mdmLabel: string, helpText: string) => {
    const query = edrSearch[os].trim().toLowerCase();
    const platformAgents = agents.filter((agent) => agent.platforms.includes(os));
    const filteredAgents = query
      ? platformAgents.filter((agent) =>
          [agent.label, agent.id, agent.vendor ?? '', agent.category ?? '']
            .join(' ')
            .toLowerCase()
            .includes(query),
        )
      : platformAgents;

    return (
      <>
        <div className="probe-group">
          <div className="probe-edr-header">
            <p className="probe-group-label">
              {m.posture_checks_form_label_edr_agents()}
            </p>
            {versions.probes?.catalog_version && (
              <span
                className="probe-edr-meta"
                title={versions.probes.catalog_updated_notes}
              >
                {m.posture_checks_form_edr_catalog_meta({
                  version: versions.probes.catalog_version,
                })}
              </span>
            )}
          </div>
          <Input
            notNull
            type="search"
            value={edrSearch[os]}
            placeholder={m.posture_checks_form_edr_search()}
            onChange={(val) =>
              setEdrSearch((prev) => ({ ...prev, [os]: String(val ?? '') }))
            }
            testId={`${os}-edr-search`}
          />
          {filteredAgents.length === 0 ? (
            <p className="os-rule-help">{m.posture_checks_form_edr_empty()}</p>
          ) : (
            <div className="probe-agents">
              {filteredAgents.map((agent) => (
                <div key={agent.id} className="probe-edr-item">
                  <form.AppField name={`${os}_edr`}>
                    {(field) => (
                      <field.FormCheckbox value={agent.id} text={agent.label} />
                    )}
                  </form.AppField>
                  {(agent.vendor || agent.category) && (
                    <span className="probe-edr-item-meta">
                      {[agent.vendor, agent.category].filter(Boolean).join(' · ')}
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}
          <form.AppField name={`${os}_edr_match_mode`}>
            {(field) => (
              <field.FormSelect
                label={m.posture_checks_form_edr_mode_label()}
                options={edrModeOptions}
              />
            )}
          </form.AppField>
          {shown[`${os}_domain`] && (
            <form.AppField name={`${os}_domain_name`}>
              {(field) => (
                <field.FormInput
                  label={m.posture_checks_form_label_domain_name()}
                  helper={m.posture_checks_form_helper_domain_name()}
                />
              )}
            </form.AppField>
          )}
          {checkbox(`${os}_root_ca`, m.posture_checks_condition_root_ca())}
          {checkbox(`${os}_mdm`, mdmLabel)}
          {shown[`${os}_mdm`] && (
            <form.AppField name={`${os}_mdm_host`}>
              {(field) => (
                <field.FormInput
                  label={m.posture_checks_form_label_mdm_host()}
                  helper={m.posture_checks_form_helper_mdm_host()}
                />
              )}
            </form.AppField>
          )}
          {checkbox(
            `${os}_client_integrity`,
            m.posture_checks_condition_client_integrity(),
          )}
          {checkbox(`${os}_no_debugger`, m.posture_checks_condition_no_debugger())}
          {checkbox(`${os}_no_forwarding`, m.posture_checks_condition_no_forwarding())}
          {help(helpText)}
        </div>
        <form.AppField name={`${os}_custom_checks`}>
          {(field) => (
            <CustomChecksSection
              os={os}
              groups={field.state.value}
              onChange={(next) => field.handleChange(next)}
            />
          )}
        </form.AppField>
      </>
    );
  };

  const clientHelper = m.posture_checks_form_helper_custom_client_version();
  const osHelper = m.posture_checks_form_helper_custom_version();
  const antivirus = m.posture_checks_condition_antivirus_edr();
  const directory = m.posture_checks_condition_directory();
  const updateAge = m.posture_checks_form_label_update_age();
  const disk = m.posture_checks_wizard_operating_systems_condition_disk_encryption();
  const firewall = m.posture_checks_condition_firewall();
  const screenLock = m.posture_checks_condition_screen_lock();
  const integrity =
    m.posture_checks_wizard_operating_systems_condition_device_integrity();

  const renderOsFields = (os: DevicePostureOsType) => {
    switch (os) {
      case 'windows':
        return (
          <div className="os-rule">
            {versionSelect(
              'windows_version',
              m.posture_checks_form_label_os_version(),
              versions.windows,
              osHelper,
            )}
            {checkbox('windows_disk_encryption', disk)}
            {checkbox('windows_firewall', firewall)}
            {checkbox('windows_screen_lock', screenLock)}
            {checkbox(
              'windows_antivirus',
              m.posture_checks_wizard_operating_systems_condition_antivirus(),
            )}
            {checkbox(
              'windows_security_center_required',
              m.posture_checks_form_label_windows_security_center(),
            )}
            {checkbox(
              'windows_defender_realtime_required',
              m.posture_checks_form_label_defender_realtime(),
            )}
            <form.AppField name="windows_defender_signature_max_age">
              {(field) => (
                <Input
                  type="number"
                  label={m.posture_checks_form_label_defender_sig_age()}
                  placeholder={m.posture_checks_form_placeholder_defender_sig_age()}
                  value={field.state.value}
                  onChange={(val) => {
                    if (val === null || val === '') {
                      field.handleChange(null);
                      return;
                    }
                    const n = Number(val);
                    field.handleChange(Number.isNaN(n) ? null : n);
                  }}
                  testId="field-windows_defender_signature_max_age"
                  error={firstIssueMessage(field.state.meta.errors)}
                />
              )}
            </form.AppField>
            {checkbox(
              'windows_domain',
              m.posture_checks_wizard_operating_systems_condition_active_directory(),
            )}
            {ageSelect('windows_update_age', updateAge)}
            {hwKeySelect('windows')}
            {desktopProbes(
              'windows',
              m.posture_checks_condition_mdm(),
              m.posture_checks_form_help_probes_windows(),
            )}
          </div>
        );
      case 'macos':
        return (
          <div className="os-rule">
            {versionSelect(
              'macos_version',
              m.posture_checks_form_label_os_version(),
              versions.macos,
              osHelper,
            )}
            {checkbox('macos_disk_encryption', disk)}
            {checkbox('macos_firewall', firewall)}
            {checkbox('macos_screen_lock', screenLock)}
            {checkbox('macos_integrity', integrity)}
            {checkbox('macos_antivirus', antivirus)}
            {checkbox('macos_domain', directory)}
            {ageSelect('macos_update_age', updateAge)}
            {hwKeySelect('macos')}
            {help(m.posture_checks_form_help_macos())}
            {desktopProbes(
              'macos',
              m.posture_checks_condition_mdm(),
              m.posture_checks_form_help_probes_macos(),
            )}
          </div>
        );
      case 'linux':
        return (
          <div className="os-rule">
            {versionSelect(
              'linux_kernel',
              m.posture_checks_form_label_kernel_version(),
              versions.linux_kernel,
              osHelper,
            )}
            {checkbox('linux_disk_encryption', disk)}
            {checkbox('linux_firewall', firewall)}
            {checkbox('linux_screen_lock', screenLock)}
            {checkbox('linux_antivirus', antivirus)}
            {checkbox('linux_domain', directory)}
            {ageSelect(
              'linux_update_age',
              m.posture_checks_form_label_linux_update_age(),
            )}
            {hwKeySelect('linux')}
            {help(m.posture_checks_form_help_linux())}
            {desktopProbes(
              'linux',
              m.posture_checks_condition_mdm_linux(),
              m.posture_checks_form_help_probes_linux(),
            )}
          </div>
        );
      case 'ios':
        return (
          <div className="os-rule">
            {versionSelect(
              'ios_version',
              m.posture_checks_form_label_os_version(),
              versions.ios,
              osHelper,
            )}
            {checkbox('ios_screen_lock', m.posture_checks_condition_ios_passcode())}
            {checkbox(
              'ios_disk_encryption',
              m.posture_checks_condition_ios_data_protection(),
            )}
            {checkbox('ios_mdm', m.posture_checks_condition_mdm_ios())}
            {hwKeySelect('ios')}
            <CustomChecksSection os="ios" groups={[]} onChange={() => {}} />
            {help(m.posture_checks_form_help_ios())}
          </div>
        );
      case 'android':
        return (
          <div className="os-rule">
            {versionSelect(
              'android_version',
              m.posture_checks_form_label_os_version(),
              versions.android,
              osHelper,
            )}
            {checkbox('android_screen_lock', m.posture_checks_condition_android_lock())}
            {checkbox(
              'android_disk_encryption',
              m.posture_checks_condition_android_encryption(),
            )}
            {checkbox('android_integrity', integrity)}
            {checkbox('android_mdm', m.posture_checks_condition_mdm_android())}
            {checkbox(
              'android_developer_off',
              m.posture_checks_condition_developer_off(),
            )}
            {ageSelect('android_patch_age', m.posture_checks_form_label_patch_age())}
            {hwKeySelect('android')}
            <form.AppField name="android_custom_checks">
              {(field) => (
                <CustomChecksSection
                  os="android"
                  groups={field.state.value}
                  onChange={(next) => field.handleChange(next)}
                />
              )}
            </form.AppField>
            {help(m.posture_checks_form_help_android())}
          </div>
        );
    }
  };

  const geoIpBlock = (
    <GeoIpSection
      allowedCountries={formValues.geo_allowed_countries}
      blockedCountries={formValues.geo_blocked_countries}
      allowedRegions={formValues.geo_allowed_regions}
      blockedRegions={formValues.geo_blocked_regions}
      allowPrivateIps={formValues.geo_allow_private_ips}
      onChangeAllowedCountries={(next) =>
        form.setFieldValue('geo_allowed_countries', next)
      }
      onChangeBlockedCountries={(next) =>
        form.setFieldValue('geo_blocked_countries', next)
      }
      onChangeAllowedRegions={(next) => form.setFieldValue('geo_allowed_regions', next)}
      onChangeBlockedRegions={(next) => form.setFieldValue('geo_blocked_regions', next)}
      onChangeAllowPrivateIps={(next) =>
        form.setFieldValue('geo_allow_private_ips', next)
      }
      errors={fieldErrors}
      geoIpStatus={geoIpStatus}
      onOpenGeoIpDb={onOpenGeoIpDb}
    />
  );

  const locationMap = useMemo(
    () => new Map(locations.map((loc) => [loc.id, loc.label])),
    [locations],
  );

  const enabledPlatforms = ALL_OS_TYPES.filter((os) => enabled[os]);
  const rootCount = splitList(formValues.trusted_roots).length;
  const watchlistCount = watchlistFromForm(formValues).length;
  const customChecksTotal =
    formValues.windows_custom_checks.length +
    formValues.macos_custom_checks.length +
    formValues.linux_custom_checks.length +
    formValues.android_custom_checks.length;

  const jumpSections = [
    { id: 'section-overview', label: m.posture_editor_section_overview() },
    { id: 'section-client', label: m.posture_editor_section_client() },
    { id: 'section-platforms', label: m.posture_editor_section_platforms() },
    { id: 'section-geoip', label: m.posture_editor_section_geoip() },
    { id: 'section-continuous', label: m.posture_editor_section_continuous() },
  ];

  const scrollToSection = (id: string) => {
    setActiveSection(id);
    const el = document.getElementById(id);
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  if (mode === 'modal') {
    return (
      <form
        className="ce-posture-check-form"
        onSubmit={(e) => {
          e.stopPropagation();
          e.preventDefault();
          form.handleSubmit();
        }}
      >
        <form.AppForm>
          <DescriptionBlock title={m.posture_checks_form_section_general()} />
          <SizedBox height={ThemeSpacing.Lg} />
          <form.AppField name="name">
            {(field) => (
              <field.FormInput required label={m.posture_checks_form_label_name()} />
            )}
          </form.AppField>
          <SizedBox height={ThemeSpacing.Xl} />
          <form.AppField name="description">
            {(field) => (
              <field.FormTextarea label={m.posture_checks_form_label_description()} />
            )}
          </form.AppField>

          <Divider spacing={ThemeSpacing.Xl} />
          <DescriptionBlock title={m.posture_checks_form_section_client()} />
          <SizedBox height={ThemeSpacing.Lg} />
          <div className="row">
            {versionSelect(
              'min_desktop_client_version',
              m.posture_checks_form_label_desktop_version(),
              versions.desktop_client,
              clientHelper,
            )}
            {versionSelect(
              'min_mobile_client_version',
              m.posture_checks_form_label_mobile_version(),
              versions.mobile_client,
              clientHelper,
            )}
          </div>
          <SizedBox height={ThemeSpacing.Lg} />
          <form.AppField name="allow_prerelease_client">
            {(field) => (
              <field.FormToggle label={m.posture_checks_wizard_summary_prerelease()} />
            )}
          </form.AppField>

          <Divider spacing={ThemeSpacing.Xl} />
          <DescriptionBlock title={m.posture_checks_form_section_systems()}>
            <p>{m.posture_checks_form_section_systems_text()}</p>
          </DescriptionBlock>

          {ALL_OS_TYPES.map((os) => (
            <div key={os}>
              <SizedBox height={ThemeSpacing.Lg} />
              <form.AppField name={os}>
                {(field) => <field.FormToggle label={osName(os)} />}
              </form.AppField>
              {enabled[os] && renderOsFields(os)}
            </div>
          ))}

          {/* Continuous checking (./continuous.ts). */}
          <Divider spacing={ThemeSpacing.Xl} />
          <DescriptionBlock title={m.posture_continuous_section_title()}>
            <p>{m.posture_continuous_section_text()}</p>
          </DescriptionBlock>
          <SizedBox height={ThemeSpacing.Lg} />
          <div className="row">
            <form.AppField name="scan_interval">
              {(field) => (
                <field.FormSelect
                  label={m.posture_continuous_label_interval()}
                  options={intervalOptions()}
                />
              )}
            </form.AppField>
            <form.AppField name="grace_reports">
              {(field) => (
                <field.FormSelect
                  label={m.posture_continuous_label_grace()}
                  helper={m.posture_continuous_helper_grace()}
                  options={graceOptions(defaultValues.grace_reports)}
                />
              )}
            </form.AppField>
          </div>
          <SizedBox height={ThemeSpacing.Lg} />
          <form.AppField name="action">
            {(field) => (
              <field.FormSelect
                label={m.posture_continuous_label_action()}
                options={actionOptions()}
              />
            )}
          </form.AppField>
          {help(m.posture_continuous_help())}

          <Divider spacing={ThemeSpacing.Xl} />
          <DescriptionBlock title={m.posture_checks_form_section_enterprise()}>
            <p>{m.posture_checks_form_section_enterprise_text()}</p>
          </DescriptionBlock>
          <SizedBox height={ThemeSpacing.Lg} />
          <form.AppField name="watchlist_enabled">
            {(field) => (
              <field.FormToggle label={m.posture_checks_form_label_watchlist()} />
            )}
          </form.AppField>
          {shown.watchlist_enabled && (
            <div className="os-rule">
              <form.AppField name="forbidden_processes">
                {(field) => (
                  <field.FormTextarea
                    label={m.posture_checks_form_label_forbidden_processes()}
                    helper={m.posture_checks_form_helper_forbidden_processes({
                      max: MAX_FORBIDDEN_PROCESSES,
                    })}
                  />
                )}
              </form.AppField>
              {checkbox('block_remote_tools', m.posture_checks_form_label_remote_tools())}
            </div>
          )}
          <SizedBox height={ThemeSpacing.Lg} />
          <form.AppField name="trusted_roots">
            {(field) => (
              <field.FormTextarea
                label={m.posture_checks_form_label_trusted_roots()}
                helper={m.posture_checks_form_helper_trusted_roots()}
              />
            )}
          </form.AppField>

          <Divider spacing={ThemeSpacing.Xl} />
          <DescriptionBlock title={m.posture_checks_form_section_geoip()}>
            <p>{m.posture_checks_form_section_geoip_text()}</p>
          </DescriptionBlock>
          <SizedBox height={ThemeSpacing.Lg} />
          {geoIpBlock}

          <Divider spacing={ThemeSpacing.Xl} />
          <DescriptionBlock title={m.posture_checks_form_section_locations()} />
          <SizedBox height={ThemeSpacing.Lg} />
          <form.AppField name="locations">
            {(field) => (
              <field.FormSelectMultiple
                options={locations}
                counterText={(count: number) => `+${count}`}
                editText={m.posture_checks_form_edit_locations()}
                modalTitle={m.posture_checks_form_select_locations()}
                toggleValue={false}
                onToggleChange={() => {}}
              />
            )}
          </form.AppField>

          <ModalControls
            cancelProps={{
              disabled: isSubmitting,
              text: m.controls_cancel(),
              onClick: () => onCancel?.(),
            }}
            submitProps={{
              testId: 'submit',
              text: posture ? m.controls_save_changes() : m.controls_submit(),
              loading: isSubmitting,
              onClick: () => form.handleSubmit(),
            }}
          />
        </form.AppForm>
      </form>
    );
  }

  return (
    <form
      className="ce-posture-check-form posture-editor-form"
      onSubmit={(e) => {
        e.stopPropagation();
        e.preventDefault();
        form.handleSubmit();
      }}
    >
      <form.AppForm>
        <div className="posture-editor-layout">
          <div className="posture-editor-main">
            <nav
              className="posture-editor-nav"
              aria-label="Policy sections"
              data-testid="policy-section-nav"
            >
              {jumpSections.map((section) => (
                <button
                  key={section.id}
                  type="button"
                  className={clsx('posture-nav-pill', {
                    active: activeSection === section.id,
                  })}
                  onClick={() => scrollToSection(section.id)}
                >
                  {section.label}
                </button>
              ))}
            </nav>

            <section className="editor-section-card" id="section-overview">
              <div className="editor-section-header">
                <DescriptionBlock title={m.posture_editor_section_overview()} />
              </div>
              <div className="editor-section-body">
                <form.AppField name="name">
                  {(field) => (
                    <field.FormInput
                      required
                      label={m.posture_checks_form_label_name()}
                    />
                  )}
                </form.AppField>
                <form.AppField name="description">
                  {(field) => (
                    <field.FormTextarea
                      label={m.posture_checks_form_label_description()}
                    />
                  )}
                </form.AppField>
                <div className="editor-subsection">
                  <p className="editor-field-heading">
                    {m.posture_checks_form_section_locations()}
                  </p>
                  <p className="os-rule-help">
                    {m.posture_checks_locations_optional_help()}
                  </p>
                  <form.AppField name="locations">
                    {(field) => (
                      <field.FormSelectMultiple
                        options={locations}
                        counterText={(count: number) => `+${count}`}
                        editText={m.posture_checks_form_edit_locations()}
                        modalTitle={m.posture_checks_form_select_locations()}
                        toggleValue={false}
                        onToggleChange={() => {}}
                      />
                    )}
                  </form.AppField>
                </div>
              </div>
            </section>

            <section className="editor-section-card" id="section-client">
              <div className="editor-section-header">
                <DescriptionBlock title={m.posture_editor_section_client()} />
              </div>
              <div className="editor-section-body">
                <div className="row">
                  {versionSelect(
                    'min_desktop_client_version',
                    m.posture_checks_form_label_desktop_version(),
                    versions.desktop_client,
                    clientHelper,
                  )}
                  {versionSelect(
                    'min_mobile_client_version',
                    m.posture_checks_form_label_mobile_version(),
                    versions.mobile_client,
                    clientHelper,
                  )}
                </div>
                <form.AppField name="allow_prerelease_client">
                  {(field) => (
                    <field.FormToggle
                      label={m.posture_checks_wizard_summary_prerelease()}
                    />
                  )}
                </form.AppField>
                <form.AppField name="trusted_roots">
                  {(field) => (
                    <field.FormTextarea
                      label={m.posture_checks_form_label_trusted_roots()}
                      helper={m.posture_checks_form_helper_trusted_roots()}
                    />
                  )}
                </form.AppField>
              </div>
            </section>

            <section className="editor-section-card" id="section-platforms">
              <div className="editor-section-header">
                <DescriptionBlock title={m.posture_editor_section_platforms()}>
                  <p>{m.posture_checks_form_section_systems_text()}</p>
                </DescriptionBlock>
              </div>
              <div className="editor-section-body">
                <div
                  className="os-tabs-bar"
                  role="tablist"
                  aria-label={m.posture_checks_form_section_systems()}
                  data-testid="os-tabs-bar"
                >
                  {ALL_OS_TYPES.map((os) => {
                    const isActiveTab = activeOsTab === os;
                    const isEnabled = enabled[os];
                    return (
                      <button
                        key={os}
                        type="button"
                        role="tab"
                        aria-selected={isActiveTab}
                        data-testid={`os-tab-${os}`}
                        className={clsx('os-tab-button', {
                          active: isActiveTab,
                          enabled: isEnabled,
                        })}
                        onClick={() => setActiveOsTab(os)}
                      >
                        <Icon icon={policyOsVariantToIcon(os)} size={16} />
                        <span>{osName(os)}</span>
                        <span
                          className={clsx('os-tab-dot', { on: isEnabled })}
                          aria-hidden="true"
                        />
                      </button>
                    );
                  })}
                </div>

                <div
                  className="os-tab-panel"
                  role="tabpanel"
                  data-testid={`os-panel-${activeOsTab}`}
                >
                  <div className="os-tab-panel-top">
                    <form.AppField name={activeOsTab}>
                      {(field) => <field.FormToggle label={osName(activeOsTab)} />}
                    </form.AppField>
                    <Badge
                      size="compact"
                      variant={enabled[activeOsTab] ? 'success' : 'neutral'}
                      text={enabled[activeOsTab] ? m.state_enabled() : m.state_disabled()}
                    />
                  </div>
                  {enabled[activeOsTab] ? (
                    renderOsFields(activeOsTab)
                  ) : (
                    <p className="os-rule-help">
                      {m.posture_checks_form_section_systems_text()}
                    </p>
                  )}
                </div>

                <Divider spacing={ThemeSpacing.Lg} />

                <DescriptionBlock title={m.posture_checks_form_section_enterprise()}>
                  <p>{m.posture_checks_form_section_enterprise_text()}</p>
                </DescriptionBlock>
                <form.AppField name="watchlist_enabled">
                  {(field) => (
                    <field.FormToggle label={m.posture_checks_form_label_watchlist()} />
                  )}
                </form.AppField>
                {shown.watchlist_enabled && (
                  <div className="os-rule">
                    <form.AppField name="forbidden_processes">
                      {(field) => (
                        <field.FormTextarea
                          label={m.posture_checks_form_label_forbidden_processes()}
                          helper={m.posture_checks_form_helper_forbidden_processes({
                            max: MAX_FORBIDDEN_PROCESSES,
                          })}
                        />
                      )}
                    </form.AppField>
                    {checkbox(
                      'block_remote_tools',
                      m.posture_checks_form_label_remote_tools(),
                    )}
                  </div>
                )}
              </div>
            </section>

            <section className="editor-section-card" id="section-geoip">
              <div className="editor-section-header">
                <DescriptionBlock title={m.posture_editor_section_geoip()}>
                  <p>{m.posture_checks_form_section_geoip_text()}</p>
                </DescriptionBlock>
              </div>
              <div className="editor-section-body">{geoIpBlock}</div>
            </section>

            <section className="editor-section-card" id="section-continuous">
              <div className="editor-section-header">
                <DescriptionBlock title={m.posture_editor_section_continuous()}>
                  <p>{m.posture_continuous_section_text()}</p>
                </DescriptionBlock>
              </div>
              <div className="editor-section-body">
                <div className="row">
                  <form.AppField name="scan_interval">
                    {(field) => (
                      <field.FormSelect
                        label={m.posture_continuous_label_interval()}
                        options={intervalOptions()}
                      />
                    )}
                  </form.AppField>
                  <form.AppField name="grace_reports">
                    {(field) => (
                      <field.FormSelect
                        label={m.posture_continuous_label_grace()}
                        helper={m.posture_continuous_helper_grace()}
                        options={graceOptions(defaultValues.grace_reports)}
                      />
                    )}
                  </form.AppField>
                </div>
                <form.AppField name="action">
                  {(field) => (
                    <field.FormSelect
                      label={m.posture_continuous_label_action()}
                      options={actionOptions()}
                    />
                  )}
                </form.AppField>
                {help(m.posture_continuous_help())}
              </div>
            </section>

            <EditPageControls
              deleteProps={
                posture
                  ? {
                      text: m.controls_delete(),
                      disabled: isSubmitting,
                      onClick: () =>
                        openModal(ModalName.ConfirmAction, {
                          title: m.posture_checks_delete_confirm_title(),
                          contentMd: m.posture_checks_delete_confirm_body({
                            name: posture.name,
                          }),
                          actionPromise: () =>
                            api.devicePosture.deleteDevicePosture(posture.id),
                          invalidateKeys: [['device-posture'], ['network']],
                          submitProps: {
                            text: m.controls_delete(),
                            variant: 'critical',
                          },
                          onSuccess: () => {
                            Snackbar.default(m.posture_checks_delete_success());
                            onDeleted?.();
                          },
                          onError: () => Snackbar.error(m.posture_checks_delete_failed()),
                        }),
                    }
                  : undefined
              }
              cancelProps={{
                disabled: isSubmitting,
                onClick: () => onCancel?.(),
              }}
              submitProps={{
                testId: 'submit',
                text: posture ? m.controls_save_changes() : m.posture_checks_button_add(),
                loading: isSubmitting,
                onClick: () => form.handleSubmit(),
              }}
            />
          </div>

          <aside className="posture-editor-sidebar" data-testid="live-policy-summary">
            <div className="summary-card">
              <div className="summary-card-header">
                <p className="summary-title">{m.posture_editor_summary_title()}</p>
                <p className="summary-subtitle">{m.posture_editor_summary_subtitle()}</p>
              </div>

              <div className="summary-policy-identity">
                <p className="summary-policy-name">
                  {formValues.name.trim() || m.posture_checks_modal_create_title()}
                </p>
                {formValues.description?.trim() && (
                  <p className="summary-policy-desc">{formValues.description.trim()}</p>
                )}
              </div>

              <div className="summary-block">
                <span className="summary-label">
                  {m.posture_editor_summary_locations()}
                </span>
                <div className="summary-badges">
                  {formValues.locations.length === 0 ? (
                    <Badge
                      size="compact"
                      variant="neutral"
                      text={m.posture_checks_no_locations()}
                    />
                  ) : (
                    formValues.locations.map((id) => (
                      <Badge
                        key={id}
                        size="compact"
                        variant="additional"
                        icon="location"
                        showIcon
                        text={locationMap.get(id) ?? `#${id}`}
                      />
                    ))
                  )}
                </div>
              </div>

              <div className="summary-block">
                <span className="summary-label">
                  {m.posture_editor_summary_firewall_rules()}
                </span>
                <div className="summary-badges">
                  {(posture?.firewall_rules?.length ?? 0) === 0 ? (
                    <Badge
                      size="compact"
                      variant="neutral"
                      text={m.posture_checks_no_firewall_rules()}
                    />
                  ) : (
                    <Badge
                      size="compact"
                      variant="additional"
                      icon="rules"
                      showIcon
                      text={m.posture_checks_count_firewall_rules({
                        count: posture?.firewall_rules?.length ?? 0,
                      })}
                    />
                  )}
                </div>
              </div>

              <div className="summary-block">
                <span className="summary-label">
                  {m.posture_editor_summary_platforms()}
                </span>
                <div className="summary-badges">
                  {enabledPlatforms.length === 0 ? (
                    <Badge
                      size="compact"
                      variant="neutral"
                      text={m.posture_checks_any_system()}
                    />
                  ) : (
                    enabledPlatforms.map((os) => (
                      <Badge key={os} size="compact" variant="plan" text={osName(os)} />
                    ))
                  )}
                </div>
              </div>

              <div className="summary-block">
                <span className="summary-label">{m.posture_editor_summary_trust()}</span>
                <div className="summary-kv">
                  <span>
                    {m.posture_checks_desktop_client()}:{' '}
                    {formValues.min_desktop_client_version_choice === 'any'
                      ? m.posture_checks_version_any()
                      : formValues.min_desktop_client_version_choice === CHOICE_CUSTOM
                        ? formValues.min_desktop_client_version || '—'
                        : formValues.min_desktop_client_version_choice}
                  </span>
                  <span>
                    {m.posture_checks_mobile_application()}:{' '}
                    {formValues.min_mobile_client_version_choice === 'any'
                      ? m.posture_checks_version_any()
                      : formValues.min_mobile_client_version_choice === CHOICE_CUSTOM
                        ? formValues.min_mobile_client_version || '—'
                        : formValues.min_mobile_client_version_choice}
                  </span>
                  <span>
                    Root CAs: {rootCount} · Blocked processes: {watchlistCount} · Custom
                    groups: {customChecksTotal}
                  </span>
                </div>
              </div>

              <div className="summary-block">
                <span className="summary-label">{m.posture_editor_summary_geoip()}</span>
                <div className="summary-badges">
                  {formValues.geo_allowed_countries.length === 0 &&
                  formValues.geo_blocked_countries.length === 0 &&
                  formValues.geo_allowed_regions.length === 0 &&
                  formValues.geo_blocked_regions.length === 0 &&
                  !formValues.geo_allow_private_ips ? (
                    <Badge
                      size="compact"
                      variant="neutral"
                      text={m.posture_checks_geo_any_location()}
                    />
                  ) : (
                    <>
                      {formValues.geo_allowed_countries.map((code) => (
                        <Badge
                          key={`ac-${code}`}
                          size="compact"
                          variant="success"
                          text={`+${code}`}
                        />
                      ))}
                      {formValues.geo_blocked_countries.map((code) => (
                        <Badge
                          key={`bc-${code}`}
                          size="compact"
                          variant="critical"
                          text={`-${code}`}
                        />
                      ))}
                      {formValues.geo_allowed_regions.map((code) => (
                        <Badge
                          key={`ar-${code}`}
                          size="compact"
                          variant="additional"
                          text={`+${code}`}
                        />
                      ))}
                      {formValues.geo_blocked_regions.map((code) => (
                        <Badge
                          key={`br-${code}`}
                          size="compact"
                          variant="warning"
                          text={`-${code}`}
                        />
                      ))}
                      {formValues.geo_allow_private_ips && (
                        <Badge
                          size="compact"
                          variant="outlined"
                          text={m.posture_checks_geo_private_badge()}
                        />
                      )}
                    </>
                  )}
                </div>
              </div>

              <div className="summary-block">
                <span className="summary-label">
                  {m.posture_editor_summary_enforcement()}
                </span>
                <div className="summary-kv">
                  <span>
                    {m.posture_continuous_interval_minutes({
                      minutes: formValues.scan_interval,
                    })}{' '}
                    ·{' '}
                    {m.posture_continuous_grace_reports({
                      count: formValues.grace_reports,
                    })}
                  </span>
                  <Badge
                    size="compact"
                    variant={
                      formValues.action === 'alert'
                        ? 'warning'
                        : formValues.action === 'quarantine'
                          ? 'critical'
                          : 'default'
                    }
                    text={actionLabel(formValues.action)}
                  />
                </div>
              </div>
            </div>
          </aside>
        </div>
      </form.AppForm>
    </form>
  );
};
