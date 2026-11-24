import './style.scss';
import { useStore } from '@tanstack/react-form';
import { useMutation } from '@tanstack/react-query';
import axios from 'axios';
import { useEffect, useMemo, useState } from 'react';
import { m } from '../../../../paraglide/messages';
import api from '../../../../shared/api/api';
import type {
  DevicePostureEdrAgent,
  DevicePostureOsType,
  DevicePostureVersionCatalog,
  DevicePostureVersionOption,
  EdrMatchMode,
} from '../../../../shared/api/types';
import { DescriptionBlock } from '../../../../shared/components/DescriptionBlock/DescriptionBlock';
import { useAppForm } from '../../../../shared/form';
import { formChangeLogic } from '../../../../shared/formLogic';
import {
  closeModal,
  subscribeCloseModal,
  subscribeOpenModal,
} from '../../../../shared/hooks/modalControls/modalsSubjects';
import { ModalName } from '../../../../shared/hooks/modalControls/modalTypes';
import type { OpenCEPostureCheckModal } from '../../../../shared/hooks/modalControls/types';
import { Divider } from '../../../../shared/xguard-ui/components/Divider/Divider';
import { Input } from '../../../../shared/xguard-ui/components/Input/Input';
import { Modal } from '../../../../shared/xguard-ui/components/Modal/Modal';
import { ModalControls } from '../../../../shared/xguard-ui/components/ModalControls/ModalControls';
import { SizedBox } from '../../../../shared/xguard-ui/components/SizedBox/SizedBox';
import { Snackbar } from '../../../../shared/xguard-ui/providers/snackbar/snackbar';
import { ThemeSpacing } from '../../../../shared/xguard-ui/types';
import { isPresent } from '../../../../shared/xguard-ui/utils/isPresent';
import { CustomChecksSection } from './CustomChecksSection';
import {
  ageOptions,
  CHOICE_CUSTOM,
  HWKEY_OFF,
  hardwareKeyOptions,
  versionOptions,
} from './choices';
import { actionOptions, graceOptions, intervalOptions } from './continuous';
import {
  type AgeField,
  emptyForm,
  type FormFields,
  formSchema,
  formToRequest,
  MAX_AGE_DAYS,
  MAX_FORBIDDEN_PROCESSES,
  postureToForm,
  type VersionField,
} from './form';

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

const modalName = ModalName.CEPostureCheck;

type Props = {
  locations: { id: number; label: string }[];
  versions: DevicePostureVersionCatalog;
};

export const CEPostureCheckModal = (props: Props) => {
  const [isOpen, setOpen] = useState(false);
  const [modalData, setModalData] = useState<OpenCEPostureCheckModal | null>(null);
  const isEdit = isPresent(modalData?.posture);

  useEffect(() => {
    const openSub = subscribeOpenModal(modalName, (data) => {
      setModalData(data);
      setOpen(true);
    });
    const closeSub = subscribeCloseModal(modalName, () => setOpen(false));
    return () => {
      openSub.unsubscribe();
      closeSub.unsubscribe();
    };
  }, []);

  return (
    <Modal
      id="ce-posture-check-modal"
      title={
        isEdit
          ? m.posture_checks_modal_edit_title()
          : m.posture_checks_modal_create_title()
      }
      isOpen={isOpen}
      onClose={() => setOpen(false)}
      afterClose={() => setModalData(null)}
    >
      {isPresent(modalData) && <ModalContent {...modalData} {...props} />}
    </Modal>
  );
};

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

const ModalContent = ({
  posture,
  locations,
  versions,
}: OpenCEPostureCheckModal & Props) => {
  const [createdId, setCreatedId] = useState<number | null>(null);
  // Built once per opened modal: a catalog refetch must not reset what the admin typed.
  // biome-ignore lint/correctness/useExhaustiveDependencies: see above
  const defaultValues = useMemo(
    (): FormFields => (posture ? postureToForm(posture, versions) : emptyForm()),
    [posture],
  );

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
    },
    meta: { invalidate: [['device-posture'], ['network']] },
    onSuccess: () => {
      Snackbar.success(m.posture_checks_save_success());
      closeModal(modalName);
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
        // Reported by the mutation's onError; keep the modal open for corrections.
      }
    },
  });

  const isSubmitting = useStore(form.store, (s) => s.isSubmitting);
  const enabled = useStore(form.store, (s) => ({
    windows: s.values.windows,
    macos: s.values.macos,
    linux: s.values.linux,
    ios: s.values.ios,
    android: s.values.android,
  }));
  // Only the dropdown choices decide which custom inputs are shown.
  const values = useStore(form.store, (s) => ({
    min_desktop_client_version_choice: s.values.min_desktop_client_version_choice,
    min_mobile_client_version_choice: s.values.min_mobile_client_version_choice,
    windows_version_choice: s.values.windows_version_choice,
    macos_version_choice: s.values.macos_version_choice,
    linux_kernel_choice: s.values.linux_kernel_choice,
    ios_version_choice: s.values.ios_version_choice,
    android_version_choice: s.values.android_version_choice,
    windows_update_age_choice: s.values.windows_update_age_choice,
    macos_update_age_choice: s.values.macos_update_age_choice,
    linux_update_age_choice: s.values.linux_update_age_choice,
    android_patch_age_choice: s.values.android_patch_age_choice,
  }));
  // Inputs that only show with their check.
  const shown = useStore(form.store, (s) => ({
    watchlist_enabled: s.values.watchlist_enabled,
    windows_mdm: s.values.windows_mdm,
    macos_mdm: s.values.macos_mdm,
    linux_mdm: s.values.linux_mdm,
    windows_domain: s.values.windows_domain,
    macos_domain: s.values.macos_domain,
    linux_domain: s.values.linux_domain,
  }));
  // The attestation requirement only shows with a minimum key backing.
  const hwKeys = useStore(form.store, (s) => ({
    windows: s.values.windows_hardware_key,
    macos: s.values.macos_hardware_key,
    linux: s.values.linux_hardware_key,
    ios: s.values.ios_hardware_key,
    android: s.values.android_hardware_key,
  }));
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
  /** A version dropdown; "Custom…" reveals a text input for a version not in the list. */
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
  /** A day-count dropdown; "Custom…" reveals a number input. */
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
  /**
   * The hardware-backed key check: a minimum backing, and with it the option to require that a
   * verified platform attestation proves the backing (otherwise it is only reported).
   */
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
              : m.posture_checks_form_help_hwkey_unverified(),
          )}
        </>
      )}
    </div>
  );
  /** The enterprise probes of a desktop system, below its other checks. */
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

        <SizedBox height={ThemeSpacing.Lg} />
        <form.AppField name="windows">
          {(field) => <field.FormToggle label="Windows" />}
        </form.AppField>
        {enabled.windows && (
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
                  error={
                    field.state.meta.errors?.[0]
                      ? String(
                          (field.state.meta.errors[0] as { message?: string })?.message ??
                            field.state.meta.errors[0],
                        )
                      : undefined
                  }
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
        )}

        <SizedBox height={ThemeSpacing.Lg} />
        <form.AppField name="macos">
          {(field) => <field.FormToggle label="macOS" />}
        </form.AppField>
        {enabled.macos && (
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
        )}

        <SizedBox height={ThemeSpacing.Lg} />
        <form.AppField name="linux">
          {(field) => <field.FormToggle label="Linux" />}
        </form.AppField>
        {enabled.linux && (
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
        )}

        <SizedBox height={ThemeSpacing.Lg} />
        <form.AppField name="ios">
          {(field) => <field.FormToggle label="iOS" />}
        </form.AppField>
        {enabled.ios && (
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
        )}

        <SizedBox height={ThemeSpacing.Lg} />
        <form.AppField name="android">
          {(field) => <field.FormToggle label="Android" />}
        </form.AppField>
        {enabled.android && (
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
        )}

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
            onClick: () => closeModal(modalName),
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
};
