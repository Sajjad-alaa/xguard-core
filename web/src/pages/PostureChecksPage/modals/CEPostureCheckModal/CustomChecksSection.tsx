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
import { Button } from '../../../../shared/xguard-ui/components/Button/Button';
import { IconKind } from '../../../../shared/xguard-ui/components/Icon/icon-types';
import { InfoBanner } from '../../../../shared/xguard-ui/components/InfoBanner/InfoBanner';
import { Input } from '../../../../shared/xguard-ui/components/Input/Input';
import { Select } from '../../../../shared/xguard-ui/components/Select/Select';
import type { SelectOption } from '../../../../shared/xguard-ui/components/Select/types';
import {
  CUSTOM_CHECK_KINDS_BY_OS,
  countCustomConditions,
  customCheckKindLabel,
  defaultConditionForOs,
  formatCustomChecksPreview,
  MAX_CUSTOM_CONDITIONS,
  MAX_CUSTOM_GROUPS,
  validateCustomCondition,
} from './customChecks';

type Props = {
  os: DevicePostureOsType;
  groups: CustomCheckGroup[];
  onChange: (next: CustomCheckGroup[]) => void;
  error?: string;
};

const LOGIC_OPTIONS: SelectOption<GroupLogic>[] = [
  { key: 'all', label: m.posture_checks_custom_logic_all(), value: 'all' },
  { key: 'any', label: m.posture_checks_custom_logic_any(), value: 'any' },
];

const EXPECT_OPTIONS: SelectOption<CustomCheckExpect>[] = [
  { key: 'present', label: m.posture_checks_custom_expect_present(), value: 'present' },
  { key: 'absent', label: m.posture_checks_custom_expect_absent(), value: 'absent' },
];

const REGISTRY_OP_OPTIONS: SelectOption<RegistryOperator>[] = [
  { key: 'exists', label: m.posture_checks_custom_reg_op_exists(), value: 'exists' },
  { key: 'equals', label: m.posture_checks_custom_reg_op_equals(), value: 'equals' },
  {
    key: 'contains',
    label: m.posture_checks_custom_reg_op_contains(),
    value: 'contains',
  },
  {
    key: 'at_least',
    label: m.posture_checks_custom_reg_op_at_least(),
    value: 'at_least',
  },
];

const SERVICE_STATE_OPTIONS: SelectOption<ServiceState>[] = [
  { key: 'running', label: m.posture_checks_custom_service_running(), value: 'running' },
  {
    key: 'installed',
    label: m.posture_checks_custom_service_installed(),
    value: 'installed',
  },
];

const findOption = <T,>(options: readonly SelectOption<T>[], value: T): SelectOption<T> =>
  options.find((opt) => opt.value === value) ?? options[0];

export const CustomChecksSection = ({ os, groups, onChange, error }: Props) => {
  if (os === 'ios') {
    return (
      <div className="probe-group" data-testid="custom-checks-ios-notice">
        <p className="probe-group-label">{m.posture_checks_custom_title()}</p>
        <InfoBanner
          icon={IconKind.Help}
          variant="info"
          text={m.posture_checks_custom_ios_notice()}
        />
      </div>
    );
  }

  const totalConditions = countCustomConditions(groups);
  const canAddGroup =
    groups.length < MAX_CUSTOM_GROUPS && totalConditions < MAX_CUSTOM_CONDITIONS;
  const canAddCondition = totalConditions < MAX_CUSTOM_CONDITIONS;
  const kindOptions: SelectOption<CustomCheckKind>[] = CUSTOM_CHECK_KINDS_BY_OS[os].map(
    (kind) => ({
      key: kind,
      label: customCheckKindLabel(kind),
      value: kind,
    }),
  );

  const addGroup = () => {
    if (!canAddGroup) return;
    onChange([
      ...groups,
      {
        id: `group_${groups.length + 1}`,
        logic: 'all',
        conditions: [defaultConditionForOs(os)],
      },
    ]);
  };

  const removeGroup = (groupIdx: number) => {
    onChange(groups.filter((_, idx) => idx !== groupIdx));
  };

  const updateGroupLogic = (groupIdx: number, logic: GroupLogic) => {
    onChange(
      groups.map((group, idx) => (idx === groupIdx ? { ...group, logic } : group)),
    );
  };

  const addCondition = (groupIdx: number) => {
    if (!canAddCondition) return;
    onChange(
      groups.map((group, idx) =>
        idx === groupIdx
          ? { ...group, conditions: [...group.conditions, defaultConditionForOs(os)] }
          : group,
      ),
    );
  };

  const removeCondition = (groupIdx: number, condIdx: number) => {
    onChange(
      groups.map((group, idx) =>
        idx === groupIdx
          ? {
              ...group,
              conditions: group.conditions.filter((_, cIdx) => cIdx !== condIdx),
            }
          : group,
      ),
    );
  };

  const updateCondition = (
    groupIdx: number,
    condIdx: number,
    patch: Partial<CustomCheckCondition>,
  ) => {
    onChange(
      groups.map((group, idx) =>
        idx === groupIdx
          ? {
              ...group,
              conditions: group.conditions.map((cond, cIdx) =>
                cIdx === condIdx ? { ...cond, ...patch } : cond,
              ),
            }
          : group,
      ),
    );
  };

  const changeKind = (groupIdx: number, condIdx: number, nextKind: CustomCheckKind) => {
    const existing = groups[groupIdx]?.conditions[condIdx];
    const base = defaultConditionForOs(os, nextKind);
    updateCondition(groupIdx, condIdx, {
      ...base,
      expect: existing?.expect ?? 'present',
      label: existing?.label,
    });
  };

  const preview = formatCustomChecksPreview(groups);

  return (
    <div
      className="probe-group custom-checks-section"
      data-testid={`custom-checks-${os}`}
    >
      <div className="custom-checks-header">
        <div>
          <p className="probe-group-label">{m.posture_checks_custom_title()}</p>
          <p className="os-rule-help">{m.posture_checks_custom_help()}</p>
        </div>
        <span className="custom-checks-limits">
          {m.posture_checks_custom_limits({
            groups: groups.length,
            maxGroups: MAX_CUSTOM_GROUPS,
            conditions: totalConditions,
            maxConditions: MAX_CUSTOM_CONDITIONS,
          })}
        </span>
      </div>

      {os === 'android' && (
        <InfoBanner
          icon={IconKind.Help}
          variant="info"
          text={m.posture_checks_custom_android_note()}
        />
      )}

      {groups.map((group, groupIdx) => (
        <div
          key={`${group.id}-${groupIdx}`}
          className="custom-check-group"
          data-testid={`custom-group-${os}-${groupIdx}`}
        >
          <div className="custom-group-toolbar">
            <span className="custom-group-badge">
              {m.posture_checks_custom_group_title({ index: groupIdx + 1 })}
            </span>
            <Select
              options={LOGIC_OPTIONS}
              value={findOption(LOGIC_OPTIONS, group.logic)}
              onChange={(opt) => updateGroupLogic(groupIdx, opt.value)}
              testId={`custom-group-logic-${os}-${groupIdx}`}
            />
            <Button
              size="primary"
              variant="secondary"
              text={m.posture_checks_custom_add_condition()}
              disabled={!canAddCondition}
              onClick={() => addCondition(groupIdx)}
              testId={`custom-add-condition-${os}-${groupIdx}`}
            />
            <Button
              size="primary"
              variant="critical"
              text={m.posture_checks_custom_remove_group()}
              onClick={() => removeGroup(groupIdx)}
              testId={`custom-remove-group-${os}-${groupIdx}`}
            />
          </div>

          {group.conditions.map((cond, condIdx) => {
            const condError = validateCustomCondition(cond, os);
            const pathPlaceholder =
              cond.kind === 'registry'
                ? 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender'
                : os === 'windows'
                  ? '%ProgramFiles%\\Vendor\\Agent.exe'
                  : '/Applications/Vendor.app/Contents/MacOS/Agent';
            return (
              <div
                key={condIdx}
                className="custom-check-condition"
                data-testid={`custom-condition-${os}-${groupIdx}-${condIdx}`}
              >
                <div className="row">
                  <Select
                    label={m.posture_checks_custom_kind_label()}
                    options={kindOptions}
                    value={findOption(kindOptions, cond.kind)}
                    onChange={(opt) => changeKind(groupIdx, condIdx, opt.value)}
                    testId={`custom-kind-${os}-${groupIdx}-${condIdx}`}
                  />
                  <Select
                    label={m.posture_checks_custom_expect_label()}
                    options={EXPECT_OPTIONS}
                    value={findOption(EXPECT_OPTIONS, cond.expect ?? 'present')}
                    onChange={(opt) =>
                      updateCondition(groupIdx, condIdx, { expect: opt.value })
                    }
                    testId={`custom-expect-${os}-${groupIdx}-${condIdx}`}
                  />
                </div>

                {(cond.kind === 'process' ||
                  cond.kind === 'service' ||
                  cond.kind === 'application') && (
                  <Input
                    notNull
                    label={m.posture_checks_custom_field_name()}
                    value={cond.name ?? ''}
                    placeholder={
                      cond.kind === 'application' && os === 'android'
                        ? 'com.bitdefender.security'
                        : cond.kind === 'service'
                          ? 'WinDefend'
                          : 'falcon-sensor'
                    }
                    onChange={(val) =>
                      updateCondition(groupIdx, condIdx, { name: String(val ?? '') })
                    }
                    testId={`custom-name-${os}-${groupIdx}-${condIdx}`}
                  />
                )}

                {cond.kind === 'config_profile' && (
                  <Input
                    notNull
                    label={m.posture_checks_custom_field_profile_id()}
                    value={cond.profile_id ?? cond.name ?? ''}
                    placeholder="com.example.mdm.edr"
                    onChange={(val) =>
                      updateCondition(groupIdx, condIdx, {
                        profile_id: String(val ?? ''),
                      })
                    }
                    testId={`custom-profile-${os}-${groupIdx}-${condIdx}`}
                  />
                )}

                {(cond.kind === 'process' ||
                  cond.kind === 'file_exists' ||
                  cond.kind === 'file_hash' ||
                  cond.kind === 'file_version' ||
                  cond.kind === 'registry') && (
                  <Input
                    notNull
                    label={
                      cond.kind === 'process'
                        ? `${m.posture_checks_custom_field_path()} (optional)`
                        : m.posture_checks_custom_field_path()
                    }
                    value={cond.path ?? ''}
                    placeholder={pathPlaceholder}
                    onChange={(val) =>
                      updateCondition(groupIdx, condIdx, { path: String(val ?? '') })
                    }
                    testId={`custom-path-${os}-${groupIdx}-${condIdx}`}
                  />
                )}

                {cond.kind === 'process' && (
                  <Input
                    notNull
                    label={m.posture_checks_custom_field_signer()}
                    value={cond.signer ?? ''}
                    placeholder={os === 'macos' ? 'X9E956P446' : 'CrowdStrike, Inc.'}
                    onChange={(val) =>
                      updateCondition(groupIdx, condIdx, { signer: String(val ?? '') })
                    }
                  />
                )}

                {cond.kind === 'file_hash' && (
                  <Input
                    notNull
                    label={m.posture_checks_custom_field_sha256()}
                    value={cond.sha256 ?? ''}
                    placeholder="e3b0c44298fc1c149afbf4c8996fb924..."
                    onChange={(val) =>
                      updateCondition(groupIdx, condIdx, { sha256: String(val ?? '') })
                    }
                  />
                )}

                {(cond.kind === 'file_version' || cond.kind === 'application') && (
                  <Input
                    notNull
                    label={
                      cond.kind === 'application'
                        ? `${m.posture_checks_custom_field_min_version()} (optional)`
                        : m.posture_checks_custom_field_min_version()
                    }
                    value={cond.min_version ?? ''}
                    placeholder="1.0.0"
                    onChange={(val) =>
                      updateCondition(groupIdx, condIdx, {
                        min_version: String(val ?? ''),
                      })
                    }
                  />
                )}

                {cond.kind === 'registry' && (
                  <div className="row">
                    <Input
                      notNull
                      label={m.posture_checks_custom_field_reg_value()}
                      value={cond.registry_value_name ?? ''}
                      placeholder="RealTimeProtectionEnabled"
                      onChange={(val) =>
                        updateCondition(groupIdx, condIdx, {
                          registry_value_name: String(val ?? ''),
                        })
                      }
                    />
                    <Select
                      label={m.posture_checks_custom_field_reg_op()}
                      options={REGISTRY_OP_OPTIONS}
                      value={findOption(
                        REGISTRY_OP_OPTIONS,
                        cond.registry_op ?? 'exists',
                      )}
                      onChange={(opt) =>
                        updateCondition(groupIdx, condIdx, { registry_op: opt.value })
                      }
                    />
                  </div>
                )}

                {cond.kind === 'registry' &&
                  (cond.registry_op ?? 'exists') !== 'exists' && (
                    <Input
                      notNull
                      label={m.posture_checks_custom_field_reg_expected()}
                      value={cond.registry_expected ?? ''}
                      placeholder="1"
                      onChange={(val) =>
                        updateCondition(groupIdx, condIdx, {
                          registry_expected: String(val ?? ''),
                        })
                      }
                    />
                  )}

                {cond.kind === 'service' && (
                  <Select
                    label={m.posture_checks_custom_field_service_state()}
                    options={SERVICE_STATE_OPTIONS}
                    value={findOption(
                      SERVICE_STATE_OPTIONS,
                      cond.service_state ?? 'running',
                    )}
                    onChange={(opt) =>
                      updateCondition(groupIdx, condIdx, { service_state: opt.value })
                    }
                  />
                )}

                <div className="custom-condition-footer">
                  <Input
                    notNull
                    label={m.posture_checks_custom_field_label()}
                    value={cond.label ?? ''}
                    onChange={(val) =>
                      updateCondition(groupIdx, condIdx, { label: String(val ?? '') })
                    }
                  />
                  {group.conditions.length > 1 && (
                    <Button
                      size="primary"
                      variant="secondary"
                      text={m.posture_checks_custom_remove_condition()}
                      onClick={() => removeCondition(groupIdx, condIdx)}
                    />
                  )}
                </div>

                {condError && <p className="custom-condition-error">{condError}</p>}
              </div>
            );
          })}
        </div>
      ))}

      {preview && (
        <div className="custom-checks-preview" data-testid={`custom-preview-${os}`}>
          <span className="preview-title">
            {m.posture_checks_custom_preview_title()}:{' '}
          </span>
          <span>{preview}</span>
        </div>
      )}

      {error && <p className="custom-condition-error">{error}</p>}

      <div>
        <Button
          size="primary"
          variant="secondary"
          text={m.posture_checks_custom_add_group()}
          disabled={!canAddGroup}
          onClick={addGroup}
          testId={`custom-add-group-${os}`}
        />
      </div>
    </div>
  );
};
