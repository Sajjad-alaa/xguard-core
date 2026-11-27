import './style.scss';
import { useQuery } from '@tanstack/react-query';
import dayjs from 'dayjs';
import { useEffect, useState } from 'react';
import Skeleton from 'react-loading-skeleton';
import { m } from '../../../../paraglide/messages';
import api from '../../../api/api';
import type {
  DeviceHardwareKeyView,
  HardwareKeyAttestationStatus,
} from '../../../api/types';
import {
  openModal,
  subscribeCloseModal,
  subscribeOpenModal,
} from '../../../hooks/modalControls/modalsSubjects';
import { ModalName } from '../../../hooks/modalControls/modalTypes';
import type { OpenDevicePostureModal } from '../../../hooks/modalControls/types';
import { getDevicePostureSnapshotQueryOptions } from '../../../query';
import { hardwareKeyBackingLabel } from '../../../utils/hardwareKey';
import { Badge } from '../../../xguard-ui/components/Badge/Badge';
import { Button } from '../../../xguard-ui/components/Button/Button';
import { DrawerModal } from '../../../xguard-ui/components/DrawerModal/DrawerModal';
import { EmptyStateFlexible } from '../../../xguard-ui/components/EmptyStateFlexible/EmptyStateFlexible';
import { SizedBox } from '../../../xguard-ui/components/SizedBox/SizedBox';
import { Snackbar } from '../../../xguard-ui/providers/snackbar/snackbar';
import { ThemeSpacing } from '../../../xguard-ui/types';
import { isPresent } from '../../../xguard-ui/utils/isPresent';
import { factRows, failedCheckDetails, formatGeoIpSummary } from './facts';

const modalName = ModalName.DevicePosture;

export const DevicePostureModal = () => {
  const [isOpen, setOpen] = useState(false);
  const [modalData, setModalData] = useState<OpenDevicePostureModal | null>(null);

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
    <DrawerModal
      id="device-posture-modal"
      contentClassName="device-posture-drawer"
      title={m.posture_device_modal_title()}
      isOpen={isOpen}
      onClose={() => setOpen(false)}
      afterClose={() => setModalData(null)}
    >
      {isPresent(modalData) && <ModalContent deviceId={modalData.deviceId} />}
    </DrawerModal>
  );
};

const FactValue = ({ value }: { value: string }) => {
  if (value === m.posture_device_fact_yes()) {
    return <Badge variant="success" showIcon icon="check-filled" text={value} />;
  }
  if (value === m.posture_device_fact_no()) {
    return <Badge variant="critical" showIcon icon="cancel" text={value} />;
  }
  if (value === m.posture_device_fact_unknown()) {
    return <Badge variant="neutral" text={value} />;
  }
  return <span className="fact-value-text">{value}</span>;
};

const attestationBadge = (status: HardwareKeyAttestationStatus) => {
  switch (status) {
    case 'verified':
      return {
        variant: 'success' as const,
        label: m.posture_device_hwkey_attestation_verified(),
      };
    case 'reported':
      return {
        variant: 'neutral' as const,
        label: m.posture_device_hwkey_attestation_reported(),
      };
    case 'failed':
      return {
        variant: 'critical' as const,
        label: m.posture_device_hwkey_attestation_failed(),
      };
  }
};

const HardwareIdentitySection = ({
  deviceId,
  deviceName,
  hwkey,
}: {
  deviceId: number;
  deviceName: string;
  hwkey?: DeviceHardwareKeyView | null;
}) => {
  const att = hwkey ? attestationBadge(hwkey.attestation_status) : null;

  return (
    <div className="hardware-identity" data-testid="hardware-identity">
      <div className="hardware-header">
        <p className="title">{m.posture_device_hwkey_title()}</p>
        {hwkey && (
          <div className="hardware-badges">
            <Badge
              variant={hwkey.backing === 'software' ? 'warning' : 'plan'}
              showIcon
              icon="key"
              text={hardwareKeyBackingLabel(hwkey)}
            />
            {att && <Badge variant={att.variant} text={att.label} />}
            {hwkey.revoked_at && (
              <Badge
                variant="critical"
                showIcon
                icon="cancel"
                text={m.posture_device_hwkey_revoked({
                  date: dayjs.utc(hwkey.revoked_at).local().format('YYYY-MM-DD HH:mm'),
                })}
              />
            )}
          </div>
        )}
      </div>
      {!hwkey ? (
        <p className="attestation">{m.posture_device_hwkey_none()}</p>
      ) : (
        <div className="hardware-meta">
          <div className="hardware-row">
            <span className="hardware-label">{m.posture_device_hwkey_fingerprint()}</span>
            <div className="hardware-fingerprint">
              <code title={hwkey.fingerprint}>
                {hwkey.fingerprint.slice(0, 12)}...{hwkey.fingerprint.slice(-8)}
              </code>
              <Button
                size="primary"
                variant="secondary"
                iconLeft="copy"
                text={m.posture_device_hwkey_copy()}
                onClick={() => {
                  navigator.clipboard?.writeText(hwkey.fingerprint);
                  Snackbar.default(m.posture_device_hwkey_copied());
                }}
              />
            </div>
          </div>
          {hwkey.attestation_format && (
            <div className="hardware-row">
              <span className="hardware-label">
                {m.posture_device_hwkey_attestation_format()}
              </span>
              <code>{hwkey.attestation_format}</code>
            </div>
          )}
          <div className="hardware-row">
            <span className="hardware-label">{m.posture_device_hwkey_registered()}</span>
            <span>
              {dayjs.utc(hwkey.registered_at).local().format('YYYY-MM-DD HH:mm')}
            </span>
          </div>
          <div className="hardware-row">
            <span className="hardware-label">
              {m.posture_device_hwkey_last_verified()}
            </span>
            <span>
              {hwkey.last_verified_at
                ? dayjs.utc(hwkey.last_verified_at).local().format('YYYY-MM-DD HH:mm')
                : m.posture_device_hwkey_never_verified()}
            </span>
          </div>
          {!hwkey.revoked_at && (
            <div className="hardware-actions">
              <Button
                size="primary"
                variant="critical"
                testId="revoke-device-hwkey"
                text={m.posture_device_hwkey_revoke()}
                onClick={() =>
                  openModal(ModalName.ConfirmAction, {
                    title: m.posture_device_hwkey_revoke_title(),
                    contentMd: m.posture_device_hwkey_revoke_body({ name: deviceName }),
                    actionPromise: () =>
                      api.devicePosture.revokeDeviceHardwareKey(deviceId),
                    invalidateKeys: [
                      ['device-posture', deviceId],
                      ['user'],
                      ['network'],
                      ['device', 'all'],
                    ],
                    submitProps: {
                      text: m.posture_device_hwkey_revoke(),
                      variant: 'critical',
                    },
                    onSuccess: () =>
                      Snackbar.success(m.posture_device_hwkey_revoke_success()),
                    onError: () => Snackbar.error(m.posture_device_hwkey_revoke_failed()),
                  })
                }
              />
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export const DevicePostureContent = ({ deviceId }: OpenDevicePostureModal) => {
  const { data, isPending } = useQuery(getDevicePostureSnapshotQueryOptions(deviceId));

  if (isPending) {
    return (
      <div className="device-posture-loading">
        <Skeleton width={160} height={24} />
        <SizedBox height={ThemeSpacing.Lg} />
        <Skeleton count={5} height={28} />
      </div>
    );
  }

  const snapshot = data?.snapshot;
  const hwkey = data?.hardware_key;
  const policyStatuses = data?.policy_statuses ?? [];
  const deviceName = data?.device_name ?? `#${deviceId}`;
  const failedItems = snapshot?.failed_checks.map(failedCheckDetails) ?? [];

  return (
    <div className="device-posture">
      <HardwareIdentitySection
        deviceId={deviceId}
        deviceName={deviceName}
        hwkey={hwkey}
      />
      <SizedBox height={ThemeSpacing.Lg} />
      {!snapshot ? (
        <EmptyStateFlexible
          icon="posture-checks"
          title={m.posture_device_modal_never_title()}
          subtitle={m.posture_device_modal_never()}
        />
      ) : (
        <>
          <div className="status">
            <Badge
              variant={snapshot.compliant ? 'success' : 'critical'}
              showIcon
              icon={snapshot.compliant ? 'check-filled' : 'warning-filled'}
              text={
                snapshot.compliant
                  ? m.posture_device_modal_compliant()
                  : m.posture_device_modal_not_compliant()
              }
            />
            <span className="reported">
              {m.posture_device_modal_reported({
                date: dayjs.utc(snapshot.reported_at).local().format('YYYY-MM-DD HH:mm'),
              })}
            </span>
          </div>

          {(snapshot.facts.client_ip || snapshot.facts.geo_ip) && (
            <>
              <SizedBox height={ThemeSpacing.Lg} />
              <div className="network-geoip-card" data-testid="device-geoip-summary">
                <div className="network-geoip-badges">
                  {snapshot.facts.client_ip && (
                    <Badge
                      variant="outlined"
                      text={`${m.posture_device_fact_client_ip()}: ${snapshot.facts.client_ip}`}
                    />
                  )}
                  {snapshot.facts.geo_ip && (
                    <Badge
                      variant={
                        snapshot.facts.geo_ip.is_private ? 'additional' : 'neutral'
                      }
                      showIcon
                      icon="globe"
                      text={formatGeoIpSummary(snapshot.facts.geo_ip)}
                    />
                  )}
                </div>
              </div>
            </>
          )}

          {policyStatuses.length > 0 && (
            <>
              <SizedBox height={ThemeSpacing.Lg} />
              <div
                className="policy-statuses-section"
                data-testid="device-policy-statuses"
              >
                <p className="title">{m.posture_device_modal_policy_statuses()}</p>
                <div className="policy-statuses-list">
                  {policyStatuses.map((status) => (
                    <div key={status.posture_id} className="policy-status-row">
                      <div className="policy-status-header">
                        <span className="policy-status-name">{status.posture_name}</span>
                        <Badge
                          size="compact"
                          variant={status.compliant ? 'success' : 'critical'}
                          showIcon
                          icon={status.compliant ? 'check-filled' : 'cancel'}
                          text={
                            status.compliant
                              ? m.posture_device_modal_compliant()
                              : m.posture_device_modal_not_compliant()
                          }
                        />
                      </div>
                      {!status.compliant && status.failed_checks.length > 0 && (
                        <div className="policy-status-failures">
                          {status.failed_checks.map((code) => (
                            <span key={code} className="policy-status-failure-item">
                              {failedCheckDetails(code).label}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}

          {failedItems.length > 0 && (
            <>
              <SizedBox height={ThemeSpacing.Lg} />
              <p className="title">{m.posture_device_modal_failed()}</p>
              <div className="failed-checks">
                {failedItems.map((item) => (
                  <Badge
                    key={item.code}
                    variant="critical"
                    showIcon
                    icon="warning-filled"
                    text={item.label}
                    title={item.description}
                  />
                ))}
              </div>
              {failedItems.some((item) => item.description) && (
                <div className="failed-check-notes">
                  {failedItems
                    .filter((item) => item.description)
                    .map((item) => (
                      <p key={item.code} className="failed-check-note">
                        <strong>{item.label}:</strong> {item.description}
                      </p>
                    ))}
                </div>
              )}
            </>
          )}
          <SizedBox height={ThemeSpacing.Lg} />
          <p className="title">{m.posture_device_modal_facts()}</p>
          <table className="facts-table">
            <thead>
              <tr>
                <th>{m.posture_device_modal_col_property()}</th>
                <th>{m.posture_device_modal_col_value()}</th>
              </tr>
            </thead>
            <tbody>
              {factRows(snapshot.facts).map((row) => (
                <tr key={row.label}>
                  <td className="fact-label">{row.label}</td>
                  <td>
                    <FactValue value={row.value} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <SizedBox height={ThemeSpacing.Lg} />
          <p className="attestation">{m.posture_device_modal_attestation()}</p>
        </>
      )}
    </div>
  );
};

const ModalContent = DevicePostureContent;
