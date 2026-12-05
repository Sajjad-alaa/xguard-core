import './style.scss';
import { useMutation, useQuery } from '@tanstack/react-query';
import axios from 'axios';
import byteSize from 'byte-size';
import clsx from 'clsx';
import dayjs from 'dayjs';
import { type DragEvent, useRef, useState } from 'react';
import Skeleton from 'react-loading-skeleton';
import { m } from '../../../../paraglide/messages';
import api from '../../../../shared/api/api';
import type { ApiGeoIpLookup, ApiGeoIpStatus } from '../../../../shared/api/types';
import { getGeoIpStatusQueryOptions } from '../../../../shared/query';
import { displayDate } from '../../../../shared/utils/displayDate';
import { Badge } from '../../../../shared/xguard-ui/components/Badge/Badge';
import { Button } from '../../../../shared/xguard-ui/components/Button/Button';
import { Divider } from '../../../../shared/xguard-ui/components/Divider/Divider';
import { DrawerModal } from '../../../../shared/xguard-ui/components/DrawerModal/DrawerModal';
import { Icon, IconKind } from '../../../../shared/xguard-ui/components/Icon';
import { Input } from '../../../../shared/xguard-ui/components/Input/Input';
import { Snackbar } from '../../../../shared/xguard-ui/providers/snackbar/snackbar';
import { ThemeSpacing } from '../../../../shared/xguard-ui/types';

type Props = {
  isOpen: boolean;
  onClose: () => void;
};

const errorMessage = (error: unknown, fallback: string): string =>
  axios.isAxiosError(error) && typeof error.response?.data?.msg === 'string'
    ? error.response.data.msg
    : fallback;

const sourceLabel = (source: ApiGeoIpStatus['source']): string => {
  switch (source) {
    case 'uploaded':
      return m.posture_checks_geoip_drawer_source_uploaded();
    case 'file':
      return m.posture_checks_geoip_drawer_source_file();
    case 'none':
      return m.posture_checks_geoip_drawer_source_none();
  }
};

export const GeoIpDatabaseDrawer = ({ isOpen, onClose }: Props) => {
  return (
    <DrawerModal
      id="geoip-database-drawer"
      title={m.posture_checks_geoip_drawer_title()}
      isOpen={isOpen}
      onClose={onClose}
      contentClassName="geoip-database-drawer"
    >
      {isOpen && <GeoIpDatabaseDrawerContent onClose={onClose} />}
    </DrawerModal>
  );
};

export const GeoIpDatabaseDrawerContent = ({ onClose }: { onClose?: () => void }) => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [dragActive, setDragActive] = useState(false);
  const [lookupIp, setLookupIp] = useState('');
  const [lookupResult, setLookupResult] = useState<ApiGeoIpLookup | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const { data: status, isPending } = useQuery(getGeoIpStatusQueryOptions);

  const uploadMutation = useMutation({
    mutationFn: async (file: File) => {
      const buffer =
        typeof file.arrayBuffer === 'function'
          ? await file.arrayBuffer()
          : await new Response(file).arrayBuffer();
      const resp = await api.devicePosture.uploadGeoIpDatabase(buffer, file.name);
      return resp.data;
    },
    meta: { invalidate: [['device-posture', 'geoip']] },
    onSuccess: () => {
      setUploadError(null);
      Snackbar.success(m.posture_checks_geoip_drawer_upload_success());
    },
    onError: (err) => {
      const msg = errorMessage(err, m.posture_checks_geoip_drawer_upload_failed());
      setUploadError(msg);
      Snackbar.error(msg);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () => api.devicePosture.deleteGeoIpDatabase().then((r) => r.data),
    meta: { invalidate: [['device-posture', 'geoip']] },
    onSuccess: () => {
      setLookupResult(null);
      setConfirmDelete(false);
      Snackbar.default(m.posture_checks_geoip_drawer_delete_success());
    },
    onError: (err) => {
      Snackbar.error(errorMessage(err, m.posture_checks_geoip_drawer_delete_failed()));
    },
  });

  const lookupMutation = useMutation({
    mutationFn: (ip: string) => api.devicePosture.lookupGeoIp(ip).then((r) => r.data),
    onSuccess: (data) => {
      setLookupError(null);
      setLookupResult(data);
    },
    onError: (err) => {
      const msg = errorMessage(err, m.posture_checks_geoip_drawer_lookup_failed());
      setLookupError(msg);
      setLookupResult(null);
    },
  });

  const handleFile = (file: File | null | undefined) => {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.mmdb')) {
      setUploadError(m.posture_checks_geoip_drawer_upload_invalid_ext());
      return;
    }
    setUploadError(null);
    uploadMutation.mutate(file);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    handleFile(file);
  };

  const handleLookupSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = lookupIp.trim();
    if (!trimmed) return;
    lookupMutation.mutate(trimmed);
  };

  return (
    <div className="geoip-drawer-content">
      <div className="geoip-drawer-section">
        <div className="geoip-drawer-section-header">
          <p className="section-title">{m.posture_checks_geoip_drawer_status_title()}</p>
          {status && (
            <div className="status-badges">
              <Badge
                variant={status.loaded ? 'success' : 'neutral'}
                showIcon
                icon={status.loaded ? 'check-filled' : 'warning-filled'}
                text={
                  status.loaded
                    ? m.posture_checks_geoip_status_active()
                    : m.posture_checks_geoip_status_none()
                }
              />
              {status.loaded && (
                <Badge
                  variant={status.has_subdivisions ? 'additional' : 'warning'}
                  text={
                    status.has_subdivisions
                      ? m.posture_checks_geoip_status_subdivisions()
                      : m.posture_checks_geoip_status_country_only()
                  }
                />
              )}
            </div>
          )}
        </div>

        {isPending ? (
          <Skeleton count={5} height={24} />
        ) : status ? (
          <div className="geoip-meta-card" data-testid="geoip-status-card">
            <div className="meta-row">
              <span className="meta-label">
                {m.posture_checks_geoip_drawer_field_source()}
              </span>
              <span className="meta-value">{sourceLabel(status.source)}</span>
            </div>
            <div className="meta-row">
              <span className="meta-label">
                {m.posture_checks_geoip_drawer_field_filename()}
              </span>
              <span className="meta-value">{status.filename ?? '—'}</span>
            </div>
            <div className="meta-row">
              <span className="meta-label">
                {m.posture_checks_geoip_drawer_field_type()}
              </span>
              <span className="meta-value">{status.database_type ?? '—'}</span>
            </div>
            <div className="meta-row">
              <span className="meta-label">
                {m.posture_checks_geoip_drawer_field_subdivisions()}
              </span>
              <span className="meta-value">
                {status.loaded
                  ? status.has_subdivisions
                    ? m.posture_device_fact_yes()
                    : m.posture_device_fact_no()
                  : '—'}
              </span>
            </div>
            <div className="meta-row">
              <span className="meta-label">
                {m.posture_checks_geoip_drawer_field_build()}
              </span>
              <span className="meta-value">
                {status.build_epoch !== null
                  ? dayjs.unix(status.build_epoch).format('YYYY-MM-DD HH:mm')
                  : '—'}
              </span>
            </div>
            <div className="meta-row">
              <span className="meta-label">
                {m.posture_checks_geoip_drawer_field_size()}
              </span>
              <span className="meta-value">
                {status.size_bytes !== null
                  ? byteSize(status.size_bytes, { precision: 1 }).toString()
                  : '—'}
              </span>
            </div>
            <div className="meta-row">
              <span className="meta-label">
                {m.posture_checks_geoip_drawer_field_sha256()}
              </span>
              <span className="meta-value meta-sha">
                {status.sha256 ? (
                  <>
                    <code title={status.sha256}>
                      {status.sha256.slice(0, 12)}...{status.sha256.slice(-8)}
                    </code>
                    <Button
                      size="primary"
                      variant="secondary"
                      iconLeft="copy"
                      text={m.controls_copy()}
                      onClick={() => {
                        navigator.clipboard?.writeText(status.sha256 ?? '');
                        Snackbar.default(m.misc_clipboard_copy());
                      }}
                    />
                  </>
                ) : (
                  '—'
                )}
              </span>
            </div>
            {status.uploaded_at && (
              <div className="meta-row">
                <span className="meta-label">
                  {m.posture_checks_geoip_drawer_field_uploaded_at()}
                </span>
                <span className="meta-value">{displayDate(status.uploaded_at)}</span>
              </div>
            )}
            {status.stale && (
              <p className="geoip-stale-warning" data-testid="geoip-stale-warning">
                {m.posture_checks_geoip_drawer_stale_warning()}
              </p>
            )}
            {status.source === 'uploaded' &&
              (confirmDelete ? (
                <div className="meta-actions" data-testid="geoip-delete-confirmation">
                  <p>{m.posture_checks_geoip_drawer_delete_confirm()}</p>
                  <Button
                    type="button"
                    variant="secondary"
                    text={m.controls_cancel()}
                    disabled={deleteMutation.isPending}
                    onClick={() => setConfirmDelete(false)}
                  />
                  <Button
                    type="button"
                    variant="critical"
                    iconLeft="delete"
                    text={m.posture_checks_geoip_drawer_delete_button()}
                    testId="geoip-delete-confirm"
                    loading={deleteMutation.isPending}
                    onClick={() => deleteMutation.mutate()}
                  />
                </div>
              ) : (
                <div className="meta-actions">
                  <Button
                    type="button"
                    variant="critical"
                    iconLeft="delete"
                    text={m.posture_checks_geoip_drawer_delete_button()}
                    testId="geoip-delete-button"
                    onClick={() => setConfirmDelete(true)}
                  />
                </div>
              ))}
          </div>
        ) : null}
      </div>

      <Divider spacing={ThemeSpacing.Xl} />

      <div className="geoip-drawer-section">
        <p className="section-title">{m.posture_checks_geoip_drawer_upload_title()}</p>
        <p className="section-subtitle">
          {m.posture_checks_geoip_drawer_upload_subtitle()}
        </p>
        <div
          className={clsx('geoip-dropzone', { active: dragActive })}
          data-testid="geoip-dropzone"
          onDragOver={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setDragActive(true);
          }}
          onDragLeave={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setDragActive(false);
          }}
          onDrop={handleDrop}
        >
          <Icon icon={IconKind.Upload} size={24} />
          <input
            ref={fileInputRef}
            type="file"
            accept=".mmdb"
            data-testid="geoip-file-input"
            className="geoip-hidden-input"
            onChange={(e) => {
              const file = e.target.files?.[0];
              handleFile(file);
              e.target.value = '';
            }}
          />
          <Button
            type="button"
            variant="outlined"
            iconLeft="upload"
            testId="geoip-upload-button"
            loading={uploadMutation.isPending}
            text={
              uploadMutation.isPending
                ? m.posture_checks_geoip_drawer_upload_uploading()
                : m.posture_checks_geoip_drawer_upload_button()
            }
            onClick={() => fileInputRef.current?.click()}
          />
          {uploadError && (
            <p className="geoip-error" role="alert">
              {uploadError}
            </p>
          )}
        </div>
      </div>

      <Divider spacing={ThemeSpacing.Xl} />

      <div className="geoip-drawer-section">
        <p className="section-title">{m.posture_checks_geoip_drawer_lookup_title()}</p>
        <p className="section-subtitle">
          {m.posture_checks_geoip_drawer_lookup_subtitle()}
        </p>
        <form className="geoip-lookup-form" onSubmit={handleLookupSubmit}>
          <Input
            notNull
            value={lookupIp}
            placeholder={m.posture_checks_geoip_drawer_lookup_placeholder()}
            testId="geoip-lookup-input"
            error={lookupError ?? undefined}
            onChange={(val) => setLookupIp(String(val ?? ''))}
          />
          <Button
            type="submit"
            variant="primary"
            testId="geoip-lookup-submit"
            loading={lookupMutation.isPending}
            disabled={lookupIp.trim().length === 0}
            text={m.posture_checks_geoip_drawer_lookup_button()}
          />
        </form>

        {lookupResult && (
          <div className="geoip-lookup-result" data-testid="geoip-lookup-result">
            <div className="lookup-header">
              <code>{lookupResult.ip}</code>
              {!lookupResult.loaded ? (
                <Badge
                  variant="warning"
                  text={m.posture_checks_geoip_drawer_lookup_not_loaded()}
                />
              ) : lookupResult.geo_ip?.is_private ? (
                <Badge
                  variant="additional"
                  text={m.posture_checks_geoip_drawer_lookup_private()}
                />
              ) : !lookupResult.found || !lookupResult.geo_ip ? (
                <Badge
                  variant="neutral"
                  text={m.posture_checks_geoip_drawer_lookup_not_found()}
                />
              ) : (
                <Badge
                  variant="success"
                  showIcon
                  icon="check-filled"
                  text={
                    lookupResult.geo_ip.country_name ??
                    lookupResult.geo_ip.country_code ??
                    'Found'
                  }
                />
              )}
            </div>

            {lookupResult.geo_ip && !lookupResult.geo_ip.is_private && (
              <div className="lookup-grid">
                <div className="meta-row">
                  <span className="meta-label">
                    {m.posture_checks_geoip_drawer_lookup_country()}
                  </span>
                  <span className="meta-value">
                    {[lookupResult.geo_ip.country_name, lookupResult.geo_ip.country_code]
                      .filter(Boolean)
                      .join(' · ') || '—'}
                  </span>
                </div>
                <div className="meta-row">
                  <span className="meta-label">
                    {m.posture_checks_geoip_drawer_lookup_region()}
                  </span>
                  <span className="meta-value">
                    {[lookupResult.geo_ip.region_name, lookupResult.geo_ip.region_code]
                      .filter(Boolean)
                      .join(' · ') || '—'}
                  </span>
                </div>
                <div className="meta-row">
                  <span className="meta-label">
                    {m.posture_checks_geoip_drawer_lookup_city()}
                  </span>
                  <span className="meta-value">{lookupResult.geo_ip.city ?? '—'}</span>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {onClose && (
        <div className="geoip-drawer-footer">
          <Button variant="secondary" text={m.controls_close()} onClick={onClose} />
        </div>
      )}
    </div>
  );
};
