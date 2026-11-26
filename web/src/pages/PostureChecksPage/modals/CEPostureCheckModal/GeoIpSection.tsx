import { type KeyboardEvent, useId, useMemo, useState } from 'react';
import { m } from '../../../../paraglide/messages';
import type { ApiGeoIpStatus } from '../../../../shared/api/types';
import { Badge } from '../../../../shared/xguard-ui/components/Badge/Badge';
import { Button } from '../../../../shared/xguard-ui/components/Button/Button';
import { Chip } from '../../../../shared/xguard-ui/components/Chip/Chip';
import { FieldBox } from '../../../../shared/xguard-ui/components/FieldBox/FieldBox';
import { FieldError } from '../../../../shared/xguard-ui/components/FieldError/FieldError';
import { FieldLabel } from '../../../../shared/xguard-ui/components/FieldLabel/FieldLabel';
import { IconKind } from '../../../../shared/xguard-ui/components/Icon';
import { InfoBanner } from '../../../../shared/xguard-ui/components/InfoBanner/InfoBanner';
import { Toggle } from '../../../../shared/xguard-ui/components/Toggle/Toggle';
import {
  formatCountryLabel,
  formatRegionLabel,
  GEO_COUNTRY_OPTIONS,
  GEO_REGION_PRESETS,
  ISO_COUNTRY_CODE,
  ISO_REGION_CODE,
  MAX_GEO_COUNTRIES,
  MAX_GEO_REGIONS,
  normalizeGeoCode,
} from './geoip';

type SuggestionOption = {
  code: string;
  label: string;
  meta?: string;
};

type ChipSelectorProps = {
  kind: 'country' | 'region';
  label: string;
  helper: string;
  placeholder: string;
  values: string[];
  maxCount: number;
  error?: string;
  testId: string;
  onChange: (next: string[]) => void;
};

const GeoIpChipSelector = ({
  kind,
  label,
  helper,
  placeholder,
  values,
  maxCount,
  error,
  testId,
  onChange,
}: ChipSelectorProps) => {
  const inputId = useId();
  const [query, setQuery] = useState('');
  const [focused, setFocused] = useState(false);

  const selectedSet = useMemo(
    () => new Set(values.map((v) => normalizeGeoCode(v))),
    [values],
  );

  const suggestions = useMemo((): SuggestionOption[] => {
    const trimmed = query.trim().toLowerCase();
    if (kind === 'country') {
      const matches = GEO_COUNTRY_OPTIONS.filter((opt) => {
        if (selectedSet.has(opt.code)) return false;
        if (!trimmed) return true;
        return (
          opt.code.toLowerCase().includes(trimmed) ||
          opt.name.toLowerCase().includes(trimmed)
        );
      });
      return matches.slice(0, 8).map((opt) => ({
        code: opt.code,
        label: opt.name,
        meta: opt.code,
      }));
    }

    const matches = GEO_REGION_PRESETS.filter((opt) => {
      if (selectedSet.has(opt.code)) return false;
      if (!trimmed) return true;
      return (
        opt.code.toLowerCase().includes(trimmed) ||
        opt.name.toLowerCase().includes(trimmed) ||
        opt.country.toLowerCase().includes(trimmed)
      );
    });
    const list: SuggestionOption[] = matches.slice(0, 8).map((opt) => ({
      code: opt.code,
      label: opt.name,
      meta: `${opt.code} · ${opt.country}`,
    }));

    const normalized = normalizeGeoCode(query);
    if (
      normalized &&
      ISO_REGION_CODE.test(normalized) &&
      !selectedSet.has(normalized) &&
      !list.some((item) => item.code === normalized)
    ) {
      list.unshift({
        code: normalized,
        label: normalized,
        meta: 'ISO 3166-2',
      });
    }
    return list;
  }, [kind, query, selectedSet]);

  const addCode = (raw: string) => {
    const code = normalizeGeoCode(raw);
    if (!code) return;
    if (selectedSet.has(code)) {
      setQuery('');
      return;
    }
    onChange([...values, code]);
    setQuery('');
  };

  const resolveTypedEntry = (): string | null => {
    const trimmed = query.trim();
    if (!trimmed) return null;
    const normalized = normalizeGeoCode(trimmed);
    const pattern = kind === 'country' ? ISO_COUNTRY_CODE : ISO_REGION_CODE;
    if (pattern.test(normalized)) {
      return normalized;
    }
    if (suggestions.length > 0) {
      return suggestions[0].code;
    }
    // Keep malformed text if explicitly submitted so Zod validation displays the inline error.
    return normalized;
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault();
      const entry = resolveTypedEntry();
      if (entry) addCode(entry);
    } else if (e.key === 'Backspace' && !query && values.length > 0) {
      onChange(values.slice(0, -1));
    }
  };

  const formatChipText = (code: string) =>
    kind === 'country' ? formatCountryLabel(code) : formatRegionLabel(code);

  const showDropdown = focused && (query.trim().length > 0 || suggestions.length > 0);

  return (
    <div className="geoip-selector" data-testid={testId}>
      <div className="geoip-selector-header">
        <FieldLabel id={inputId} text={label} helper={helper} />
        <span className="geoip-selector-count">
          {values.length} / {maxCount}
        </span>
      </div>

      {values.length > 0 && (
        <div className="geoip-chips" data-testid={`${testId}-chips`}>
          {values.map((code) => (
            <Chip
              key={code}
              size="sm"
              text={formatChipText(code)}
              aria-label={`Remove ${code}`}
              onDismiss={() => onChange(values.filter((item) => item !== code))}
            />
          ))}
        </div>
      )}

      <div className="geoip-input-row">
        <FieldBox className="geoip-input-box" error={Boolean(error)}>
          <input
            id={inputId}
            type="text"
            value={query}
            placeholder={placeholder}
            data-testid={`${testId}-input`}
            onFocus={() => setFocused(true)}
            onBlur={() => {
              window.setTimeout(() => setFocused(false), 120);
            }}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
          />
        </FieldBox>
        {query.trim().length > 0 && (
          <Button
            type="button"
            variant="secondary"
            text={m.controls_apply()}
            testId={`${testId}-add`}
            onClick={() => {
              const entry = resolveTypedEntry();
              if (entry) addCode(entry);
            }}
          />
        )}
      </div>

      {showDropdown && suggestions.length > 0 && (
        <div
          className="geoip-suggestions"
          role="listbox"
          data-testid={`${testId}-suggestions`}
        >
          {suggestions.map((opt) => (
            <button
              key={opt.code}
              type="button"
              role="option"
              aria-selected={false}
              className="geoip-suggestion-item"
              onMouseDown={(e) => {
                e.preventDefault();
                addCode(opt.code);
              }}
            >
              <span className="geoip-suggestion-label">{opt.label}</span>
              {opt.meta && <Badge size="compact" variant="neutral" text={opt.meta} />}
            </button>
          ))}
        </div>
      )}

      <FieldError error={error} />
    </div>
  );
};

type Props = {
  allowedCountries: string[];
  blockedCountries: string[];
  allowedRegions: string[];
  blockedRegions: string[];
  allowPrivateIps: boolean;
  onChangeAllowedCountries: (next: string[]) => void;
  onChangeBlockedCountries: (next: string[]) => void;
  onChangeAllowedRegions: (next: string[]) => void;
  onChangeBlockedRegions: (next: string[]) => void;
  onChangeAllowPrivateIps: (next: boolean) => void;
  errors?: {
    allowedCountries?: string;
    blockedCountries?: string;
    allowedRegions?: string;
    blockedRegions?: string;
  };
  geoIpStatus?: ApiGeoIpStatus | null;
  onOpenGeoIpDb?: () => void;
};

export const GeoIpSection = ({
  allowedCountries,
  blockedCountries,
  allowedRegions,
  blockedRegions,
  allowPrivateIps,
  onChangeAllowedCountries,
  onChangeBlockedCountries,
  onChangeAllowedRegions,
  onChangeBlockedRegions,
  onChangeAllowPrivateIps,
  errors,
  geoIpStatus,
  onOpenGeoIpDb,
}: Props) => {
  const hasAnyGeoRules =
    allowedCountries.length > 0 ||
    blockedCountries.length > 0 ||
    allowedRegions.length > 0 ||
    blockedRegions.length > 0;
  const hasRegionRules = allowedRegions.length > 0 || blockedRegions.length > 0;

  const missingDbWarning = Boolean(hasAnyGeoRules && geoIpStatus && !geoIpStatus.loaded);
  const missingSubdivisionsWarning = Boolean(
    hasRegionRules && geoIpStatus?.loaded && !geoIpStatus.has_subdivisions,
  );

  return (
    <div className="geoip-section" data-testid="geoip-policy-section">
      <div className="geoip-status-bar">
        <div className="geoip-status-badges">
          {geoIpStatus ? (
            <>
              <Badge
                variant={geoIpStatus.loaded ? 'success' : 'warning'}
                showIcon
                icon={geoIpStatus.loaded ? 'check-filled' : 'warning-filled'}
                text={
                  geoIpStatus.loaded
                    ? m.posture_checks_geoip_status_active()
                    : m.posture_checks_geoip_status_none()
                }
              />
              {geoIpStatus.loaded && (
                <Badge
                  variant={geoIpStatus.has_subdivisions ? 'additional' : 'warning'}
                  text={
                    geoIpStatus.has_subdivisions
                      ? m.posture_checks_geoip_status_subdivisions()
                      : m.posture_checks_geoip_status_country_only()
                  }
                />
              )}
              {geoIpStatus.filename && (
                <span className="geoip-db-filename">{geoIpStatus.filename}</span>
              )}
            </>
          ) : (
            <Badge variant="neutral" text={m.posture_checks_kpi_geoip_status()} />
          )}
        </div>
        {onOpenGeoIpDb && (
          <Button
            type="button"
            variant="outlined"
            iconLeft="globe"
            text={m.posture_checks_geoip_manage_button()}
            testId="geoip-manage-db-inline"
            onClick={onOpenGeoIpDb}
          />
        )}
      </div>

      {missingDbWarning && (
        <div className="geoip-warning-wrap" data-testid="geoip-db-missing-warning">
          <InfoBanner
            icon={IconKind.WarningFilled}
            variant="warning"
            text={m.posture_checks_geoip_warn_not_loaded()}
          />
          {onOpenGeoIpDb && (
            <Button
              type="button"
              variant="secondary"
              text={m.posture_checks_geoip_manage_button()}
              onClick={onOpenGeoIpDb}
            />
          )}
        </div>
      )}

      {missingSubdivisionsWarning && geoIpStatus && (
        <div className="geoip-warning-wrap" data-testid="geoip-db-subdivisions-warning">
          <InfoBanner
            icon={IconKind.WarningFilled}
            variant="warning"
            text={m.posture_checks_geoip_warn_no_subdivisions({
              type: geoIpStatus.database_type ?? 'Country',
            })}
          />
          {onOpenGeoIpDb && (
            <Button
              type="button"
              variant="secondary"
              text={m.posture_checks_geoip_manage_button()}
              onClick={onOpenGeoIpDb}
            />
          )}
        </div>
      )}

      <div className="geoip-grid">
        <GeoIpChipSelector
          kind="country"
          label={m.posture_checks_form_label_geo_allowed_countries()}
          helper={m.posture_checks_form_helper_geo_allowed_countries()}
          placeholder={m.posture_checks_form_placeholder_geo_countries()}
          values={allowedCountries}
          maxCount={MAX_GEO_COUNTRIES}
          error={errors?.allowedCountries}
          testId="geoip-allowed-countries"
          onChange={onChangeAllowedCountries}
        />

        <GeoIpChipSelector
          kind="country"
          label={m.posture_checks_form_label_geo_blocked_countries()}
          helper={m.posture_checks_form_helper_geo_blocked_countries()}
          placeholder={m.posture_checks_form_placeholder_geo_countries()}
          values={blockedCountries}
          maxCount={MAX_GEO_COUNTRIES}
          error={errors?.blockedCountries}
          testId="geoip-blocked-countries"
          onChange={onChangeBlockedCountries}
        />

        <GeoIpChipSelector
          kind="region"
          label={m.posture_checks_form_label_geo_allowed_regions()}
          helper={m.posture_checks_form_helper_geo_allowed_regions()}
          placeholder={m.posture_checks_form_placeholder_geo_regions()}
          values={allowedRegions}
          maxCount={MAX_GEO_REGIONS}
          error={errors?.allowedRegions}
          testId="geoip-allowed-regions"
          onChange={onChangeAllowedRegions}
        />

        <GeoIpChipSelector
          kind="region"
          label={m.posture_checks_form_label_geo_blocked_regions()}
          helper={m.posture_checks_form_helper_geo_blocked_regions()}
          placeholder={m.posture_checks_form_placeholder_geo_regions()}
          values={blockedRegions}
          maxCount={MAX_GEO_REGIONS}
          error={errors?.blockedRegions}
          testId="geoip-blocked-regions"
          onChange={onChangeBlockedRegions}
        />
      </div>

      <div className="geoip-private-toggle">
        <Toggle
          active={allowPrivateIps}
          label={m.posture_checks_form_label_geo_allow_private_ips()}
          testId="field-geo_allow_private_ips"
          onClick={() => onChangeAllowPrivateIps(!allowPrivateIps)}
        />
        <p className="os-rule-help">
          {m.posture_checks_form_helper_geo_allow_private_ips()}
        </p>
      </div>
    </div>
  );
};
