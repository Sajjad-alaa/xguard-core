import './style.scss';
import { useQuery, useSuspenseQuery } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { useMemo, useState } from 'react';
import { m } from '../../paraglide/messages';
import { Page } from '../../shared/components/Page/Page';
import { TablePageLayout } from '../../shared/layout/TablePageLayout/TablePageLayout';
import {
  getDevicePosturesQueryOptions,
  getGeoIpStatusQueryOptions,
  getLocationsQueryOptions,
} from '../../shared/query';
import { Badge } from '../../shared/xguard-ui/components/Badge/Badge';
import { Button } from '../../shared/xguard-ui/components/Button/Button';
import { Icon } from '../../shared/xguard-ui/components/Icon';
import { SizedBox } from '../../shared/xguard-ui/components/SizedBox/SizedBox';
import { ThemeSpacing } from '../../shared/xguard-ui/types';
import { GeoIpDatabaseDrawer } from './modals/GeoIpDatabaseDrawer/GeoIpDatabaseDrawer';
import { PostureChecksTable } from './PostureChecksTable';

export const PostureChecksPage = () => {
  const navigate = useNavigate();
  const [geoIpDrawerOpen, setGeoIpDrawerOpen] = useState(false);

  const { data: postures } = useSuspenseQuery(getDevicePosturesQueryOptions);
  const { data: locations } = useSuspenseQuery(getLocationsQueryOptions);
  const { data: geoIpStatus } = useQuery(getGeoIpStatusQueryOptions);

  const locationNames = useMemo(
    () => new Map(locations.map((location) => [location.id, location.name])),
    [locations],
  );

  const kpis = useMemo(() => {
    const withRules = postures.filter((p) => p.os_rules.length > 0).length;
    const anyOs = postures.length - withRules;
    const assignedLocationIds = new Set<number>();
    let policiesWithLocations = 0;
    let strictCount = 0;
    let alertOnlyCount = 0;

    for (const p of postures) {
      if (p.locations.length > 0) {
        policiesWithLocations += 1;
        for (const locId of p.locations) assignedLocationIds.add(locId);
      }
      if (p.action === 'alert') {
        alertOnlyCount += 1;
      } else {
        strictCount += 1;
      }
    }

    return {
      total: postures.length,
      withRules,
      anyOs,
      assignedLocations: assignedLocationIds.size,
      policiesWithLocations,
      strictCount,
      alertOnlyCount,
    };
  }, [postures]);

  return (
    <>
      <Page id="posture-checks-page" title={m.posture_checks_page_title()}>
        <SizedBox height={ThemeSpacing.Xl} />
        <TablePageLayout>
          <div className="posture-kpi-strip" data-testid="posture-kpi-strip">
            <div className="kpi-card kpi-accent-teal">
              <div className="kpi-label-row">
                <span className="kpi-label">{m.posture_checks_kpi_total_policies()}</span>
                <span className="kpi-icon-badge kpi-tone-teal" aria-hidden="true">
                  <Icon icon="connected-devices" size={16} />
                </span>
              </div>
              <div className="kpi-value">{kpis.total}</div>
              <div className="kpi-meta">
                <span>
                  {m.posture_checks_kpi_total_policies_meta({
                    withRules: kpis.withRules,
                    anyOs: kpis.anyOs,
                  })}
                </span>
              </div>
            </div>

            <div className="kpi-card kpi-accent-indigo">
              <div className="kpi-label-row">
                <span className="kpi-label">
                  {m.posture_checks_kpi_assigned_locations()}
                </span>
                <span className="kpi-icon-badge kpi-tone-indigo" aria-hidden="true">
                  <Icon icon="location" size={16} />
                </span>
              </div>
              <div className="kpi-value">{kpis.assignedLocations}</div>
              <div className="kpi-meta">
                <span>
                  {m.posture_checks_kpi_assigned_locations_meta({
                    policies: kpis.policiesWithLocations,
                  })}
                </span>
              </div>
            </div>

            <div className="kpi-card kpi-accent-emerald">
              <div className="kpi-label-row">
                <span className="kpi-label">
                  {m.posture_checks_kpi_continuous_enforcement()}
                </span>
                <span className="kpi-icon-badge kpi-tone-emerald" aria-hidden="true">
                  <Icon icon="protection" size={16} />
                </span>
              </div>
              <div className="kpi-value">{kpis.strictCount}</div>
              <div className="kpi-meta">
                <span>
                  {m.posture_checks_kpi_continuous_enforcement_meta({
                    alertOnly: kpis.alertOnlyCount,
                    enforcing: kpis.strictCount,
                  })}
                </span>
              </div>
            </div>

            <div className="kpi-card kpi-accent-amber">
              <div className="kpi-label-row">
                <span className="kpi-label">{m.posture_checks_kpi_geoip_status()}</span>
                <span className="kpi-icon-badge kpi-tone-amber" aria-hidden="true">
                  <Icon icon="globe" size={16} />
                </span>
              </div>
              <div className="kpi-badges">
                <Badge
                  size="compact"
                  variant={geoIpStatus?.loaded ? 'success' : 'warning'}
                  showIcon
                  icon={geoIpStatus?.loaded ? 'check-filled' : 'warning-filled'}
                  text={
                    geoIpStatus?.loaded
                      ? m.posture_checks_geoip_status_active()
                      : m.posture_checks_geoip_status_none()
                  }
                />
                {geoIpStatus?.loaded && (
                  <Badge
                    size="compact"
                    variant={geoIpStatus.has_subdivisions ? 'additional' : 'warning'}
                    text={
                      geoIpStatus.has_subdivisions
                        ? m.posture_checks_geoip_status_subdivisions()
                        : m.posture_checks_geoip_status_country_only()
                    }
                  />
                )}
              </div>
              <div className="kpi-meta kpi-action-meta">
                <Button
                  size="primary"
                  variant="secondary"
                  iconLeft="globe"
                  testId="open-geoip-drawer-kpi"
                  text={m.posture_checks_geoip_manage_button()}
                  onClick={() => setGeoIpDrawerOpen(true)}
                />
              </div>
            </div>
          </div>

          <div className="posture-checks-banner">
            <span className="banner-icon" aria-hidden="true">
              <Icon icon="protection" size={18} />
            </span>
            <p className="posture-checks-description">
              {m.posture_checks_page_description()}
            </p>
          </div>
          <PostureChecksTable
            postures={postures}
            locationNames={locationNames}
            onAddPolicy={() => navigate({ to: '/posture-checks/new' })}
            onEditPolicy={(policy) =>
              navigate({
                to: '/posture-checks/$postureId/edit',
                params: { postureId: String(policy.id) },
              })
            }
            onOpenGeoIpDb={() => setGeoIpDrawerOpen(true)}
          />
        </TablePageLayout>
      </Page>
      <GeoIpDatabaseDrawer
        isOpen={geoIpDrawerOpen}
        onClose={() => setGeoIpDrawerOpen(false)}
      />
    </>
  );
};
