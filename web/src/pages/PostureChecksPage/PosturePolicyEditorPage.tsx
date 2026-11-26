import './editor.scss';
import { useQuery, useSuspenseQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useMemo, useState } from 'react';
import { m } from '../../paraglide/messages';
import { LocationServiceMode } from '../../shared/api/types';
import { EditPage } from '../../shared/components/EditPage/EditPage';
import {
  getDevicePosturesQueryOptions,
  getDevicePostureVersionsQueryOptions,
  getGeoIpStatusQueryOptions,
  getLocationsQueryOptions,
} from '../../shared/query';
import { Button } from '../../shared/xguard-ui/components/Button/Button';
import { EmptyStateFlexible } from '../../shared/xguard-ui/components/EmptyStateFlexible/EmptyStateFlexible';
import { IconKind } from '../../shared/xguard-ui/components/Icon';
import { PostureCheckForm } from './modals/CEPostureCheckModal/PostureCheckForm';
import { GeoIpDatabaseDrawer } from './modals/GeoIpDatabaseDrawer/GeoIpDatabaseDrawer';

type Props = {
  postureId?: number;
};

export const PosturePolicyEditorPage = ({ postureId }: Props) => {
  const navigate = useNavigate();
  const [geoIpDrawerOpen, setGeoIpDrawerOpen] = useState(false);

  const { data: postures } = useSuspenseQuery(getDevicePosturesQueryOptions);
  const { data: versions } = useSuspenseQuery(getDevicePostureVersionsQueryOptions);
  const { data: locations } = useSuspenseQuery(getLocationsQueryOptions);
  const { data: geoIpStatus } = useQuery(getGeoIpStatusQueryOptions);

  const existingPolicy = useMemo(
    () =>
      postureId !== undefined
        ? postures.find((item) => item.id === postureId)
        : undefined,
    [postureId, postures],
  );

  const locationOptions = useMemo(
    () =>
      locations
        .filter(
          (location) => location.service_location_mode === LocationServiceMode.Disabled,
        )
        .sort((a, b) => a.name.localeCompare(b.name))
        .map((location) => ({ id: location.id, label: location.name })),
    [locations],
  );

  const isEdit = postureId !== undefined;

  if (isEdit && !existingPolicy) {
    return (
      <EditPage
        id="posture-policy-editor-page"
        pageTitle={m.posture_checks_page_title()}
        links={[
          <Link key="postures" to="/posture-checks">
            {m.posture_checks_page_title()}
          </Link>,
        ]}
        onBack={() => navigate({ to: '/posture-checks' })}
        headerProps={{ title: m.posture_checks_modal_edit_title() }}
      >
        <EmptyStateFlexible
          icon="posture-checks"
          title={m.posture_editor_not_found_title()}
          subtitle={m.posture_editor_not_found_subtitle()}
          primaryAction={{
            text: m.posture_editor_back_to_policies(),
            onClick: () => navigate({ to: '/posture-checks' }),
          }}
        />
      </EditPage>
    );
  }

  const breadcrumbs = [
    <Link key="postures" to="/posture-checks">
      {m.posture_checks_page_title()}
    </Link>,
    <span key="current">
      {existingPolicy ? existingPolicy.name : m.posture_checks_modal_create_title()}
    </span>,
  ];

  return (
    <>
      <EditPage
        id="posture-policy-editor-page"
        wide
        pageTitle={m.posture_checks_page_title()}
        links={breadcrumbs}
        onBack={() => navigate({ to: '/posture-checks' })}
        headerProps={{
          icon: IconKind.ConnectedDevices,
          title: existingPolicy
            ? m.posture_checks_edit_title({ name: existingPolicy.name })
            : m.posture_checks_modal_create_title(),
          subtitle: m.posture_checks_page_description(),
        }}
      >
        <div className="editor-top-actions">
          <Button
            type="button"
            variant="outlined"
            iconLeft="globe"
            testId="open-geoip-drawer-btn"
            text={m.posture_checks_geoip_manage_button()}
            onClick={() => setGeoIpDrawerOpen(true)}
          />
        </div>
        <PostureCheckForm
          mode="editor"
          posture={existingPolicy}
          locations={locationOptions}
          versions={versions}
          geoIpStatus={geoIpStatus ?? null}
          onOpenGeoIpDb={() => setGeoIpDrawerOpen(true)}
          onSuccess={() => navigate({ to: '/posture-checks' })}
          onCancel={() => navigate({ to: '/posture-checks' })}
          onDeleted={() => navigate({ to: '/posture-checks', replace: true })}
        />
      </EditPage>
      <GeoIpDatabaseDrawer
        isOpen={geoIpDrawerOpen}
        onClose={() => setGeoIpDrawerOpen(false)}
      />
    </>
  );
};
