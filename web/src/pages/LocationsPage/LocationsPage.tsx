import { useMemo, useState } from 'react';
import { m } from '../../paraglide/messages';
import { EnterpriseHeroHeader } from '../../shared/components/EnterpriseHeroHeader/EnterpriseHeroHeader';
import { Page } from '../../shared/components/Page/Page';
import './style.scss';
import { TablePageLayout } from '../../shared/layout/TablePageLayout/TablePageLayout';
import { Tabs } from '../../shared/xguard-ui/components/Tabs/Tabs';
import type { TabsItem } from '../../shared/xguard-ui/components/Tabs/types';
import { GatewaysTab } from './tabs/GatewaysTab';
import { LocationsTab } from './tabs/LocationsTab';

export const LocationsPageTab = {
  Locations: 'locations',
  Gateways: 'gateways',
} as const;

export type LocationsPageTabValue =
  (typeof LocationsPageTab)[keyof typeof LocationsPageTab];

export const LocationsPage = () => {
  const [activeTab, setActiveTab] = useState<LocationsPageTabValue>(
    LocationsPageTab.Locations,
  );

  const tabs = useMemo(
    (): TabsItem[] => [
      {
        title: m.cmp_nav_item_locations(),
        active: activeTab === LocationsPageTab.Locations,
        onClick: () => {
          setActiveTab(LocationsPageTab.Locations);
        },
      },
      {
        title: m.gateway_title(),
        active: activeTab === LocationsPageTab.Gateways,
        onClick: () => {
          setActiveTab(LocationsPageTab.Gateways);
        },
      },
    ],
    [activeTab],
  );

  return (
    <Page title={m.cmp_nav_item_locations()} id="locations-page">
      <EnterpriseHeroHeader
        icon="location-tracking"
        title={m.cmp_nav_item_locations()}
        subtitle="Manage multi-region WireGuard locations, gateway nodes, split-tunnel routes, and baseline posture enforcement."
        badgeProps={{
          text: 'Network Topology',
          variant: 'additional',
          size: 'compact',
        }}
      />
      <Tabs items={tabs} />
      <TablePageLayout>
        {activeTab === LocationsPageTab.Locations && <LocationsTab />}
        {activeTab === LocationsPageTab.Gateways && <GatewaysTab />}
      </TablePageLayout>
    </Page>
  );
};
