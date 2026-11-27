import { useSuspenseQuery } from '@tanstack/react-query';
import { m } from '../../paraglide/messages';
import { EnterpriseHeroHeader } from '../../shared/components/EnterpriseHeroHeader/EnterpriseHeroHeader';
import { Page } from '../../shared/components/Page/Page';
import { TablePageLayout } from '../../shared/layout/TablePageLayout/TablePageLayout';
import { getNetworkDevicesQueryOptions } from '../../shared/query';
import { AddNetworkDeviceModal } from './modals/AddNetworkDeviceModal/AddNetworkDeviceModal';
import { EditNetworkDeviceModal } from './modals/EditNetworkDeviceModal/EditNetworkDeviceModal';
import { NetworkDeviceConfigModal } from './modals/NetworkDeviceConfigModal/NetworkDeviceConfigModal';
import { NetworkDeviceTokenModal } from './modals/NetworkDeviceTokenModal/NetworkDeviceTokenModal';
import { NetworkDevicesTable } from './NetworkDevicesTable';

export const NetworkDevicesPage = () => {
  const { data: networkDevices } = useSuspenseQuery(getNetworkDevicesQueryOptions);

  return (
    <>
      <Page id="network-devices-page" title={m.cmp_nav_item_network_devices()}>
        <TablePageLayout>
          <EnterpriseHeroHeader
            icon="devices"
            title={m.cmp_nav_item_network_devices()}
            subtitle="Provision headless servers, branch routers, and IoT workloads with dedicated WireGuard identities and static IP routing."
            badgeProps={{
              text: `${networkDevices.length} Device(s)`,
              variant: networkDevices.length > 0 ? 'success' : 'additional',
              size: 'compact',
            }}
          />
          <NetworkDevicesTable networkDevices={networkDevices} />
        </TablePageLayout>
      </Page>
      <AddNetworkDeviceModal />
      <NetworkDeviceConfigModal />
      <NetworkDeviceTokenModal />
      <EditNetworkDeviceModal />
    </>
  );
};
