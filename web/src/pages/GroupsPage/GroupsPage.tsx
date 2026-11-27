import { useSuspenseQuery } from '@tanstack/react-query';
import { m } from '../../paraglide/messages';
import { EnterpriseHeroHeader } from '../../shared/components/EnterpriseHeroHeader/EnterpriseHeroHeader';
import { Page } from '../../shared/components/Page/Page';
import { TablePageLayout } from '../../shared/layout/TablePageLayout/TablePageLayout';
import {
  getClientSettingsQueryOptions,
  getGroupsInfoQueryOptions,
  getLocationsQueryOptions,
  getUsersOverviewQueryOptions,
} from '../../shared/query';
import { GroupsTable } from './components/GroupsTable/GroupsTable';
import { CEGroupModal } from './modals/CEGroupModal/CEGroupModal';

export const GroupsPage = () => {
  const { data: groups } = useSuspenseQuery(getGroupsInfoQueryOptions);
  const { data: enterpriseSettings } = useSuspenseQuery(getClientSettingsQueryOptions);
  const { data: locations } = useSuspenseQuery(getLocationsQueryOptions);
  const { data: users } = useSuspenseQuery(getUsersOverviewQueryOptions);
  const groupClientTrafficPolicies = enterpriseSettings.group_client_traffic_policies ?? {
    none: [],
    disable_all_traffic: [],
    force_all_traffic: [],
  };
  return (
    <>
      <Page id="groups-page" title={m.groups_title()}>
        <TablePageLayout>
          <EnterpriseHeroHeader
            icon="groups"
            title={m.groups_title()}
            subtitle="Organize directory identities into policy groups for scoped gateway access, client traffic steering, and firewall rules."
            badgeProps={{
              text: `${groups.length} Group${groups.length === 1 ? '' : 's'}`,
              variant: 'additional',
              size: 'compact',
            }}
            metrics={[
              {
                label: 'Directory Groups',
                value: groups.length,
                meta: 'Local & LDAP-synchronized groups',
                tone: 'teal',
              },
              {
                label: 'Identity Members',
                value: users.length,
                meta: 'Provisioned user accounts',
                tone: 'indigo',
              },
              {
                label: 'Target Locations',
                value: locations.length,
                meta: 'Available VPN access zones',
                tone: 'emerald',
              },
            ]}
          />
          <GroupsTable
            groups={groups}
            groupClientTrafficPolicies={groupClientTrafficPolicies}
            locations={locations}
            users={users}
          />
        </TablePageLayout>
      </Page>
      <CEGroupModal />
    </>
  );
};
