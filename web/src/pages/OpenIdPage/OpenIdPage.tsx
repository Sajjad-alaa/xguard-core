import { Suspense } from 'react';
import { m } from '../../paraglide/messages';
import { EnterpriseHeroHeader } from '../../shared/components/EnterpriseHeroHeader/EnterpriseHeroHeader';
import { Page } from '../../shared/components/Page/Page';
import { TableSkeleton } from '../../shared/components/skeleton/TableSkeleton/TableSkeleton';
import { TablePageLayout } from '../../shared/layout/TablePageLayout/TablePageLayout';
import { CeOpenIdClientModal } from './modals/CEOpenIdClientModal/CEOpenIdClientModal';
import { OpenIdClientTable } from './OpenIdTable';

export const OpenIdPage = () => {
  return (
    <>
      <Page title={m.openid_title()} id="openid-page">
        <TablePageLayout>
          <EnterpriseHeroHeader
            icon="openid"
            title={m.openid_title()}
            subtitle="Configure XGuard as an OIDC identity provider for internal web consoles, developer tools, and SaaS integrations."
            badgeProps={{
              text: 'OIDC Provider',
              variant: 'additional',
              size: 'compact',
            }}
          />
          <Suspense fallback={<TableSkeleton />}>
            <OpenIdClientTable />
          </Suspense>
        </TablePageLayout>
      </Page>
      <CeOpenIdClientModal />
    </>
  );
};
