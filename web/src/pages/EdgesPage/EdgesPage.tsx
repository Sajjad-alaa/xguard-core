import './styles.scss';
import { Suspense } from 'react';
import { m } from '../../paraglide/messages';
import { EnterpriseHeroHeader } from '../../shared/components/EnterpriseHeroHeader/EnterpriseHeroHeader';
import { Page } from '../../shared/components/Page/Page';
import { TableSkeleton } from '../../shared/components/skeleton/TableSkeleton/TableSkeleton';
import { TablePageLayout } from '../../shared/layout/TablePageLayout/TablePageLayout';
import { EdgesTable } from './EdgesTable';

export const EdgesPage = () => {
  return (
    <Page title={m.edge_title()} id="edges-page">
      <Suspense fallback={<TableSkeleton />}>
        <TablePageLayout>
          <EnterpriseHeroHeader
            icon="globe"
            title={m.edge_title()}
            subtitle="Monitor and deploy distributed XGuard Edge reverse proxies routing external HTTPS and gRPC control traffic."
            badgeProps={{
              text: 'Edge Mesh',
              variant: 'additional',
              size: 'compact',
            }}
          />
          <EdgesTable />
        </TablePageLayout>
      </Suspense>
    </Page>
  );
};
