import { useSuspenseQuery } from '@tanstack/react-query';
import { m } from '../../paraglide/messages';
import { EnterpriseHeroHeader } from '../../shared/components/EnterpriseHeroHeader/EnterpriseHeroHeader';
import { Page } from '../../shared/components/Page/Page';
import { TablePageLayout } from '../../shared/layout/TablePageLayout/TablePageLayout';
import { getWebhooksQueryOptions } from '../../shared/query';
import { CeWebhookModal } from './modals/CEWebhookModal/CEWebhookModal';
import { WebhooksTable } from './WebhooksTable';

export const WebhooksPage = () => {
  const { data: webhooks } = useSuspenseQuery(getWebhooksQueryOptions);

  return (
    <>
      <Page id="webhooks-page" title={m.webhooks_title()}>
        <TablePageLayout>
          <EnterpriseHeroHeader
            icon="webhooks"
            title={m.webhooks_title()}
            subtitle="Subscribe automated workflows and SOC pipelines to real-time control-plane, enrollment, and posture event webhooks."
            badgeProps={{
              text: `${webhooks.length} Endpoint(s)`,
              variant: webhooks.length > 0 ? 'success' : 'additional',
              size: 'compact',
            }}
          />
          <WebhooksTable webhooks={webhooks} />
        </TablePageLayout>
      </Page>
      <CeWebhookModal />
    </>
  );
};
