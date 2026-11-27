import { useSuspenseQuery } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { Suspense } from 'react';
import { m } from '../../paraglide/messages';
import { EnterpriseHeroHeader } from '../../shared/components/EnterpriseHeroHeader/EnterpriseHeroHeader';
import { DeletionBlockedModal } from '../../shared/components/modals/DeletionBlockedModal/DeletionBlockedModal';
import { Page } from '../../shared/components/Page/Page';
import { TableSkeleton } from '../../shared/components/skeleton/TableSkeleton/TableSkeleton';
import { TablePageLayout } from '../../shared/layout/TablePageLayout/TablePageLayout';
import { getMfaFlowsQueryOptions } from '../../shared/query';
import type { ButtonProps } from '../../shared/xguard-ui/components/Button/types';
import { EmptyStateFlexible } from '../../shared/xguard-ui/components/EmptyStateFlexible/EmptyStateFlexible';
import { MfaFlowsTable } from './MfaFlowsTable';

const MfaPageContent = () => {
  const navigate = useNavigate();
  const { data: flows } = useSuspenseQuery(getMfaFlowsQueryOptions);
  const addMfaFlowButtonProps: ButtonProps = {
    text: m.mfa_flows_button_add(),
    iconLeft: 'plus',
    testId: 'add-mfa-flow',
    onClick: () => {
      void navigate({ to: '/mfa/add-flow' });
    },
  };

  return (
    <TablePageLayout>
      <EnterpriseHeroHeader
        icon="mobile-lock"
        title={m.cmp_nav_item_mfa()}
        subtitle="Orchestrate step-up MFA authentication chains with hardware FIDO2 passkeys, OTP tokens, and email verification."
        badgeProps={{
          text: flows.length > 0 ? `${flows.length} Active Flow(s)` : 'MFA Ready',
          variant: flows.length > 0 ? 'success' : 'additional',
          size: 'compact',
        }}
        actionButton={flows.length === 0 ? addMfaFlowButtonProps : undefined}
        metrics={[
          {
            label: 'Configured Flows',
            value: flows.length,
            meta: 'Per-location & global identity rules',
            tone: 'teal',
          },
          {
            label: 'Hardware Keys',
            value: 'FIDO2 / WebAuthn',
            meta: 'Passkeys, Touch ID & Windows Hello',
            tone: 'emerald',
          },
          {
            label: 'Verification Factors',
            value: 'OTP & Email',
            meta: 'Configurable multi-step fallback',
            tone: 'indigo',
          },
        ]}
      />
      {flows.length > 0 ? (
        <MfaFlowsTable flows={flows} addButtonProps={addMfaFlowButtonProps} />
      ) : (
        <EmptyStateFlexible
          icon="posture-checks"
          title={m.mfa_flows_empty_title()}
          subtitle={m.mfa_flows_empty_subtitle()}
          primaryAction={addMfaFlowButtonProps}
        />
      )}
    </TablePageLayout>
  );
};

export const MfaPage = () => {
  return (
    <Page id="mfa-page" title={m.cmp_nav_item_mfa()}>
      <Suspense fallback={<TableSkeleton />}>
        <MfaPageContent />
      </Suspense>
      <DeletionBlockedModal />
    </Page>
  );
};
