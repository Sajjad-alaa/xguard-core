import { useMemo, useState } from 'react';
import './style.scss';
import { m } from '../../paraglide/messages';
import { EnterpriseHeroHeader } from '../../shared/components/EnterpriseHeroHeader/EnterpriseHeroHeader';
import { Page } from '../../shared/components/Page/Page';
import { Tabs } from '../../shared/xguard-ui/components/Tabs/Tabs';
import type { TabsItem } from '../../shared/xguard-ui/components/Tabs/types';
import { GeneralTab } from './tabs/GeneralTab';
import { MessageTemplatesTab } from './tabs/MessageTemplatesTab';

const EnrollmentPageTab = {
  General: 'general',
  MessageTemplates: 'message-templates',
} as const;

type EnrollmentTabValue = (typeof EnrollmentPageTab)[keyof typeof EnrollmentPageTab];

export const EnrollmentPage = () => {
  const [activeTab, setActiveTab] = useState<EnrollmentTabValue>(
    EnrollmentPageTab.General,
  );

  const tabs = useMemo(
    (): TabsItem[] => [
      {
        title: m.settings_enrollment_tab_general(),
        active: activeTab === EnrollmentPageTab.General,
        onClick: () => {
          setActiveTab(EnrollmentPageTab.General);
        },
      },
      {
        title: m.settings_enrollment_tab_message_templates(),
        active: activeTab === EnrollmentPageTab.MessageTemplates,
        onClick: () => {
          setActiveTab(EnrollmentPageTab.MessageTemplates);
        },
      },
    ],
    [activeTab],
  );

  return (
    <Page id="enrollment-page" title={m.settings_enrollment_page_title()}>
      <EnterpriseHeroHeader
        icon="key"
        title={m.settings_enrollment_page_title()}
        subtitle="Control device onboarding tokens, self-enrollment workflows, and custom invitation message templates."
        badgeProps={{
          text: 'Onboarding Policy',
          variant: 'additional',
          size: 'compact',
        }}
      />
      <Tabs items={tabs} />
      {activeTab === EnrollmentPageTab.General && <GeneralTab />}
      {activeTab === EnrollmentPageTab.MessageTemplates && <MessageTemplatesTab />}
    </Page>
  );
};
