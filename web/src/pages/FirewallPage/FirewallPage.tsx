import './style.scss';
import { useSuspenseQuery } from '@tanstack/react-query';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { useCallback, useMemo } from 'react';
import { m } from '../../paraglide/messages';
import { FirewallRuleAction } from '../../shared/api/types';
import { EnterpriseHeroHeader } from '../../shared/components/EnterpriseHeroHeader/EnterpriseHeroHeader';
import { Page } from '../../shared/components/Page/Page';
import { TablePageLayout } from '../../shared/layout/TablePageLayout/TablePageLayout';
import {
  getFirewallRulesQueryOptions,
  getLocationsQueryOptions,
  getSnatBindingsQueryOptions,
} from '../../shared/query';
import { Tabs } from '../../shared/xguard-ui/components/Tabs/Tabs';
import type { TabsItem } from '../../shared/xguard-ui/components/Tabs/types';
import { EnforcementTable } from './EnforcementTable';
import { FirewallRulesTable } from './FirewallRulesTable';
import { CESnatBindingModal } from './modals/CESnatBindingModal';
import { SnatTable } from './SnatTable';
import { FirewallPageTab, type FirewallPageTabValue } from './tabs';
import { useFirewallNames } from './useFirewallNames';
import { useLocationPolicies } from './useLocationPolicies';

export const FirewallPage = () => {
  const navigate = useNavigate();
  const { tab } = useSearch({ from: '/_authorized/_default/firewall/' });
  const activeTab: FirewallPageTabValue = tab ?? FirewallPageTab.Rules;

  const { data: rules } = useSuspenseQuery(getFirewallRulesQueryOptions);
  const { data: snat } = useSuspenseQuery(getSnatBindingsQueryOptions);
  const { data: locations } = useSuspenseQuery(getLocationsQueryOptions);
  const names = useFirewallNames();
  const policies = useLocationPolicies(locations);

  const selectTab = useCallback(
    (next: FirewallPageTabValue) => {
      navigate({
        to: '/firewall',
        search: next === FirewallPageTab.Rules ? {} : { tab: next },
        replace: true,
      });
    },
    [navigate],
  );

  const tabs = useMemo(
    (): TabsItem[] => [
      {
        title: m.firewall_tab_rules(),
        active: activeTab === FirewallPageTab.Rules,
        onClick: () => selectTab(FirewallPageTab.Rules),
      },
      {
        title: m.firewall_tab_snat(),
        active: activeTab === FirewallPageTab.Snat,
        onClick: () => selectTab(FirewallPageTab.Snat),
      },
      {
        title: m.firewall_tab_enforcement(),
        active: activeTab === FirewallPageTab.Enforcement,
        onClick: () => selectTab(FirewallPageTab.Enforcement),
      },
    ],
    [activeTab, selectTab],
  );

  const metrics = useMemo(() => {
    const allowCount = rules.filter(
      (r) => r.enabled && r.action === FirewallRuleAction.Allow,
    ).length;
    const blockCount = rules.filter(
      (r) => r.enabled && r.action !== FirewallRuleAction.Allow,
    ).length;
    const enforcedLocations = locations.filter((loc) => loc.acl_enabled).length;

    return [
      {
        label: 'Policy Rules',
        value: rules.length,
        meta: `${rules.filter((r) => r.enabled).length} enabled across control plane`,
        tone: 'teal' as const,
      },
      {
        label: 'Allow Rules',
        value: allowCount,
        meta: 'Zero-trust & posture-gated permit rules',
        tone: 'emerald' as const,
      },
      {
        label: 'Deny / Reject',
        value: blockCount,
        meta: `${snat.length} SNAT rule(s) configured`,
        tone: 'amber' as const,
      },
      {
        label: 'Enforced Locations',
        value: enforcedLocations,
        meta: `Of ${locations.length} total location(s)`,
        tone: 'indigo' as const,
      },
    ];
  }, [locations, rules, snat.length]);

  return (
    <>
      <Page id="firewall-page" title={m.firewall_title()}>
        <EnterpriseHeroHeader
          icon="protection"
          title={m.firewall_title()}
          subtitle="Enforce Layer 3/4 traffic policies, Source NAT bindings, and posture-gated access across VPN locations."
          badgeProps={{
            text:
              rules.length > 0
                ? `${rules.length} Rule${rules.length === 1 ? '' : 's'}`
                : 'Policy Engine Ready',
            variant: rules.length > 0 ? 'success' : 'additional',
            size: 'compact',
          }}
          actionButton={{
            text: m.firewall_add(),
            iconLeft: 'add-rule',
            onClick: () => navigate({ to: '/firewall/add-rule' }),
          }}
          metrics={metrics}
        />
        <Tabs items={tabs} />
        <TablePageLayout>
          {activeTab === FirewallPageTab.Rules && (
            <FirewallRulesTable rules={rules} names={names} policies={policies} />
          )}
          {activeTab === FirewallPageTab.Snat && (
            <SnatTable bindings={snat} names={names} />
          )}
          {activeTab === FirewallPageTab.Enforcement && (
            <EnforcementTable locations={locations} policies={policies} />
          )}
        </TablePageLayout>
      </Page>
      <CESnatBindingModal names={names} />
    </>
  );
};
