import { type FirewallRule, FirewallRuleAction } from '../../shared/api/types';

/**
 * The Firewall page's summary figures, stating only what the data shows: rule counts by action,
 * how many Allow rules really require a posture policy, and how many locations have the
 * firewall turned on (configured, not what gateways report; that is the Enforcement tab).
 */
export const firewallHeroMetrics = (
  rules: Pick<FirewallRule, 'enabled' | 'action' | 'postures'>[],
  locations: { acl_enabled: boolean }[],
  snatCount: number,
) => {
  const enabled = rules.filter((r) => r.enabled);
  const allow = enabled.filter((r) => r.action === FirewallRuleAction.Allow);
  const postureGated = allow.filter((r) => (r.postures?.length ?? 0) > 0).length;
  const firewallOn = locations.filter((loc) => loc.acl_enabled).length;
  return [
    {
      label: 'Policy Rules',
      value: rules.length,
      meta: `${enabled.length} enabled`,
      tone: 'teal' as const,
    },
    {
      label: 'Allow Rules',
      value: allow.length,
      meta: `${postureGated} posture-gated`,
      tone: 'emerald' as const,
    },
    {
      label: 'Deny / Reject',
      value: enabled.length - allow.length,
      meta: `${snatCount} SNAT binding(s) configured`,
      tone: 'amber' as const,
    },
    {
      label: 'Firewall On',
      value: firewallOn,
      meta: `Of ${locations.length} location(s); gateway status on the Enforcement tab`,
      tone: 'indigo' as const,
    },
  ];
};
