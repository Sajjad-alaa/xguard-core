import { describe, expect, it } from 'vitest';
import { firewallHeroMetrics } from '../src/pages/FirewallPage/heroMetrics';
import { FirewallRuleAction } from '../src/shared/api/types';

describe('Firewall page summary', () => {
  it('counts posture-gated rules and configured locations as they are', () => {
    const metrics = firewallHeroMetrics(
      [
        { enabled: true, action: FirewallRuleAction.Allow, postures: [1] },
        { enabled: true, action: FirewallRuleAction.Allow, postures: [] },
        { enabled: false, action: FirewallRuleAction.Allow, postures: [2] },
        { enabled: true, action: FirewallRuleAction.Deny },
      ],
      [{ acl_enabled: true }, { acl_enabled: false }],
      0,
    );
    const byLabel = Object.fromEntries(metrics.map((m) => [m.label, m]));
    expect(byLabel['Allow Rules'].value).toBe(2);
    // Only one Allow rule really requires a posture policy.
    expect(byLabel['Allow Rules'].meta).toBe('1 posture-gated');
    expect(byLabel['Deny / Reject'].value).toBe(1);
    // Configured, not "enforced": gateways report enforcement on another tab.
    expect(byLabel['Firewall On'].value).toBe(1);
    expect(metrics.map((m) => m.label)).not.toContain('Enforced Locations');
  });
});
