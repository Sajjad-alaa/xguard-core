import { describe, expect, it } from 'vitest';
import { summarizeGatewayStatus } from '../src/pages/FirewallPage/gatewayStatus';
import {
  ActivityLogEventType,
  getActivityLogEventLabel,
} from '../src/shared/api/activity-log-types';
import type { FirewallGatewayStatus } from '../src/shared/api/types';

const gateway = (overrides: Partial<FirewallGatewayStatus>): FirewallGatewayStatus => ({
  gateway_id: 1,
  gateway_name: 'gw-1',
  connected: true,
  state: 'enforced',
  applied_revision: 'r1',
  requested_revision: 'r1',
  error: null,
  management_disabled: false,
  peers_withheld: false,
  reported_at: '2026-11-25T10:00:00',
  ...overrides,
});

describe('gateway firewall status summary', () => {
  it('says so when a location has no gateway', () => {
    const summary = summarizeGatewayStatus({ expected_revision: 'r1', gateways: [] });
    expect(summary.state).toBe('none');
    expect(summary.label).toBe('No gateway');
  });

  it('shows enforced when every gateway applied the policy', () => {
    const summary = summarizeGatewayStatus({
      expected_revision: 'r1',
      gateways: [gateway({}), gateway({ gateway_id: 2, gateway_name: 'gw-2' })],
    });
    expect(summary.state).toBe('enforced');
    expect(summary.variant).toBe('success');
    expect(summary.details).toEqual(['gw-1: Enforced', 'gw-2: Enforced']);
  });

  it('shows the worst gateway, with the error in the details', () => {
    const summary = summarizeGatewayStatus({
      expected_revision: 'r2',
      gateways: [
        gateway({ state: 'pending' }),
        gateway({
          gateway_id: 2,
          gateway_name: 'gw-2',
          state: 'failed',
          applied_revision: null,
          error: 'nft rejected the ruleset',
          peers_withheld: true,
        }),
        gateway({ gateway_id: 3, gateway_name: 'gw-3', state: 'disabled' }),
      ],
    });
    expect(summary.state).toBe('failed');
    expect(summary.variant).toBe('critical');
    expect(summary.label).toBe('Failed, peers withheld');
    expect(summary.details).toEqual([
      'gw-1: Updating',
      'gw-2: Failed, peers withheld (nft rejected the ruleset)',
      'gw-3: Not managed',
    ]);
  });

  it('flags gateways that do not manage their firewall', () => {
    const summary = summarizeGatewayStatus({
      expected_revision: 'r1',
      gateways: [gateway({}), gateway({ gateway_id: 2, state: 'disabled' })],
    });
    expect(summary.state).toBe('disabled');
    expect(summary.variant).toBe('warning');
  });

  it('labels the firewall activity log events', () => {
    expect(getActivityLogEventLabel(ActivityLogEventType.GatewayFirewallFailed)).toBe(
      'Gateway firewall failed',
    );
    expect(getActivityLogEventLabel(ActivityLogEventType.GatewayFirewallRestored)).toBe(
      'Gateway firewall restored',
    );
  });
});
