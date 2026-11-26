import { m } from '../../paraglide/messages';
import type {
  FirewallGatewayState,
  FirewallGatewayStatus,
  FirewallLocationStatus,
} from '../../shared/api/types';
import type { BadgeVariantValue } from '../../shared/xguard-ui/components/Badge/types';
import type { IconKindValue } from '../../shared/xguard-ui/components/Icon/icon-types';

/** Worst first: the summary of a location shows its worst gateway. */
const SEVERITY: FirewallGatewayState[] = [
  'failed',
  'disabled',
  'unknown',
  'pending',
  'enforced',
];

export type GatewayStatusSummary = {
  state: FirewallGatewayState | 'none';
  variant: BadgeVariantValue;
  icon?: IconKindValue;
  label: string;
  /** One line per gateway, for the tooltip. */
  details: string[];
};

const stateLabel = (gateway: Pick<FirewallGatewayStatus, 'state' | 'peers_withheld'>) => {
  switch (gateway.state) {
    case 'enforced':
      return m.firewall_gateway_state_enforced();
    case 'pending':
      return m.firewall_gateway_state_pending();
    case 'failed':
      return gateway.peers_withheld
        ? m.firewall_gateway_state_withheld()
        : m.firewall_gateway_state_failed();
    case 'disabled':
      return m.firewall_gateway_state_disabled();
    case 'unknown':
      return m.firewall_gateway_state_unknown();
  }
};

const look: Record<
  FirewallGatewayState,
  { variant: BadgeVariantValue; icon?: IconKindValue }
> = {
  enforced: { variant: 'success', icon: 'check-circle' },
  pending: { variant: 'neutral' },
  unknown: { variant: 'neutral' },
  disabled: { variant: 'warning', icon: 'warning-filled' },
  failed: { variant: 'critical', icon: 'warning-filled' },
};

/** Sums up what the gateways of one location report about their firewall. */
export const summarizeGatewayStatus = (
  status: FirewallLocationStatus,
): GatewayStatusSummary => {
  if (status.gateways.length === 0) {
    return {
      state: 'none',
      variant: 'neutral',
      label: m.firewall_gateway_none(),
      details: [],
    };
  }
  const worst = status.gateways.reduce((acc, gateway) =>
    SEVERITY.indexOf(gateway.state) < SEVERITY.indexOf(acc.state) ? gateway : acc,
  );
  const details = status.gateways.map((gateway) =>
    gateway.error
      ? m.firewall_gateway_detail_error({
          name: gateway.gateway_name,
          state: stateLabel(gateway),
          error: gateway.error,
        })
      : m.firewall_gateway_detail({
          name: gateway.gateway_name,
          state: stateLabel(gateway),
        }),
  );
  return {
    state: worst.state,
    ...look[worst.state],
    label: stateLabel(worst),
    details,
  };
};
