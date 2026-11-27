import type { LinkProps } from '@tanstack/react-router';
import { m } from '../../../paraglide/messages';
import type { IconKindValue } from '../../xguard-ui/components/Icon/icon-types';

export interface NavItemConfig {
  id: string;
  label: string;
  icon: IconKindValue;
  link: NonNullable<LinkProps['to']>;
  testId?: string;
  pendingCount?: number;
}

export interface NavGroupConfig {
  id: string;
  label: string;
  items: NavItemConfig[];
}

export function getNavigationConfig(): NavGroupConfig[] {
  return [
    {
      id: 'vpn',
      label: m.cmp_nav_group_vpn(),
      items: [
        {
          id: 'overview',
          icon: 'pie-chart',
          label: m.cmp_nav_item_overview(),
          link: '/vpn-overview',
        },
        {
          id: 'locations',
          icon: 'location-tracking',
          label: m.cmp_nav_item_locations(),
          link: '/locations',
        },
        {
          id: 'firewall',
          icon: 'protection',
          label: m.firewall_nav(),
          link: '/firewall',
        },
        {
          id: 'posture_checks',
          icon: 'connected-devices',
          label: m.cmp_nav_item_posture_checks(),
          link: '/posture-checks',
        },
      ],
    },
    {
      id: 'identity',
      label: m.cmp_nav_group_identity(),
      items: [
        {
          id: 'users',
          icon: 'users',
          label: m.cmp_nav_item_users(),
          link: '/users',
        },
        {
          id: 'groups',
          icon: 'groups',
          label: m.cmp_nav_item_groups(),
          link: '/groups',
          testId: 'groups',
        },
        {
          id: 'enrollment',
          icon: 'key',
          label: m.cmp_nav_item_enrollment(),
          link: '/enrollment',
        },
        {
          id: 'mfa',
          icon: 'mobile-lock',
          label: m.cmp_nav_item_mfa(),
          link: '/mfa',
        },
      ],
    },
    {
      id: 'integrations',
      label: m.cmp_nav_group_integrations(),
      items: [
        {
          id: 'activity_log',
          icon: 'activity',
          label: m.cmp_nav_item_activity_log(),
          link: '/activity',
        },
        {
          id: 'network_devices',
          icon: 'devices',
          label: m.cmp_nav_item_network_devices(),
          link: '/network-devices',
        },
        {
          id: 'openid',
          icon: 'openid',
          label: m.cmp_nav_item_openid(),
          link: '/openid',
        },
        {
          id: 'webhooks',
          icon: 'webhooks',
          label: m.cmp_nav_item_webhooks(),
          link: '/webhooks',
        },
      ],
    },
    {
      id: 'admin',
      label: m.cmp_nav_group_admin(),
      items: [
        {
          id: 'settings',
          icon: 'settings',
          label: m.cmp_nav_item_settings(),
          link: '/settings',
        },
        {
          id: 'support',
          icon: 'support',
          label: m.cmp_nav_item_support(),
          link: '/support',
        },
        {
          id: 'edges',
          icon: 'globe',
          label: m.cmp_nav_item_edges(),
          link: '/edges',
        },
      ],
    },
  ];
}
