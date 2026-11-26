import { m } from '../../../../paraglide/messages';
import type { DevicePostureFacts, GeoIpFact } from '../../../api/types';

export type FactRow = { label: string; value: string };

export type FailedCheckInfo = {
  code: string;
  label: string;
  description?: string;
};

export const failedCheckDetails = (check: string): FailedCheckInfo => {
  switch (check) {
    case 'geo_location':
      return {
        code: check,
        label: m.posture_check_failed_geo_location_label(),
        description: m.posture_check_failed_geo_location_description(),
      };
    default:
      return { code: check, label: check };
  }
};

export const formatGeoIpSummary = (geoIp: GeoIpFact): string => {
  if (geoIp.is_private) {
    return m.posture_device_fact_geo_private_network();
  }
  const parts = [
    geoIp.city,
    geoIp.region_name || geoIp.region_code,
    geoIp.country_name || geoIp.country_code,
  ].filter((part): part is string => Boolean(part && part.trim().length > 0));
  return parts.length > 0 ? parts.join(', ') : m.posture_device_fact_unknown();
};

const flag = (value: boolean | null | undefined) =>
  value === true
    ? m.posture_device_fact_yes()
    : value === false
      ? m.posture_device_fact_no()
      : m.posture_device_fact_unknown();

const text = (value: string | number | null | undefined) =>
  value === null || value === undefined || value === ''
    ? m.posture_device_fact_unknown()
    : String(value);

const isDesktop = (os: DevicePostureFacts['os'] | undefined) =>
  os === 'windows' || os === 'macos' || os === 'linux';

/** Rows for the enterprise probes, shown only for clients that report them (revision 3). */
const probeRows = (facts: Partial<DevicePostureFacts>): FactRow[] => {
  if ((facts.facts_revision ?? 0) < 3) return [];
  const mobile = facts.os === 'ios' || facts.os === 'android';
  const management = facts.mdm_server_host
    ? `${flag(facts.mdm_enrolled)} (${facts.mdm_server_host})`
    : flag(facts.mdm_enrolled);
  if (mobile) {
    return [
      { label: m.posture_device_fact_mdm(), value: management },
      ...(facts.os === 'android'
        ? [
            {
              label: m.posture_device_fact_developer_options(),
              value: flag(facts.developer_options_enabled),
            },
            { label: m.posture_device_fact_adb(), value: flag(facts.adb_enabled) },
          ]
        : []),
    ];
  }
  const agents = (facts.edr_agents ?? [])
    .filter((agent) => agent.running)
    .map((agent) =>
      agent.vendor_signed === true
        ? agent.id
        : `${agent.id} (${m.posture_device_fact_unsigned()})`,
    );
  const matches = (facts.forbidden_processes ?? []).map((found) => found.name);
  return [
    ...(facts.catalog_version
      ? [
          {
            label: m.posture_device_fact_catalog_version(),
            value: facts.catalog_version,
          },
        ]
      : []),
    {
      label: m.posture_device_fact_edr_agents(),
      value: agents.length > 0 ? agents.join(', ') : m.posture_device_fact_none(),
    },
    ...(facts.av_signature_age_days != null
      ? [
          {
            label: m.posture_device_fact_av_signature_age(),
            value: String(facts.av_signature_age_days),
          },
        ]
      : []),
    ...(facts.windows_av_products && facts.windows_av_products.length > 0
      ? [
          {
            label: m.posture_device_fact_windows_av(),
            value: facts.windows_av_products
              .map((product) => {
                const details: string[] = [
                  product.enabled ? 'enabled' : 'disabled',
                  product.definitions_up_to_date ? 'up to date' : 'outdated defs',
                ];
                if (
                  product.realtime_protection_enabled !== undefined &&
                  product.realtime_protection_enabled !== null
                ) {
                  details.push(
                    product.realtime_protection_enabled ? 'realtime on' : 'realtime off',
                  );
                }
                if (
                  product.signature_age_days !== undefined &&
                  product.signature_age_days !== null
                ) {
                  details.push(`${product.signature_age_days}d sig`);
                }
                return `${product.product_name} (${details.join(', ')})`;
              })
              .join('; '),
          },
        ]
      : []),
    ...(facts.process_watchlist_checked === true
      ? [
          {
            label: m.posture_device_fact_forbidden_processes(),
            value: matches.length > 0 ? matches.join(', ') : m.posture_device_fact_none(),
          },
        ]
      : []),
    ...(facts.trust_store_checked === true
      ? [
          {
            label: m.posture_device_fact_root_cas(),
            value: String((facts.trusted_roots_present ?? []).length),
          },
        ]
      : []),
    { label: m.posture_device_fact_mdm(), value: management },
    {
      label: m.posture_device_fact_client_integrity(),
      value: flag(facts.client_integrity_ok),
    },
    { label: m.posture_device_fact_debugger(), value: flag(facts.debugger_attached) },
    {
      label: m.posture_device_fact_ip_forwarding(),
      value: flag(facts.ip_forwarding_enabled),
    },
    ...(facts.domain_name
      ? [{ label: m.posture_device_fact_domain_name(), value: facts.domain_name }]
      : []),
    ...(facts.custom_check_results && facts.custom_check_results.length > 0
      ? [
          {
            label: m.posture_device_fact_custom_checks(),
            value: facts.custom_check_results
              .map((res) => `${res.id}: ${res.outcome}`)
              .join('; '),
          },
        ]
      : []),
  ];
};

/** Readable rows for the facts a client reported. */
export const factRows = (facts: Partial<DevicePostureFacts>): FactRow[] => [
  { label: m.posture_device_fact_os(), value: text(facts.os_name ?? facts.os) },
  { label: m.posture_device_fact_os_version(), value: text(facts.os_version) },
  ...(facts.kernel_version
    ? [{ label: m.posture_device_fact_kernel(), value: facts.kernel_version }]
    : []),
  { label: m.posture_device_fact_client(), value: text(facts.client_version) },
  { label: m.posture_device_fact_disk(), value: flag(facts.disk_encrypted) },
  ...(facts.os === 'ios' || facts.os === 'android'
    ? []
    : [{ label: m.posture_device_fact_firewall(), value: flag(facts.firewall_enabled) }]),
  { label: m.posture_device_fact_screen_lock(), value: flag(facts.screen_lock_enabled) },
  ...(isDesktop(facts.os)
    ? [
        {
          label: m.posture_device_fact_antivirus(),
          value: flag(facts.antivirus_enabled),
        },
        { label: m.posture_device_fact_domain(), value: flag(facts.domain_joined) },
        {
          label: m.posture_device_fact_update_age(),
          value: text(facts.security_update_age_days),
        },
      ]
    : []),
  ...(facts.os === 'macos' || facts.os === 'android'
    ? [{ label: m.posture_device_fact_integrity(), value: flag(facts.device_integrity) }]
    : []),
  ...(facts.os === 'android'
    ? [
        {
          label: m.posture_device_fact_patch_date(),
          value: text(facts.security_patch_date),
        },
      ]
    : []),
  ...(facts.client_ip
    ? [{ label: m.posture_device_fact_client_ip(), value: facts.client_ip }]
    : []),
  ...(facts.geo_ip
    ? facts.geo_ip.is_private
      ? [
          {
            label: m.posture_device_fact_geo_location(),
            value: m.posture_device_fact_geo_private_network(),
          },
        ]
      : [
          ...(facts.geo_ip.country_name || facts.geo_ip.country_code
            ? [
                {
                  label: m.posture_device_fact_geo_country(),
                  value: [
                    facts.geo_ip.country_name,
                    facts.geo_ip.country_code
                      ? `(${facts.geo_ip.country_code})`
                      : undefined,
                  ]
                    .filter(Boolean)
                    .join(' '),
                },
              ]
            : []),
          ...(facts.geo_ip.region_name || facts.geo_ip.region_code
            ? [
                {
                  label: m.posture_device_fact_geo_region(),
                  value: [
                    facts.geo_ip.region_name,
                    facts.geo_ip.region_code
                      ? `(${facts.geo_ip.region_code})`
                      : undefined,
                  ]
                    .filter(Boolean)
                    .join(' '),
                },
              ]
            : []),
          ...(facts.geo_ip.city
            ? [{ label: m.posture_device_fact_geo_city(), value: facts.geo_ip.city }]
            : []),
          ...(!facts.geo_ip.country_name &&
          !facts.geo_ip.country_code &&
          !facts.geo_ip.region_name &&
          !facts.geo_ip.region_code &&
          !facts.geo_ip.city
            ? [
                {
                  label: m.posture_device_fact_geo_location(),
                  value: m.posture_device_fact_unknown(),
                },
              ]
            : []),
        ]
    : []),
  ...probeRows(facts),
];
