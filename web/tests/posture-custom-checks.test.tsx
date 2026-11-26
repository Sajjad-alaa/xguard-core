import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { CEPostureCheckModal } from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/CEPostureCheckModal';
import {
  describeCustomCheck,
  formatCustomChecksPreview,
  MAX_CUSTOM_CONDITIONS,
  MAX_CUSTOM_GROUPS,
  validateCustomCheckGroups,
} from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/customChecks';
import {
  emptyForm,
  formSchema,
  formToRequest,
  postureToForm,
} from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/form';
import type {
  ApiDevicePosture,
  CustomCheckGroup,
  DevicePostureVersionCatalog,
} from '../src/shared/api/types';
import { factRows } from '../src/shared/components/modals/DevicePostureModal/facts';
import { openModal } from '../src/shared/hooks/modalControls/modalsSubjects';
import { ModalName } from '../src/shared/hooks/modalControls/modalTypes';

vi.hoisted(() => {
  for (const id of ['root', 'modals-root', 'snackbar-root']) {
    if (!document.getElementById(id)) {
      const element = document.createElement('div');
      element.id = id;
      document.body.appendChild(element);
    }
  }
});

beforeAll(() => {
  if (typeof globalThis.ResizeObserver === 'undefined') {
    globalThis.ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
});

const catalog: DevicePostureVersionCatalog = {
  windows: [],
  macos: [],
  ios: [],
  android: [],
  linux_kernel: [],
  probes: {
    catalog_version: '2026.11.1',
    catalog_updated_notes: '34 AV/EDR products',
    edr_agents: [
      {
        id: 'crowdstrike_falcon',
        label: 'CrowdStrike Falcon',
        vendor: 'CrowdStrike',
        category: 'EDR',
        platforms: ['windows', 'macos', 'linux'],
      },
      {
        id: 'bitdefender_gravityzone',
        label: 'Bitdefender GravityZone',
        vendor: 'Bitdefender',
        category: 'AV / EDR',
        platforms: ['windows', 'macos', 'linux', 'android'],
      },
      {
        id: 'trendmicro_vision_one',
        label: 'Trend Micro Vision One',
        vendor: 'Trend Micro',
        category: 'EDR / XDR',
        platforms: ['windows', 'macos', 'linux'],
      },
    ],
    default_forbidden_processes: ['ngrok'],
    remote_access_tools: ['anydesk'],
  },
};

const sampleGroups: CustomCheckGroup[] = [
  {
    id: 'group_1',
    logic: 'any',
    conditions: [
      {
        kind: 'process',
        expect: 'present',
        label: 'Bitdefender daemon',
        name: 'epag',
        path: 'C:\\Program Files\\Bitdefender\\Endpoint Security\\epag.exe',
      },
      {
        kind: 'registry',
        expect: 'present',
        path: 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection',
        registry_value_name: 'DisableRealtimeMonitoring',
        registry_op: 'equals',
        registry_expected: '0',
      },
    ],
  },
];

describe('Stage 2 custom checks & AV catalog form mapping', () => {
  it('round-trips edr_match_mode, Windows AV settings, and custom_check_groups', () => {
    const stored: ApiDevicePosture = {
      id: 42,
      name: 'Stage2Policy',
      description: null,
      min_desktop_client_version: null,
      min_mobile_client_version: null,
      allow_prerelease_client: false,
      locations: [],
      scan_interval: 5,
      grace_reports: 2,
      action: 'disconnect',
      os_rules: [
        {
          os_type: 'windows',
          min_os_version: null,
          disk_encryption_required: true,
          firewall_required: true,
          screen_lock_required: null,
          antivirus_required: true,
          ad_domain_joined_required: null,
          windows_security_update_max_age: null,
          required_edr_agents: ['bitdefender_gravityzone', 'crowdstrike_falcon'],
          edr_match_mode: 'any',
          windows_security_center_required: true,
          defender_realtime_required: true,
          defender_signature_max_age_days: 3,
          custom_check_groups: sampleGroups,
        },
        {
          os_type: 'android',
          min_os_version: null,
          device_integrity_required: true,
          android_security_patch_level_max_age: null,
          custom_check_groups: [
            {
              id: 'group_1',
              logic: 'all',
              conditions: [
                {
                  kind: 'application',
                  expect: 'present',
                  name: 'com.bitdefender.security',
                  min_version: '3.4',
                },
              ],
            },
          ],
        },
      ],
    };

    const form = postureToForm(stored, catalog);
    expect(form.windows_edr_match_mode).toBe('any');
    expect(form.windows_security_center_required).toBe(true);
    expect(form.windows_defender_realtime_required).toBe(true);
    expect(form.windows_defender_signature_max_age).toBe(3);
    expect(form.windows_custom_checks).toHaveLength(1);
    expect(form.android_custom_checks).toHaveLength(1);
    expect(formSchema.safeParse(form).success).toBe(true);

    const request = formToRequest(form);
    expect(request.os_rules[0]).toMatchObject({
      os_type: 'windows',
      edr_match_mode: 'any',
      windows_security_center_required: true,
      defender_realtime_required: true,
      defender_signature_max_age_days: 3,
      required_edr_agents: ['bitdefender_gravityzone', 'crowdstrike_falcon'],
      custom_check_groups: sampleGroups,
    });
    expect(request.os_rules[1]).toMatchObject({
      os_type: 'android',
      custom_check_groups: [
        {
          id: 'group_1',
          logic: 'all',
          conditions: [
            {
              kind: 'application',
              expect: 'present',
              name: 'com.bitdefender.security',
              min_version: '3.4',
            },
          ],
        },
      ],
    });
  });

  it('validates custom check paths, hashes, registry hives, and limits', () => {
    expect(
      validateCustomCheckGroups(
        [
          {
            id: 'g1',
            logic: 'all',
            conditions: [
              { kind: 'file_exists', expect: 'present', path: 'relative/path' },
            ],
          },
        ],
        'linux',
      ),
    ).toContain('absolute path');

    expect(
      validateCustomCheckGroups(
        [
          {
            id: 'g1',
            logic: 'all',
            conditions: [
              {
                kind: 'file_hash',
                expect: 'present',
                path: '/usr/bin/app',
                sha256: 'bad',
              },
            ],
          },
        ],
        'linux',
      ),
    ).toContain('64 hexadecimal');

    expect(
      validateCustomCheckGroups(
        [
          {
            id: 'g1',
            logic: 'all',
            conditions: [
              { kind: 'registry', expect: 'present', path: 'HKCR\\Software\\Bad' },
            ],
          },
        ],
        'windows',
      ),
    ).toContain('HKLM');

    const tooManyGroups: CustomCheckGroup[] = Array.from(
      { length: MAX_CUSTOM_GROUPS + 1 },
      (_, idx) => ({
        id: `g_${idx}`,
        logic: 'all',
        conditions: [{ kind: 'process', expect: 'present', name: 'falcon-sensor' }],
      }),
    );
    expect(validateCustomCheckGroups(tooManyGroups, 'linux')).toContain(
      String(MAX_CUSTOM_GROUPS),
    );

    const tooManyConditions: CustomCheckGroup[] = [
      {
        id: 'g1',
        logic: 'all',
        conditions: Array.from({ length: MAX_CUSTOM_CONDITIONS + 1 }, () => ({
          kind: 'process',
          expect: 'present',
          name: 'falcon-sensor',
        })),
      },
    ];
    expect(validateCustomCheckGroups(tooManyConditions, 'linux')).toContain(
      String(MAX_CUSTOM_CONDITIONS),
    );

    const form = emptyForm();
    form.name = 'BadDefenderAge';
    form.windows = true;
    form.windows_defender_signature_max_age = -1;
    expect(formSchema.safeParse(form).success).toBe(false);
  });

  it('formats plain-language previews for groups and conditions', () => {
    expect(
      describeCustomCheck({ kind: 'service', expect: 'present', name: 'WinDefend' }),
    ).toContain('service "WinDefend" (running) is PRESENT');
    const preview = formatCustomChecksPreview(sampleGroups);
    expect(preview).toContain('Bitdefender daemon');
    expect(preview).toContain(' OR ');
    expect(preview).toContain('DisableRealtimeMonitoring equals "0"');
  });
});

describe('Stage 2 modal search and custom check UI', () => {
  it('filters AV/EDR catalog by search query and shows iOS sandbox notice', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <CEPostureCheckModal locations={[]} versions={catalog} />
      </QueryClientProvider>,
    );
    await act(async () => {
      openModal(ModalName.CEPostureCheck, {});
    });

    fireEvent.click(await screen.findByText('Windows'));
    expect(await screen.findByText('Catalog v2026.11.1')).toBeInTheDocument();

    const search = screen.getByTestId('windows-edr-search');
    fireEvent.change(search, { target: { value: 'trend' } });
    const visible = screen.getAllByTestId('field-windows_edr');
    expect(visible.map((el) => el.textContent)).toEqual(['Trend Micro Vision One']);

    fireEvent.click(screen.getByTestId('custom-add-group-windows'));
    expect(screen.getByTestId('custom-group-windows-0')).toBeInTheDocument();

    fireEvent.click(screen.getByText('iOS'));
    expect(screen.getByTestId('custom-checks-ios-notice')).toBeInTheDocument();
  });
});

describe('Stage 2 DevicePostureModal facts display', () => {
  it('renders catalog version, Defender signature age, Windows AV, and custom check results', () => {
    const rows = factRows({
      os: 'windows',
      facts_revision: 4,
      catalog_version: '2026.11.1',
      av_signature_age_days: 2,
      windows_av_products: [
        {
          product_name: 'Microsoft Defender',
          product_state: 397568,
          enabled: true,
          definitions_up_to_date: true,
          realtime_protection_enabled: true,
          signature_age_days: 2,
        },
      ],
      custom_check_results: [
        { id: 'cc_1234', outcome: 'true', matched_detail: 'epag.exe' },
      ],
    });
    const byLabel = Object.fromEntries(rows.map((r) => [r.label, r.value]));
    expect(byLabel['AV/EDR catalog']).toBe('2026.11.1');
    expect(byLabel['Defender signature age (days)']).toBe('2');
    expect(byLabel['Windows Security Center AV']).toContain('Microsoft Defender');
    expect(byLabel['Windows Security Center AV']).toContain('realtime on');
    expect(byLabel['Custom checks']).toBe('cc_1234: true');
    expect(byLabel['Custom checks']).not.toContain('epag.exe');
  });
});
