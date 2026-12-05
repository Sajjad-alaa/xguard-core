import '../src/app/day';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { CEGroupModal } from '../src/pages/GroupsPage/modals/CEGroupModal/CEGroupModal';
import { CeOpenIdClientModal } from '../src/pages/OpenIdPage/modals/CEOpenIdClientModal/CEOpenIdClientModal';
import {
  emptyForm,
  formSchema,
  formToRequest,
  MAX_GEO_COUNTRIES,
  MAX_GEO_REGIONS,
  postureToForm,
} from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/form';
import { PostureCheckForm } from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/PostureCheckForm';
import { GeoIpDatabaseDrawer } from '../src/pages/PostureChecksPage/modals/GeoIpDatabaseDrawer/GeoIpDatabaseDrawer';
import { PostureChecksTable } from '../src/pages/PostureChecksPage/PostureChecksTable';
import { geoIpItems } from '../src/pages/PostureChecksPage/summary';
import { CeWebhookModal } from '../src/pages/WebhooksPage/modals/CEWebhookModal/CEWebhookModal';
import api from '../src/shared/api/api';
import type {
  ApiDevicePosture,
  ApiGeoIpLookup,
  ApiGeoIpStatus,
  DevicePostureVersionCatalog,
  DevicePostureView,
} from '../src/shared/api/types';
import {
  DevicePostureContent,
  DevicePostureModal,
} from '../src/shared/components/modals/DevicePostureModal/DevicePostureModal';
import {
  factRows,
  failedCheckDetails,
} from '../src/shared/components/modals/DevicePostureModal/facts';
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

vi.mock('@tanstack/react-virtual', () => ({
  useVirtualizer: ({
    count,
    estimateSize,
  }: {
    count: number;
    estimateSize: () => number;
  }) => {
    const size = estimateSize();
    return {
      getTotalSize: () => count * size,
      getVirtualItems: () =>
        Array.from({ length: count }, (_, index) => ({
          index,
          key: index,
          start: index * size,
          size,
          end: (index + 1) * size,
        })),
      measureElement: () => {},
    };
  },
}));

afterEach(() => {
  vi.restoreAllMocks();
});

const catalog: DevicePostureVersionCatalog = {
  windows: [{ value: '10.0.26100', label: 'Windows 11 24H2' }],
  macos: [{ value: '15', label: 'macOS 15 Sequoia' }],
  ios: [],
  android: [],
  linux_kernel: [],
  desktop_client: [{ value: '2.3.1', label: '2.3.1' }],
  mobile_client: [{ value: '2.3.1', label: '2.3.1' }],
};

const basePosture: ApiDevicePosture = {
  id: 11,
  name: 'Geo-Fenced Workforce',
  description: 'North America only',
  min_desktop_client_version: '2.3.1',
  min_mobile_client_version: null,
  allow_prerelease_client: false,
  os_rules: [
    {
      os_type: 'windows',
      min_os_version: '10.0.26100',
      disk_encryption_required: true,
      firewall_required: true,
      screen_lock_required: null,
      antivirus_required: null,
      ad_domain_joined_required: null,
      windows_security_update_max_age: null,
    },
  ],
  locations: [1],
  scan_interval: 5,
  grace_reports: 2,
  action: 'disconnect',
  geo_allowed_countries: ['US', 'CA'],
  geo_blocked_countries: ['RU'],
  geo_allowed_regions: ['US-CA', 'CA-ON'],
  geo_blocked_regions: ['US-FL'],
  geo_allow_private_ips: true,
};

const makeQueryClient = () =>
  new QueryClient({ defaultOptions: { queries: { retry: false } } });

describe('Geo-IP posture form serialization and validation', () => {
  it('defaults Geo-IP fields to empty arrays and false', () => {
    const form = emptyForm();
    expect(form.geo_allowed_countries).toEqual([]);
    expect(form.geo_blocked_countries).toEqual([]);
    expect(form.geo_allowed_regions).toEqual([]);
    expect(form.geo_blocked_regions).toEqual([]);
    expect(form.geo_allow_private_ips).toBe(false);

    const req = formToRequest({ ...form, name: 'Clean' });
    expect(req.geo_allowed_countries).toEqual([]);
    expect(req.geo_blocked_countries).toEqual([]);
    expect(req.geo_allowed_regions).toEqual([]);
    expect(req.geo_blocked_regions).toEqual([]);
    expect(req.geo_allow_private_ips).toBe(false);
  });

  it('round-trips and normalizes Geo-IP fields through postureToForm and formToRequest', () => {
    const form = postureToForm(basePosture, catalog);
    expect(form.geo_allowed_countries).toEqual(['US', 'CA']);
    expect(form.geo_blocked_countries).toEqual(['RU']);
    expect(form.geo_allowed_regions).toEqual(['US-CA', 'CA-ON']);
    expect(form.geo_blocked_regions).toEqual(['US-FL']);
    expect(form.geo_allow_private_ips).toBe(true);
    expect(formSchema.safeParse(form).success).toBe(true);

    form.geo_allowed_countries = [' us ', 'US', 'de'];
    form.geo_allowed_regions = [' us-ca ', 'gb-eng'];
    const req = formToRequest(form);
    expect(req.geo_allowed_countries).toEqual(['US', 'DE']);
    expect(req.geo_allowed_regions).toEqual(['US-CA', 'GB-ENG']);
    expect(req.geo_allow_private_ips).toBe(true);
  });

  it('rejects invalid codes, allow+block conflicts, allowed regions in blocked countries, and max limits', () => {
    const issues = (mutate: (form: ReturnType<typeof emptyForm>) => void) => {
      const form = { ...emptyForm(), name: 'GeoCheck' };
      mutate(form);
      const parsed = formSchema.safeParse(form);
      return parsed.success
        ? []
        : parsed.error.issues.map((issue) => issue.path.join('.'));
    };

    expect(
      issues((f) => {
        f.geo_allowed_countries = ['USA'];
      }),
    ).toContain('geo_allowed_countries');

    expect(
      issues((f) => {
        f.geo_allowed_regions = ['US'];
      }),
    ).toContain('geo_allowed_regions');

    expect(
      issues((f) => {
        f.geo_allowed_countries = ['US'];
        f.geo_blocked_countries = ['US'];
      }),
    ).toContain('geo_blocked_countries');

    expect(
      issues((f) => {
        f.geo_allowed_regions = ['US-CA'];
        f.geo_blocked_regions = ['US-CA'];
      }),
    ).toContain('geo_blocked_regions');

    expect(
      issues((f) => {
        f.geo_blocked_countries = ['US'];
        f.geo_allowed_regions = ['US-CA'];
      }),
    ).toContain('geo_allowed_regions');

    expect(
      issues((f) => {
        f.geo_allowed_countries = Array.from(
          { length: MAX_GEO_COUNTRIES + 1 },
          (_, i) =>
            String.fromCharCode(65 + Math.floor(i / 26)) +
            String.fromCharCode(65 + (i % 26)),
        );
      }),
    ).toContain('geo_allowed_countries');

    expect(
      issues((f) => {
        f.geo_blocked_regions = Array.from(
          { length: MAX_GEO_REGIONS + 1 },
          (_, i) => `US-${i.toString(36).toUpperCase().padStart(2, '0')}`,
        );
      }),
    ).toContain('geo_blocked_regions');
  });
});

describe('PostureCheckForm editor mode: OS tabs, Geo-IP warnings, and Live Policy Summary', () => {
  it('switches OS tabs, updates Live Policy Summary, and surfaces Geo-IP DB warnings', async () => {
    const onOpenGeoIpDb = vi.fn();
    const qc = makeQueryClient();
    const unloadedStatus: ApiGeoIpStatus = {
      loaded: false,
      source: 'none',
      filename: null,
      database_type: null,
      has_subdivisions: false,
      build_epoch: null,
      size_bytes: null,
      sha256: null,
      uploaded_at: null,
    };

    render(
      <QueryClientProvider client={qc}>
        <PostureCheckForm
          mode="editor"
          locations={[{ id: 1, label: 'HQ Office' }]}
          versions={catalog}
          geoIpStatus={unloadedStatus}
          onOpenGeoIpDb={onOpenGeoIpDb}
        />
      </QueryClientProvider>,
    );

    // Defaults to Windows tab panel; inactive OS panels are not rendered simultaneously.
    expect(screen.getByTestId('os-panel-windows')).toBeInTheDocument();
    expect(screen.queryByTestId('os-panel-macos')).toBeNull();

    // Switch to macOS tab and toggle it on.
    fireEvent.click(screen.getByTestId('os-tab-macos'));
    const macosPanel = screen.getByTestId('os-panel-macos');
    expect(macosPanel).toBeInTheDocument();
    expect(screen.queryByTestId('os-panel-windows')).toBeNull();

    fireEvent.click(within(macosPanel).getByRole('button'));

    const summary = screen.getByTestId('live-policy-summary');
    expect(within(summary).getByText('macOS')).toBeInTheDocument();

    // Add a Geo-IP country chip and verify summary + unloaded DB warning appear.
    const allowedInput = screen.getByTestId('geoip-allowed-countries-input');
    fireEvent.change(allowedInput, { target: { value: 'US' } });
    fireEvent.keyDown(allowedInput, { key: 'Enter' });

    await waitFor(() => {
      expect(within(summary).getByText('+US')).toBeInTheDocument();
    });
    expect(screen.getByTestId('geoip-db-missing-warning')).toBeInTheDocument();

    // Conflicting blocked country shows inline validation error immediately.
    const blockedInput = screen.getByTestId('geoip-blocked-countries-input');
    fireEvent.change(blockedInput, { target: { value: 'US' } });
    fireEvent.keyDown(blockedInput, { key: 'Enter' });
    expect(
      await screen.findByText(/cannot be both allowed and blocked/i),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('geoip-manage-db-inline'));
    expect(onOpenGeoIpDb).toHaveBeenCalledTimes(1);
  });

  it('warns when region rules are configured on a Country-only database', () => {
    const qc = makeQueryClient();
    const countryOnlyStatus: ApiGeoIpStatus = {
      loaded: true,
      source: 'file',
      filename: 'GeoLite2-Country.mmdb',
      database_type: 'GeoLite2-Country',
      has_subdivisions: false,
      build_epoch: 1732579200,
      size_bytes: 5_000_000,
      sha256: 'ab'.repeat(32),
      uploaded_at: null,
    };

    render(
      <QueryClientProvider client={qc}>
        <PostureCheckForm
          mode="editor"
          posture={basePosture}
          locations={[{ id: 1, label: 'HQ Office' }]}
          versions={catalog}
          geoIpStatus={countryOnlyStatus}
        />
      </QueryClientProvider>,
    );

    expect(screen.getByTestId('geoip-db-subdivisions-warning')).toBeInTheDocument();
  });
});

describe('GeoIpDatabaseDrawer interactions', () => {
  it('displays status metadata, uploads .mmdb binary, deletes uploaded DB, and performs live IP lookup', async () => {
    const qc = makeQueryClient();
    const uploadedStatus: ApiGeoIpStatus = {
      loaded: true,
      source: 'uploaded',
      filename: 'GeoLite2-City.mmdb',
      database_type: 'GeoLite2-City',
      has_subdivisions: true,
      build_epoch: 1732579200,
      size_bytes: 1_048_576,
      sha256: 'deadbeef'.repeat(8),
      uploaded_at: '2026-11-26T10:00:00Z',
      stale: true,
    };
    const lookupRes: ApiGeoIpLookup = {
      ip: '8.8.8.8',
      loaded: true,
      found: true,
      geo_ip: {
        country_code: 'US',
        country_name: 'United States',
        region_code: 'US-CA',
        region_name: 'California',
        city: 'Mountain View',
        is_private: false,
      },
    };

    const getStatusSpy = vi
      .spyOn(api.devicePosture, 'getGeoIpStatus')
      .mockResolvedValue({ data: uploadedStatus } as never);
    const uploadSpy = vi
      .spyOn(api.devicePosture, 'uploadGeoIpDatabase')
      .mockResolvedValue({ data: uploadedStatus } as never);
    const deleteSpy = vi
      .spyOn(api.devicePosture, 'deleteGeoIpDatabase')
      .mockResolvedValue({
        data: { ...uploadedStatus, loaded: false, source: 'none' },
      } as never);
    const lookupSpy = vi
      .spyOn(api.devicePosture, 'lookupGeoIp')
      .mockResolvedValue({ data: lookupRes } as never);

    render(
      <QueryClientProvider client={qc}>
        <GeoIpDatabaseDrawer isOpen={true} onClose={() => {}} />
      </QueryClientProvider>,
    );

    const card = await screen.findByTestId('geoip-status-card');
    expect(within(card).getByText('GeoLite2-City.mmdb')).toBeInTheDocument();
    expect(within(card).getByText('GeoLite2-City')).toBeInTheDocument();
    expect(within(card).getByText('Uploaded via Admin UI')).toBeInTheDocument();
    expect(screen.getByTestId('geoip-stale-warning')).toHaveTextContent(/45 days/);

    const fileInput = screen.getByTestId('geoip-file-input');

    // Non-.mmdb file is rejected client-side without calling API.
    const badFile = new File([new Uint8Array([1, 2])], 'notes.txt', {
      type: 'text/plain',
    });
    fireEvent.change(fileInput, { target: { files: [badFile] } });
    expect(
      await screen.findByText(/Please select a valid \.mmdb database file/i),
    ).toBeInTheDocument();
    expect(uploadSpy).not.toHaveBeenCalled();

    // Upload a .mmdb file.
    const file = new File([new Uint8Array([1, 2, 3, 4])], 'GeoIP2-City.mmdb', {
      type: 'application/octet-stream',
    });
    fireEvent.change(fileInput, { target: { files: [file] } });

    await waitFor(() => {
      expect(uploadSpy).toHaveBeenCalledWith(expect.any(ArrayBuffer), 'GeoIP2-City.mmdb');
    });

    // Perform IP lookup.
    fireEvent.change(screen.getByTestId('geoip-lookup-input'), {
      target: { value: '8.8.8.8' },
    });
    fireEvent.click(screen.getByTestId('geoip-lookup-submit'));

    await waitFor(() => {
      expect(lookupSpy).toHaveBeenCalledWith('8.8.8.8');
    });
    const result = await screen.findByTestId('geoip-lookup-result');
    expect(within(result).getByText('United States · US')).toBeInTheDocument();
    expect(within(result).getByText('California · US-CA')).toBeInTheDocument();
    expect(within(result).getByText('Mountain View')).toBeInTheDocument();

    // Private IP lookup renders Private / Corporate LAN IP badge.
    lookupSpy.mockResolvedValueOnce({
      data: {
        ip: '192.168.1.50',
        loaded: true,
        found: false,
        geo_ip: { is_private: true },
      },
    } as never);
    fireEvent.change(screen.getByTestId('geoip-lookup-input'), {
      target: { value: '192.168.1.50' },
    });
    fireEvent.click(screen.getByTestId('geoip-lookup-submit'));
    expect(await screen.findByText('Private / Corporate LAN IP')).toBeInTheDocument();

    // Delete uploaded DB: one click only asks (Geo-IP fails closed without a database).
    fireEvent.click(screen.getByTestId('geoip-delete-button'));
    expect(screen.getByTestId('geoip-delete-confirmation')).toHaveTextContent(
      /fail closed/,
    );
    expect(deleteSpy).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId('geoip-delete-confirm'));
    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledTimes(1);
    });

    expect(getStatusSpy).toHaveBeenCalled();
  });
});

describe('DevicePostureModal Geo-IP facts and DrawerModal upgrades', () => {
  it('renders client_ip, geo_ip facts, and geo_location failure description', async () => {
    expect(failedCheckDetails('geo_location')).toEqual({
      code: 'geo_location',
      label: 'Geo-IP location policy',
      description: expect.stringContaining('Geo-IP database'),
    });

    const publicRows = factRows({
      os: 'macos',
      client_ip: '203.0.113.42',
      geo_ip: {
        country_code: 'DE',
        country_name: 'Germany',
        region_code: 'DE-BE',
        region_name: 'Berlin',
        city: 'Berlin',
        is_private: false,
      },
    });
    const byLabel = Object.fromEntries(publicRows.map((r) => [r.label, r.value]));
    expect(byLabel['Client IP']).toBe('203.0.113.42');
    expect(byLabel['Geo-IP country']).toBe('Germany (DE)');
    expect(byLabel['Geo-IP region / state']).toBe('Berlin (DE-BE)');
    expect(byLabel['Geo-IP city']).toBe('Berlin');

    const privateRows = factRows({
      os: 'linux',
      client_ip: '10.10.1.5',
      geo_ip: { is_private: true },
    });
    expect(privateRows.find((r) => r.label === 'Geo-IP location')?.value).toBe(
      'Private / Corporate LAN',
    );

    const view: DevicePostureView = {
      device_id: 99,
      device_name: 'geo-mac',
      snapshot: {
        device_id: 99,
        reported_at: '2026-11-26T12:00:00Z',
        location_id: 1,
        compliant: false,
        failed_checks: ['geo_location'],
        facts: {
          os: 'macos',
          client_ip: '203.0.113.42',
          geo_ip: {
            country_code: 'DE',
            country_name: 'Germany',
            city: 'Berlin',
            is_private: false,
          },
        },
      },
    };

    vi.spyOn(api.devicePosture, 'getDeviceSnapshot').mockResolvedValue({
      data: view,
    } as never);

    const qc = makeQueryClient();
    render(
      <QueryClientProvider client={qc}>
        <DevicePostureContent deviceId={99} />
      </QueryClientProvider>,
    );

    expect(await screen.findByTestId('device-geoip-summary')).toBeInTheDocument();
    expect(screen.getByText('Client IP: 203.0.113.42')).toBeInTheDocument();
    expect(screen.getByText('Geo-IP location policy')).toBeInTheDocument();
  });

  it('renders per-policy compliance breakdown for location and firewall-rule posture policies', async () => {
    const view: DevicePostureView = {
      device_id: 99,
      device_name: 'laptop-01',
      snapshot: {
        device_id: 99,
        reported_at: '2026-11-26T22:00:00',
        location_id: 1,
        compliant: false,
        failed_checks: ['edr_agents'],
        facts: {
          os_type: 'macos',
        },
      },
      policy_statuses: [
        {
          posture_id: 1,
          posture_name: 'Minimal Baseline',
          compliant: true,
          failed_checks: [],
          evaluated_at: '2026-11-26T22:00:00Z',
        },
        {
          posture_id: 2,
          posture_name: 'Critical DB EDR',
          compliant: false,
          failed_checks: ['edr_agents'],
          evaluated_at: '2026-11-26T22:00:00Z',
        },
      ],
    };
    vi.spyOn(api.devicePosture, 'getDeviceSnapshot').mockResolvedValue({
      data: view,
    } as never);

    const qc = makeQueryClient();
    render(
      <QueryClientProvider client={qc}>
        <DevicePostureContent deviceId={99} />
      </QueryClientProvider>,
    );

    const section = await screen.findByTestId('device-policy-statuses');
    expect(section).toHaveTextContent('Minimal Baseline');
    expect(section).toHaveTextContent('Critical DB EDR');
  });

  it('opens DevicePostureModal, CEGroupModal, CeOpenIdClientModal, and CeWebhookModal as slide-over drawers', async () => {
    vi.spyOn(api.devicePosture, 'getDeviceSnapshot').mockResolvedValue({
      data: { device_id: 5, device_name: 'mac', snapshot: null },
    } as never);

    const qc = makeQueryClient();
    render(
      <QueryClientProvider client={qc}>
        <DevicePostureModal />
        <CEGroupModal />
        <CeOpenIdClientModal />
        <CeWebhookModal />
      </QueryClientProvider>,
    );

    await act(async () => {
      openModal(ModalName.DevicePosture, { deviceId: 5 });
      openModal(ModalName.CreateEditGroup, { reservedNames: [], users: [] });
      openModal(ModalName.CEOpenIdClient, { reservedNames: [] });
      openModal(ModalName.CEWebhook, {});
    });

    expect(document.getElementById('device-posture-modal')).toHaveClass('drawer-modal');
    expect(document.getElementById('ce-group-modal')).toHaveClass('drawer-modal');
    expect(document.getElementById('ce-openid-client-modal')).toHaveClass('drawer-modal');
    expect(document.getElementById('ce-webhook-modal')).toHaveClass('drawer-modal');
  });
});

describe('PostureChecksTable Geo-IP column and router-safe callbacks', () => {
  it('renders Geo-IP badges and invokes onAddPolicy / onOpenGeoIpDb callbacks without RouterProvider', () => {
    const onAddPolicy = vi.fn();
    const onEditPolicy = vi.fn();
    const onOpenGeoIpDb = vi.fn();

    expect(geoIpItems(basePosture).map((i) => i.label)).toEqual([
      '+US',
      '+CA',
      '-RU',
      '+US-CA',
      '+CA-ON',
      '-US-FL',
      'Private LAN allowed',
    ]);

    const qc = makeQueryClient();
    render(
      <QueryClientProvider client={qc}>
        <PostureChecksTable
          postures={[{ ...basePosture, firewall_rules: [101, 102] }]}
          locationNames={new Map([[1, 'HQ']])}
          onAddPolicy={onAddPolicy}
          onEditPolicy={onEditPolicy}
          onOpenGeoIpDb={onOpenGeoIpDb}
        />
      </QueryClientProvider>,
    );

    expect(screen.getByText('+US')).toBeInTheDocument();
    expect(screen.getByText('-RU')).toBeInTheDocument();
    expect(screen.getByText('2 rule(s)')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('add-posture-check'));
    expect(onAddPolicy).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByTestId('open-geoip-db-table'));
    expect(onOpenGeoIpDb).toHaveBeenCalledTimes(1);
  });
});
