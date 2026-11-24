import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { CEPostureCheckModal } from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/CEPostureCheckModal';
import {
  canonicalThumbprint,
  DEFAULT_FORBIDDEN_PROCESSES,
  emptyForm,
  formSchema,
  formToRequest,
  postureToForm,
  splitList,
} from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/form';
import type {
  ApiDevicePosture,
  DevicePostureVersionCatalog,
} from '../src/shared/api/types';
import { factRows } from '../src/shared/components/modals/DevicePostureModal/facts';
import { openModal } from '../src/shared/hooks/modalControls/modalsSubjects';
import { ModalName } from '../src/shared/hooks/modalControls/modalTypes';

vi.hoisted(() => {
  for (const id of ['root', 'modals-root', 'snackbar-root']) {
    const element = document.createElement('div');
    element.id = id;
    document.body.appendChild(element);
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

const ROOT = 'ab'.repeat(32);

const desktop = ['windows', 'macos', 'linux'] as const;
const catalog: DevicePostureVersionCatalog = {
  windows: [],
  macos: [],
  ios: [],
  android: [],
  linux_kernel: [],
  probes: {
    edr_agents: [
      { id: 'crowdstrike_falcon', label: 'CrowdStrike Falcon', platforms: [...desktop] },
      { id: 'osquery', label: 'osquery', platforms: [...desktop] },
      { id: 'clamav', label: 'ClamAV daemon', platforms: ['linux'] },
    ],
    default_forbidden_processes: [...DEFAULT_FORBIDDEN_PROCESSES],
    remote_access_tools: ['anydesk', 'rustdesk', 'teamviewer'],
  },
};

const stored: ApiDevicePosture = {
  id: 7,
  name: 'Enterprise',
  description: null,
  min_desktop_client_version: null,
  min_mobile_client_version: null,
  allow_prerelease_client: false,
  locations: [],
  forbidden_processes: ['anydesk', 'chisel', 'ngrok', 'rustdesk', 'teamviewer'],
  trusted_root_sha256: [ROOT],
  os_rules: [
    {
      os_type: 'windows',
      min_os_version: null,
      disk_encryption_required: null,
      firewall_required: null,
      screen_lock_required: null,
      antivirus_required: null,
      ad_domain_joined_required: true,
      windows_security_update_max_age: null,
      required_edr_agents: ['crowdstrike_falcon', 'osquery'],
      trust_anchor_required: true,
      mdm_enrolled_required: true,
      mdm_server_host: 'enrollment.manage.microsoft.com',
      client_integrity_required: true,
      no_debugger_required: true,
      ip_forwarding_disabled_required: true,
      ad_domain_name: 'corp.example.com',
    },
    {
      os_type: 'ios',
      min_os_version: null,
      screen_lock_required: null,
      disk_encryption_required: null,
      mdm_enrolled_required: true,
    },
    {
      os_type: 'android',
      min_os_version: null,
      device_integrity_required: null,
      android_security_patch_level_max_age: null,
      screen_lock_required: null,
      disk_encryption_required: null,
      mdm_enrolled_required: true,
      developer_mode_disabled_required: true,
    },
  ],
};

describe('enterprise probe form mapping', () => {
  it('round-trips the watchlist, root CAs and every probe', () => {
    const form = postureToForm(stored, catalog);
    expect(form.watchlist_enabled).toBe(true);
    expect(form.block_remote_tools).toBe(true);
    expect(form.forbidden_processes).toBe('chisel, ngrok');
    expect(form.trusted_roots).toBe(ROOT);
    expect([...form.windows_edr]).toEqual(['crowdstrike_falcon', 'osquery']);
    expect(form.windows_mdm_host).toBe('enrollment.manage.microsoft.com');
    expect(form.windows_domain_name).toBe('corp.example.com');
    expect(form.ios_mdm).toBe(true);
    expect(form.android_developer_off).toBe(true);
    expect(formSchema.safeParse(form).success).toBe(true);

    const request = formToRequest(form);
    expect(request.forbidden_processes).toEqual(stored.forbidden_processes);
    expect(request.trusted_root_sha256).toEqual([ROOT]);
    expect(request.os_rules).toEqual(stored.os_rules);
  });

  it('starts with the default watchlist and adds the remote-management group', () => {
    const form = emptyForm();
    form.name = 'New';
    expect(splitList(form.forbidden_processes)).toEqual([...DEFAULT_FORBIDDEN_PROCESSES]);
    // Off: nothing is stored.
    expect(formToRequest(form).forbidden_processes).toEqual([]);

    form.watchlist_enabled = true;
    form.forbidden_processes = 'NGROK.exe\nchisel, ngrok';
    form.block_remote_tools = true;
    expect(formToRequest(form).forbidden_processes).toEqual([
      'anydesk',
      'chisel',
      'ngrok',
      'rustdesk',
      'teamviewer',
    ]);
  });

  it('sends a server or domain only with its check, and checks that are on', () => {
    const form = emptyForm();
    form.name = 'New';
    form.macos = true;
    form.macos_mdm_host = 'mdm.example.com';
    form.macos_domain_name = 'corp.example.com';
    form.macos_no_forwarding = true;
    const macos = formToRequest(form).os_rules[0];
    expect(macos).toMatchObject({ ip_forwarding_disabled_required: true });
    expect(macos).not.toHaveProperty('mdm_server_host');
    expect(macos).not.toHaveProperty('ad_domain_name');
    expect(macos).not.toHaveProperty('required_edr_agents');
  });

  it('canonicalises thumbprints', () => {
    expect(canonicalThumbprint(`${'AB:'.repeat(31)}AB`)).toBe(ROOT);
    expect(canonicalThumbprint('abc')).toBeNull();
    const form = emptyForm();
    form.name = 'x';
    form.trusted_roots = `${'AB '.repeat(31)}AB\n${ROOT}`;
    expect(formToRequest(form).trusted_root_sha256).toEqual([ROOT]);
  });

  it('rejects bad process names, thumbprints, hosts and domains', () => {
    const issues = (change: (form: ReturnType<typeof emptyForm>) => void) => {
      const form = emptyForm();
      form.name = 'x';
      change(form);
      const result = formSchema.safeParse(form);
      return result.success
        ? []
        : result.error.issues.map((issue) => issue.path.join('.'));
    };
    expect(
      issues((f) => {
        f.watchlist_enabled = true;
        f.forbidden_processes = '/usr/bin/ngrok';
      }),
    ).toEqual(['forbidden_processes']);
    expect(
      issues((f) => {
        f.watchlist_enabled = true;
        f.forbidden_processes = '';
      }),
    ).toEqual(['forbidden_processes']);
    expect(
      issues((f) => {
        f.trusted_roots = 'not a thumbprint';
      }),
    ).toEqual(['trusted_roots']);
    // A root CA check without any thumbprint.
    expect(
      issues((f) => {
        f.linux = true;
        f.linux_root_ca = true;
      }),
    ).toEqual(['trusted_roots']);
    expect(
      issues((f) => {
        f.windows = true;
        f.windows_mdm = true;
        f.windows_mdm_host = 'not a host!';
        f.windows_domain = true;
        f.windows_domain_name = 'corp';
      }),
    ).toEqual(['windows_mdm_host', 'windows_domain_name']);
    // The default watchlist itself is valid.
    expect(
      issues((f) => {
        f.watchlist_enabled = true;
      }),
    ).toEqual([]);
  });
});

const renderModal = () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <CEPostureCheckModal locations={[]} versions={catalog} />
    </QueryClientProvider>,
  );
};

describe('enterprise probe controls in the modal', () => {
  it('shows the stored probes and reveals the watchlist list', async () => {
    renderModal();
    await act(async () => {
      openModal(ModalName.CEPostureCheck, { posture: stored });
    });

    // Windows offers the desktop agents (not the Linux-only one), stored ones ticked.
    const agents = await screen.findAllByTestId('field-windows_edr');
    expect(agents.map((agent) => agent.textContent)).toEqual([
      'CrowdStrike Falcon',
      'osquery',
    ]);
    expect(agents.every((agent) => agent.getAttribute('data-active') === 'true')).toBe(
      true,
    );
    expect(screen.getByTestId('field-windows_mdm_host')).toHaveValue(
      'enrollment.manage.microsoft.com',
    );
    expect(screen.getByTestId('field-windows_domain_name')).toHaveValue(
      'corp.example.com',
    );
    expect(screen.getByTestId('field-windows_no_forwarding')).toHaveAttribute(
      'data-active',
      'true',
    );
    expect(screen.getByTestId('field-ios_mdm')).toHaveAttribute('data-active', 'true');
    expect(screen.getByTestId('field-android_developer_off')).toHaveAttribute(
      'data-active',
      'true',
    );
    expect(screen.getByDisplayValue('chisel, ngrok')).toBeInTheDocument();
    expect(screen.getByTestId('field-block_remote_tools')).toHaveAttribute(
      'data-active',
      'true',
    );
    expect(screen.getByDisplayValue(ROOT)).toBeInTheDocument();

    // Turning management off hides the server input.
    fireEvent.click(screen.getByTestId('field-windows_mdm'));
    expect(screen.queryByTestId('field-windows_mdm_host')).toBeNull();
  });

  it('a new policy shows the default watchlist when it is turned on', async () => {
    renderModal();
    await act(async () => {
      openModal(ModalName.CEPostureCheck, {});
    });
    expect(screen.queryByTestId('field-block_remote_tools')).toBeNull();
    fireEvent.click(await screen.findByText('Block forbidden processes'));
    expect(
      await screen.findByDisplayValue(DEFAULT_FORBIDDEN_PROCESSES.join(', ')),
    ).toBeInTheDocument();
    expect(screen.getByTestId('field-block_remote_tools')).toHaveAttribute(
      'data-active',
      'false',
    );
  });
});

describe('enterprise probe facts', () => {
  it('lists reported probes for current clients only', () => {
    const rows = factRows({
      os: 'linux',
      facts_revision: 3,
      edr_agents: [
        { id: 'osquery', running: true, vendor_signed: true },
        { id: 'crowdstrike_falcon', running: true, vendor_signed: false },
        { id: 'wazuh', running: false },
      ],
      process_watchlist_checked: true,
      forbidden_processes: [{ name: 'ngrok', path: '/tmp/ngrok' }],
      mdm_enrolled: true,
      mdm_server_host: 'fleet.example.com',
      ip_forwarding_enabled: true,
      domain_name: 'corp.example.com',
    });
    const byLabel = Object.fromEntries(rows.map((row) => [row.label, row.value]));
    expect(byLabel['EDR agents running']).toBe(
      'osquery, crowdstrike_falcon (signature not verified)',
    );
    expect(byLabel['Forbidden processes running']).toBe('ngrok');
    expect(byLabel['Device management']).toBe('Yes (fleet.example.com)');
    expect(byLabel['IP forwarding']).toBe('Yes');
    expect(byLabel['XGuard client unmodified']).toBe('Unknown');
    expect(byLabel['Directory domain']).toBe('corp.example.com');
    expect(byLabel).not.toHaveProperty('Corporate root CAs found');

    const android = factRows({ os: 'android', facts_revision: 3, adb_enabled: true });
    expect(android.find((row) => row.label === 'USB debugging')?.value).toBe('Yes');
    const old = factRows({ os: 'linux', facts_revision: 2 });
    expect(old.map((row) => row.label)).not.toContain('IP forwarding');
  });
});
