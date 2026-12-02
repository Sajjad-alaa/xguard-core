import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen } from '@testing-library/react';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { CEPostureCheckModal } from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/CEPostureCheckModal';
import type {
  ApiDevicePosture,
  DevicePostureVersionCatalog,
} from '../src/shared/api/types';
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

const catalog: DevicePostureVersionCatalog = {
  windows: [],
  macos: [],
  ios: [],
  android: [],
  linux_kernel: [],
};

const stored: ApiDevicePosture = {
  id: 9,
  name: 'Attested keys',
  description: null,
  min_desktop_client_version: null,
  min_mobile_client_version: null,
  allow_prerelease_client: false,
  locations: [],
  forbidden_processes: [],
  trusted_root_sha256: [],
  os_rules: [
    {
      os_type: 'windows',
      min_os_version: null,
      disk_encryption_required: null,
      firewall_required: null,
      screen_lock_required: null,
      antivirus_required: null,
      ad_domain_joined_required: null,
      windows_security_update_max_age: null,
      hardware_key_min_backing: 'tpm',
    },
    {
      os_type: 'linux',
      min_kernel_version: null,
      disk_encryption_required: null,
      firewall_required: null,
      screen_lock_required: null,
    },
    {
      os_type: 'android',
      min_os_version: null,
      device_integrity_required: null,
      android_security_patch_level_max_age: null,
      hardware_key_min_backing: 'tee',
      hardware_key_attestation_required: true,
    },
  ],
  scan_interval: 5,
  grace_reports: 2,
  action: 'disconnect',
};

describe('hardware key attestation controls in the posture modal', () => {
  it('offers the attestation requirement next to a minimum backing only', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <CEPostureCheckModal locations={[]} versions={catalog} />
      </QueryClientProvider>,
    );
    await act(async () => {
      openModal(ModalName.CEPostureCheck, { posture: stored });
    });

    expect(
      await screen.findByTestId('field-android_hardware_key_attested'),
    ).toHaveAttribute('data-active', 'true');
    // Core cannot verify a Windows key's attestation: the requirement is not offered (Core
    // refuses it), and the help says the backing is only reported.
    expect(screen.queryByTestId('field-windows_hardware_key_attested')).toBeNull();
    expect(
      screen.getByText(/Windows clients do not send a TPM attestation Core can verify/),
    ).toBeInTheDocument();
    // Linux has no minimum backing: no attestation option.
    expect(screen.queryByTestId('field-linux_hardware_key_attested')).toBeNull();
    // The help text explains verification support per OS accurately.
    expect(screen.getByText(/Core verifies Android Key Attestation/)).toBeInTheDocument();
  });

  it('offers the requirement where Core verifies attestation (Linux TPM2_Certify)', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const linuxTpm: ApiDevicePosture = {
      ...stored,
      id: 10,
      os_rules: [
        {
          os_type: 'linux',
          min_kernel_version: null,
          disk_encryption_required: null,
          firewall_required: null,
          screen_lock_required: null,
          hardware_key_min_backing: 'tpm',
          hardware_key_attestation_required: true,
        },
      ],
    };
    render(
      <QueryClientProvider client={client}>
        <CEPostureCheckModal locations={[]} versions={catalog} />
      </QueryClientProvider>,
    );
    await act(async () => {
      openModal(ModalName.CEPostureCheck, { posture: linuxTpm });
    });
    expect(
      await screen.findByTestId('field-linux_hardware_key_attested'),
    ).toHaveAttribute('data-active', 'true');
    expect(screen.getByText(/dedicated TPM AK CA/)).toBeInTheDocument();
  });
});
