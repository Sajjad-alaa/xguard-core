import '../src/app/day';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import {
  emptyForm,
  formToRequest,
  postureToForm,
} from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/form';
import api from '../src/shared/api/api';
import type { ApiDevicePosture, DevicePostureView } from '../src/shared/api/types';
import { DevicePostureContent } from '../src/shared/components/modals/DevicePostureModal/DevicePostureModal';
import { subscribeOpenModal } from '../src/shared/hooks/modalControls/modalsSubjects';
import { ModalName } from '../src/shared/hooks/modalControls/modalTypes';
import { hardwareKeyBackingLabel } from '../src/shared/utils/hardwareKey';

describe('hardware device identity UI', () => {
  it('round-trips hardware_key_min_backing per OS', () => {
    const form = emptyForm();
    form.name = 'Hardware Locked';
    form.windows = true;
    form.windows_hardware_key = 'tpm';
    form.macos = true;
    form.macos_hardware_key = 'secure_enclave';
    form.android = true;
    form.android_hardware_key = 'strongbox';

    const request = formToRequest(form);
    expect(request.os_rules).toEqual([
      expect.objectContaining({ os_type: 'windows', hardware_key_min_backing: 'tpm' }),
      expect.objectContaining({
        os_type: 'macos',
        hardware_key_min_backing: 'secure_enclave',
      }),
      expect.objectContaining({
        os_type: 'android',
        hardware_key_min_backing: 'strongbox',
      }),
    ]);

    const parsed = postureToForm({
      ...request,
      id: 42,
      locations: [],
    } as ApiDevicePosture);
    expect(parsed.windows_hardware_key).toBe('tpm');
    expect(parsed.macos_hardware_key).toBe('secure_enclave');
    expect(parsed.android_hardware_key).toBe('strongbox');
    expect(parsed.android_hardware_key_attested).toBe(false);
    expect(request.os_rules[2]).not.toHaveProperty('hardware_key_attestation_required');
  });

  it('round-trips the verified attestation requirement only with a backing', () => {
    const form = emptyForm();
    form.name = 'Attested';
    form.android = true;
    form.android_hardware_key = 'tee';
    form.android_hardware_key_attested = true;
    // Without a backing the requirement is not sent (the server would refuse it).
    form.linux = true;
    form.linux_hardware_key_attested = true;

    const request = formToRequest(form);
    expect(request.os_rules).toEqual([
      expect.objectContaining({ os_type: 'linux' }),
      expect.objectContaining({
        os_type: 'android',
        hardware_key_min_backing: 'tee',
        hardware_key_attestation_required: true,
      }),
    ]);
    expect(request.os_rules[0]).not.toHaveProperty('hardware_key_attestation_required');
    expect(request.os_rules[0]).not.toHaveProperty('hardware_key_min_backing');

    const parsed = postureToForm({
      ...request,
      id: 43,
      locations: [],
    } as ApiDevicePosture);
    expect(parsed.android_hardware_key).toBe('tee');
    expect(parsed.android_hardware_key_attested).toBe(true);
    expect(parsed.linux_hardware_key_attested).toBe(false);
  });

  it('never sends the attestation requirement for Windows or macOS', () => {
    const form = emptyForm();
    form.name = 'Desktop';
    form.windows = true;
    form.windows_hardware_key = 'tpm';
    form.windows_hardware_key_attested = true;
    form.macos = true;
    form.macos_hardware_key = 'secure_enclave';
    form.macos_hardware_key_attested = true;
    const request = formToRequest(form);
    for (const rule of request.os_rules) {
      expect(rule).toHaveProperty('hardware_key_min_backing');
      expect(rule).not.toHaveProperty('hardware_key_attestation_required');
    }
  });

  it('labels a backing without verified attestation as reported, not verified', () => {
    expect(
      hardwareKeyBackingLabel({ backing: 'tpm', attestation_status: 'reported' }),
    ).toBe('TPM 2.0 (reported, not verified)');
    expect(
      hardwareKeyBackingLabel({ backing: 'tee', attestation_status: 'failed' }),
    ).toBe('Android TEE (reported, not verified)');
    expect(
      hardwareKeyBackingLabel({ backing: 'strongbox', attestation_status: 'verified' }),
    ).toBe('Android StrongBox');
    expect(
      hardwareKeyBackingLabel({ backing: 'software', attestation_status: 'reported' }),
    ).toBe('Software (not hardware-backed)');
  });

  it('shows a reported TPM backing as not verified in the device view', async () => {
    const view: DevicePostureView = {
      device_id: 78,
      device_name: 'corp-laptop',
      snapshot: null,
      hardware_key: {
        fingerprint: 'cafebabe'.repeat(8),
        backing: 'tpm',
        attestation_status: 'reported',
        attestation_format: null,
        registered_at: '2026-11-24T12:00:00',
        last_verified_at: null,
        revoked_at: null,
      },
    };
    const spy = vi
      .spyOn(api.devicePosture, 'getDeviceSnapshot')
      .mockResolvedValue({ data: view } as never);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <DevicePostureContent deviceId={78} />
      </QueryClientProvider>,
    );
    await waitFor(() =>
      expect(screen.getByText('TPM 2.0 (reported, not verified)')).toBeInTheDocument(),
    );
    spy.mockRestore();
  });

  it('renders Hardware Identity section and triggers admin revoke', async () => {
    const fingerprint = 'deadbeef'.repeat(8);
    const view: DevicePostureView = {
      device_id: 77,
      device_name: 'corp-pixel',
      snapshot: null,
      hardware_key: {
        fingerprint,
        backing: 'strongbox',
        attestation_status: 'verified',
        attestation_format: 'android_key_attestation',
        registered_at: '2026-11-24T12:00:00',
        last_verified_at: '2026-11-24T12:05:00',
        revoked_at: null,
      },
    };
    const spy = vi
      .spyOn(api.devicePosture, 'getDeviceSnapshot')
      .mockResolvedValue({ data: view } as never);
    const opened: unknown[] = [];
    const sub = subscribeOpenModal(ModalName.ConfirmAction, (data) => opened.push(data));

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <DevicePostureContent deviceId={77} />
      </QueryClientProvider>,
    );

    await waitFor(() =>
      expect(screen.getByTestId('hardware-identity')).toBeInTheDocument(),
    );
    expect(screen.getByText('Android StrongBox')).toBeInTheDocument();
    expect(screen.getByText('android_key_attestation')).toBeInTheDocument();
    expect(screen.getByText('Verified')).toBeInTheDocument();
    expect(screen.getByTitle(fingerprint)).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('revoke-device-hwkey'));
    expect(opened).toHaveLength(1);

    sub.unsubscribe();
    spy.mockRestore();
  });
});
