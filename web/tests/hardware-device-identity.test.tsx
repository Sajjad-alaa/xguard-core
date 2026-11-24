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
    expect(screen.getByText('Verified')).toBeInTheDocument();
    expect(screen.getByTitle(fingerprint)).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('revoke-device-hwkey'));
    expect(opened).toHaveLength(1);

    sub.unsubscribe();
    spy.mockRestore();
  });
});
