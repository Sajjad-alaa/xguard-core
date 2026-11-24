import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, within } from '@testing-library/react';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { CEPostureCheckModal } from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/CEPostureCheckModal';
import {
  actionOptions,
  graceOptions,
  intervalOptions,
} from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/continuous';
import {
  emptyForm,
  formSchema,
  formToRequest,
  postureToForm,
} from '../src/pages/PostureChecksPage/modals/CEPostureCheckModal/form';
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

const posture: ApiDevicePosture = {
  id: 9,
  name: 'Strict',
  description: null,
  min_desktop_client_version: null,
  min_mobile_client_version: null,
  allow_prerelease_client: false,
  os_rules: [],
  locations: [],
  scan_interval: 1,
  grace_reports: 7,
  action: 'quarantine',
};

const versions: DevicePostureVersionCatalog = {
  windows: [],
  macos: [],
  ios: [],
  android: [],
  linux_kernel: [],
  desktop_client: [],
  mobile_client: [],
};

describe('continuous checking settings', () => {
  it('defaults to every 5 minutes, 2 missed reports, disconnect', () => {
    const form = emptyForm();
    expect(form.scan_interval).toBe(5);
    expect(form.grace_reports).toBe(2);
    expect(form.action).toBe('disconnect');
    const request = formToRequest({ ...form, name: 'P' });
    expect(request).toMatchObject({
      scan_interval: 5,
      grace_reports: 2,
      action: 'disconnect',
    });
  });

  it('round-trips stored settings', () => {
    const form = postureToForm(posture);
    expect(form.scan_interval).toBe(1);
    expect(form.grace_reports).toBe(7);
    expect(form.action).toBe('quarantine');
    expect(formSchema.safeParse(form).success).toBe(true);
    expect(formToRequest(form)).toMatchObject({
      scan_interval: 1,
      grace_reports: 7,
      action: 'quarantine',
    });
  });

  it('falls back to the defaults for a policy from an older Core', () => {
    const { scan_interval, grace_reports, action, ...older } = posture;
    const form = postureToForm(older as ApiDevicePosture);
    expect([form.scan_interval, form.grace_reports, form.action]).toEqual([
      5,
      2,
      'disconnect',
    ]);
  });

  it('rejects values Core refuses', () => {
    const valid = { ...emptyForm(), name: 'P' };
    expect(formSchema.safeParse(valid).success).toBe(true);
    for (const invalid of [
      { scan_interval: 2 },
      { scan_interval: 60 },
      { grace_reports: 0 },
      { grace_reports: 11 },
      { grace_reports: 1.5 },
      { action: 'reboot' },
    ]) {
      expect(
        formSchema.safeParse({ ...valid, ...invalid }).success,
        JSON.stringify(invalid),
      ).toBe(false);
    }
  });

  it('offers the choices and keeps a stored grace value', () => {
    expect(intervalOptions().map((option) => option.value)).toEqual([1, 5, 15]);
    expect(actionOptions().map((option) => option.value)).toEqual([
      'alert',
      'disconnect',
      'quarantine',
    ]);
    expect(graceOptions().map((option) => option.value)).toEqual([1, 2, 3, 4, 5, 10]);
    expect(graceOptions(7).map((option) => option.value)).toEqual([1, 2, 3, 4, 5, 7, 10]);
  });

  it('shows the section in the policy modal', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <CEPostureCheckModal locations={[]} versions={versions} />
      </QueryClientProvider>,
    );
    await act(async () => {
      openModal(ModalName.CEPostureCheck, { posture });
    });
    expect(await screen.findByText('Continuous checking')).toBeInTheDocument();
    expect(
      within(screen.getByTestId('field-scan_interval')).getByText('Every 1 minute(s)'),
    ).toBeInTheDocument();
    expect(
      within(screen.getByTestId('field-grace_reports')).getByText('7 report(s)'),
    ).toBeInTheDocument();
    expect(
      within(screen.getByTestId('field-action')).getByText(
        'Disconnect and quarantine until compliant',
      ),
    ).toBeInTheDocument();
  });
});
