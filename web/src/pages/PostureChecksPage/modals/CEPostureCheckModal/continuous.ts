import z from 'zod';
import { m } from '../../../../paraglide/messages';
import type { ApiDevicePosture, DevicePostureAction } from '../../../../shared/api/types';
import type { SelectOption } from '../../../../shared/xguard-ui/components/Select/types';

/**
 * "Continuous checking" settings of a posture policy: how often a connected device is
 * scanned, how many reports it may miss, and what happens when it stops complying.
 */

export const SCAN_INTERVALS = [1, 5, 15] as const;
export const DEFAULT_SCAN_INTERVAL = 5;
export const DEFAULT_GRACE_REPORTS = 2;
export const MAX_GRACE_REPORTS = 10;
export const GRACE_CHOICES = [1, 2, 3, 4, 5, 10] as const;
export const POSTURE_ACTIONS = ['alert', 'disconnect', 'quarantine'] as const;
export const DEFAULT_ACTION: DevicePostureAction = 'disconnect';

export type ContinuousFields = {
  scan_interval: number;
  grace_reports: number;
  action: DevicePostureAction;
};

export const continuousSchema = {
  scan_interval: z
    .number()
    .refine((value) => (SCAN_INTERVALS as readonly number[]).includes(value)),
  grace_reports: z
    .number()
    .int()
    .min(1, m.posture_continuous_error_grace({ max: MAX_GRACE_REPORTS }))
    .max(MAX_GRACE_REPORTS, m.posture_continuous_error_grace({ max: MAX_GRACE_REPORTS })),
  action: z.enum(POSTURE_ACTIONS),
};

export const continuousDefaults = (): ContinuousFields => ({
  scan_interval: DEFAULT_SCAN_INTERVAL,
  grace_reports: DEFAULT_GRACE_REPORTS,
  action: DEFAULT_ACTION,
});

/** The settings of a stored policy; missing values (older Core) fall back to the defaults. */
export const continuousFromPosture = (posture: ApiDevicePosture): ContinuousFields => ({
  scan_interval: posture.scan_interval ?? DEFAULT_SCAN_INTERVAL,
  grace_reports: posture.grace_reports ?? DEFAULT_GRACE_REPORTS,
  action: posture.action ?? DEFAULT_ACTION,
});

export const intervalOptions = (): SelectOption<number>[] =>
  SCAN_INTERVALS.map((minutes) => ({
    key: minutes,
    value: minutes,
    label: m.posture_continuous_interval_minutes({ minutes }),
  }));

/** The grace choices, plus a stored value that is not one of them. */
export const graceOptions = (current?: number): SelectOption<number>[] => {
  const values: number[] = [...GRACE_CHOICES];
  if (current !== undefined && !values.includes(current)) {
    values.push(current);
    values.sort((a, b) => a - b);
  }
  return values.map((count) => ({
    key: count,
    value: count,
    label: m.posture_continuous_grace_reports({ count }),
  }));
};

export const actionLabel = (action: DevicePostureAction): string => {
  switch (action) {
    case 'alert':
      return m.posture_continuous_action_alert();
    case 'disconnect':
      return m.posture_continuous_action_disconnect();
    case 'quarantine':
      return m.posture_continuous_action_quarantine();
  }
};

export const actionOptions = (): SelectOption<DevicePostureAction>[] =>
  POSTURE_ACTIONS.map((action) => ({
    key: action,
    value: action,
    label: actionLabel(action),
  }));
