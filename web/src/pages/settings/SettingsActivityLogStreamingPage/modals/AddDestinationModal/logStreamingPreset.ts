import { Subject } from 'rxjs';
import type { ActivityLogStreamTypeValue } from '../../../../../shared/api/types';

export const logStreamingPresetSubject = new Subject<ActivityLogStreamTypeValue>();

export function openLogStreamingPreset(destination: ActivityLogStreamTypeValue) {
  const activeElement = document.activeElement as HTMLElement | null;
  activeElement?.blur();
  logStreamingPresetSubject.next(destination);
}
