import { create } from 'zustand';
import type { ApplicationInfo, SettingsEssentials, WizardState } from '../api/types';

export const NAV_COLLAPSED_STORAGE_KEY = 'xg-nav-collapsed';

function readCollapsedPreference(): boolean {
  try {
    return (
      typeof window !== 'undefined' &&
      window.localStorage.getItem(NAV_COLLAPSED_STORAGE_KEY) === '1'
    );
  } catch {
    return false;
  }
}

type StoreValues = {
  navigationOpen: boolean;
  navigationCollapsed: boolean;
  commandPaletteOpen: boolean;
  appInfo: ApplicationInfo;
  settingsEssentials?: SettingsEssentials;
  wizardState?: WizardState;
};

type Store = StoreValues;

const defaults: StoreValues = {
  navigationOpen: true,
  navigationCollapsed: readCollapsedPreference(),
  commandPaletteOpen: false,
  appInfo: {
    external_openid_enabled: false,
    ldap_info: {
      ad: false,
      enabled: false,
    },
    network_present: false,
    smtp_enabled: false,
    version: null,
  },
  settingsEssentials: undefined,
  wizardState: undefined,
};

export const useApp = create<Store>(() => ({ ...defaults }));

export function toggleNavigationCollapsed() {
  const next = !useApp.getState().navigationCollapsed;
  try {
    if (typeof window !== 'undefined') {
      window.localStorage.setItem(NAV_COLLAPSED_STORAGE_KEY, next ? '1' : '0');
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
  useApp.setState({ navigationCollapsed: next });
}

export function setCommandPaletteOpen(open: boolean) {
  useApp.setState({ commandPaletteOpen: open });
}
