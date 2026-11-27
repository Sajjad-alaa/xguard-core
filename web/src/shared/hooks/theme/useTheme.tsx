import { useCallback } from 'react';
import { create } from 'zustand';
import type { ThemeKey } from './types';

const storageKey = 'dg-theme';

function readInitialTheme(): ThemeKey {
  if (typeof document !== 'undefined') {
    const attr = document.documentElement.dataset.theme;
    if (attr === 'dark' || attr === 'light') {
      return attr;
    }
  }
  return 'light';
}

interface ThemeStore {
  theme: ThemeKey;
}

export const useThemeStore = create<ThemeStore>(() => ({
  theme: readInitialTheme(),
}));

export function setAppTheme(newTheme: ThemeKey) {
  if (typeof document !== 'undefined') {
    document.documentElement.dataset.theme = newTheme;
  }
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(storageKey, newTheme);
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
  useThemeStore.setState({ theme: newTheme });
}

export const useTheme = () => {
  const theme = useThemeStore((s) => s.theme);

  const changeTheme = useCallback((newTheme: ThemeKey) => {
    setAppTheme(newTheme);
  }, []);

  return { changeTheme, theme };
};
