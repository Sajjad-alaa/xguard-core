import { create } from 'zustand';

/**
 * Core answers `403 { code: "reauth_required" }` when a change to the user's own sign-in
 * factors needs a recent credential. The API client asks for one through this store and
 * retries the request once it was given.
 */
interface ReauthState {
  open: boolean;
  waiting: Array<(confirmed: boolean) => void>;
  settle: (confirmed: boolean) => void;
}

export const useReauthStore = create<ReauthState>((set, get) => ({
  open: false,
  waiting: [],
  settle: (confirmed) => {
    const waiting = get().waiting;
    set({ open: false, waiting: [] });
    for (const resolve of waiting) resolve(confirmed);
  },
}));

/** Opens the re-authentication prompt; resolves `true` once the user re-authenticated. */
export const requestReauth = (): Promise<boolean> =>
  new Promise((resolve) => {
    useReauthStore.setState((state) => ({
      open: true,
      waiting: [...state.waiting, resolve],
    }));
  });

export const isReauthRequired = (error: unknown): boolean => {
  const response = (error as { response?: { status?: number; data?: { code?: string } } })
    ?.response;
  return response?.status === 403 && response.data?.code === 'reauth_required';
};
