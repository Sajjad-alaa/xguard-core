import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mockNavigate = vi.fn();

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    useNavigate: () => mockNavigate,
    Link: ({
      to,
      children,
      ...props
    }: {
      to?: string;
      children?: React.ReactNode;
      [key: string]: unknown;
    }) => (
      <a href={typeof to === 'string' ? to : '#'} {...props}>
        {children}
      </a>
    ),
  };
});

vi.mock('../src/shared/video-tutorials/resolved', () => ({
  useVideoTutorialsSections: () => [],
}));

import { CommandPalette } from '../src/shared/components/CommandPalette/CommandPalette';
import { LoginPage } from '../src/shared/components/LoginPage/LoginPage';
import { Navigation } from '../src/shared/components/Navigation/Navigation';
import { PageTopBar } from '../src/shared/components/PageTopBar/PageTopBar';
import { setAppTheme, useTheme } from '../src/shared/hooks/theme/useTheme';
import { NAV_COLLAPSED_STORAGE_KEY, useApp } from '../src/shared/hooks/useApp';
import { useAuth } from '../src/shared/hooks/useAuth';

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

const memoryStore = new Map<string, string>();
const memoryStorage: Storage = {
  get length() {
    return memoryStore.size;
  },
  clear: () => memoryStore.clear(),
  getItem: (key: string) => memoryStore.get(key) ?? null,
  key: (index: number) => Array.from(memoryStore.keys())[index] ?? null,
  removeItem: (key: string) => {
    memoryStore.delete(key);
  },
  setItem: (key: string, value: string) => {
    memoryStore.set(key, String(value));
  },
};

vi.stubGlobal('localStorage', memoryStorage);
Object.defineProperty(window, 'localStorage', {
  value: memoryStorage,
  configurable: true,
});

beforeEach(() => {
  mockNavigate.mockReset();
  memoryStorage.clear();
  setAppTheme('light');
  useApp.setState({
    navigationOpen: true,
    navigationCollapsed: false,
    commandPaletteOpen: false,
    appInfo: {
      external_openid_enabled: false,
      ldap_info: { ad: false, enabled: false },
      network_present: false,
      smtp_enabled: false,
      version: '2.2.0+abc123',
    },
  });
  useAuth.setState({
    isAdmin: true,
    isAuthenticated: true,
    user: {
      username: 'alice',
      email: 'alice@example.com',
      first_name: 'Alice',
      last_name: 'Admin',
      is_admin: true,
    } as never,
  });
});

describe('Enterprise UI shell & theme sync', () => {
  it('synchronizes useTheme across independent subscriber components', () => {
    const ReaderA = () => {
      const { theme } = useTheme();
      return <span data-testid="theme-a">{theme}</span>;
    };
    const ToggleB = () => {
      const { theme, changeTheme } = useTheme();
      return (
        <button
          type="button"
          data-testid="theme-b-btn"
          onClick={() => changeTheme(theme === 'dark' ? 'light' : 'dark')}
        >
          {theme}
        </button>
      );
    };

    render(
      <>
        <ReaderA />
        <ToggleB />
      </>,
    );

    expect(screen.getByTestId('theme-a')).toHaveTextContent('light');
    fireEvent.click(screen.getByTestId('theme-b-btn'));
    expect(screen.getByTestId('theme-a')).toHaveTextContent('dark');
    expect(document.documentElement.dataset.theme).toBe('dark');
  });

  it('collapses and expands Navigation rail and hides when non-admin', () => {
    const { rerender } = render(<Navigation />);

    expect(screen.getByLabelText('Primary navigation')).toBeInTheDocument();
    expect(screen.getByText('Enterprise')).toBeInTheDocument();
    expect(screen.getByText('v2.2.0')).toBeInTheDocument();

    const toggle = screen.getByTestId('nav-collapse-toggle');
    expect(toggle.querySelector('svg')).not.toBeNull();
    expect(toggle).toHaveAttribute('aria-label', 'Collapse sidebar');
    fireEvent.click(toggle);

    expect(useApp.getState().navigationCollapsed).toBe(true);
    expect(localStorage.getItem(NAV_COLLAPSED_STORAGE_KEY)).toBe('1');
    const expandedToggle = screen.getByTestId('nav-collapse-toggle');
    expect(expandedToggle).toHaveAttribute('aria-label', 'Expand sidebar');
    expect(expandedToggle.querySelector('svg')).not.toBeNull();
    expect(screen.queryByText('Enterprise')).not.toBeInTheDocument();

    useAuth.setState({ isAdmin: false });
    rerender(<Navigation />);
    expect(screen.queryByLabelText('Primary navigation')).not.toBeInTheDocument();
  });

  it('opens CommandPalette via Ctrl+K, filters commands, navigates, and closes on Escape', () => {
    render(<CommandPalette />);

    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument();

    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(screen.getByTestId('command-palette')).toBeInTheDocument();

    const search = screen.getByLabelText('Search commands');
    fireEvent.change(search, { target: { value: 'New Posture Check' } });
    fireEvent.keyDown(screen.getByTestId('command-palette'), { key: 'Enter' });

    expect(mockNavigate).toHaveBeenCalledWith({ to: '/posture-checks/new' });
    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument();

    fireEvent.keyDown(window, { key: 'k', metaKey: true });
    expect(screen.getByTestId('command-palette')).toBeInTheDocument();

    fireEvent.keyDown(screen.getByTestId('command-palette'), { key: 'Escape' });
    expect(screen.queryByTestId('command-palette')).not.toBeInTheDocument();
  });

  it('PageTopBar triggers CommandPalette and one-click theme toggle', () => {
    renderWithQuery(<PageTopBar title="Dashboard" navOpen />);

    expect(screen.getByText('Dashboard')).toBeInTheDocument();
    expect(screen.getByTestId('topbar-command-trigger')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('topbar-command-trigger'));
    expect(useApp.getState().commandPaletteOpen).toBe(true);

    fireEvent.click(screen.getByTestId('topbar-theme-toggle'));
    expect(document.documentElement.dataset.theme).toBe('dark');
  });

  it('renders redesigned Enterprise LoginPage showcase without legacy branding', () => {
    render(
      <LoginPage id="login-test">
        <h1>Sign in</h1>
      </LoginPage>,
    );

    expect(
      screen.getByText('Zero-Trust Network Access, Device-Aware.'),
    ).toBeInTheDocument();
    // No claims the product does not back up (TLS version, FIDO2 on every tunnel).
    expect(screen.queryByText(/TLS 1\.3/)).not.toBeInTheDocument();
    expect(screen.queryByText(/on every tunnel/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Hardware-Verified/)).not.toBeInTheDocument();
    expect(
      screen.getByText('XGuard Zero Trust • Enterprise Edition'),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/XGuard Enterprise • Zero-Trust Access Control/),
    ).toBeInTheDocument();
    expect(screen.queryByText(/Sp\. z o\.o\./)).not.toBeInTheDocument();
  });
});
