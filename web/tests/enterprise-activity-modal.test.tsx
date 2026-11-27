import fs from 'node:fs';
import path from 'node:path';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { modalsRootEl } = vi.hoisted(() => {
  if (!document.getElementById('root')) {
    const root = document.createElement('div');
    root.id = 'root';
    document.body.appendChild(root);
  }
  let modalsRoot = document.getElementById('modals-root');
  if (!modalsRoot) {
    modalsRoot = document.createElement('div');
    modalsRoot.id = 'modals-root';
    document.body.appendChild(modalsRoot);
  }
  return { modalsRootEl: modalsRoot };
});

vi.mock('../src/shared/api/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/shared/api/api')>();
  return {
    ...actual,
    default: {
      ...actual.default,
      activityLogStream: {
        ...actual.default.activityLogStream,
        getStreams: vi.fn().mockResolvedValue({ data: [] }),
        createStream: vi.fn().mockResolvedValue({ data: {} }),
        updateStream: vi.fn().mockResolvedValue({ data: {} }),
        deleteStream: vi.fn().mockResolvedValue({}),
      },
    },
  };
});

import { SettingsActivityLogStreamingPage } from '../src/pages/settings/SettingsActivityLogStreamingPage/SettingsActivityStreamingTab';

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

beforeEach(() => {
  modalsRootEl.innerHTML = '';
});

describe('Activity streaming modal & enterprise CSS stacking', () => {
  it('opens AddLogStreamingModal when clicking Add log streaming button and advances to form step', async () => {
    renderWithQuery(<SettingsActivityLogStreamingPage />);

    const addButton = await screen.findByTestId('add-activity-stream');
    fireEvent.click(addButton);

    const syslogOption = await screen.findByTestId('add-syslog');
    expect(syslogOption).toBeInTheDocument();
    expect(screen.getByTestId('add-http')).toBeInTheDocument();
    expect(screen.getByTestId('add-splunk')).toBeInTheDocument();

    fireEvent.click(syslogOption);
    expect(await screen.findByText('Add Syslog destination')).toBeInTheDocument();
    expect(screen.getByTestId('add-destination-submit')).toBeInTheDocument();
  });

  it('opens preset destination form when clicking a SIEM quick-start card', async () => {
    renderWithQuery(<SettingsActivityLogStreamingPage />);

    const splunkCard = await screen.findByTestId('quick-stream-splunk');
    fireEvent.click(splunkCard);

    expect(await screen.findByText('Add Splunk HEC destination')).toBeInTheDocument();
    expect(screen.getByTestId('add-destination-submit')).toBeInTheDocument();
  });

  it('does not trap fixed modal layers inside a 0px .modal-root containing block', () => {
    const scssPath = path.resolve(__dirname, '../src/shared/scss/enterprise.scss');
    const scss = fs.readFileSync(scssPath, 'utf8');
    expect(scss).not.toMatch(/#modals-root\s*>\s*\.modal-root\s*\{\s*backdrop-filter:/);
    expect(scss).toMatch(/& > \.backdrop\s*\{[^}]*backdrop-filter:\s*blur/s);
  });
});
