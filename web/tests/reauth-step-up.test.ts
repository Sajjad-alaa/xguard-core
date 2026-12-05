import type { AxiosAdapter, InternalAxiosRequestConfig } from 'axios';
import { afterEach, describe, expect, it } from 'vitest';
import { client } from '../src/shared/api/api-client';
import { useReauthStore } from '../src/shared/components/ReauthModal/reauthStore';

const reply = (config: InternalAxiosRequestConfig, status: number, data: unknown) => {
  const response = { config, status, statusText: '', headers: {}, data };
  if (status >= 400) {
    return Promise.reject(Object.assign(new Error('failed'), { config, response }));
  }
  return Promise.resolve(response);
};

const originalAdapter = client.defaults.adapter;
afterEach(() => {
  client.defaults.adapter = originalAdapter;
  useReauthStore.setState({ open: false, waiting: [] });
});

describe('step-up re-authentication', () => {
  it('asks for a credential on reauth_required and retries the change once', async () => {
    const calls: string[] = [];
    let fresh = false;
    const adapter: AxiosAdapter = (config) => {
      calls.push(`${config.method} ${config.url}`);
      if (fresh) return reply(config, 200, {});
      return reply(config, 403, { msg: 'Confirm', code: 'reauth_required' });
    };
    client.defaults.adapter = adapter;

    const request = client.delete('/auth/mfa');
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(useReauthStore.getState().open).toBe(true);
    // The user re-authenticated in the prompt.
    fresh = true;
    useReauthStore.getState().settle(true);
    await expect(request).resolves.toMatchObject({ status: 200 });
    expect(calls).toEqual(['delete /auth/mfa', 'delete /auth/mfa']);
  });

  it('gives up when the prompt is cancelled', async () => {
    client.defaults.adapter = (config) =>
      reply(config, 403, { msg: 'Confirm', code: 'reauth_required' });
    const request = client.delete('/auth/mfa');
    await new Promise((resolve) => setTimeout(resolve, 0));
    useReauthStore.getState().settle(false);
    await expect(request).rejects.toMatchObject({ response: { status: 403 } });
  });

  it('leaves other errors alone', async () => {
    client.defaults.adapter = (config) => reply(config, 403, { msg: 'Forbidden' });
    await expect(client.delete('/auth/mfa')).rejects.toMatchObject({
      response: { status: 403 },
    });
    expect(useReauthStore.getState().open).toBe(false);
  });
});
