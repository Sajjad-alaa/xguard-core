import type { AxiosAdapter } from 'axios';
import { afterEach, describe, expect, it } from 'vitest';
import api from '../src/shared/api/api';
import { client } from '../src/shared/api/api-client';

const originalAdapter = client.defaults.adapter;
afterEach(() => {
  client.defaults.adapter = originalAdapter;
});

describe('Geo-IP upload filename header', () => {
  it('percent-encodes names a header cannot carry', async () => {
    let header: unknown;
    const adapter: AxiosAdapter = (config) => {
      header = config.headers?.['X-GeoIP-Filename'];
      return Promise.resolve({
        config,
        status: 200,
        statusText: '',
        headers: {},
        data: {},
      });
    };
    client.defaults.adapter = adapter;
    // Before, a non-Latin-1 name made setRequestHeader throw and the upload failed.
    await api.devicePosture.uploadGeoIpDatabase(
      new ArrayBuffer(4),
      'GeoLite2–Город.mmdb',
    );
    expect(header).toBe(encodeURIComponent('GeoLite2–Город.mmdb'));
    expect(String(header)).toMatch(/^[\x20-\x7e]+$/);
  });
});
