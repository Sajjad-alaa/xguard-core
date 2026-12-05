import axios from 'axios';
import qs from 'qs';
import { isReauthRequired, requestReauth } from '../components/ReauthModal/reauthStore';

function trimStrings<T>(value: T): T {
  if (typeof value === 'string') {
    return value.trim() as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.map(trimStrings) as unknown as T;
  }
  if (value !== null && typeof value === 'object') {
    const trimmed = {} as T;
    for (const key in value) {
      if (Object.hasOwn(value as object, key)) {
        if (SKIP_TRIM_KEYS.includes(key)) {
          trimmed[key] = value[key];
          continue;
        }
        trimmed[key] = trimStrings(
          (value as Record<string, unknown>)[key],
        ) as T[typeof key];
      }
    }
    return trimmed;
  }
  return value;
}

const TRIM_METHODS = ['post', 'patch', 'put'];

const SKIP_TRIM_KEYS = ['password', 'old_password', 'new_password'];

export const client = axios.create({
  baseURL: '/api/v1',
  headers: { 'Content-Type': 'application/json' },
  paramsSerializer: {
    serialize: (params) =>
      qs.stringify(params, {
        arrayFormat: 'repeat',
      }),
  },
});

const isBinaryPayload = (value: unknown): boolean =>
  (typeof Blob !== 'undefined' && value instanceof Blob) ||
  (typeof ArrayBuffer !== 'undefined' && value instanceof ArrayBuffer) ||
  ArrayBuffer.isView(value) ||
  (typeof FormData !== 'undefined' && value instanceof FormData);

client.interceptors.request.use((config) => {
  if (
    config.method &&
    TRIM_METHODS.includes(config.method.toLowerCase()) &&
    config.data !== null &&
    config.data !== undefined &&
    typeof config.data === 'object' &&
    !isBinaryPayload(config.data)
  ) {
    config.data = trimStrings(config.data);
  }
  return config;
});

// A change to the user's own sign-in factors may need a recent credential: ask for it, then
// retry the request once.
client.interceptors.response.use(undefined, async (error) => {
  const config = error?.config;
  if (config && !config._reauthRetried && isReauthRequired(error)) {
    if (await requestReauth()) {
      config._reauthRetried = true;
      return client(config);
    }
  }
  return Promise.reject(error);
});
