/**
 * mobile/src/api/client.js
 * ----------------------------------------------------------------------------
 * HTTP client for the Express backend.
 *
 * Every call uses a RELATIVE API path ('/api/auth/login', '/api/threats/sync')
 * that is joined to ONE base address (src/config.js API_BASE_URL, or the
 * address the user typed in Settings > Server). Moving from local development
 * to production therefore only changes the base, never the paths.
 *
 * Features: timeout, JSON parsing, auth header, friendly error messages.
 * ----------------------------------------------------------------------------
 */
import { API_BASE_URL, REQUEST_TIMEOUT_MS } from '../config';
import { getApiBaseOverride, getAuth } from '../storage/storage';

/** ApiError – carries the HTTP status so callers can react (e.g. 401 -> sign out). */
export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

/** getBaseUrl() – user override if set, otherwise the build-time default. */
export async function getBaseUrl() {
  const override = await getApiBaseOverride();
  return (override || API_BASE_URL).replace(/\/+$/, '');
}

/**
 * apiRequest(path, {method, body, token, auth})
 * @param {string} path - relative path starting with /api/
 * @param {object} [opts]
 * @param {string} [opts.method='GET']
 * @param {object} [opts.body] - sent as JSON
 * @param {boolean} [opts.auth=true] - attach the saved login token
 * @returns {Promise<any>} parsed JSON response
 * @throws {ApiError} with a readable message
 */
export async function apiRequest(path, { method = 'GET', body, auth = true } = {}) {
  const base = await getBaseUrl();
  const headers = { Accept: 'application/json' };
  if (body) headers['Content-Type'] = 'application/json';
  if (auth) {
    const session = await getAuth();
    if (session && session.token) headers.Authorization = `Bearer ${session.token}`;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  let res;
  try {
    res = await fetch(base + path, { method, headers, body: body ? JSON.stringify(body) : undefined, signal: controller.signal });
  } catch (e) {
    throw new ApiError(
      e.name === 'AbortError'
        ? 'The server took too long to respond. Please try again.'
        : `Cannot reach the server at ${base}. Check your internet connection or the server address in Settings.`,
      0,
    );
  } finally {
    clearTimeout(timer);
  }

  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) throw new ApiError((data && data.error) || `Request failed (HTTP ${res.status})`, res.status);
  return data;
}

/* ---- Convenience wrappers for every endpoint the app uses ---- */
export const api = {
  health: () => apiRequest('/api/health', { auth: false }),
  login: (email, password) => apiRequest('/api/auth/login', { method: 'POST', body: { email, password }, auth: false }),
  register: (name, email, password) => apiRequest('/api/auth/register', { method: 'POST', body: { name, email, password }, auth: false }),
  me: () => apiRequest('/api/auth/me'),
  updateMe: (changes) => apiRequest('/api/auth/me', { method: 'PATCH', body: changes }),
  deleteAccount: () => apiRequest('/api/auth/me', { method: 'DELETE' }),
  registerDevice: (device) => apiRequest('/api/devices', { method: 'POST', body: device }),
  syncThreats: (deviceId, items) => apiRequest('/api/threats/sync', { method: 'POST', body: { deviceId, items } }),
  deleteServerHistory: () => apiRequest('/api/threats', { method: 'DELETE' }),
  analyze: (input) => apiRequest('/api/analyze', { method: 'POST', body: input }),
};
