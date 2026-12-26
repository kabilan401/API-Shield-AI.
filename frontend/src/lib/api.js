/**
 * Live REST API client for APIShield AI FastAPI backend.
 * Uses Vite's dev proxy (/auth, /api, /health -> http://127.0.0.1:8000) by default.
 * Never hardcodes fake statistics or bypasses backend authentication.
 */

const TOKEN_STORAGE_KEY = 'apishield_access_token';
const USER_STORAGE_KEY = 'apishield_user_profile';
const BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');

export function getStoredToken() {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY);
}

export function getStoredUser() {
  try {
    const raw = sessionStorage.getItem(USER_STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function setAuthSession(token, user) {
  sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
}

export function clearAuthSession() {
  sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  sessionStorage.removeItem(USER_STORAGE_KEY);
}

let onUnauthorizedCallback = null;
export function setUnauthorizedHandler(fn) {
  onUnauthorizedCallback = fn;
}

function buildQuery(params = {}) {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      qs.set(key, String(value));
    }
  });
  const encoded = qs.toString();
  return encoded ? `?${encoded}` : '';
}

export async function apiRequest(path, { method = 'GET', body, params, auth = true } = {}) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (auth) {
    const token = getStoredToken();
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
  }

  const url = `${BASE_URL}${path}${buildQuery(params)}`;
  let response;
  try {
    response = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error(
      'Unable to reach the APIShield AI backend. Confirm FastAPI is running on http://127.0.0.1:8000.'
    );
  }

  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { detail: text };
    }
  }

  if (response.status === 401 && auth && onUnauthorizedCallback) {
    onUnauthorizedCallback();
  }

  if (!response.ok) {
    let detail =
      data?.detail ||
      (Array.isArray(data?.errors) ? data.errors.map((e) => e.message).join('; ') : null);
    if (!detail && response.status >= 500 && !text) {
      detail =
        'Backend API server is unreachable (port 8000). Start FastAPI (or run .\\start_apishield.ps1) and retry.';
    }
    if (!detail) {
      detail = `Request failed with HTTP ${response.status}`;
    }
    const err = new Error(detail);
    err.status = response.status;
    err.data = data;
    throw err;
  }

  return data;
}

export const api = {
  // Public & Auth
  health: () => apiRequest('/health', { auth: false }),
  register: (payload) => apiRequest('/auth/register', { method: 'POST', body: payload, auth: false }),
  login: (payload) => apiRequest('/auth/login', { method: 'POST', body: payload, auth: false }),
  me: () => apiRequest('/auth/me'),
  listUsers: (params) => apiRequest('/auth/users', { params }),
  updateUserRole: (id, role) =>
    apiRequest(`/auth/users/${id}/role`, { method: 'PATCH', body: { role } }),
  updateUserStatus: (id, is_active) =>
    apiRequest(`/auth/users/${id}/status`, { method: 'PATCH', body: { is_active } }),

  // Traffic
  getTraffic: (params) => apiRequest('/api/traffic', { params }),
  getTrafficSummary: (window_minutes = 60) =>
    apiRequest('/api/traffic/summary', { params: { window_minutes } }),

  // Inventory
  getInventory: (params) => apiRequest('/api/inventory', { params }),
  getEndpointDetail: (endpointId) => apiRequest(`/api/inventory/${endpointId}`),
  syncInventory: () => apiRequest('/api/inventory/sync', { method: 'POST' }),
  updateEndpoint: (endpointId, payload) =>
    apiRequest(`/api/inventory/${endpointId}`, { method: 'PATCH', body: payload }),

  // Threats & Rules
  getThreats: (params) => apiRequest('/api/threats', { params }),
  getThreatsSummary: (window_minutes = 60) =>
    apiRequest('/api/threats/summary', { params: { window_minutes } }),
  getRules: () => apiRequest('/api/threats/rules'),
  updateRule: (code, payload) =>
    apiRequest(`/api/threats/rules/${code}`, { method: 'PATCH', body: payload }),

  // Controlled security checks
  validateUrl: (url) => apiRequest('/api/security-checks/validate-url', { method: 'POST', body: { url } }),
  validateUpstream: (provider, payload) =>
    apiRequest('/api/security-checks/validate-upstream', { method: 'POST', body: { provider, payload } }),
  configAudit: () => apiRequest('/api/security-checks/config-audit'),

  // AI Anomaly
  getModelStatus: () => apiRequest('/api/ai/model-status'),
  analyzeAI: (payload) => apiRequest('/api/ai/analyze', { method: 'POST', body: payload }),
  trainModel: (payload) => apiRequest('/api/ai/train', { method: 'POST', body: payload }),
  getPredictions: (params) => apiRequest('/api/ai/predictions', { params }),

  // Risk
  getRiskSummary: (window_minutes = 60) =>
    apiRequest('/api/risk/summary', { params: { window_minutes } }),
  assessRisk: (source_ip, window_minutes = 60) =>
    apiRequest('/api/risk/assess', { params: { source_ip, window_minutes } }),

  // Prevention
  getBlockedIPs: (params) => apiRequest('/api/blocked-ips', { params }),
  blockIP: (payload) => apiRequest('/api/blocked-ips', { method: 'POST', body: payload }),
  unblockIP: (ip) => apiRequest(`/api/blocked-ips/${encodeURIComponent(ip)}`, { method: 'DELETE' }),
  getPreventionSettings: () => apiRequest('/api/prevention/settings'),
  updatePreventionSettings: (payload) =>
    apiRequest('/api/prevention/settings', { method: 'PATCH', body: payload }),

  // Incidents
  getIncidents: (params) => apiRequest('/api/incidents', { params }),
  getIncident: (id) => apiRequest(`/api/incidents/${encodeURIComponent(id)}`),
  updateIncident: (id, payload) =>
    apiRequest(`/api/incidents/${encodeURIComponent(id)}`, { method: 'PATCH', body: payload }),

  // Reports
  getReportsSummary: (window_minutes = 60) =>
    apiRequest('/api/reports/summary', { params: { window_minutes } }),
};
