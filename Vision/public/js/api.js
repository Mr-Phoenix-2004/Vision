/**
 * VISION 2.0 Frontend API Client (Google Identity Services + HTTP-only Session Cookies + Cloudflare R2)
 */
window.VisionAPI = (() => {
  const BASE = '/api';

  async function request(path, options = {}) {
    const headers = {
      'X-Requested-With': 'VISION-App',
      ...(options.headers || {}),
    };
    if (!(options.body instanceof FormData) && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(`${BASE}${path}`, {
      credentials: 'include',
      ...options,
      headers,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  return {
    health: () => request('/health'),
    getAuthConfig: () => request('/auth/config'),
    googleLogin: (credential) => request('/auth/google', { method: 'POST', body: JSON.stringify({ credential }) }),
    me: () => request('/auth/me'),
    logout: () => request('/auth/logout', { method: 'POST' }),
    uploadFiles: (files) => {
      const fd = new FormData();
      files.forEach((f) => fd.append('files', f));
      return request('/uploads', { method: 'POST', body: fd });
    },
    createQR: (payload) => request('/qr', { method: 'POST', body: JSON.stringify(payload) }),
    listQRs: (params = {}) => request(`/qr?${new URLSearchParams(params).toString()}`),
    updateQR: (id, patch) => request(`/qr/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
    restoreQR: (id) => request(`/qr/${id}/restore`, { method: 'POST' }),
    swapDynamicContent: (id, payload) => request(`/qr/${id}/dynamic-content`, { method: 'PUT', body: JSON.stringify(payload) }),
    deleteQR: (id) => request(`/qr/${id}`, { method: 'DELETE' }),
    getRecipient: (slug) => request(`/v/${slug}`),
    unlockRecipient: (slug, password) => request(`/v/${slug}/unlock`, { method: 'POST', body: JSON.stringify({ password }) }),
    getAnalytics: () => request('/analytics/summary'),
  };
})();
