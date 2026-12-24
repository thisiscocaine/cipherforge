(() => {
  const cfg = window.CIPHERFORGE || {};
  const base = String(cfg.API_BASE || '').replace(/\/$/, '');

  async function request(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.body !== undefined) headers.set('content-type', 'application/json');
    let res;
    try {
      res = await fetch(`${base}${path}`, {
        ...options,
        headers,
        credentials: 'include',
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
        cache: 'no-store',
        redirect: 'error',
      });
    } catch {
      throw new Error('API connection failed. Check the HTTPS API domain, CORS allow-list and cookie setup.');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status}).`);
    return data;
  }

  window.CFAPI = {
    base,
    get: (path) => request(path),
    post: (path, body = {}) => request(path, { method: 'POST', body }),
    patch: (path, body = {}) => request(path, { method: 'PATCH', body }),
    register: (body) => request('/api/register', { method: 'POST', body }),
    login: (body) => request('/api/login', { method: 'POST', body }),
    logout: async () => { try { await request('/api/logout', { method: 'POST', body: {} }); } catch (error) { throw error; } },
    recover: (body) => request('/api/recover', { method: 'POST', body }),
  };
})();
