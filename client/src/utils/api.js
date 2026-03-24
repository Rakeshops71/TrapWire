import axios from 'axios';

const api = axios.create({ baseURL: '/api' });

api.interceptors.request.use(cfg => {
  const token = localStorage.getItem('tw_token');
  if (token) cfg.headers.Authorization = `Bearer ${token}`;
  return cfg;
});

api.interceptors.response.use(
  res => res,
  async err => {
    const originalConfig = err.config;
    
    // Do not attempt token refresh for auth endpoints to prevent infinite redirect loops on invalid credentials
    if (originalConfig.url && (originalConfig.url.includes('/auth/login') || originalConfig.url.includes('/auth/register'))) {
      return Promise.reject(err);
    }

    if (err.response?.status === 401 && !originalConfig._retry) {
      originalConfig._retry = true;
      const refresh = localStorage.getItem('tw_refresh');
      if (refresh) {
        try {
          const { data } = await axios.post('/api/auth/refresh', { refresh });
          localStorage.setItem('tw_token', data.token);
          originalConfig.headers.Authorization = `Bearer ${data.token}`;
          return api.request(originalConfig);
        } catch (_) {
          localStorage.clear();
          window.location.href = '/login';
        }
      }
    }
    return Promise.reject(err);
  }
);

export default api;
