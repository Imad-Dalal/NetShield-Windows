import axios from 'axios';

const API = axios.create({ baseURL: 'http://localhost:8080/api' });

const cache = {};
const CACHE_TTL = 60000;

function cachedFetch(key, fetchFn) {
  const entry = cache[key];
  if (entry && Date.now() - entry.ts < CACHE_TTL) {
    return Promise.resolve(entry.data);
  }
  return fetchFn().then(data => {
    cache[key] = { data, ts: Date.now() };
    return data;
  });
}

export const getAlerts = () => cachedFetch('alerts', () => API.get('/alerts').then(r => r.data));
export const getUnresolvedAlerts = () => API.get('/alerts/unresolved').then(r => r.data);
export const getRecentAlerts = (hours = 24) => API.get(`/alerts/recent?hours=${hours}`).then(r => r.data);
export const getAlertsBySeverity = (level) => API.get(`/alerts/severity/${level}`).then(r => r.data);
export const getAlertStats = () => API.get('/alerts/stats').then(r => r.data);
export const resolveAlert = (id) => API.post(`/alerts/${id}/resolve`);
export const exportAlertsJson = () => API.get('/alerts/export/json', { responseType: 'blob' });
export const exportAlertsCsv = () => API.get('/alerts/export/csv', { responseType: 'blob' });

export const getBlacklist = () => cachedFetch('blacklist', () => API.get('/blacklist').then(r => r.data));
export const blockIp = (ip, reason) => API.post('/blacklist', { ipAddress: ip, reason });
export const unblockIp = (id) => API.delete(`/blacklist/${id}`);

export const getDashboardOverview = () => cachedFetch('overview', () => API.get('/dashboard/overview').then(r => r.data));
export const getTrafficHistory = () => cachedFetch('traffic', () => API.get('/dashboard/traffic-history').then(r => r.data));
export const getSystemStatus = () => cachedFetch('status', () => API.get('/dashboard/status').then(r => r.data));

export const triggerSimulatedAlert = (body) => API.post('/simulate/alert', body);
