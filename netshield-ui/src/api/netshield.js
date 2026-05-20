import axios from 'axios';

const API = axios.create({ baseURL: 'http://localhost:8080/api' });

export const getAlerts = () => API.get('/alerts').then(r => r.data);
export const getUnresolvedAlerts = () => API.get('/alerts/unresolved').then(r => r.data);
export const getRecentAlerts = (hours = 24) => API.get(`/alerts/recent?hours=${hours}`).then(r => r.data);
export const getAlertsBySeverity = (level) => API.get(`/alerts/severity/${level}`).then(r => r.data);
export const getAlertStats = () => API.get('/alerts/stats').then(r => r.data);
export const resolveAlert = (id) => API.post(`/alerts/${id}/resolve`);
export const exportAlertsJson = () => API.get('/alerts/export/json', { responseType: 'blob' });
export const exportAlertsCsv = () => API.get('/alerts/export/csv', { responseType: 'blob' });

export const getBlacklist = () => API.get('/blacklist').then(r => r.data);
export const blockIp = (ip, reason) => API.post('/blacklist', { ipAddress: ip, reason });
export const unblockIp = (id) => API.delete(`/blacklist/${id}`);

export const getDashboardOverview = () => API.get('/dashboard/overview').then(r => r.data);
export const getTrafficHistory = () => API.get('/dashboard/traffic-history').then(r => r.data);
export const getSystemStatus = () => API.get('/dashboard/status').then(r => r.data);
