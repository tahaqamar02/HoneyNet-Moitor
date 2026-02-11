import axios from 'axios';

// API base URL - uses proxy in development
const API_BASE = '/api';

// Create axios instance with defaults
const api = axios.create({
  baseURL: API_BASE,
  timeout: 10000,
  headers: {
    'Content-Type': 'application/json'
  }
});

// Response interceptor for error handling
api.interceptors.response.use(
  response => response.data,
  error => {
    console.error('API Error:', error);
    throw error;
  }
);

// =============================================================================
// Statistics API
// =============================================================================

export const getStatsOverview = async () => {
  return api.get('/stats/overview');
};

export const getHoneypotStats = async () => {
  return api.get('/stats/honeypots');
};

export const getAttackTimeline = async (hours = 24) => {
  return api.get(`/stats/timeline?hours=${hours}`);
};

export const getGeoStats = async () => {
  return api.get('/stats/geo');
};

// =============================================================================
// Attacks API
// =============================================================================

export const getRecentAttacks = async (limit = 50, protocol = null, nodeId = null) => {
  let url = `/attacks/recent?limit=${limit}`;
  if (protocol) url += `&protocol=${protocol}`;
  if (nodeId) url += `&node_id=${nodeId}`;
  return api.get(url);
};

export const getAttackDetail = async (attackId) => {
  return api.get(`/attacks/${attackId}`);
};

// =============================================================================
// IOCs API
// =============================================================================

export const getIOCs = async (type = null, limit = 100, minRisk = 0) => {
  let url = `/iocs?limit=${limit}&min_risk=${minRisk}`;
  if (type) url += `&ioc_type=${type}`;
  return api.get(url);
};

// =============================================================================
// Patterns API
// =============================================================================

export const getPatterns = async (type = null, limit = 50) => {
  let url = `/patterns?limit=${limit}`;
  if (type) url += `&pattern_type=${type}`;
  return api.get(url);
};

// =============================================================================
// Top Attackers API
// =============================================================================

export const getTopIPs = async (limit = 20, period = 'all') => {
  return api.get(`/top-ips?limit=${limit}&period=${period}`);
};

export const getIPDetail = async (ipAddress) => {
  return api.get(`/ip/${ipAddress}`);
};

// =============================================================================
// Health Check
// =============================================================================

export const checkHealth = async () => {
  return api.get('/health');
};

export default api;
