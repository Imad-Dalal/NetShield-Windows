import { useState, useEffect, useCallback, useMemo } from 'react';
import {
  getAlerts,
  getBlacklist,
  getDashboardOverview,
  getTrafficHistory,
  getSystemStatus,
  resolveAlert,
  blockIp,
  unblockIp,
  exportAlertsJson,
  exportAlertsCsv,
} from '../api/netshield';
import { useWebSocket } from './useWebSocket';

const EMPTY_OVERVIEW = {
  totalAlerts: undefined,
  unresolvedAlerts: undefined,
  blockedIps: undefined,
  packetsLast24h: undefined,
  captureRunning: false,
  simulationRunning: false,
  analysisWindowSize: 0,
  alertsByType: {},
  alertsBySeverity: {},
};

function normalizeOverview(raw) {
  console.log('[NetShield] Overview response:', raw);
  if (!raw) return EMPTY_OVERVIEW;
  return {
    totalAlerts:       Number(raw.totalAlerts       ?? raw.total_alerts       ?? 0),
    unresolvedAlerts:  Number(raw.unresolvedAlerts  ?? raw.unresolved_alerts  ?? 0),
    blockedIps:        Number(raw.blockedIps        ?? raw.activeBlacklist    ?? raw.blocked_ips ?? 0),
    packetsLast24h:    Number(raw.packetsLast24h    ?? raw.packetsLastHour    ?? raw.packets_last_24h ?? 0),
    captureRunning:    Boolean(raw.captureRunning   ?? raw.capture_running    ?? false),
    simulationRunning: Boolean(raw.simulationRunning ?? raw.simulation_running ?? false),
    analysisWindowSize:Number(raw.analysisWindowSize ?? raw.slidingWindowSize ?? 0),
    alertsByType:      raw.alertsByType    ?? {},
    alertsBySeverity:  raw.alertsBySeverity ?? {},
  };
}

function normalizeStatus(raw) {
  console.log('[NetShield] Status response:', raw);
  if (!raw) return null;
  return {
    captureRunning:       Boolean(raw.captureRunning       ?? raw.capture_running       ?? false),
    simulationRunning:    Boolean(raw.simulationRunning    ?? raw.simulation_running    ?? false),
    totalPacketsCaptured: Number(raw.totalPacketsCaptured  ?? raw.total_packets_captured ?? raw.totalPacketsCaptured ?? 0),
    analysisWindowSize:   Number(raw.analysisWindowSize    ?? raw.slidingWindowPackets   ?? 0),
    queueSize:            Number(raw.queueSize             ?? 0),
    memoryUsedMb:         Number(raw.memoryUsedMb          ?? 0),
    memoryTotalMb:        Number(raw.memoryTotalMb         ?? 0),
    uptime:               raw.uptime ?? '--',
  };
}

function normalizeTraffic(raw) {
  if (!raw || !Array.isArray(raw)) return [];
  return raw.map((t) => ({
    recordedAt: t.recordedAt || t.endTime || new Date().toISOString(),
    packetsPerSec: t.packetsPerSec || t.totalPackets || 0,
    tcpCount: t.tcpCount || t.tcpPackets || 0,
    bytesPerSec: t.bytesPerSec || t.totalBytes || 0,
  }));
}

function normalizeAlerts(raw) {
  console.log('[NetShield] Alerts response:', raw);
  if (!raw) return [];
  const arr = raw.content || raw;
  const result = Array.isArray(arr) ? arr : [];
  console.log('[NetShield] Alerts count:', result.length);
  return result;
}

export function useDashboard() {
  const { liveAlerts, liveTraffic: wsTraffic, connected } = useWebSocket();
  const [alerts, setAlerts] = useState([]);
  const [blacklist, setBlacklist] = useState([]);
  const [overview, setOverview] = useState(EMPTY_OVERVIEW);
  const [trafficHistory, setTrafficHistory] = useState([]);
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(false);
  const [loading, setLoading] = useState(true);
  const [simRunning, setSimRunning] = useState(false);

  useEffect(() => {
    fetch('http://localhost:8080/api/simulate/status')
        .then(r => r.json())
        .then(d => setSimRunning(d.running))
        .catch(() => {});
  }, []);

  const toggleSimulation = async () => {
    const endpoint = simRunning
        ? 'http://localhost:8080/api/simulate/stop'
        : 'http://localhost:8080/api/simulate/start';
    try {
      const res = await fetch(endpoint, { method: 'POST' });
      const data = await res.json();
      setSimRunning(data.running);
    } catch (e) {
      console.error('Toggle failed', e);
    }
  };

  const fetchData = useCallback(async () => {
    console.log('[NetShield] Fetching overview...');
    console.log('[NetShield] Fetching status...');
    console.log('[NetShield] Fetching alerts...');
    console.log('[NetShield] Fetching blacklist...');
    console.log('[NetShield] Fetching traffic history...');

    const results = await Promise.allSettled([
      getAlerts(),
      getBlacklist(),
      getDashboardOverview(),
      getTrafficHistory(),
      getSystemStatus(),
    ]);

    if (results[0].status === 'fulfilled') {
      console.log('[NetShield] Alerts fetch succeeded');
      setAlerts(normalizeAlerts(results[0].value));
    } else {
      console.error('[NetShield] Alerts fetch failed:', results[0].reason);
    }

    if (results[1].status === 'fulfilled') {
      console.log('[NetShield] Blacklist fetch succeeded, count:', results[1].value?.length ?? 0);
      setBlacklist(results[1].value);
    } else {
      console.error('[NetShield] Blacklist fetch failed:', results[1].reason);
    }

    if (results[2].status === 'fulfilled') {
      console.log('[NetShield] Overview fetch succeeded');
      setOverview(normalizeOverview(results[2].value));
    } else {
      console.error('[NetShield] Overview fetch failed:', results[2].reason);
    }

    if (results[3].status === 'fulfilled') {
      console.log('[NetShield] Traffic fetch succeeded');
      setTrafficHistory(normalizeTraffic(results[3].value));
    } else {
      console.error('[NetShield] Traffic fetch failed:', results[3].reason);
    }

    if (results[4].status === 'fulfilled') {
      console.log('[NetShield] Status fetch succeeded');
      setStatus(normalizeStatus(results[4].value));
    } else {
      console.error('[NetShield] Status fetch failed:', results[4].reason);
    }

    const anySuccess = results.some(r => r.status === 'fulfilled');
    setError(!anySuccess);
    setLoading(false);
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 30000);
    return () => clearInterval(interval);
  }, [fetchData]);

  const mergedAlerts = useMemo(() => {
    const liveIds = new Set(liveAlerts.map((a) => a.id));
    const restAlerts = alerts.filter((a) => !liveIds.has(a.id));
    return [...liveAlerts, ...restAlerts]
      .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
      .slice(0, 5);
  }, [alerts, liveAlerts]);

  const mergedTraffic = useMemo(() => {
    const combined = [...trafficHistory, ...wsTraffic];
    const seen = new Set();
    return combined
      .filter((t) => {
        const key = t.recordedAt || t.timestamp;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      })
      .slice(-60)
      .map((t) => ({
        recordedAt: t.recordedAt || new Date(t.timestamp).toISOString(),
        packetsPerSec: t.packetsPerSec || 0,
        tcpCount: t.tcpCount || 0,
        bytesPerSec: t.bytesPerSec || 0,
      }));
  }, [trafficHistory, wsTraffic]);

  const handleResolve = async (id) => {
    try {
      await resolveAlert(id);
      setAlerts((prev) => prev.map((a) => (a.id === id ? { ...a, resolved: true } : a)));
    } catch (e) {
      console.error('Failed to resolve alert:', e);
    }
  };

  const handleBlock = async (ip, reason) => {
    try {
      await blockIp(ip, reason);
      setBlacklist((prev) => [
        ...prev,
        { id: Date.now(), ipAddress: ip, reason, blockedAt: new Date().toISOString(), isActive: true },
      ]);
    } catch (e) {
      console.error('Failed to block IP:', e);
    }
  };

  const handleUnblock = async (id) => {
    try {
      await unblockIp(id);
      setBlacklist((prev) => prev.filter((b) => b.id !== id));
    } catch (e) {
      console.error('Failed to unblock IP:', e);
    }
  };

  const handleExportJson = async () => {
    const res = await exportAlertsJson();
    const url = URL.createObjectURL(res.data);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'alerts.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportCsv = async () => {
    const res = await exportAlertsCsv();
    const url = URL.createObjectURL(res.data);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'alerts.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return {
    alerts: mergedAlerts,
    blacklist,
    overview,
    traffic: mergedTraffic,
    status,
    connected,
    error,
    loading,
    simRunning,
    toggleSimulation,
    handleResolve,
    handleBlock,
    handleUnblock,
    handleExportJson,
    handleExportCsv,
  };
}
