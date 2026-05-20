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

function normalizeOverview(raw) {
  if (!raw) return null;
  return {
    totalAlerts: raw.totalAlerts ?? 0,
    unresolvedAlerts: raw.unresolvedAlerts ?? 0,
    blockedIps: raw.activeBlacklist ?? raw.blockedIps ?? 0,
    packetsLast24h: raw.packetsLastHour ?? raw.packetsLast24h ?? 0,
    captureRunning: raw.snifferRunning ?? raw.captureRunning ?? false,
  };
}

function normalizeStatus(raw) {
  if (!raw) return null;
  return {
    captureRunning: raw.snifferRunning ?? raw.captureRunning ?? false,
    totalPacketsCaptured: raw.slidingWindowPackets ?? raw.totalPacketsCaptured ?? 0,
    analysisWindowSize: raw.slidingWindowPackets ?? raw.analysisWindowSize ?? 0,
    memoryUsedMb: raw.memoryUsedMb ?? '-',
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
  if (!raw) return [];
  const arr = raw.content || raw;
  return Array.isArray(arr) ? arr : [];
}

export function useDashboard() {
  const { liveAlerts, liveTraffic: wsTraffic, connected } = useWebSocket();
  const [alerts, setAlerts] = useState([]);
  const [blacklist, setBlacklist] = useState([]);
  const [overview, setOverview] = useState(null);
  const [trafficHistory, setTrafficHistory] = useState([]);
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(false);
  const [loading, setLoading] = useState(true);

  const fetchData = useCallback(async () => {
    try {
      const [a, bl, ov, th, st] = await Promise.all([
        getAlerts(),
        getBlacklist(),
        getDashboardOverview(),
        getTrafficHistory(),
        getSystemStatus(),
      ]);
      setAlerts(normalizeAlerts(a));
      setBlacklist(bl);
      setOverview(normalizeOverview(ov));
      setTrafficHistory(normalizeTraffic(th));
      setStatus(normalizeStatus(st));
      setError(false);
      setLoading(false);
    } catch (e) {
      console.error('Backend unreachable:', e);
      setError(true);
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 30000);
    return () => clearInterval(interval);
  }, [fetchData]);

  const mergedAlerts = useMemo(() => {
    const liveIds = new Set(liveAlerts.map((a) => a.id));
    const restAlerts = alerts.filter((a) => !liveIds.has(a.id));
    return [...liveAlerts, ...restAlerts].sort(
      (a, b) => new Date(b.timestamp) - new Date(a.timestamp)
    );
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
    handleResolve,
    handleBlock,
    handleUnblock,
    handleExportJson,
    handleExportCsv,
  };
}
