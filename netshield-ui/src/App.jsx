import { useState } from 'react';
import { useDashboard } from './hooks/useDashboard';
import StatCard from './components/StatCard';
import TrafficChart from './components/TrafficChart';
import ThreatMap from './components/ThreatMap';
import AlertsTable from './components/AlertsTable';
import BlacklistPanel from './components/BlacklistPanel';
import StatusPanel from './components/StatusPanel';
import './App.css';

export default function App() {
  const {
    alerts, blacklist, overview, traffic, status,
    connected, error, loading, simRunning, toggleSimulation,
    handleResolve, handleBlock, handleUnblock,
    handleExportJson, handleExportCsv,
  } = useDashboard();

  const [tab, setTab] = useState('alerts');

  return (
    <div className="app">
      {/* Header */}
      <header style={{
        display: 'flex', justifyContent: 'space-between', alignItems: 'center',
        padding: '16px 32px', borderBottom: '1px solid #334155',
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div style={{
            width: 10, height: 10, borderRadius: '50%',
            background: connected ? '#22c55e' : '#ef4444',
            boxShadow: `0 0 8px ${connected ? '#22c55e' : '#ef4444'}`,
          }} />
          <h1 style={{ margin: 0, color: '#e2e8f0', fontSize: 20 }}>NetShield</h1>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <button
            onClick={toggleSimulation}
            style={{
              padding: '7px 16px',
              background: simRunning ? '#dc2626' : '#16a34a',
              border: 'none',
              color: '#ffffff',
              borderRadius: '6px',
              cursor: 'pointer',
              fontSize: '13px',
              fontWeight: '500',
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              transition: 'background 0.2s'
            }}
          >
            <span style={{ fontSize: '10px' }}>
              {simRunning ? '⏹' : '▶'}
            </span>
            {simRunning ? 'stop simulation' : 'start simulation'}
          </button>
          {simRunning && (
            <span style={{
              width: '8px',
              height: '8px',
              borderRadius: '50%',
              background: '#16a34a',
              display: 'inline-block',
              animation: 'pulse 1.2s ease-in-out infinite'
            }} />
          )}
          <button onClick={handleExportJson} className="btn-export">Export JSON</button>
          <button onClick={handleExportCsv} className="btn-export">Export CSV</button>
        </div>
      </header>

      {/* Error Banner */}
      {error && (
        <div style={{
          background: 'rgba(239,68,68,0.1)', border: '1px solid #dc2626',
          color: '#fca5a5', padding: '10px 32px', fontSize: 13, textAlign: 'center',
        }}>
          Backend unreachable at :8080. Check that the Spring Boot server is running.
        </div>
      )}

      <div style={{ padding: 24 }}>
        {/* Stat Cards */}
        <div style={{ display: 'flex', gap: 16, marginBottom: 24, flexWrap: 'wrap' }}>
          <StatCard label="Total Alerts" value={overview?.totalAlerts ?? 0} accentColor="#3b82f6" loading={loading} />
          <StatCard label="Unresolved" value={overview?.unresolvedAlerts ?? 0} accentColor="#ef4444" loading={loading} />
          <StatCard label="Blocked IPs" value={overview?.blockedIps ?? 0} accentColor="#f59e0b" loading={loading} />
          <StatCard label="Packets (1h)" value={overview?.packetsLast24h ?? 0} accentColor="#10b981" loading={loading} />
        </div>

        {/* Charts Row */}
        <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 16, marginBottom: 24 }}>
          <TrafficChart data={traffic} />
          <ThreatMap alerts={alerts} />
        </div>

        {/* Tabs */}
        <div style={{ display: 'flex', gap: 4, marginBottom: 16 }}>
          {['alerts', 'blacklist', 'status'].map((t) => (
            <button
              key={t}
              onClick={() => setTab(t)}
              style={{
                background: tab === t ? '#334155' : 'transparent',
                border: '1px solid #334155', borderRadius: '8px 8px 0 0',
                padding: '8px 20px', color: tab === t ? '#e2e8f0' : '#64748b',
                cursor: 'pointer', fontSize: 13, fontWeight: 500, textTransform: 'capitalize',
              }}
            >{t}</button>
          ))}
        </div>

        {/* Tab Content */}
        {tab === 'alerts' && <AlertsTable alerts={alerts} onResolve={handleResolve} />}
        {tab === 'blacklist' && (
          <BlacklistPanel blacklist={blacklist} onBlock={handleBlock} onUnblock={handleUnblock} />
        )}
        {tab === 'status' && <StatusPanel status={status} connected={connected} simRunning={simRunning} />}
      </div>
    </div>
  );
}
