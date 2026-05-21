import { useState } from 'react';
import SeverityBadge from './SeverityBadge';

const TYPE_ICONS = {
  PORT_SCAN: "🔍",
  PING_DETECTED: "🏓",
};

export default function AlertsTable({ alerts, onResolve }) {
  const [filter, setFilter] = useState('ALL');

  const filtered = filter === 'ALL' ? alerts : alerts.filter((a) => a.severity === filter);

  return (
    <div style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 12, padding: 20 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <h3 style={{ color: '#e2e8f0', margin: 0, fontSize: 15 }}>Alerts</h3>
        <select
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          style={{
            background: '#0f172a', color: '#e2e8f0', border: '1px solid #334155',
            borderRadius: 6, padding: '6px 12px', fontSize: 13,
          }}
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
      </div>
      <div style={{ overflowX: 'auto' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
          <thead>
            <tr style={{ borderBottom: '1px solid #334155' }}>
              {['Time', 'Severity', 'Source IP', 'Ports', 'Description', 'Packets', 'Action'].map((h) => (
                <th key={h} style={{ textAlign: 'left', padding: '10px 12px', color: '#94a3b8', fontWeight: 500 }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.map((a) => (
              <tr key={a.id} style={{ borderBottom: '1px solid #1e293b', opacity: a.resolved ? 0.5 : 1 }}>
                <td style={{ padding: '10px 12px', color: '#e2e8f0', whiteSpace: 'nowrap' }}>
                  {new Date(a.timestamp).toLocaleTimeString()}
                </td>
                <td style={{ padding: '10px 12px' }}><SeverityBadge severity={a.severity} /></td>
                <td style={{ padding: '10px 12px', fontFamily: 'monospace', fontSize: '12px' }}>
                  {a.srcIp && a.srcIp.trim() !== ''
                    ? a.srcIp
                    : <span style={{ color: '#64748b', fontStyle: 'italic' }}>unknown</span>
                  }
                </td>
                <td style={{ padding: '10px 12px', color: '#e2e8f0' }}>{a.packetCount || a.distinct_ports_count || '-'}</td>
                <td style={{ padding: '10px 12px', color: '#94a3b8', maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{a.description}</td>
                <td style={{ padding: '10px 12px', color: '#e2e8f0' }}>{a.packetCount || '-'}</td>
                <td style={{ padding: '10px 12px' }}>
                  {!a.resolved && (
                    <button
                      onClick={() => onResolve(a.id)}
                      style={{
                        background: 'transparent', border: '1px solid #22c55e', color: '#22c55e',
                        borderRadius: 6, padding: '4px 12px', cursor: 'pointer', fontSize: 12,
                      }}
                    >Resolve</button>
                  )}
                  {a.resolved && <span style={{ color: '#22c55e', fontSize: 12 }}>Resolved</span>}
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={7} style={{ padding: 24, textAlign: 'center', color: '#64748b' }}>No alerts found</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
