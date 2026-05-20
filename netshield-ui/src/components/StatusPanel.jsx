export default function StatusPanel({ status, connected }) {
  if (!status) return <div style={{ color: '#64748b', padding: 24 }}>No status data available</div>;

  const rows = [
    ['Packet Capture', status.captureRunning ? 'Running' : 'Stopped', status.captureRunning ? '#22c55e' : '#ef4444'],
    ['WebSocket', connected ? 'Connected' : 'Disconnected', connected ? '#22c55e' : '#ef4444'],
    ['Analysis Window', `${status.analysisWindowSize?.toLocaleString() || 0} packets`, '#e2e8f0'],
  ];

  return (
    <div style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 12, padding: 20 }}>
      <h3 style={{ color: '#e2e8f0', margin: '0 0 16px', fontSize: 15 }}>System Status</h3>
      {rows.map(([label, value, color]) => (
        <div key={label} style={{
          display: 'flex', justifyContent: 'space-between', padding: '10px 0',
          borderBottom: '1px solid #334155',
        }}>
          <span style={{ color: '#94a3b8', fontSize: 13 }}>{label}</span>
          <span style={{ color, fontWeight: 600, fontSize: 13 }}>{value}</span>
        </div>
      ))}
    </div>
  );
}
