export default function StatusPanel({ status, connected, simRunning }) {
  const s = {
    captureRunning:       status?.captureRunning       ?? false,
    simulationRunning:    status?.simulationRunning    ?? simRunning ?? false,
    totalPacketsCaptured: status?.totalPacketsCaptured ?? 0,
    analysisWindowSize:   status?.analysisWindowSize   ?? 0,
    queueSize:            status?.queueSize            ?? 0,
    memoryUsedMb:         status?.memoryUsedMb         ?? 0,
    memoryTotalMb:        status?.memoryTotalMb        ?? 0,
    uptime:               status?.uptime               ?? '--',
  };

  const rows = [
    ['Packet Capture',      s.captureRunning    ? 'running' : 'stopped',   s.captureRunning    ? '#16a34a' : '#dc2626'],
    ['WebSocket',           connected           ? 'connected' : 'disconnected', connected    ? '#16a34a' : '#dc2626'],
    ['Simulation',          s.simulationRunning ? 'running' : 'stopped',   s.simulationRunning ? '#16a34a' : '#64748b'],
    ['Total Packets',       s.totalPacketsCaptured.toLocaleString(),        null],
    ['Analysis Window',     s.analysisWindowSize.toLocaleString() + ' pkts',null],
    ['Queue Size',          s.queueSize.toLocaleString() + ' pkts',        null],
    ['Memory Used',         s.memoryUsedMb + ' MB / ' + s.memoryTotalMb + ' MB', null],
    ['Uptime',              s.uptime,                                       null],
  ];

  return (
    <div style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 12, padding: 20 }}>
      <h3 style={{ color: '#e2e8f0', margin: '0 0 16px', fontSize: 15 }}>System Status</h3>
      {rows.map(([label, value, color]) => (
        <div key={label} style={{
          display: 'flex',
          justifyContent: 'space-between',
          padding: '10px 0',
          borderBottom: '1px solid #334155',
          fontSize: '13px'
        }}>
          <span style={{ color: '#94a3b8' }}>{label}</span>
          <span style={{
            fontFamily: 'monospace',
            color: color || '#e2e8f0',
            fontWeight: 600
          }}>{value}</span>
        </div>
      ))}
    </div>
  );
}
