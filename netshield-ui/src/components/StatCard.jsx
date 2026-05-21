export default function StatCard({ label, value, accentColor = '#3b82f6', loading = false }) {
  const display = (value === undefined || value === null) ? '--' : value.toLocaleString();

  return (
    <div style={{
      background: '#1e293b',
      border: '1px solid #334155',
      borderRadius: 12,
      padding: '20px 24px',
      flex: 1,
      minWidth: 180,
    }}>
      <div style={{ color: '#94a3b8', fontSize: 13, marginBottom: 8 }}>{label}</div>
      <div
        className={loading ? 'loading' : ''}
        style={{
          color: accentColor,
          fontSize: 32,
          fontWeight: 700,
          fontFamily: 'monospace'
        }}
      >
        {display}
      </div>
    </div>
  );
}
