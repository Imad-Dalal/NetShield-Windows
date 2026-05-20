export default function StatCard({ label, value, accentColor = '#3b82f6' }) {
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
      <div style={{ color: accentColor, fontSize: 32, fontWeight: 700 }}>{value}</div>
    </div>
  );
}
