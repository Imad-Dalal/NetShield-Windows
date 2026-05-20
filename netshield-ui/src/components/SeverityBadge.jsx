const COLORS = {
  CRITICAL: { bg: 'rgba(220,38,38,0.1)', border: '#dc2626', text: '#fca5a5' },
  HIGH: { bg: 'rgba(234,88,12,0.1)', border: '#ea580c', text: '#fdba74' },
  MEDIUM: { bg: 'rgba(217,119,6,0.1)', border: '#d97706', text: '#fcd34d' },
  LOW: { bg: 'rgba(37,99,235,0.1)', border: '#2563eb', text: '#93c5fd' },
};

export default function SeverityBadge({ severity }) {
  const c = COLORS[severity] || COLORS.LOW;
  return (
    <span style={{
      display: 'inline-block',
      padding: '2px 10px',
      borderRadius: 9999,
      fontSize: 11,
      fontWeight: 600,
      letterSpacing: 0.5,
      background: c.bg,
      border: `1px solid ${c.border}`,
      color: c.text,
    }}>
      {severity}
    </span>
  );
}
