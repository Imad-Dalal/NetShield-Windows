import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';

export default function ThreatMap({ alerts }) {
  const topAttackers = alerts
    .filter((a) => !a.resolved)
    .reduce((acc, a) => {
      const key = a.srcIp;
      acc[key] = (acc[key] || 0) + 1;
      return acc;
    }, {});

  const data = Object.entries(topAttackers)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([ip, count]) => ({ ip, count }));

  return (
    <div style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 12, padding: 20 }}>
      <h3 style={{ color: '#e2e8f0', margin: '0 0 16px', fontSize: 15 }}>Top 5 Attackers</h3>
      <ResponsiveContainer width="100%" height={260}>
        <BarChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
          <XAxis dataKey="ip" stroke="#64748b" tick={{ fontSize: 11 }} />
          <YAxis stroke="#64748b" tick={{ fontSize: 11 }} allowDecimals={false} />
          <Tooltip
            contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8, color: '#e2e8f0' }}
          />
          <Bar dataKey="count" fill="#ef4444" radius={[4, 4, 0, 0]} name="Alerts" />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
