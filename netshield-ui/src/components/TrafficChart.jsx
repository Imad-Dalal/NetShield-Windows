import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts';

export default function TrafficChart({ data }) {
  const chartData = data.map((d) => ({
    time: new Date(d.recordedAt).toLocaleTimeString(),
    packetsPerSec: d.packetsPerSec,
    tcpCount: d.tcpCount,
  }));

  return (
    <div style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 12, padding: 20 }}>
      <h3 style={{ color: '#e2e8f0', margin: '0 0 16px', fontSize: 15 }}>Live Traffic (60s window)</h3>
      <ResponsiveContainer width="100%" height={260}>
        <LineChart data={chartData}>
          <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
          <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 11 }} interval="preserveStartEnd" />
          <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
          <Tooltip
            contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8, color: '#e2e8f0' }}
            labelStyle={{ color: '#94a3b8' }}
          />
          <Legend wrapperStyle={{ fontSize: 12 }} />
          <Line type="monotone" dataKey="packetsPerSec" stroke="#3b82f6" strokeWidth={2} dot={false} name="Packets/sec" />
          <Line type="monotone" dataKey="tcpCount" stroke="#10b981" strokeWidth={2} dot={false} name="TCP count" />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
