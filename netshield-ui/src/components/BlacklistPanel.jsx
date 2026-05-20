import { useState } from 'react';

export default function BlacklistPanel({ blacklist, onBlock, onUnblock }) {
  const [ip, setIp] = useState('');
  const [reason, setReason] = useState('');

  const handleSubmit = (e) => {
    e.preventDefault();
    if (ip.trim()) {
      onBlock(ip.trim(), reason.trim() || 'Manual block');
      setIp('');
      setReason('');
    }
  };

  return (
    <div style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 12, padding: 20 }}>
      <h3 style={{ color: '#e2e8f0', margin: '0 0 16px', fontSize: 15 }}>Blocked IPs ({blacklist.length})</h3>
      <form onSubmit={handleSubmit} style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
        <input
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          placeholder="IP address"
          style={{
            flex: 1, background: '#0f172a', border: '1px solid #334155', borderRadius: 6,
            padding: '8px 12px', color: '#e2e8f0', fontSize: 13,
          }}
        />
        <input
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Reason"
          style={{
            flex: 2, background: '#0f172a', border: '1px solid #334155', borderRadius: 6,
            padding: '8px 12px', color: '#e2e8f0', fontSize: 13,
          }}
        />
        <button type="submit" style={{
          background: '#dc2626', border: 'none', borderRadius: 6, padding: '8px 16px',
          color: '#fff', cursor: 'pointer', fontWeight: 600, fontSize: 13,
        }}>Block</button>
      </form>
      <div style={{ maxHeight: 300, overflowY: 'auto' }}>
        {blacklist.map((b) => (
          <div key={b.id} style={{
            display: 'flex', justifyContent: 'space-between', alignItems: 'center',
            padding: '10px 12px', borderBottom: '1px solid #334155',
          }}>
            <div>
              <div style={{ color: '#e2e8f0', fontFamily: 'monospace', fontSize: 14 }}>{b.ipAddress}</div>
              <div style={{ color: '#64748b', fontSize: 12, marginTop: 2 }}>{b.reason}</div>
            </div>
            <button
              onClick={() => onUnblock(b.id)}
              style={{
                background: 'transparent', border: '1px solid #64748b', color: '#94a3b8',
                borderRadius: 6, padding: '4px 12px', cursor: 'pointer', fontSize: 12,
              }}
            >Unblock</button>
          </div>
        ))}
        {blacklist.length === 0 && (
          <div style={{ padding: 24, textAlign: 'center', color: '#64748b' }}>No blocked IPs</div>
        )}
      </div>
    </div>
  );
}
