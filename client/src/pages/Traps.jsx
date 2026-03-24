import React, { useEffect, useState } from 'react';
import api from '../utils/api';

const TRAP_TYPES = [
  { value: 'url',               label: '🔗 URL Token',         desc: 'Invisible tracking URL' },
  { value: 'document',          label: '📄 Document Beacon',   desc: 'Trap inside Word/PDF files' },
  { value: 'api_key',           label: '🔑 Fake API Key',      desc: 'Decoy credential' },
  { value: 'email_beacon',      label: '📧 Email Beacon',      desc: 'Invisible email pixel' },
  { value: 'honeypot_endpoint', label: '🕸️ Honeypot Endpoint', desc: 'Fake API route' },
  { value: 'decoy_login',       label: '🎭 Decoy Login Page',  desc: 'Fake login capture' },
  { value: 'tcp_port',          label: '📡 TCP Port Trap',     desc: 'Fake service listener' },
  { value: 'fake_npm',          label: '📦 Fake NPM Package',  desc: 'Supply chain detection' },
];

const KILL_CHAIN = ['reconnaissance','weaponization','delivery','exploitation','installation','c2','exfiltration'];

export default function Traps() {
  const [traps, setTraps]       = useState([]);
  const [loading, setLoading]   = useState(true);
  const [showForm, setShowForm] = useState(false);
  const [copied, setCopied]     = useState(null);
  const [form, setForm]         = useState({ name: '', type: 'url', description: '', killChainStage: 'reconnaissance', redirectUrl: '', tags: '' });

  const fetchTraps = async () => {
    try { const { data } = await api.get('/traps'); setTraps(data); }
    catch (_) {} finally { setLoading(false); }
  };

  useEffect(() => { fetchTraps(); }, []);

  const createTrap = async () => {
    try {
      const { data } = await api.post('/traps', { ...form, tags: form.tags.split(',').map(t=>t.trim()).filter(Boolean) });
      setTraps(t => [data, ...t]);
      setShowForm(false);
      setForm({ name: '', type: 'url', description: '', killChainStage: 'reconnaissance', redirectUrl: '', tags: '' });
    } catch (err) { alert(err.response?.data?.error || 'Failed to create trap'); }
  };

  const toggleActive = async (trap) => {
    await api.patch(`/traps/${trap._id}`, { isActive: !trap.isActive });
    setTraps(ts => ts.map(t => t._id === trap._id ? { ...t, isActive: !t.isActive } : t));
  };

  const deleteTrap = async (id) => {
    if (!window.confirm('Delete this trap?')) return;
    await api.delete(`/traps/${id}`);
    setTraps(ts => ts.filter(t => t._id !== id));
  };

  const copyUrl = (url, id) => {
    navigator.clipboard.writeText(url);
    setCopied(id);
    setTimeout(() => setCopied(null), 2000);
  };

  const trapUrl = (token) => `${window.location.origin.replace('3000','5000')}/t/${token}`;

  return (
    <div style={{ padding: '24px 28px' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 24 }}>
        <div>
          <h1 style={{ fontSize: 22, fontWeight: 700 }}>Traps</h1>
          <p style={{ color: 'var(--text-muted)', fontSize: 13 }}>Deploy and manage canary tokens and honeypots</p>
        </div>
        <button className="btn btn-primary" onClick={() => setShowForm(true)}>+ New Trap</button>
      </div>

      {/* Create form modal */}
      {showForm && (
        <div style={{
          position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.7)', zIndex: 200,
          display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24
        }}>
          <div className="card" style={{ width: '100%', maxWidth: 560 }}>
            <h2 style={{ fontSize: 16, fontWeight: 700, marginBottom: 20 }}>Create New Trap</h2>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div>
                <label style={{ fontSize: 12, color: 'var(--text-muted)', display: 'block', marginBottom: 6 }}>Trap Name *</label>
                <input className="input" placeholder="e.g. AWS Keys in GitHub" value={form.name}
                  onChange={e => setForm(f => ({...f, name: e.target.value}))} />
              </div>
              <div>
                <label style={{ fontSize: 12, color: 'var(--text-muted)', display: 'block', marginBottom: 6 }}>Trap Type *</label>
                <select className="input" value={form.type} onChange={e => setForm(f => ({...f, type: e.target.value}))}>
                  {TRAP_TYPES.map(t => <option key={t.value} value={t.value}>{t.label} — {t.desc}</option>)}
                </select>
              </div>
              <div>
                <label style={{ fontSize: 12, color: 'var(--text-muted)', display: 'block', marginBottom: 6 }}>Kill Chain Stage</label>
                <select className="input" value={form.killChainStage} onChange={e => setForm(f => ({...f, killChainStage: e.target.value}))}>
                  {KILL_CHAIN.map(s => <option key={s} value={s}>{s.charAt(0).toUpperCase()+s.slice(1)}</option>)}
                </select>
              </div>
              <div>
                <label style={{ fontSize: 12, color: 'var(--text-muted)', display: 'block', marginBottom: 6 }}>Description</label>
                <input className="input" placeholder="Where will you deploy this trap?" value={form.description}
                  onChange={e => setForm(f => ({...f, description: e.target.value}))} />
              </div>
              <div>
                <label style={{ fontSize: 12, color: 'var(--text-muted)', display: 'block', marginBottom: 6 }}>Redirect URL (optional)</label>
                <input className="input" placeholder="https://example.com (redirect attacker after trigger)" value={form.redirectUrl}
                  onChange={e => setForm(f => ({...f, redirectUrl: e.target.value}))} />
              </div>
              <div>
                <label style={{ fontSize: 12, color: 'var(--text-muted)', display: 'block', marginBottom: 6 }}>Tags (comma-separated)</label>
                <input className="input" placeholder="aws, production, internal" value={form.tags}
                  onChange={e => setForm(f => ({...f, tags: e.target.value}))} />
              </div>
            </div>
            <div style={{ display: 'flex', gap: 10, marginTop: 20 }}>
              <button className="btn btn-primary" style={{ flex: 1 }} onClick={createTrap}>Create Trap</button>
              <button className="btn btn-ghost" onClick={() => setShowForm(false)}>Cancel</button>
            </div>
          </div>
        </div>
      )}

      {/* Traps grid */}
      {loading ? (
        <div style={{ color: 'var(--text-muted)', textAlign: 'center', padding: 40 }}>Loading traps…</div>
      ) : traps.length === 0 ? (
        <div className="card" style={{ textAlign: 'center', padding: 60 }}>
          <div style={{ fontSize: 40, marginBottom: 12 }}>🪤</div>
          <div style={{ fontSize: 16, fontWeight: 600, marginBottom: 8 }}>No traps deployed yet</div>
          <div style={{ color: 'var(--text-muted)', fontSize: 13, marginBottom: 20 }}>Create your first trap to start detecting intruders</div>
          <button className="btn btn-primary" onClick={() => setShowForm(true)}>Create First Trap</button>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(340px, 1fr))', gap: 16 }}>
          {traps.map(trap => {
            const url = trap.trapUrl || trapUrl(trap.token);
            const typeInfo = TRAP_TYPES.find(t => t.value === trap.type);
            return (
              <div key={trap._id} className="card" style={{ position: 'relative', opacity: trap.isActive ? 1 : 0.6 }}>
                {/* Status dot */}
                <div style={{ position: 'absolute', top: 16, right: 16, display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span style={{ width: 7, height: 7, borderRadius: '50%', background: trap.isActive ? 'var(--green)' : 'var(--text-muted)' }} />
                  <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>{trap.isActive ? 'Active' : 'Paused'}</span>
                </div>

                <div style={{ fontSize: 22, marginBottom: 8 }}>{typeInfo?.label?.split(' ')[0]}</div>
                <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 4, paddingRight: 80 }}>{trap.name}</div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 12 }}>{trap.description || typeInfo?.desc}</div>

                {/* Kill chain badge */}
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 12 }}>
                  <span className="badge badge-intel" style={{ fontSize: 9 }}>{trap.killChainStage}</span>
                  {trap.tags?.map(tag => (
                    <span key={tag} style={{ fontSize: 9, padding: '2px 6px', borderRadius: 10, background: 'var(--bg-hover)', color: 'var(--text-muted)', border: '1px solid var(--border)' }}>{tag}</span>
                  ))}
                </div>

                {/* Stats */}
                <div style={{ display: 'flex', gap: 16, marginBottom: 14, padding: '10px 0', borderTop: '1px solid var(--border)', borderBottom: '1px solid var(--border)' }}>
                  <div style={{ textAlign: 'center' }}>
                    <div style={{ fontSize: 18, fontWeight: 700, color: trap.triggerCount > 0 ? 'var(--red)' : 'var(--text-muted)' }}>{trap.triggerCount}</div>
                    <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>Triggers</div>
                  </div>
                  <div style={{ flex: 1 }}>
                    <div style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 2 }}>Trap URL</div>
                    <div className="mono" style={{ fontSize: 10, color: 'var(--accent)', wordBreak: 'break-all', lineHeight: 1.4 }}>
                      {url.length > 55 ? url.slice(0, 55) + '…' : url}
                    </div>
                  </div>
                </div>

                {/* Actions */}
                <div style={{ display: 'flex', gap: 8 }}>
                  <button className="btn btn-ghost" style={{ flex: 1, fontSize: 11 }} onClick={() => copyUrl(url, trap._id)}>
                    {copied === trap._id ? '✓ Copied!' : '📋 Copy URL'}
                  </button>
                  <button className="btn btn-ghost" style={{ fontSize: 11 }} onClick={() => toggleActive(trap)}>
                    {trap.isActive ? '⏸ Pause' : '▶ Resume'}
                  </button>
                  <button className="btn btn-danger" style={{ fontSize: 11 }} onClick={() => deleteTrap(trap._id)}>🗑</button>
                </div>

                {trap.lastTriggered && (
                  <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 10 }}>
                    Last triggered: {new Date(trap.lastTriggered).toLocaleString()}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
