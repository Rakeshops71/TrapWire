import React, { useEffect, useState } from 'react';
import api from '../utils/api';

const ACTION_TYPES = [
  { value:'send_email',     label:'📧 Send Email Alert' },
  { value:'send_slack',     label:'💬 Send Slack Message' },
  { value:'send_push',      label:'📱 Send Push Notification' },
  { value:'webhook',        label:'🔗 Call Webhook URL' },
  { value:'create_incident',label:'🚨 Create Incident' },
  { value:'block_ip',       label:'🚫 Block IP (iptables)' },
  { value:'escalate',       label:'📣 Escalate to Team' },
];

const CONDITION_FIELDS = [
  { value:'riskLevel',       label:'Risk Level' },
  { value:'riskScore',       label:'Risk Score (0-100)' },
  { value:'intel.isTor',     label:'Is Tor Exit Node' },
  { value:'intel.isVpn',     label:'Is VPN' },
  { value:'device.isBot',    label:'Is Bot' },
  { value:'geo.country',     label:'Country' },
  { value:'intel.abuseScore',label:'AbuseIPDB Score' },
];

const defaultForm = {
  name: '', isActive: true,
  conditions: [{ field: 'riskLevel', operator: 'equals', value: 'critical' }],
  actions: [{ type: 'send_email', config: {} }],
  timeWindow: { enabled: false, count: 3, minutes: 10 }
};

export default function Playbooks() {
  const [playbooks, setPlaybooks]   = useState([]);
  const [loading, setLoading]       = useState(true);
  const [showForm, setShowForm]     = useState(false);
  const [form, setForm]             = useState(defaultForm);

  useEffect(() => {
    api.get('/playbooks').then(({ data }) => setPlaybooks(data)).finally(() => setLoading(false));
  }, []);

  const savePlaybook = async () => {
    try {
      const { data } = await api.post('/playbooks', form);
      setPlaybooks(p => [data, ...p]);
      setShowForm(false); setForm(defaultForm);
    } catch (err) { alert(err.response?.data?.error || 'Failed to save'); }
  };

  const togglePlaybook = async (pb) => {
    const { data } = await api.patch(`/playbooks/${pb._id}`, { isActive: !pb.isActive });
    setPlaybooks(ps => ps.map(p => p._id === pb._id ? data : p));
  };

  const deletePlaybook = async (id) => {
    if (!window.confirm('Delete this playbook?')) return;
    await api.delete(`/playbooks/${id}`);
    setPlaybooks(ps => ps.filter(p => p._id !== id));
  };

  const updateCondition = (i, key, val) =>
    setForm(f => { const c = [...f.conditions]; c[i] = {...c[i], [key]: val}; return {...f, conditions: c}; });

  const updateAction = (i, key, val) =>
    setForm(f => { const a = [...f.actions]; a[i] = {...a[i], [key]: val}; return {...f, actions: a}; });

  return (
    <div style={{ padding:'24px 28px' }}>
      <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom:24 }}>
        <div>
          <h1 style={{ fontSize:22, fontWeight:700 }}>Playbooks</h1>
          <p style={{ color:'var(--text-muted)', fontSize:13 }}>SOAR-style automated response rules — IF this, THEN that</p>
        </div>
        <button className="btn btn-primary" onClick={() => setShowForm(true)}>+ New Playbook</button>
      </div>

      {/* Create form */}
      {showForm && (
        <div style={{ position:'fixed', inset:0, background:'rgba(0,0,0,0.75)', zIndex:200,
          display:'flex', alignItems:'center', justifyContent:'center', padding:24, overflowY:'auto' }}>
          <div className="card" style={{ width:'100%', maxWidth:600, maxHeight:'90vh', overflowY:'auto' }}>
            <h2 style={{ fontSize:16, fontWeight:700, marginBottom:20 }}>New Playbook</h2>

            <div style={{ marginBottom:14 }}>
              <label style={{ fontSize:12, color:'var(--text-muted)', display:'block', marginBottom:6 }}>Playbook Name *</label>
              <input className="input" placeholder="e.g. Alert on Critical Tor Events"
                value={form.name} onChange={e => setForm(f=>({...f,name:e.target.value}))} />
            </div>

            {/* Conditions */}
            <div style={{ marginBottom:16 }}>
              <div style={{ fontSize:12, fontWeight:600, marginBottom:10, color:'var(--text-secondary)' }}>
                IF all conditions match:
              </div>
              {form.conditions.map((c, i) => (
                <div key={i} style={{ display:'flex', gap:8, marginBottom:8, alignItems:'center' }}>
                  <select className="input" style={{ flex:1 }} value={c.field}
                    onChange={e => updateCondition(i,'field',e.target.value)}>
                    {CONDITION_FIELDS.map(f => <option key={f.value} value={f.value}>{f.label}</option>)}
                  </select>
                  <select className="input" style={{ width:130 }} value={c.operator}
                    onChange={e => updateCondition(i,'operator',e.target.value)}>
                    <option value="equals">equals</option>
                    <option value="not_equals">not equals</option>
                    <option value="greater_than">greater than</option>
                    <option value="contains">contains</option>
                    <option value="is_true">is true</option>
                  </select>
                  <input className="input" style={{ width:110 }} placeholder="value"
                    value={c.value} onChange={e => updateCondition(i,'value',e.target.value)} />
                  {form.conditions.length > 1 && (
                    <button className="btn btn-danger" style={{ fontSize:11, padding:'6px 10px' }}
                      onClick={() => setForm(f=>({...f,conditions:f.conditions.filter((_,j)=>j!==i)}))}>✕</button>
                  )}
                </div>
              ))}
              <button className="btn btn-ghost" style={{ fontSize:11 }}
                onClick={() => setForm(f=>({...f,conditions:[...f.conditions,{field:'riskLevel',operator:'equals',value:'high'}]}))}>
                + Add Condition
              </button>
            </div>

            {/* Time window */}
            <div style={{ marginBottom:16, padding:12, background:'var(--bg-secondary)', borderRadius:8, border:'1px solid var(--border)' }}>
              <div style={{ display:'flex', alignItems:'center', gap:10, marginBottom: form.timeWindow.enabled ? 10 : 0 }}>
                <input type="checkbox" checked={form.timeWindow.enabled}
                  onChange={e => setForm(f=>({...f,timeWindow:{...f.timeWindow,enabled:e.target.checked}}))} />
                <label style={{ fontSize:12, cursor:'pointer' }}>Only trigger if conditions match multiple times</label>
              </div>
              {form.timeWindow.enabled && (
                <div style={{ display:'flex', alignItems:'center', gap:8, fontSize:12 }}>
                  <span style={{ color:'var(--text-muted)' }}>Trigger after</span>
                  <input className="input" type="number" style={{ width:60 }} value={form.timeWindow.count}
                    onChange={e => setForm(f=>({...f,timeWindow:{...f.timeWindow,count:Number(e.target.value)}}))} />
                  <span style={{ color:'var(--text-muted)' }}>events within</span>
                  <input className="input" type="number" style={{ width:60 }} value={form.timeWindow.minutes}
                    onChange={e => setForm(f=>({...f,timeWindow:{...f.timeWindow,minutes:Number(e.target.value)}}))} />
                  <span style={{ color:'var(--text-muted)' }}>minutes</span>
                </div>
              )}
            </div>

            {/* Actions */}
            <div style={{ marginBottom:16 }}>
              <div style={{ fontSize:12, fontWeight:600, marginBottom:10, color:'var(--text-secondary)' }}>
                THEN execute actions:
              </div>
              {form.actions.map((a, i) => (
                <div key={i} style={{ display:'flex', gap:8, marginBottom:8, alignItems:'center' }}>
                  <select className="input" style={{ flex:1 }} value={a.type}
                    onChange={e => updateAction(i,'type',e.target.value)}>
                    {ACTION_TYPES.map(t => <option key={t.value} value={t.value}>{t.label}</option>)}
                  </select>
                  {a.type === 'webhook' && (
                    <input className="input" style={{ flex:1 }} placeholder="https://hooks.example.com/…"
                      value={a.config?.url || ''}
                      onChange={e => updateAction(i,'config',{url:e.target.value})} />
                  )}
                  {form.actions.length > 1 && (
                    <button className="btn btn-danger" style={{ fontSize:11, padding:'6px 10px' }}
                      onClick={() => setForm(f=>({...f,actions:f.actions.filter((_,j)=>j!==i)}))}>✕</button>
                  )}
                </div>
              ))}
              <button className="btn btn-ghost" style={{ fontSize:11 }}
                onClick={() => setForm(f=>({...f,actions:[...f.actions,{type:'send_email',config:{}}]}))}>
                + Add Action
              </button>
            </div>

            <div style={{ display:'flex', gap:10 }}>
              <button className="btn btn-primary" style={{ flex:1 }} onClick={savePlaybook}>Save Playbook</button>
              <button className="btn btn-ghost" onClick={() => { setShowForm(false); setForm(defaultForm); }}>Cancel</button>
            </div>
          </div>
        </div>
      )}

      {/* Playbooks list */}
      {loading ? (
        <div style={{ color:'var(--text-muted)', textAlign:'center', padding:40 }}>Loading playbooks…</div>
      ) : playbooks.length === 0 ? (
        <div className="card" style={{ textAlign:'center', padding:60 }}>
          <div style={{ fontSize:40, marginBottom:12 }}>⚙️</div>
          <div style={{ fontSize:15, fontWeight:600, marginBottom:8 }}>No playbooks yet</div>
          <div style={{ color:'var(--text-muted)', fontSize:13, marginBottom:20 }}>
            Automate your response to threats — like a real SOAR platform
          </div>
          <button className="btn btn-primary" onClick={() => setShowForm(true)}>Create First Playbook</button>
        </div>
      ) : (
        <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
          {playbooks.map(pb => (
            <div key={pb._id} className="card">
              <div style={{ display:'flex', alignItems:'flex-start', gap:12 }}>
                <div style={{ flex:1 }}>
                  <div style={{ display:'flex', alignItems:'center', gap:10, marginBottom:6 }}>
                    <div style={{ fontSize:14, fontWeight:600 }}>{pb.name}</div>
                    <span style={{ fontSize:10, padding:'2px 8px', borderRadius:10, fontWeight:600,
                      background: pb.isActive ? '#052e16' : 'var(--bg-hover)',
                      color: pb.isActive ? 'var(--green)' : 'var(--text-muted)',
                      border:`1px solid ${pb.isActive ? '#166534' : 'var(--border)'}` }}>
                      {pb.isActive ? 'Active' : 'Paused'}
                    </span>
                  </div>

                  {/* Conditions summary */}
                  <div style={{ fontSize:11, color:'var(--text-muted)', marginBottom:4 }}>
                    <span style={{ color:'var(--text-secondary)', fontWeight:500 }}>IF </span>
                    {pb.conditions?.map((c,i) => (
                      <span key={i}>{i>0?' AND ':''}<span style={{ color:'var(--accent)' }}>{c.field}</span> {c.operator} <strong>{String(c.value)}</strong></span>
                    ))}
                    {pb.timeWindow?.enabled && <span style={{ color:'var(--yellow)' }}> (×{pb.timeWindow.count} in {pb.timeWindow.minutes}min)</span>}
                  </div>

                  <div style={{ fontSize:11, color:'var(--text-muted)' }}>
                    <span style={{ color:'var(--text-secondary)', fontWeight:500 }}>THEN </span>
                    {pb.actions?.map(a => ACTION_TYPES.find(t=>t.value===a.type)?.label || a.type).join(', ')}
                  </div>

                  {pb.executionCount > 0 && (
                    <div style={{ fontSize:10, color:'var(--text-muted)', marginTop:6 }}>
                      Executed {pb.executionCount} times · Last: {pb.lastExecuted ? new Date(pb.lastExecuted).toLocaleString() : 'Never'}
                    </div>
                  )}
                </div>

                <div style={{ display:'flex', gap:8 }}>
                  <button className="btn btn-ghost" style={{ fontSize:11 }} onClick={() => togglePlaybook(pb)}>
                    {pb.isActive ? '⏸ Pause' : '▶ Enable'}
                  </button>
                  <button className="btn btn-danger" style={{ fontSize:11 }} onClick={() => deletePlaybook(pb._id)}>🗑</button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Info box */}
      <div className="card" style={{ marginTop:24, borderLeft:'3px solid var(--accent)', borderRadius:'0 12px 12px 0', background:'var(--bg-secondary)' }}>
        <div style={{ fontSize:12, fontWeight:600, marginBottom:6, color:'var(--accent)' }}>💡 What are Playbooks?</div>
        <div style={{ fontSize:12, color:'var(--text-muted)', lineHeight:1.7 }}>
          Playbooks are automated response rules — the same concept used in enterprise SOAR platforms like Splunk SOAR and Palo Alto XSOAR.
          When a trap fires and matches your conditions, the actions execute automatically within milliseconds.
          Example: <em>"If a Tor exit node triggers a critical trap 3 times in 10 minutes → block IP + send Slack alert + create incident"</em>
        </div>
      </div>
    </div>
  );
}
