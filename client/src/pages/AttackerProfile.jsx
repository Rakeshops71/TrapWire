import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import api from '../utils/api';

const RISK_COLORS = { low:'#22c55e', medium:'#f59e0b', high:'#ef4444', critical:'#a855f7' };

export default function AttackerProfile() {
  const { id }   = useParams();
  const navigate = useNavigate();
  const [data, setData]     = useState(null);
  const [loading, setLoading]  = useState(true);
  const [classifying, setClassifying] = useState(false);
  const [notes, setNotes]   = useState('');
  const [status, setStatus] = useState('active');

  useEffect(() => {
    api.get(`/attackers/${id}`)
      .then(({ data }) => {
        setData(data);
        setNotes(data.attacker?.notes || '');
        setStatus(data.attacker?.status || 'active');
      })
      .catch(() => navigate('/attackers'))
      .finally(() => setLoading(false));
  }, [id]);

  const runAIClassification = async () => {
    setClassifying(true);
    try {
      const { data: result } = await api.post(`/attackers/${id}/classify`);
      setData(d => ({
        ...d,
        attacker: { ...d.attacker, ...result.classification, aiProfile: result.classification?.summary }
      }));
    } catch (_) {} finally { setClassifying(false); }
  };

  const saveNotes = async () => {
    await api.patch(`/attackers/${id}`, { notes, status });
  };

  if (loading) return <div style={{ padding:40, color:'var(--text-muted)' }}>Loading profile…</div>;
  if (!data)   return null;

  const { attacker, timeline } = data;
  const riskColor = RISK_COLORS[attacker.maxRiskLevel] || '#888';

  return (
    <div style={{ padding:'24px 28px', maxWidth:1100 }}>
      {/* Header */}
      <div style={{ display:'flex', gap:12, alignItems:'flex-start', marginBottom:24 }}>
        <button className="btn btn-ghost" style={{ fontSize:12, marginTop:4 }} onClick={() => navigate('/attackers')}>← Back</button>
        <div style={{
          width:56, height:56, borderRadius:14, flexShrink:0,
          background:`${riskColor}20`, border:`2px solid ${riskColor}`,
          display:'flex', alignItems:'center', justifyContent:'center', fontSize:24
        }}>
          {attacker.maxRiskLevel === 'critical' ? '☠️' : attacker.maxRiskLevel === 'high' ? '⚠️' : '👤'}
        </div>
        <div style={{ flex:1 }}>
          <div style={{ display:'flex', alignItems:'center', gap:10, marginBottom:4 }}>
            <h1 className="mono" style={{ fontSize:22, fontWeight:700 }}>{attacker.primaryIp}</h1>
            <span className={`badge badge-${attacker.maxRiskLevel}`}>{attacker.maxRiskLevel?.toUpperCase()}</span>
            {attacker.badges?.map(b => <span key={b} className="badge badge-intel" style={{ fontSize:9 }}>{b}</span>)}
          </div>
          <p style={{ color:'var(--text-muted)', fontSize:12 }}>
            {attacker.geo?.country} · {attacker.geo?.city} ·
            First seen {new Date(attacker.firstSeen).toLocaleString()} ·
            {attacker.totalEvents} events across {attacker.trapsTriggered?.length || 0} traps
          </p>
          {attacker.allIps?.length > 1 && (
            <p style={{ fontSize:11, color:'var(--yellow)', marginTop:4 }}>
              ⚠️ Observed on {attacker.allIps.length} IPs: {attacker.allIps.join(', ')}
            </p>
          )}
        </div>
        <button className="btn btn-primary" onClick={runAIClassification} disabled={classifying} style={{ fontSize:12 }}>
          {classifying ? '🤖 Analyzing…' : '🤖 Run AI Classification'}
        </button>
      </div>

      <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:16, marginBottom:16 }}>
        {/* Stats */}
        <div className="card">
          <div style={{ fontSize:13, fontWeight:600, marginBottom:14, borderBottom:'1px solid var(--border)', paddingBottom:10 }}>
            📊 Profile Stats
          </div>
          {[
            { label:'Total Events',      value: attacker.totalEvents },
            { label:'Max Risk Score',    value: `${attacker.maxRiskScore}/100` },
            { label:'Sophistication',    value: attacker.sophistication || 'Unknown' },
            { label:'Intent',            value: attacker.intent?.replace('_',' ') || 'Unknown' },
            { label:'Kill Chain Stages', value: attacker.killChainStages?.join(', ') || 'None' },
            { label:'IP Count',          value: attacker.allIps?.length || 1 },
            { label:'Fingerprint Hash',  value: <span className="mono" style={{ fontSize:10 }}>{attacker.fingerprintHash?.slice(0,24) || '—'}</span> },
            { label:'Status',            value: attacker.status }
          ].map(r => (
            <div key={r.label} style={{ display:'flex', gap:12, marginBottom:8 }}>
              <div style={{ fontSize:11, color:'var(--text-muted)', width:130, flexShrink:0 }}>{r.label}</div>
              <div style={{ fontSize:12, flex:1 }}>{r.value}</div>
            </div>
          ))}
        </div>

        {/* AI Profile */}
        <div className="card">
          <div style={{ fontSize:13, fontWeight:600, marginBottom:14, borderBottom:'1px solid var(--border)', paddingBottom:10 }}>
            🤖 AI Intelligence Profile
          </div>
          {attacker.aiProfile ? (
            <div style={{ fontSize:12, lineHeight:1.8, color:'var(--text-secondary)' }}>{attacker.aiProfile}</div>
          ) : (
            <div style={{ textAlign:'center', padding:24 }}>
              <div style={{ fontSize:28, marginBottom:8 }}>🤖</div>
              <div style={{ color:'var(--text-muted)', fontSize:12, marginBottom:12 }}>No AI analysis yet</div>
              <button className="btn btn-primary" style={{ fontSize:12 }} onClick={runAIClassification} disabled={classifying}>
                {classifying ? 'Analyzing…' : 'Run AI Classification'}
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Analyst Notes */}
      <div className="card" style={{ marginBottom:16 }}>
        <div style={{ fontSize:13, fontWeight:600, marginBottom:12 }}>📝 Analyst Notes</div>
        <div style={{ display:'flex', gap:10, marginBottom:10 }}>
          <select className="input" style={{ width:160 }} value={status} onChange={e => setStatus(e.target.value)}>
            {['active','watching','resolved','false_positive'].map(s => <option key={s} value={s}>{s.replace('_',' ')}</option>)}
          </select>
        </div>
        <textarea className="input" rows={3} placeholder="Add analyst notes about this attacker…"
          value={notes} onChange={e => setNotes(e.target.value)}
          style={{ resize:'vertical', fontFamily:'inherit', marginBottom:10 }} />
        <button className="btn btn-primary" style={{ fontSize:12 }} onClick={saveNotes}>Save Notes</button>
      </div>

      {/* Attack Timeline */}
      <div className="card">
        <div style={{ fontSize:13, fontWeight:600, marginBottom:16, borderBottom:'1px solid var(--border)', paddingBottom:10 }}>
          ⏱️ Attack Timeline ({timeline?.length || 0} events)
        </div>
        <div style={{ position:'relative' }}>
          {/* Vertical line */}
          <div style={{ position:'absolute', left:18, top:0, bottom:0, width:2, background:'var(--border)' }} />

          {(timeline || []).map((event, i) => (
            <div key={event._id} className="animate-fade" style={{
              display:'flex', gap:16, marginBottom:16, position:'relative', cursor:'pointer'
            }} onClick={() => navigate(`/events/${event._id}`)}>
              {/* Dot */}
              <div style={{
                width:10, height:10, borderRadius:'50%', flexShrink:0, marginTop:5, zIndex:1,
                background: RISK_COLORS[event.riskLevel] || '#888',
                border:`2px solid var(--bg-card)`, boxShadow:`0 0 0 2px ${RISK_COLORS[event.riskLevel] || '#888'}40`
              }} />
              <div style={{
                flex:1, padding:'10px 14px', background:'var(--bg-secondary)',
                borderRadius:8, border:'1px solid var(--border)',
                transition:'border-color 0.15s'
              }}>
                <div style={{ display:'flex', alignItems:'center', gap:8, marginBottom:4 }}>
                  <span style={{ fontSize:12, fontWeight:500 }}>{event.trap?.name || 'Trap'}</span>
                  <span className={`badge badge-${event.riskLevel}`} style={{ fontSize:9 }}>{event.riskLevel}</span>
                  {event.trap?.killChainStage && (
                    <span className="badge badge-intel" style={{ fontSize:9 }}>{event.trap.killChainStage}</span>
                  )}
                  <span style={{ fontSize:10, color:'var(--text-muted)', marginLeft:'auto' }}>
                    {new Date(event.createdAt).toLocaleString()}
                  </span>
                </div>
                <div style={{ fontSize:11, color:'var(--text-muted)' }}>
                  {event.trap?.type?.replace('_',' ')} · Risk score: {event.riskScore}/100
                  {event.intel?.isTor ? ' · 🔴 Tor' : ''}
                  {event.intel?.isVpn ? ' · ⚠️ VPN' : ''}
                </div>
                {event.aiSummary && (
                  <div style={{ fontSize:11, color:'var(--accent)', marginTop:6, lineHeight:1.5 }}>
                    🤖 {event.aiSummary}
                  </div>
                )}
              </div>
            </div>
          ))}
          {(!timeline || timeline.length === 0) && (
            <div style={{ color:'var(--text-muted)', fontSize:12, padding:'20px 36px' }}>No events in timeline</div>
          )}
        </div>
      </div>
    </div>
  );
}
