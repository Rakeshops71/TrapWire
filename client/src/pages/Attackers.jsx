import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../utils/api';

const RISK_COLORS = { low:'#22c55e', medium:'#f59e0b', high:'#ef4444', critical:'#a855f7' };
const INTENT_LABELS = {
  automated_scanner: { label:'Auto Scanner', color:'#f59e0b' },
  targeted_recon:    { label:'Targeted Recon', color:'#ef4444' },
  opportunistic:     { label:'Opportunistic', color:'#3b82f6' },
  insider_threat:    { label:'Insider Threat', color:'#a855f7' },
  unknown:           { label:'Unknown', color:'#64748b' }
};

export default function Attackers() {
  const [attackers, setAttackers] = useState([]);
  const [total, setTotal]         = useState(0);
  const [page, setPage]           = useState(1);
  const [loading, setLoading]     = useState(true);
  const [filter, setFilter]       = useState({ status: '', minRisk: '' });
  const navigate = useNavigate();

  const fetchAttackers = async () => {
    setLoading(true);
    try {
      const params = { page, limit: 20, ...Object.fromEntries(Object.entries(filter).filter(([,v])=>v)) };
      const { data } = await api.get('/attackers', { params });
      setAttackers(data.attackers); setTotal(data.total);
    } catch (_) {} finally { setLoading(false); }
  };

  useEffect(() => { fetchAttackers(); }, [page, filter]);

  return (
    <div style={{ padding:'24px 28px' }}>
      <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom:24 }}>
        <div>
          <h1 style={{ fontSize:22, fontWeight:700 }}>Attacker Profiles</h1>
          <p style={{ color:'var(--text-muted)', fontSize:13 }}>{total} unique attackers identified</p>
        </div>
      </div>

      {/* Filters */}
      <div style={{ display:'flex', gap:10, marginBottom:20 }}>
        <select className="input" style={{ width:160 }} value={filter.status}
          onChange={e => setFilter(f => ({...f, status: e.target.value}))}>
          <option value="">All Statuses</option>
          {['active','watching','resolved','false_positive'].map(s => <option key={s} value={s}>{s.replace('_',' ')}</option>)}
        </select>
        <select className="input" style={{ width:160 }} value={filter.minRisk}
          onChange={e => setFilter(f => ({...f, minRisk: e.target.value}))}>
          <option value="">Any Risk Score</option>
          <option value="60">High+ (≥60)</option>
          <option value="80">Critical (≥80)</option>
        </select>
      </div>

      {/* Attacker cards */}
      {loading ? (
        <div style={{ color:'var(--text-muted)', textAlign:'center', padding:40 }}>Loading attackers…</div>
      ) : attackers.length === 0 ? (
        <div className="card" style={{ textAlign:'center', padding:60 }}>
          <div style={{ fontSize:40, marginBottom:12 }}>👤</div>
          <div style={{ fontSize:15, fontWeight:600, marginBottom:8 }}>No attackers tracked yet</div>
          <div style={{ color:'var(--text-muted)', fontSize:13 }}>Deploy traps to start identifying attackers</div>
        </div>
      ) : (
        <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
          {attackers.map(a => {
            const intentInfo = INTENT_LABELS[a.intent] || INTENT_LABELS.unknown;
            return (
              <div key={a._id} className="card" style={{ cursor:'pointer', transition:'border-color 0.15s',
                borderColor: a.maxRiskLevel === 'critical' ? 'rgba(168,85,247,0.3)' : 'var(--border)' }}
                onClick={() => navigate(`/attackers/${a._id}`)}>
                <div style={{ display:'flex', alignItems:'center', gap:16 }}>
                  {/* Avatar */}
                  <div style={{
                    width:44, height:44, borderRadius:10, flexShrink:0,
                    background:`${RISK_COLORS[a.maxRiskLevel]}20`,
                    border:`2px solid ${RISK_COLORS[a.maxRiskLevel]}`,
                    display:'flex', alignItems:'center', justifyContent:'center',
                    fontSize:18
                  }}>
                    {a.maxRiskLevel === 'critical' ? '☠️' : a.maxRiskLevel === 'high' ? '⚠️' : '👤'}
                  </div>

                  {/* Identity */}
                  <div style={{ flex:1 }}>
                    <div style={{ display:'flex', alignItems:'center', gap:8, marginBottom:3 }}>
                      <span className="mono" style={{ fontSize:14, fontWeight:600 }}>{a.primaryIp}</span>
                      <span className={`badge badge-${a.maxRiskLevel}`}>{a.maxRiskLevel}</span>
                      {a.intent && a.intent !== 'unknown' && (
                        <span style={{ fontSize:10, padding:'2px 7px', borderRadius:10, fontWeight:600,
                          background:`${intentInfo.color}20`, color:intentInfo.color,
                          border:`1px solid ${intentInfo.color}40` }}>
                          {intentInfo.label}
                        </span>
                      )}
                      {a.badges?.includes('TOR') && <span className="badge badge-high" style={{ fontSize:9 }}>TOR</span>}
                    </div>
                    <div style={{ fontSize:11, color:'var(--text-muted)' }}>
                      {a.geo?.country} · {a.geo?.city || 'Unknown city'} ·
                      First seen {new Date(a.firstSeen).toLocaleDateString()} ·
                      Last seen {new Date(a.lastSeen).toLocaleDateString()}
                    </div>
                    {a.allIps?.length > 1 && (
                      <div style={{ fontSize:10, color:'var(--yellow)', marginTop:2 }}>
                        ⚠️ Used {a.allIps.length} IPs — possible VPN hopping
                      </div>
                    )}
                  </div>

                  {/* Stats */}
                  <div style={{ display:'flex', gap:24, textAlign:'center' }}>
                    {[
                      { label:'Events',    value: a.totalEvents },
                      { label:'Max Risk',  value: a.maxRiskScore },
                      { label:'Kill Stages', value: a.killChainStages?.length || 0 }
                    ].map(s => (
                      <div key={s.label}>
                        <div style={{ fontSize:18, fontWeight:700, color:'var(--text-primary)' }}>{s.value}</div>
                        <div style={{ fontSize:10, color:'var(--text-muted)' }}>{s.label}</div>
                      </div>
                    ))}
                  </div>

                  <div style={{ color:'var(--text-muted)', fontSize:14 }}>→</div>
                </div>

                {/* Kill chain progress bar */}
                {a.killChainStages?.length > 0 && (
                  <div style={{ marginTop:12, display:'flex', gap:3 }}>
                    {['recon','weapon','delivery','exploit','install','c2','exfil'].map((s, i) => (
                      <div key={s} style={{
                        flex:1, height:3, borderRadius:2,
                        background: i < a.killChainStages.length ? RISK_COLORS[a.maxRiskLevel] : 'var(--border)'
                      }} />
                    ))}
                    <span style={{ fontSize:9, color:'var(--text-muted)', marginLeft:8, whiteSpace:'nowrap' }}>
                      {a.killChainStages.length}/7 stages
                    </span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Pagination */}
      {total > 20 && (
        <div style={{ display:'flex', justifyContent:'center', gap:8, marginTop:20 }}>
          <button className="btn btn-ghost" disabled={page===1} onClick={()=>setPage(p=>p-1)}>← Prev</button>
          <span style={{ padding:'8px 12px', fontSize:12, color:'var(--text-muted)' }}>Page {page} of {Math.ceil(total/20)}</span>
          <button className="btn btn-ghost" disabled={page>=Math.ceil(total/20)} onClick={()=>setPage(p=>p+1)}>Next →</button>
        </div>
      )}
    </div>
  );
}
