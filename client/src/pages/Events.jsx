import React, { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { useSocket } from '../App';
import api from '../utils/api';

const RISK_COLORS = { low:'#22c55e', medium:'#f59e0b', high:'#ef4444', critical:'#a855f7' };

export default function Events() {
  const [events, setEvents]   = useState([]);
  const [total, setTotal]     = useState(0);
  const [page, setPage]       = useState(1);
  const [loading, setLoading] = useState(true);
  const [filters, setFilters] = useState({ riskLevel: '', trapType: '', search: '' });
  const socket   = useSocket();
  const navigate = useNavigate();

  const fetchEvents = useCallback(async () => {
    setLoading(true);
    try {
      const params = { page, limit: 25, ...Object.fromEntries(Object.entries(filters).filter(([,v])=>v)) };
      const { data } = await api.get('/events', { params });
      setEvents(data.events); setTotal(data.total);
    } catch (_) {} finally { setLoading(false); }
  }, [page, filters]);

  useEffect(() => { fetchEvents(); }, [fetchEvents]);

  useEffect(() => {
    if (!socket) return;
    socket.on('new-event', (evt) => {
      setEvents(e => [{ ...evt, _id: evt.id, trap: { name: evt.trapName, type: evt.trapType } }, ...e].slice(0, 25));
      setTotal(t => t + 1);
    });
    return () => socket.off('new-event');
  }, [socket]);

  const setFilter = (key, val) => { setFilters(f => ({...f, [key]: val})); setPage(1); };

  return (
    <div style={{ padding: '24px 28px' }}>
      <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom:24 }}>
        <div>
          <h1 style={{ fontSize:22, fontWeight:700 }}>Events</h1>
          <p style={{ color:'var(--text-muted)', fontSize:13 }}>{total.toLocaleString()} total events captured</p>
        </div>
        <div style={{ display:'flex', alignItems:'center', gap:6, fontSize:12 }}>
          <span className="live-dot pulse-dot" /><span style={{ color:'var(--green)' }}>Live feed active</span>
        </div>
      </div>

      {/* Filters */}
      <div style={{ display:'flex', gap:10, marginBottom:20, flexWrap:'wrap' }}>
        <input className="input" style={{ width:200 }} placeholder="Search IP…" value={filters.search}
          onChange={e => setFilter('search', e.target.value)} />
        <select className="input" style={{ width:140 }} value={filters.riskLevel}
          onChange={e => setFilter('riskLevel', e.target.value)}>
          <option value="">All Risk Levels</option>
          {['low','medium','high','critical'].map(r => <option key={r} value={r}>{r.charAt(0).toUpperCase()+r.slice(1)}</option>)}
        </select>
        <select className="input" style={{ width:160 }} value={filters.trapType}
          onChange={e => setFilter('trapType', e.target.value)}>
          <option value="">All Trap Types</option>
          {['url','document','api_key','email_beacon','honeypot_endpoint','decoy_login','tcp_port'].map(t => <option key={t} value={t}>{t.replace('_',' ')}</option>)}
        </select>
        {(filters.riskLevel || filters.trapType || filters.search) && (
          <button className="btn btn-ghost" style={{ fontSize:12 }}
            onClick={() => { setFilters({ riskLevel:'', trapType:'', search:'' }); setPage(1); }}>
            Clear filters
          </button>
        )}
      </div>

      {/* Events table */}
      <div className="card" style={{ padding:0, overflow:'hidden' }}>
        <table className="table">
          <thead>
            <tr>
              <th>Time</th><th>Trap</th><th>IP Address</th>
              <th>Country</th><th>Device</th><th>Intel</th><th>Risk</th>
            </tr>
          </thead>
          <tbody>
            {loading && (
              <tr><td colSpan={7} style={{ textAlign:'center', padding:40, color:'var(--text-muted)' }}>Loading events…</td></tr>
            )}
            {!loading && events.length === 0 && (
              <tr><td colSpan={7} style={{ textAlign:'center', padding:40, color:'var(--text-muted)' }}>No events found</td></tr>
            )}
            {events.map((e, i) => (
              <tr key={e._id || i} style={{ cursor:'pointer' }} onClick={() => navigate(`/events/${e._id}`)}>
                <td style={{ fontSize:11, color:'var(--text-muted)', whiteSpace:'nowrap' }}>
                  {new Date(e.createdAt || Date.now()).toLocaleString()}
                </td>
                <td>
                  <div style={{ fontSize:12, fontWeight:500 }}>{e.trap?.name || e.trapName || '—'}</div>
                  <div style={{ fontSize:10, color:'var(--text-muted)' }}>{(e.trap?.type || e.trapType || '').replace('_',' ')}</div>
                </td>
                <td className="mono" style={{ fontSize:12 }}>{e.ip || '—'}</td>
                <td style={{ fontSize:12 }}>
                  {e.geo?.country || e.country || '—'}
                  {e.geo?.city ? <span style={{ color:'var(--text-muted)', fontSize:11 }}> · {e.geo.city}</span> : null}
                </td>
                <td style={{ fontSize:11, color:'var(--text-secondary)' }}>
                  {e.device?.isBot ? <span style={{ color:'var(--yellow)' }}>🤖 Bot</span> : (e.device?.os || '?')}
                </td>
                <td>
                  <div style={{ display:'flex', gap:4, flexWrap:'wrap' }}>
                    {e.intel?.isTor  && <span className="badge badge-high"    style={{ fontSize:9 }}>TOR</span>}
                    {e.intel?.isVpn  && <span className="badge badge-medium"  style={{ fontSize:9 }}>VPN</span>}
                    {(e.intel?.badges||e.badges||[]).slice(0,2).map(b => (
                      <span key={b} className="badge badge-intel" style={{ fontSize:9 }}>{b}</span>
                    ))}
                  </div>
                </td>
                <td>
                  <div style={{ display:'flex', alignItems:'center', gap:6 }}>
                    <span style={{ width:6, height:6, borderRadius:'50%', background: RISK_COLORS[e.riskLevel||'low'] }} />
                    <span className={`badge badge-${e.riskLevel||'low'}`}>{e.riskLevel||'low'}</span>
                    <span style={{ fontSize:10, color:'var(--text-muted)' }}>{e.riskScore ?? ''}%</span>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {total > 25 && (
        <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginTop:16 }}>
          <div style={{ fontSize:12, color:'var(--text-muted)' }}>
            Showing {((page-1)*25)+1}–{Math.min(page*25, total)} of {total}
          </div>
          <div style={{ display:'flex', gap:6 }}>
            <button className="btn btn-ghost" style={{ fontSize:12 }} disabled={page===1} onClick={()=>setPage(p=>p-1)}>← Prev</button>
            <span style={{ padding:'8px 12px', fontSize:12, color:'var(--text-muted)' }}>Page {page} of {Math.ceil(total/25)}</span>
            <button className="btn btn-ghost" style={{ fontSize:12 }} disabled={page>=Math.ceil(total/25)} onClick={()=>setPage(p=>p+1)}>Next →</button>
          </div>
        </div>
      )}
    </div>
  );
}
