import React, { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from 'recharts';
import { useSocket } from '../App';
import api from '../utils/api';

const RISK_COLORS = { low: '#22c55e', medium: '#f59e0b', high: '#ef4444', critical: '#a855f7' };

export default function Dashboard() {
  const [stats, setStats]     = useState(null);
  const [feed, setFeed]       = useState([]);
  const [loading, setLoading] = useState(true);
  const socket  = useSocket();
  const navigate = useNavigate();

  const fetchStats = useCallback(async () => {
    try {
      const { data } = await api.get('/dashboard/stats');
      setStats(data);
      setFeed(data.recentEvents?.slice(0, 15) || []);
    } catch (_) {} finally { setLoading(false); }
  }, []);

  useEffect(() => { fetchStats(); }, [fetchStats]);

  useEffect(() => {
    if (!socket) return;
    socket.on('new-event', (evt) => {
      setFeed(f => [evt, ...f].slice(0, 15));
      setStats(s => s ? { ...s, eventsToday: (s.eventsToday||0)+1, totalEvents: (s.totalEvents||0)+1 } : s);
    });
    return () => socket.off('new-event');
  }, [socket]);

  if (loading) return <PageShell><LoadingSpinner /></PageShell>;

  const riskPie = ['low','medium','high','critical'].map(r => ({
    name: r, value: stats?.riskBreakdown?.[r] || 0, color: RISK_COLORS[r]
  }));

  return (
    <PageShell>
      <div style={{ padding: '24px 28px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 24 }}>
          <div>
            <h1 style={{ fontSize: 22, fontWeight: 700 }}>Security Overview</h1>
            <p style={{ color: 'var(--text-muted)', fontSize: 13 }}>Real-time threat monitoring dashboard</p>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="live-dot pulse-dot" />
            <span style={{ fontSize: 12, color: 'var(--green)' }}>Live</span>
          </div>
        </div>

        {/* Stat cards */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 16, marginBottom: 24 }}>
          {[
            { label: 'Total Events',      value: stats?.totalEvents?.toLocaleString(),  sub: `+${stats?.eventsToday} today`,     color: 'var(--accent)' },
            { label: 'Critical Alerts',   value: stats?.criticalEvents,                 sub: 'Requires attention',               color: 'var(--purple)' },
            { label: 'Active Attackers',  value: stats?.activeAttackers,               sub: `${stats?.totalAttackers} total`,   color: 'var(--red)' },
            { label: 'Active Traps',      value: stats?.activeTraps,                   sub: `${stats?.totalTraps} total`,       color: 'var(--green)' },
          ].map((s, i) => (
            <div key={i} className="card" style={{ position: 'relative', overflow: 'hidden' }}>
              <div style={{ position: 'absolute', top: 0, left: 0, width: 3, height: '100%', background: s.color, borderRadius: '12px 0 0 12px' }} />
              <div style={{ fontSize: 28, fontWeight: 700, color: s.color }}>{s.value ?? '—'}</div>
              <div style={{ fontSize: 13, fontWeight: 500, marginTop: 2 }}>{s.label}</div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>{s.sub}</div>
            </div>
          ))}
        </div>

        {/* Charts row */}
        <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 16, marginBottom: 24 }}>
          {/* Activity trend */}
          <div className="card">
            <div style={{ fontSize: 14, fontWeight: 600, marginBottom: 16 }}>Activity — Last 14 Days</div>
            <ResponsiveContainer width="100%" height={180}>
              <AreaChart data={stats?.trend || []}>
                <defs>
                  <linearGradient id="ga" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor="#3b82f6" stopOpacity={0.3}/>
                    <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="gc" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor="#a855f7" stopOpacity={0.3}/>
                    <stop offset="95%" stopColor="#a855f7" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="_id" tick={{ fontSize:10, fill:'#64748b' }} tickLine={false} axisLine={false} />
                <YAxis tick={{ fontSize:10, fill:'#64748b' }} tickLine={false} axisLine={false} />
                <Tooltip contentStyle={{ background:'#131d35', border:'1px solid #1e2d4a', borderRadius:8, fontSize:12 }} />
                <Area type="monotone" dataKey="count"    stroke="#3b82f6" fill="url(#ga)" strokeWidth={2} name="Total" />
                <Area type="monotone" dataKey="critical" stroke="#a855f7" fill="url(#gc)" strokeWidth={2} name="Critical" />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          {/* Risk breakdown pie */}
          <div className="card">
            <div style={{ fontSize: 14, fontWeight: 600, marginBottom: 16 }}>Risk Breakdown</div>
            <ResponsiveContainer width="100%" height={140}>
              <PieChart>
                <Pie data={riskPie} cx="50%" cy="50%" innerRadius={40} outerRadius={65} paddingAngle={3} dataKey="value">
                  {riskPie.map((e, i) => <Cell key={i} fill={e.color} />)}
                </Pie>
                <Tooltip contentStyle={{ background:'#131d35', border:'1px solid #1e2d4a', borderRadius:8, fontSize:12 }} />
              </PieChart>
            </ResponsiveContainer>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 8 }}>
              {riskPie.map(r => (
                <div key={r.name} style={{ display: 'flex', alignItems: 'center', gap: 4, fontSize: 11 }}>
                  <span style={{ width: 8, height: 8, borderRadius: '50%', background: r.color, display: 'inline-block' }} />
                  <span style={{ textTransform: 'capitalize', color: 'var(--text-secondary)' }}>{r.name}: {r.value}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Bottom row */}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
          {/* Live event feed */}
          <div className="card">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 14 }}>
              <div style={{ fontSize: 14, fontWeight: 600 }}>Live Event Feed</div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11 }}>
                <span className="live-dot pulse-dot" /><span style={{ color: 'var(--green)' }}>Real-time</span>
              </div>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 300, overflowY: 'auto' }}>
              {feed.length === 0 && <div style={{ color: 'var(--text-muted)', fontSize: 12, padding: 12, textAlign: 'center' }}>Waiting for events…</div>}
              {feed.map((e, i) => (
                <div key={e.id || e._id || i} className="animate-fade" onClick={() => navigate(`/events/${e.id||e._id}`)}
                  style={{
                    display: 'flex', alignItems: 'center', gap: 10, padding: '8px 10px',
                    background: 'var(--bg-secondary)', borderRadius: 8, cursor: 'pointer',
                    border: '1px solid var(--border)', transition: 'border-color 0.15s'
                  }}>
                  <span style={{ width: 8, height: 8, borderRadius: '50%', background: RISK_COLORS[e.riskLevel], flexShrink: 0 }} />
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontSize: 12, fontWeight: 500 }}>{e.trap?.name || e.trapName || 'Unknown trap'}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }} className="mono">{e.ip} · {e.geo?.country || e.country || '?'}</div>
                  </div>
                  <span className={`badge badge-${e.riskLevel}`}>{e.riskLevel}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Top countries */}
          <div className="card">
            <div style={{ fontSize: 14, fontWeight: 600, marginBottom: 14 }}>Top Attack Origins</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {(stats?.topCountries || []).slice(0,8).map((c, i) => {
                const max = stats.topCountries[0]?.count || 1;
                return (
                  <div key={i}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                      <span>{c._id || 'Unknown'}</span>
                      <span style={{ color: 'var(--text-muted)' }}>{c.count}</span>
                    </div>
                    <div style={{ background: 'var(--bg-secondary)', borderRadius: 4, height: 5, overflow: 'hidden' }}>
                      <div style={{ width: `${(c.count/max)*100}%`, height: '100%', background: 'var(--accent)', borderRadius: 4, transition: 'width 0.5s' }} />
                    </div>
                  </div>
                );
              })}
              {(!stats?.topCountries?.length) && <div style={{ color: 'var(--text-muted)', fontSize: 12, textAlign: 'center', padding: 12 }}>No data yet</div>}
            </div>
          </div>
        </div>
      </div>
    </PageShell>
  );
}

function PageShell({ children }) {
  return <div style={{ minHeight: '100vh' }}>{children}</div>;
}

function LoadingSpinner() {
  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '60vh' }}>
      <div style={{ textAlign: 'center' }}>
        <div style={{
          width: 36, height: 36, border: '3px solid var(--border)', borderTopColor: 'var(--accent)',
          borderRadius: '50%', animation: 'spin 0.7s linear infinite', margin: '0 auto 12px'
        }} />
        <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>Loading…</div>
      </div>
    </div>
  );
}

const style = document.createElement('style');
style.textContent = `@keyframes spin { to { transform: rotate(360deg); } }`;
document.head.appendChild(style);
