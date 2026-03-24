import React, { useEffect, useState } from 'react';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts';
import api from '../utils/api';

const RISK_COLORS = { low:'#22c55e', medium:'#f59e0b', high:'#ef4444', critical:'#a855f7' };

export default function Reports() {
  const [stats, setStats]       = useState(null);
  const [patterns, setPatterns] = useState(null);
  const [heatmap, setHeatmap]   = useState(null);
  const [loading, setLoading]   = useState(true);
  const [exporting, setExporting] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);

  useEffect(() => {
    Promise.all([
      api.get('/dashboard/stats'),
      api.get('/events/analysis/heatmap').catch(() => ({ data: null }))
    ]).then(([s, h]) => {
      setStats(s.data);
      setHeatmap(h.data);
    }).finally(() => setLoading(false));
  }, []);

  const exportPDF = async () => {
    setExporting(true);
    try {
      const res = await api.get('/reports/pdf', { responseType: 'blob' });
      const url = URL.createObjectURL(res.data);
      const a   = document.createElement('a');
      a.href = url; a.download = `trapwire-report-${new Date().toISOString().slice(0,10)}.pdf`;
      a.click(); URL.revokeObjectURL(url);
    } catch (_) { alert('PDF export failed'); }
    finally { setExporting(false); }
  };

  const exportSTIX = async () => {
    try {
      const res = await api.get('/reports/stix', { responseType: 'blob' });
      const url = URL.createObjectURL(res.data);
      const a   = document.createElement('a');
      a.href = url; a.download = 'trapwire-stix.json';
      a.click(); URL.revokeObjectURL(url);
    } catch (_) { alert('STIX export failed'); }
  };

  const runPatternAnalysis = async () => {
    setAnalyzing(true);
    try {
      const { data } = await api.get('/events/analysis/patterns');
      setPatterns(data.patterns);
    } catch (_) {} finally { setAnalyzing(false); }
  };

  const DAYS = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
  const HOURS = Array.from({length:24}, (_,i) => i);

  const heatmapMax = heatmap ? Math.max(...heatmap.flat().map(c => c.count)) : 1;

  const trendData = (stats?.trend || []).map(d => ({
    date: d._id?.slice(5),
    total: d.count,
    critical: d.critical,
    high: d.high
  }));

  const trapTypeData = (stats?.topTrapTypes || []).map(t => ({
    name: t._id?.replace('_',' '),
    count: t.count
  }));

  return (
    <div style={{ padding:'24px 28px' }}>
      <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom:24 }}>
        <div>
          <h1 style={{ fontSize:22, fontWeight:700 }}>Reports & Analytics</h1>
          <p style={{ color:'var(--text-muted)', fontSize:13 }}>Export intelligence reports and analyze attack patterns</p>
        </div>
        <div style={{ display:'flex', gap:10 }}>
          <button className="btn btn-ghost" style={{ fontSize:12 }} onClick={exportSTIX}>
            📡 Export STIX Feed
          </button>
          <button className="btn btn-primary" style={{ fontSize:12 }} onClick={exportPDF} disabled={exporting}>
            {exporting ? '⏳ Generating…' : '📄 Export PDF Report'}
          </button>
        </div>
      </div>

      {/* Export cards */}
      <div style={{ display:'grid', gridTemplateColumns:'repeat(3,1fr)', gap:16, marginBottom:24 }}>
        <ExportCard
          icon="📄" title="PDF Security Report"
          desc="Branded PDF with executive summary, top attackers, event table, and AI analysis. Professional enough to hand to a CISO."
          action={exportPDF} actionLabel={exporting ? 'Generating…' : 'Download PDF'}
          loading={exporting} />
        <ExportCard
          icon="📡" title="STIX 2.1 Threat Feed"
          desc="Export all captured attacker IPs as a STIX 2.1 bundle — the same format used by IBM QRadar, Splunk, and CrowdStrike."
          action={exportSTIX} actionLabel="Export STIX JSON" />
        <ExportCard
          icon="🤖" title="AI Pattern Analysis"
          desc="Run Claude AI over your recent events to find hidden clusters, re-identified attackers, and coordinated attack patterns."
          action={runPatternAnalysis} actionLabel={analyzing ? 'Analyzing…' : 'Run Analysis'}
          loading={analyzing} />
      </div>

      {/* AI patterns result */}
      {patterns && (
        <div className="card" style={{ marginBottom:24 }}>
          <div style={{ fontSize:14, fontWeight:600, marginBottom:14 }}>🤖 AI Pattern Analysis Results</div>
          {patterns.overallAssessment && (
            <div style={{ padding:14, background:'var(--bg-secondary)', borderRadius:8, marginBottom:14,
              borderLeft:'3px solid var(--accent)' }}>
              <div style={{ fontSize:12, fontWeight:600, color:'var(--accent)', marginBottom:6 }}>Overall Assessment</div>
              <div style={{ fontSize:12, lineHeight:1.7, color:'var(--text-secondary)' }}>{patterns.overallAssessment}</div>
            </div>
          )}
          {patterns.clusters?.length > 0 && (
            <div>
              <div style={{ fontSize:12, fontWeight:600, marginBottom:10 }}>Detected Clusters</div>
              <div style={{ display:'flex', flexDirection:'column', gap:8 }}>
                {patterns.clusters.map((c, i) => (
                  <div key={i} style={{ padding:12, background:'var(--bg-secondary)', borderRadius:8,
                    borderLeft:`3px solid ${RISK_COLORS[c.threatLevel] || '#888'}` }}>
                    <div style={{ display:'flex', alignItems:'center', gap:8, marginBottom:4 }}>
                      <span className={`badge badge-${c.threatLevel}`} style={{ fontSize:9 }}>{c.threatLevel}</span>
                      <span style={{ fontSize:12, fontWeight:500 }}>{c.description}</span>
                    </div>
                    <div style={{ fontSize:11, color:'var(--text-muted)' }}>{c.pattern}</div>
                    <div style={{ fontSize:10, color:'var(--text-muted)', marginTop:4 }}>
                      {c.eventIndices?.length} related events
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
          {patterns.topRecommendation && (
            <div style={{ marginTop:14, padding:12, background:'#052e16', borderRadius:8,
              border:'1px solid #166534' }}>
              <div style={{ fontSize:11, fontWeight:600, color:'var(--green)', marginBottom:4 }}>Top Recommendation</div>
              <div style={{ fontSize:12, color:'var(--text-secondary)' }}>{patterns.topRecommendation}</div>
            </div>
          )}
        </div>
      )}

      {!loading && (
        <>
          {/* Trend chart */}
          <div style={{ display:'grid', gridTemplateColumns:'2fr 1fr', gap:16, marginBottom:24 }}>
            <div className="card">
              <div style={{ fontSize:14, fontWeight:600, marginBottom:16 }}>Event Trend — Last 14 Days</div>
              <ResponsiveContainer width="100%" height={200}>
                <BarChart data={trendData} barSize={16}>
                  <XAxis dataKey="date" tick={{ fontSize:10, fill:'#64748b' }} tickLine={false} axisLine={false} />
                  <YAxis tick={{ fontSize:10, fill:'#64748b' }} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={{ background:'#131d35', border:'1px solid #1e2d4a', borderRadius:8, fontSize:12 }} />
                  <Bar dataKey="total"    fill="#3b82f6" name="Total"    radius={[3,3,0,0]} />
                  <Bar dataKey="critical" fill="#a855f7" name="Critical" radius={[3,3,0,0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="card">
              <div style={{ fontSize:14, fontWeight:600, marginBottom:16 }}>Events by Trap Type</div>
              <ResponsiveContainer width="100%" height={200}>
                <BarChart data={trapTypeData} layout="vertical" barSize={12}>
                  <XAxis type="number" tick={{ fontSize:10, fill:'#64748b' }} tickLine={false} axisLine={false} />
                  <YAxis type="category" dataKey="name" tick={{ fontSize:10, fill:'#94a3b8' }} width={110} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={{ background:'#131d35', border:'1px solid #1e2d4a', borderRadius:8, fontSize:12 }} />
                  <Bar dataKey="count" radius={[0,3,3,0]}>
                    {trapTypeData.map((_, i) => <Cell key={i} fill={['#3b82f6','#a855f7','#ef4444','#f59e0b','#22c55e','#06b6d4','#ec4899'][i % 7]} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Attack heatmap */}
          {heatmap && (
            <div className="card">
              <div style={{ fontSize:14, fontWeight:600, marginBottom:16 }}>Attack Timing Heatmap — Day × Hour</div>
              <div style={{ overflowX:'auto' }}>
                <div style={{ display:'flex', gap:0, minWidth:700 }}>
                  {/* Day labels */}
                  <div style={{ display:'flex', flexDirection:'column', gap:2, marginRight:8 }}>
                    <div style={{ height:20 }} />
                    {DAYS.map(d => (
                      <div key={d} style={{ height:22, display:'flex', alignItems:'center', fontSize:10, color:'var(--text-muted)', width:30 }}>{d}</div>
                    ))}
                  </div>
                  {/* Grid */}
                  <div style={{ flex:1 }}>
                    {/* Hour labels */}
                    <div style={{ display:'flex', gap:2, marginBottom:4 }}>
                      {HOURS.map(h => (
                        <div key={h} style={{ flex:1, textAlign:'center', fontSize:9, color:'var(--text-muted)' }}>
                          {h % 4 === 0 ? `${h}h` : ''}
                        </div>
                      ))}
                    </div>
                    {/* Cells */}
                    {DAYS.map((day, di) => (
                      <div key={day} style={{ display:'flex', gap:2, marginBottom:2 }}>
                        {HOURS.map(hour => {
                          const cell  = heatmap[di]?.[hour];
                          const count = cell?.count || 0;
                          const pct   = heatmapMax > 0 ? count / heatmapMax : 0;
                          const bg    = count === 0 ? 'var(--bg-secondary)' :
                            pct < 0.25 ? '#1e3a5f' : pct < 0.5 ? '#1d4ed8' : pct < 0.75 ? '#2563eb' : '#ef4444';
                          return (
                            <div key={hour} title={`${day} ${hour}:00 — ${count} events`} style={{
                              flex:1, height:22, borderRadius:3, background:bg,
                              cursor: count > 0 ? 'pointer' : 'default',
                              transition:'opacity 0.15s', opacity: count > 0 ? 1 : 0.5
                            }} />
                          );
                        })}
                      </div>
                    ))}
                  </div>
                </div>
                <div style={{ display:'flex', alignItems:'center', gap:6, marginTop:10, fontSize:10, color:'var(--text-muted)' }}>
                  <span>Less</span>
                  {['var(--bg-secondary)','#1e3a5f','#1d4ed8','#2563eb','#ef4444'].map((c,i) => (
                    <div key={i} style={{ width:14, height:14, borderRadius:2, background:c }} />
                  ))}
                  <span>More attacks</span>
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function ExportCard({ icon, title, desc, action, actionLabel, loading }) {
  return (
    <div className="card" style={{ display:'flex', flexDirection:'column' }}>
      <div style={{ fontSize:28, marginBottom:10 }}>{icon}</div>
      <div style={{ fontSize:14, fontWeight:600, marginBottom:6 }}>{title}</div>
      <div style={{ fontSize:12, color:'var(--text-muted)', lineHeight:1.6, flex:1, marginBottom:16 }}>{desc}</div>
      <button className="btn btn-primary" style={{ fontSize:12 }} onClick={action} disabled={loading}>
        {actionLabel}
      </button>
    </div>
  );
}
