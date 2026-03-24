import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import api from '../utils/api';

const RISK_COLORS = { low:'#22c55e', medium:'#f59e0b', high:'#ef4444', critical:'#a855f7' };

export default function EventDetail() {
  const { id }   = useParams();
  const navigate = useNavigate();
  const [event, setEvent]   = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.get(`/events/${id}`)
      .then(({ data }) => setEvent(data))
      .catch(() => navigate('/events'))
      .finally(() => setLoading(false));
  }, [id]);

  if (loading) return <div style={{ padding:40, color:'var(--text-muted)' }}>Loading event…</div>;
  if (!event)  return null;

  const riskColor = RISK_COLORS[event.riskLevel] || '#888';

  return (
    <div style={{ padding:'24px 28px', maxWidth:1100 }}>
      {/* Header */}
      <div style={{ display:'flex', alignItems:'center', gap:12, marginBottom:24 }}>
        <button className="btn btn-ghost" style={{ fontSize:12 }} onClick={() => navigate('/events')}>← Back</button>
        <div style={{ flex:1 }}>
          <div style={{ display:'flex', alignItems:'center', gap:10 }}>
            <h1 style={{ fontSize:20, fontWeight:700 }}>Event Detail</h1>
            <span className={`badge badge-${event.riskLevel}`}>{event.riskLevel?.toUpperCase()}</span>
            <span style={{ fontSize:13, color:'var(--text-muted)' }}>Score: {event.riskScore}/100</span>
          </div>
          <p style={{ color:'var(--text-muted)', fontSize:12, marginTop:2 }}>
            {new Date(event.createdAt).toLocaleString()} · Trap: <strong>{event.trap?.name}</strong>
          </p>
        </div>
        {event.attacker && (
          <button className="btn btn-primary" style={{ fontSize:12 }}
            onClick={() => navigate(`/attackers/${event.attacker._id || event.attacker}`)}>
            View Attacker Profile →
          </button>
        )}
      </div>

      <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:16 }}>
        {/* Attacker Identity */}
        <Section title="🎯 Attacker Identity">
          <Row label="IP Address"    value={<span className="mono" style={{ color:'var(--accent)' }}>{event.ip}</span>} />
          <Row label="Country"       value={`${event.geo?.country || '?'} · ${event.geo?.city || ''} · ${event.geo?.region || ''}`} />
          <Row label="ISP / Org"     value={event.geo?.isp || 'Unknown'} />
          <Row label="Timezone"      value={event.geo?.timezone || '—'} />
          <Row label="Coordinates"   value={event.geo?.lat ? `${event.geo.lat.toFixed(3)}, ${event.geo.lon.toFixed(3)}` : '—'} />
          <Row label="Fingerprint"   value={<span className="mono" style={{ fontSize:10 }}>{event.fingerprintHash?.slice(0,32) || 'N/A'}…</span>} />
        </Section>

        {/* Device & Browser */}
        <Section title="💻 Device & Browser">
          <Row label="Device Type"   value={event.device?.type || '—'} />
          <Row label="OS"            value={event.device?.os || '—'} />
          <Row label="Browser"       value={event.device?.browser || '—'} />
          <Row label="Is Bot"        value={event.device?.isBot ? <span style={{ color:'var(--yellow)' }}>⚠️ Yes</span> : 'No'} />
          <Row label="User Agent"    value={<span style={{ fontSize:10, wordBreak:'break-all' }}>{event.userAgent || '—'}</span>} />
          <Row label="Referer"       value={event.referer || <span style={{ color:'var(--text-muted)' }}>None (direct hit)</span>} />
        </Section>

        {/* Threat Intelligence */}
        <Section title="🔍 Threat Intelligence">
          <Row label="AbuseIPDB Score"  value={
            event.intel?.abuseScore !== null && event.intel?.abuseScore !== undefined
              ? <span style={{ color: event.intel.abuseScore > 50 ? 'var(--red)' : 'var(--green)' }}>{event.intel.abuseScore}/100</span>
              : <span style={{ color:'var(--text-muted)' }}>Not checked</span>
          } />
          <Row label="VirusTotal"       value={
            event.intel?.vtMalicious > 0
              ? <span style={{ color:'var(--red)' }}>⚠️ {event.intel.vtMalicious} engines flagged</span>
              : <span style={{ color:'var(--green)' }}>Clean</span>
          } />
          <Row label="Tor Exit Node"    value={event.intel?.isTor ? <span style={{ color:'var(--red)' }}>⚠️ YES</span> : 'No'} />
          <Row label="VPN Detected"     value={event.intel?.isVpn
            ? <span style={{ color:'var(--yellow)' }}>⚠️ YES ({event.intel?.vpnConfidence}% confidence)</span>
            : 'No'} />
          <Row label="Datacenter IP"    value={event.intel?.isDatacenter ? <span style={{ color:'var(--yellow)' }}>Yes</span> : 'No'} />
          <Row label="Shodan Ports"     value={event.intel?.shodanPorts?.join(', ') || '—'} />
          <Row label="Intel Badges"     value={
            <div style={{ display:'flex', gap:4, flexWrap:'wrap' }}>
              {(event.intel?.badges || []).map(b => <span key={b} className="badge badge-intel" style={{ fontSize:10 }}>{b}</span>)}
              {!event.intel?.badges?.length && <span style={{ color:'var(--text-muted)' }}>None</span>}
            </div>
          } />
        </Section>

        {/* Kill Chain */}
        <Section title="⚔️ Kill Chain Analysis">
          <div style={{ marginBottom:16 }}>
            {['reconnaissance','weaponization','delivery','exploitation','installation','c2','exfiltration'].map((stage, i) => {
              const isActive = stage === event.killChainStage;
              return (
                <div key={stage} style={{
                  display:'flex', alignItems:'center', gap:10, padding:'7px 10px',
                  marginBottom:4, borderRadius:6,
                  background: isActive ? 'rgba(239,68,68,0.1)' : 'transparent',
                  border: isActive ? '1px solid rgba(239,68,68,0.3)' : '1px solid transparent'
                }}>
                  <span style={{ width:20, height:20, borderRadius:'50%', fontSize:10, fontWeight:700,
                    background: isActive ? 'var(--red)' : 'var(--bg-hover)', color: isActive ? '#fff' : 'var(--text-muted)',
                    display:'flex', alignItems:'center', justifyContent:'center', flexShrink:0 }}>{i+1}</span>
                  <span style={{ fontSize:12, textTransform:'capitalize', color: isActive ? 'var(--red)' : 'var(--text-muted)',
                    fontWeight: isActive ? 600 : 400 }}>{stage}</span>
                  {isActive && <span style={{ fontSize:10, color:'var(--red)', marginLeft:'auto' }}>← current stage</span>}
                </div>
              );
            })}
          </div>
          <Row label="Intent (AI)"      value={event.aiIntent?.replace('_',' ') || 'Unknown'} />
          <Row label="AI Confidence"    value={event.aiConfidence ? `${event.aiConfidence}%` : '—'} />
        </Section>
      </div>

      {/* AI Summary */}
      {event.aiSummary && (
        <div className="card" style={{ marginTop:16, borderLeft:'4px solid var(--accent)', borderRadius:'0 12px 12px 0' }}>
          <div style={{ fontSize:13, fontWeight:600, marginBottom:8, color:'var(--accent)' }}>🤖 AI Threat Analysis</div>
          <div style={{ fontSize:13, lineHeight:1.7, color:'var(--text-secondary)' }}>{event.aiSummary}</div>
        </div>
      )}

      {/* Captured POST body (for honeypot pages) */}
      {event.body && Object.keys(event.body).length > 0 && (
        <div className="card" style={{ marginTop:16 }}>
          <div style={{ fontSize:13, fontWeight:600, marginBottom:10 }}>📦 Captured Data</div>
          <pre className="mono" style={{ fontSize:11, color:'var(--text-secondary)', overflow:'auto', maxHeight:200, whiteSpace:'pre-wrap', wordBreak:'break-all' }}>
            {JSON.stringify(event.body, null, 2)}
          </pre>
        </div>
      )}

      {/* Raw headers */}
      <details style={{ marginTop:16 }}>
        <summary style={{ cursor:'pointer', fontSize:13, color:'var(--text-muted)', padding:'10px 0' }}>
          📋 Raw HTTP Headers
        </summary>
        <div className="card" style={{ marginTop:8 }}>
          <pre className="mono" style={{ fontSize:10, color:'var(--text-secondary)', overflow:'auto', maxHeight:200, whiteSpace:'pre-wrap' }}>
            {JSON.stringify(event.headers, null, 2)}
          </pre>
        </div>
      </details>
    </div>
  );
}

function Section({ title, children }) {
  return (
    <div className="card">
      <div style={{ fontSize:13, fontWeight:600, marginBottom:14, paddingBottom:10, borderBottom:'1px solid var(--border)' }}>{title}</div>
      <div style={{ display:'flex', flexDirection:'column', gap:8 }}>{children}</div>
    </div>
  );
}

function Row({ label, value }) {
  return (
    <div style={{ display:'flex', gap:12, alignItems:'flex-start' }}>
      <div style={{ fontSize:11, color:'var(--text-muted)', width:120, flexShrink:0, paddingTop:1 }}>{label}</div>
      <div style={{ fontSize:12, flex:1, wordBreak:'break-word' }}>{value}</div>
    </div>
  );
}
