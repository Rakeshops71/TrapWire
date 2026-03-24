const nodemailer = require('nodemailer');
const axios = require('axios');

const transporter = nodemailer.createTransport({
  host:   process.env.EMAIL_HOST  || 'smtp.gmail.com',
  port:   parseInt(process.env.EMAIL_PORT) || 587,
  secure: false,
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

const RISK_COLORS = {
  low:      '#22c55e',
  medium:   '#f59e0b',
  high:     '#ef4444',
  critical: '#7c3aed'
};

const RISK_EMOJI = { low: '🟢', medium: '🟡', high: '🔴', critical: '🟣' };

/**
 * Send email alert with full event details
 */
async function sendEmailAlert(event, trap, user) {
  if (!process.env.EMAIL_USER) return;
  const color  = RISK_COLORS[event.riskLevel] || '#gray';
  const emoji  = RISK_EMOJI[event.riskLevel]  || '⚪';

  const html = `
  <div style="font-family:sans-serif;max-width:600px;margin:0 auto">
    <div style="background:${color};padding:20px;border-radius:8px 8px 0 0">
      <h1 style="color:white;margin:0;font-size:20px">${emoji} TrapWire Alert — ${event.riskLevel.toUpperCase()}</h1>
    </div>
    <div style="border:1px solid #e5e7eb;border-top:none;padding:24px;border-radius:0 0 8px 8px">
      <h2 style="margin-top:0">Trap Triggered: ${trap.name}</h2>
      <table style="width:100%;border-collapse:collapse">
        ${row('Trap Type',    trap.type)}
        ${row('Attacker IP',  event.ip)}
        ${row('Country',      `${event.geo?.country} (${event.geo?.city})`)}
        ${row('Device',       `${event.device?.os} / ${event.device?.browser}`)}
        ${row('Risk Score',   `${event.riskScore}/100`)}
        ${row('Tor Exit Node',event.intel?.isTor ? '⚠️ YES' : 'No')}
        ${row('VPN Detected', event.intel?.isVpn ? `⚠️ YES (${event.intel?.vpnConfidence}% confidence)` : 'No')}
        ${row('AbuseIPDB',    event.intel?.abuseScore !== null ? `${event.intel?.abuseScore}/100` : 'Not checked')}
        ${row('Intel Badges', event.intel?.badges?.join(', ') || 'None')}
        ${row('Triggered at', new Date(event.createdAt).toLocaleString())}
      </table>
      ${event.aiSummary ? `
      <div style="background:#f9fafb;border-left:4px solid ${color};padding:16px;margin-top:20px;border-radius:0 8px 8px 0">
        <strong>AI Analysis:</strong><br>${event.aiSummary}
      </div>` : ''}
      <div style="margin-top:24px;text-align:center">
        <a href="${process.env.CLIENT_URL}/events/${event._id}"
           style="background:${color};color:white;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:bold">
          View Full Event →
        </a>
      </div>
    </div>
    <p style="color:#9ca3af;font-size:12px;text-align:center">TrapWire — Deception-based threat detection</p>
  </div>`;

  try {
    await transporter.sendMail({
      from:    `"TrapWire" <${process.env.EMAIL_USER}>`,
      to:      user.email,
      subject: `${emoji} [${event.riskLevel.toUpperCase()}] Trap triggered: ${trap.name} — ${event.geo?.country}`,
      html
    });
  } catch (err) {
    console.error('Email alert failed:', err.message);
  }
}

function row(label, value) {
  return `<tr style="border-bottom:1px solid #f3f4f6">
    <td style="padding:8px 0;color:#6b7280;width:40%">${label}</td>
    <td style="padding:8px 0;font-weight:500">${value || '—'}</td>
  </tr>`;
}

/**
 * Send Slack webhook alert
 */
async function sendSlackAlert(event, trap) {
  const url = process.env.SLACK_WEBHOOK_URL;
  if (!url) return;
  const emoji = RISK_EMOJI[event.riskLevel] || '⚪';
  try {
    await axios.post(url, {
      text: `${emoji} *TrapWire Alert* — ${event.riskLevel.toUpperCase()}`,
      attachments: [{
        color:  RISK_COLORS[event.riskLevel],
        fields: [
          { title: 'Trap',       value: trap.name,                 short: true },
          { title: 'IP',         value: event.ip,                  short: true },
          { title: 'Country',    value: event.geo?.country,        short: true },
          { title: 'Risk Score', value: `${event.riskScore}/100`,  short: true },
          { title: 'Badges',     value: event.intel?.badges?.join(', ') || 'None', short: false },
          ...(event.aiSummary ? [{ title: 'AI Summary', value: event.aiSummary, short: false }] : [])
        ],
        footer: 'TrapWire',
        ts:     Math.floor(Date.now() / 1000)
      }]
    }, { timeout: 4000 });
  } catch (err) {
    console.error('Slack alert failed:', err.message);
  }
}

/**
 * Send push notification via ntfy.sh (free, no signup needed)
 */
async function sendPushAlert(event, trap) {
  const topic = process.env.NTFY_TOPIC;
  if (!topic) return;
  const emoji = RISK_EMOJI[event.riskLevel] || '⚪';
  try {
    await axios.post(`https://ntfy.sh/${topic}`, 
      `${trap.name} triggered by ${event.ip} (${event.geo?.country}) — Risk: ${event.riskScore}/100`, {
      headers: {
        Title:    `${emoji} TrapWire: ${event.riskLevel.toUpperCase()} Alert`,
        Priority: event.riskLevel === 'critical' ? 'urgent' : event.riskLevel === 'high' ? 'high' : 'default',
        Tags:     `warning,${event.riskLevel}`
      },
      timeout: 4000
    });
  } catch (err) {
    console.error('Push alert failed:', err.message);
  }
}

/**
 * Dispatch all configured alerts based on user preferences and risk level
 */
async function dispatchAlerts(event, trap, users) {
  const riskRank = { low: 0, medium: 1, high: 2, critical: 3 };
  for (const user of users) {
    const minRank = riskRank[user.notifications?.minLevel || 'high'];
    const evtRank = riskRank[event.riskLevel];
    if (evtRank < minRank) continue;

    const tasks = [];
    if (user.notifications?.email) tasks.push(sendEmailAlert(event, trap, user));
    if (user.notifications?.slack) tasks.push(sendSlackAlert(event, trap));
    if (user.notifications?.push)  tasks.push(sendPushAlert(event, trap));
    await Promise.allSettled(tasks);
  }
}

module.exports = { dispatchAlerts, sendEmailAlert, sendSlackAlert, sendPushAlert };
