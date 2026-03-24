const axios = require('axios');

/**
 * AIService
 * Uses Claude API to generate:
 * 1. Plain-English threat summaries for each event
 * 2. Attacker intent classification with confidence
 * 3. Attack pattern clustering across events
 * 4. Weekly digest reports
 */

async function callGemini(prompt, maxTokens = 300) {
  if (!process.env.GEMINI_API_KEY) return null;
  try {
    const res = await axios.post(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${process.env.GEMINI_API_KEY}`, {
      contents: [{ parts: [{ text: prompt }] }],
      generationConfig: { maxOutputTokens: maxTokens }
    }, {
      headers: { 'Content-Type': 'application/json' },
      timeout: 15000
    });
    return res.data?.candidates?.[0]?.content?.parts?.[0]?.text || null;
  } catch (err) {
    console.error('Gemini API Error:', err.response?.data || err.message);
    return null;
  }
}

/**
 * Generate a plain-English threat summary for a single event
 */
async function generateEventSummary(event) {
  const prompt = `You are a cybersecurity analyst. Analyze this security event and write a 2-sentence plain-English summary.
Be specific about what the attacker likely was doing and the threat level. Be direct and factual.

Event data:
- Trap type: ${event.trapType}
- Attacker IP: ${event.ip}
- Country: ${event.geo?.country}
- Device: ${event.device?.type} / ${event.device?.os} / ${event.device?.browser}
- Is bot: ${event.device?.isBot}
- AbuseIPDB score: ${event.intel?.abuseScore ?? 'unavailable'}
- Is Tor exit node: ${event.intel?.isTor}
- Is VPN: ${event.intel?.isVpn} (confidence: ${event.intel?.vpnConfidence}%)
- Shodan open ports: ${event.intel?.shodanPorts?.join(', ') || 'none found'}
- VirusTotal malicious flags: ${event.intel?.vtMalicious ?? 'unavailable'}
- Risk score: ${event.riskScore}/100
- Intel badges: ${event.intel?.badges?.join(', ') || 'none'}
- Kill chain stage: ${event.killChainStage}

Write exactly 2 sentences. First sentence: what the attacker likely is. Second sentence: recommended action.`;

  return await callGemini(prompt, 150);
}

/**
 * Classify attacker intent from their full profile
 */
async function classifyAttackerIntent(attackerProfile) {
  const prompt = `You are a threat intelligence analyst. Classify this attacker's intent.

Attacker profile:
- Total events: ${attackerProfile.totalEvents}
- Traps triggered: ${attackerProfile.trapTypes?.join(', ')}
- Countries: ${attackerProfile.countries?.join(', ')}
- IPs used: ${attackerProfile.ipCount}
- Time span: ${attackerProfile.timeSpanHours} hours
- Devices/browsers seen: ${attackerProfile.devices?.join(', ')}
- Kill chain stages reached: ${attackerProfile.killChainStages?.join(', ')}
- Intel badges: ${attackerProfile.badges?.join(', ')}
- Is bot: ${attackerProfile.isBot}
- VPN usage: ${attackerProfile.vpnUsage}

Respond in this exact JSON format (no other text):
{
  "intent": "automated_scanner|targeted_recon|opportunistic|insider_threat|unknown",
  "sophistication": "low|medium|high|nation_state",
  "confidence": 0-100,
  "summary": "2-sentence analyst narrative about this attacker",
  "recommendation": "one specific action to take"
}`;

  const text = await callGemini(prompt, 250);
  if (!text) return null;

  try {
    const json = text.match(/\{[\s\S]*\}/)?.[0];
    return json ? JSON.parse(json) : null;
  } catch (_) { return null; }
}

/**
 * Find clusters and patterns across multiple events
 * "3 different IPs with same fingerprint = same attacker"
 */
async function findAttackPatterns(events) {
  if (!events?.length) return null;

  const summary = events.slice(0, 20).map(e => ({
    ip: e.ip,
    country: e.geo?.country,
    fingerprint: e.fingerprintHash?.substring(0, 8),
    trapType: e.trapType,
    timestamp: e.createdAt,
    isBot: e.device?.isBot,
    badges: e.intel?.badges
  }));

  const prompt = `You are a threat intelligence analyst. Find patterns and clusters in these security events.
Look for: same attacker using different IPs, coordinated attacks, scanning patterns, insider threats.

Events (last 20):
${JSON.stringify(summary, null, 2)}

Respond in this JSON format:
{
  "clusters": [
    {
      "description": "what this cluster represents",
      "eventIndices": [0,1,2],
      "threatLevel": "low|medium|high|critical",
      "pattern": "one sentence describing the attack pattern"
    }
  ],
  "overallAssessment": "2-sentence overall threat landscape summary",
  "topRecommendation": "single most important action to take"
}`;

  const text = await callGemini(prompt, 400);
  if (!text) return null;

  try {
    const json = text.match(/\{[\s\S]*\}/)?.[0];
    return json ? JSON.parse(json) : null;
  } catch (_) { return null; }
}

/**
 * Generate weekly AI digest
 */
async function generateWeeklyDigest(stats) {
  const prompt = `You are a CISO writing a weekly security digest. Based on this week's TrapWire data, write a 3-paragraph executive summary.

Stats this week:
- Total trap triggers: ${stats.totalEvents}
- Critical events: ${stats.criticalCount}
- New attackers: ${stats.newAttackers}
- Top countries: ${stats.topCountries?.join(', ')}
- Most triggered trap type: ${stats.topTrapType}
- Average risk score: ${stats.avgRiskScore}
- Attackers using Tor: ${stats.torCount}
- Pattern clusters found: ${stats.clusters}

Write: 1) Executive summary paragraph, 2) Key threats paragraph, 3) Recommendations paragraph.
Keep it professional and concise.`;

  return await callGemini(prompt, 500);
}

module.exports = {
  generateEventSummary,
  classifyAttackerIntent,
  findAttackPatterns,
  generateWeeklyDigest
};
