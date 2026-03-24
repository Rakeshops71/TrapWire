# 🪤 TrapWire — Deception-Based Threat Detection Platform

> A full-stack enterprise security platform that deploys invisible traps (canary tokens, honeypots, TCP listeners) across your infrastructure and captures rich intelligence on every attacker who triggers them.

---

## 🚀 What Makes TrapWire Unique

| Feature | What It Does | Why It's Impressive |
|---|---|---|
| **Attacker DNA Fingerprinting** | Re-identifies attackers across IPs using 15+ browser/network signals | What ad-fraud companies and banks do |
| **Moving Target Defense** | Every honeypot response shapeshifts — different headers, errors, fake data | Real advanced cyber concept |
| **Trap Chaining** | Trap A plants Trap B — visualize attacker's full kill chain | Nobody at student level builds this |
| **TCP Port Honeypots** | Fake SSH/FTP/MySQL listeners capture raw credentials | Real bots hit these within minutes |
| **SOAR Playbooks** | IF/THEN automation rules like Splunk SOAR | $2B enterprise concept |
| **STIX 2.1 Export** | Industry-standard threat feed compatible with IBM QRadar | Real security standard |
| **AI Intent Classification** | Claude API classifies attacker sophistication & intent | Cutting edge AI + security combo |
| **Immutable Audit Log** | Hash-chained tamper-evident log (mini blockchain) | Digital forensics concept |
| **Threat Intel Enrichment** | Auto-queries AbuseIPDB + Shodan + VirusTotal + Tor lists | Real SOC analyst workflow, automated |
| **AI Pattern Clustering** | Finds hidden connections across events (same attacker, diff IPs) | Threat hunting |

---

## 🛠️ Tech Stack

```
Backend:   Node.js + Express + Socket.io + MongoDB
Frontend:  React + Recharts + React-Leaflet + Tailwind
AI:        Anthropic Claude API
Alerts:    Nodemailer + Slack Webhooks + ntfy.sh (push)
Reports:   PDFKit (PDF) + STIX 2.1 JSON
Intel:     AbuseIPDB + Shodan + VirusTotal + Tor exit list
TCP:       Node.js net module (raw socket listeners)
```

---

## ⚡ Quick Start

### 1. Clone & install

```bash
git clone https://github.com/yourusername/trapwire
cd trapwire

# Install server dependencies
npm install

# Install client dependencies
cd client && npm install && cd ..
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env and fill in your keys
```

**Required:**
- `MONGO_URI` — MongoDB connection string (free: [MongoDB Atlas](https://mongodb.com/atlas))
- `JWT_SECRET` — any random 32+ character string

**Optional (enables extra features):**
- `ANTHROPIC_KEY` — enables AI threat analysis ([get key](https://console.anthropic.com))
- `ABUSEIPDB_KEY` — IP reputation checks ([free tier](https://www.abuseipdb.com))
- `SHODAN_KEY` — open ports lookup ([free tier](https://shodan.io))
- `EMAIL_USER` / `EMAIL_PASS` — email alerts
- `NTFY_TOPIC` — mobile push notifications (free, no signup at [ntfy.sh](https://ntfy.sh))

### 3. Run

```bash
# Development (runs server + client together)
npm run dev

# Production
npm start          # server only
cd client && npm run build   # build frontend
```

Server: http://localhost:5000  
Frontend: http://localhost:3000

---

## 🪤 How to Deploy Your First Trap

1. Register an account at `http://localhost:3000`
2. Go to **Traps** → **New Trap**
3. Choose type (e.g. "URL Token"), give it a name like *"AWS Credentials in GitHub"*
4. Copy the generated trap URL
5. Paste it somewhere an attacker might find it (a fake README, a document, an email)
6. The moment anyone clicks it — you see them in the dashboard **in real time**

---

## 📡 TCP Honeypots

TrapWire automatically opens fake TCP ports on startup:

| Our Port | Mimics | What It Captures |
|---|---|---|
| 2222 | SSH (22) | Usernames, passwords, SSH client versions |
| 2121 | FTP (21) | FTP credentials |
| 3307 | MySQL (3306) | MySQL handshake probes |
| 8080 | HTTP | HTTP scanners, vulnerability probers |

Configure in `.env`: `HONEYPOT_PORTS=2222,2121,3307,8080`

> **Note:** Use ports above 1024. Ports below 1024 require root on Linux.

---

## 🌐 Web Honeypots

The following URL paths automatically lure and log scanners:

```
/admin          /wp-admin       /phpmyadmin
/.env           /api/v1         /login
```

Each response uses the **Mutation Engine** — shapeshifting headers and fake error messages so attackers can't fingerprint the system.

---

## 🤖 AI Features

All AI features use the Anthropic Claude API (set `ANTHROPIC_KEY` in `.env`):

- **Per-event summaries** — auto-generated after each trap trigger
- **Attacker intent classification** — run manually from attacker profile page
- **Pattern clustering** — find hidden connections across events
- **Weekly AI digest** — auto-generated every Monday 9am

---

## 📄 PDF Reports

Click **Reports → Export PDF Report** for a branded report containing:
- Executive summary statistics
- AI-generated threat analysis
- Top attackers table
- Recent events log
- Formatted for presenting to a manager or in an interview

---

## 📡 STIX 2.1 Threat Feed

Export your captured attacker data in **STIX 2.1** format — the industry standard used by:
- IBM QRadar
- Splunk SIEM
- Palo Alto XSOAR
- CrowdStrike Falcon

Go to **Reports → Export STIX Feed**

---

## ⚙️ SOAR Playbooks Example

```
Name: "Block Tor attackers instantly"

IF:
  intel.isTor  equals  true
  riskScore    greater_than  60

THEN:
  Send Slack alert
  Send push notification
  Block IP (iptables)
  Create incident
```

Executes automatically within milliseconds of a trap trigger.

---

## 🔗 Project Structure

```
trapwire/
├── server/
│   ├── index.js                 # Express + Socket.io entry
│   ├── config/db.js             # MongoDB connection
│   ├── models/
│   │   ├── User.js              # Auth + preferences
│   │   ├── Trap.js              # Trap config + token
│   │   ├── Event.js             # Every trap trigger
│   │   ├── Attacker.js          # Persistent attacker profile
│   │   ├── Playbook.js          # SOAR automation rules
│   │   └── AuditLog.js          # Immutable chain-of-custody log
│   ├── routes/
│   │   ├── trigger.js           # /t/:token — public trap handler
│   │   ├── auth.js              # Login / register / refresh
│   │   ├── traps.js             # CRUD + STIX export
│   │   ├── events.js            # Events + pattern analysis
│   │   ├── attackers.js         # Profiles + AI classification
│   │   ├── dashboard.js         # Stats + world map data
│   │   ├── reports.js           # PDF + STIX generation
│   │   ├── playbooks.js         # SOAR rules CRUD
│   │   ├── intel.js             # IP lookup + audit log
│   │   └── honeypotWeb.js       # Catch-all web honeypot
│   └── services/
│       ├── fingerprintService.js  # Attacker DNA profiling
│       ├── intelService.js        # AbuseIPDB/Shodan/VirusTotal
│       ├── aiService.js           # Claude API integration
│       ├── alertService.js        # Email/Slack/push alerts
│       ├── honeypotService.js     # TCP port listeners
│       ├── mutationEngine.js      # Moving target defense
│       ├── playbookEngine.js      # SOAR automation execution
│       └── cronService.js         # Weekly digest + cleanup
└── client/src/
    ├── App.jsx                  # Router + auth + socket context
    ├── pages/
    │   ├── Login.jsx            # Auth page
    │   ├── Dashboard.jsx        # Main overview
    │   ├── Traps.jsx            # Trap management
    │   ├── Events.jsx           # Event feed + filters
    │   ├── EventDetail.jsx      # Full forensic event view
    │   ├── Attackers.jsx        # Attacker list
    │   ├── AttackerProfile.jsx  # Timeline + AI classification
    │   ├── Playbooks.jsx        # SOAR rule builder
    │   └── Reports.jsx          # Analytics + exports
    └── utils/api.js             # Axios + JWT refresh
```

---

## 🎤 What to Say in Your Interview

> *"TrapWire is a full-stack deception-based threat detection platform I built from scratch in Node.js. It implements canary tokens, TCP honeypots, moving target defense, attacker DNA fingerprinting, SOAR-style automated playbooks, STIX 2.1 threat feed export, and AI-powered attacker intent classification using the Anthropic API. These are the same capabilities found in enterprise products like CrowdStrike Falcon and Splunk SIEM."*

Then open the dashboard and fire a trap live in the interview. 🚀

---

## ⚠️ Ethical Use Notice

TrapWire is designed exclusively for **defensive security** — detecting unauthorized access to your own systems. All trap activity should be deployed only on infrastructure you own or have permission to monitor. This project is for educational and defensive security purposes only.

---

## 📄 License

MIT — build on it, learn from it, get hired with it.
