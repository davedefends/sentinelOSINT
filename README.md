# SentinelOSINT

![Python](https://img.shields.io/badge/python-3.9%2B-38bdf8?style=flat-square)
![Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-22c55e?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)
![Storage](https://img.shields.io/badge/database-SQLite-64748b?style=flat-square)

**SentinelOSINT** is a zero-dependency, local-first **OSINT, Threat Intelligence, Recon & Detection Engineering Workbench** built with Python 3 standard library, SQLite, and a dark-mode security operations web dashboard.

No `pip install`, no `npm install`, no Docker required — clone and run in seconds.

---

## Key Capabilities

### 1. Live Threat Intelligence Feeds (22 Keyless Sources)
- **Command Center Overview**: Live KPIs, IOC type distribution, top threat families, top ransomware groups, CVE severity charts, feed health monitor, universal `/` search & pivot bar, and one-click **Daily Threat Brief** (printable HTML & Markdown).
- **Security News Aggregator**: Concurrent RSS/Atom ingestion from BleepingComputer, The Hacker News, Krebs on Security, Dark Reading, CISA Advisories, SANS ISC, Schneier on Security, and SecurityWeek — plus custom RSS feed management, bookmarking, and automatic CVE & topic tagging.
- **Live IOC Threat Feed**: Pulls keyless public feeds from **OpenPhish**, **ThreatView (Domains & MD5 Hashes)**, **abuse.ch Feodo Tracker**, **abuse.ch SSLBL**, **Emerging Threats Compromised IPs**, **IPsum**, **Tor Project Exit Nodes**, and **Spamhaus DROP CIDRs**.
  - **Safe Defang Mode ON by default** (`hxxp://`, `[.]`)
  - Bulk raw-text IOC extraction & import
  - Export filtered IOCs to **CSV**, **JSON**, **STIX 2.1 Bundle**, or **Blocklist (.txt)**
- **Vulnerabilities & Exploit Radar**: Full searchable **CISA KEV** catalog (with ransomware campaign filter & due dates) + recent **NVD / CIRCL CVEs** enriched with **FIRST EPSS** exploitation probability + **Exploit-DB RSS & GitHub CVE PoC Radar** (auto-badged with `PoC`).
- **Ransomware Tracker**: Live leak-site victim claims from **Ransomware.live**, filterable by group, sector, and country with trend visualizations.

### 2. OSINT Enrichment, Relationship Graph & Bulk Triage
- **Universal Enrichment Lab**: Auto-classifies and enriches any IP, Domain, URL, File Hash (MD5/SHA1/SHA256), CVE, or Email in parallel using keyless public endpoints:
  - **Shodan InternetDB** (open ports, CVEs, CPEs, hostnames)
  - **GreyNoise Community** (internet background noise vs. RIOT classification)
  - **URLScan.io** (historical scan telemetry)
  - **Cloudflare DNS-over-HTTPS** (A, AAAA, MX, NS, TXT, DMARC)
  - **RDAP**, **crt.sh** (Certificate Transparency subdomains), **ip-api** (Geo/ASN), **FIRST EPSS**, **NVD**, plus **Tor Exit** & **Spamhaus DROP** CIDR checks
  - **Interactive SVG Relationship Graph** linking indicators to ASNs, ports, CVEs, subdomains, and malware families
  - Optional API keys in Settings for **VirusTotal**, **AbuseIPDB**, **AlienVault OTX**, **Shodan**, **Censys**, **Have I Been Pwned**, **URLScan.io**, **GreyNoise**, and **NVD**
- **Bulk IOC Triage**: Paste up to 40 indicators for parallel local IOC, Tor/DROP, Shodan InternetDB, Geo/ASN, and DNS triage with CSV export.

### 3. Attack Surface Recon & Local Static File Triage
- **TLS, HTTP Security Headers & Shodan Favicon Hash**: Inspect SSL certificates (SANs, issuer, expiry), grade HTTP security headers (`HSTS`, `CSP`, `XFO`, `XCTO`, `Referrer-Policy`, `Permissions-Policy`), fetch `robots.txt` / `security.txt`, and calculate **MurmurHash3** (`http.favicon.hash:`) for direct Shodan pivoting.
- **Typosquatting / Lookalike Domain Scanner**: Generates TLD swaps, phishing prefixes/suffixes, homoglyphs, omissions, and transpositions with live DNS checks.
- **Username OSINT Checker**: Concurrent profile presence checks across 12 public platforms.
- **Local Static File / Artifact Triage (Zero External Upload)**: Drag-and-drop analysis for MD5/SHA1/SHA256, Shannon entropy, magic file type, PDF metadata, suspicious PowerShell/macro/PDF JS/Win32 API patterns, embedded IOCs, and local IOC DB matching.

### 4. Detection Engineering, MITRE ATT&CK & Analyst Toolkit
- **Detection Rule Generator**: One-click export of IOCs or Watchlist cases into **Sigma YAML**, **YARA**, **Splunk SPL**, **Microsoft Sentinel/Defender KQL**, **Elastic KQL**, and **Suricata IDS** rules.
- **MITRE ATT&CK & APT Explorer**: Searchable Enterprise techniques with detection & mitigation notes alongside APT and ransomware actor profiles.
- **Built-in Utilities**: IOC Extractor & Defanger/Refanger, Cyber Decoder (Base64/URL/Hex/ROT13/JWT Inspector/Epoch/SHA-256), SMTP Email Header Analyzer (SPF/DKIM/DMARC & spoofing warnings), and OSINT Dork Generator.

### 5. Watchlist, Keyword Alerts & Webhooks
- **Watchlist & Cases**: Persistent TLP-marked (`TLP:CLEAR`/`GREEN`/`AMBER`/`RED`) investigation notes with Markdown & JSON report exports.
- **Keyword & Brand Alert Rules**: Automatically evaluates incoming news, KEVs, CVEs, ransomware claims, exploits, and IOCs against your custom watch terms and optionally dispatches alerts to **Slack**, **Discord**, or **Generic JSON webhooks**.

---

## Quick Start

### Prerequisites
- **Python 3.9+** (standard library only — zero external packages required)

### Run Locally
```bash
git clone https://github.com/davedefends/sentinelOSINT.git
cd sentinelOSINT

# Option A: Start in background & open browser (macOS / Linux)
./sentinel open

# Option B: Run directly in foreground (Ctrl+C to stop)
python3 server.py --host 127.0.0.1 --port 8443
```

Then open **http://127.0.0.1:8443** in your browser.

### Background Control Commands
```bash
./sentinel start     # Start server in background
./sentinel stop      # Stop running server cleanly
./sentinel restart   # Restart server
./sentinel status    # Show running status & PID
./sentinel open      # Start (if stopped) and open in default browser
./sentinel logs      # Tail server logs
```

---

## Architecture

```text
sentinelOSINT/
├── server.py          # Multi-threaded HTTP server, REST APIs, background sync scheduler
├── db.py              # Thread-safe SQLite schema & persistence layer (sentinel.db)
├── collectors.py      # Concurrent RSS/Atom, IOC, CISA KEV, NVD/CIRCL, Exploit & Ransomware sync
├── osint_engine.py    # Indicator enrichment, IOC extraction, defanging, email parser, STIX 2.1
├── recon_tools.py     # TLS/Favicon, typosquat, username OSINT, file triage, rules, MITRE, alerts, brief
├── sentinel           # Background start/stop/status/open helper CLI
├── static/
│   ├── index.html     # SPA workbench layout
│   ├── styles.css     # Dark-mode operations theme
│   ├── app.js         # Core dashboard, feeds, lookup & watchlist UI
│   └── modules.js     # Ransomware, exploits, recon, graph, rules, MITRE & alerts UI
├── tests/
│   └── test_core.py   # Unit & live HTTP API integration test suite
└── .github/workflows/
    └── ci.yml         # GitHub Actions CI workflow
```

---

## Optional API Keys & Webhooks

All 22 intelligence feeds and core keyless lookups work immediately without credentials. To enable additional enrichment or alert notifications, open **Feeds & Settings** inside the web UI (keys are stored locally in `sentinel.db`, which is gitignored):

- **Enrichment APIs**: VirusTotal, AbuseIPDB, GreyNoise, URLScan.io, Censys, Have I Been Pwned, AlienVault OTX, Shodan, NVD
- **Alert Webhooks**: Slack Incoming Webhook, Discord Webhook, or Generic JSON Webhook

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## Security & Responsible Use

SentinelOSINT is intended strictly for defensive security operations, threat intelligence analysis, incident response, and authorized reconnaissance. Only perform active probing (such as TLS/HTTP inspection or DNS lookalike checks) against infrastructure you own or have explicit authorization to assess.

## License

Released under the [MIT License](LICENSE).
