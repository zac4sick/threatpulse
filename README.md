# ThreatPulse

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/zac4sick/threatpulse/badge)](https://scorecard.dev/viewer/?uri=github.com/zac4sick/threatpulse) [![CodeQL](https://github.com/zac4sick/threatpulse/actions/workflows/codeql.yml/badge.svg)](https://github.com/zac4sick/threatpulse/actions/workflows/codeql.yml) [![Tests](https://github.com/zac4sick/threatpulse/actions/workflows/ci.yml/badge.svg)](https://github.com/zac4sick/threatpulse/actions/workflows/ci.yml)

A minimal, live threat-intel dashboard. It answers one question: **what needs my attention right now?**
It runs free on GitHub Pages (recommended) or on Google Cloud Run.

- **Vulnerabilities:** every CISA known-exploited flaw from the last 30 days, plus new high/critical CVEs from NVD, ranked P1–P4. Each card has a plain-English summary and the fix.
- **Ransomware (dark-web monitoring):** alleged victims posted on leak sites, merged from ransomware.live and RansomLook. A claim seen by both trackers is marked "2 trackers".
- **Data breaches:** new data leaks spotted on dark-web forums, from researchers who monitor them and publish write-ups (Daily Dark Web, Dark Web Informer). Also confirmed breaches from Have I Been Pwned and breach news from DataBreaches.net, Security Affairs, Krebs on Security and UpGuard. Duplicate stories are merged, record counts are extracted, and South Asia mentions are tagged. Only the clear-web write-ups are linked, never forums, onion sites or leaked data.
- **IOCs & news:** fresh high-confidence malware indicators from abuse.ch ThreatFox (shown defanged), plus headlines.
- **Trends:** exploited flaws per week, most active ransomware groups, most targeted sectors, most active malware families.
- **Outage detector:** live status of 31 services read from each provider's official status page. That includes **Microsoft 365, Outlook, Teams, OneDrive and Azure**, via the public JSON behind status.cloud.microsoft, plus a **Security tools** group (Microsoft Defender XDR, Cortex XSOAR filtered to its own regions on Palo Alto's status page, SentinelOne, Proofpoint Security Awareness, and reachability checks for VirusTotal and ServiceNow, neither of which publishes a public status page), plus Cloudflare, Google Cloud and Workspace, Slack, Zoom, GitHub, OpenAI, Anthropic and more. It also checks your own sites (`WATCH_SITES`) for uptime, response time and TLS certificate expiry, keeps a 48-hour uptime strip, and sends Telegram alerts when something goes down or recovers.
- **South Asia view:** one toggle filters leak claims and headlines to Sri Lanka and its neighbours.
- **My stack:** visitors type the vendors they run. Matching cards get a ★ and move to the top (saved in their browser). The server-side `WATCHLIST` raises those items one priority level and flags them in Telegram alerts.

## Architecture

```
Cloud Scheduler (hourly, OIDC-signed)
        │ POST /tasks/refresh
        ▼
Cloud Run service ──fetch──> CISA KEV · EPSS · NVD · ransomware.live · RansomLook · ThreatFox · HIBP · RSS
  │  score + optional AI summaries (Groq free tier)      └─ new P1 ──> Telegram
  ▼
Cloud Storage bucket: data.json + history/YYYY-MM-DD.json
  ▲
  └── GET /api/data (cached 60 s) <── browser loads the static page
```

| Priority | Rule |
| --- | --- |
| **P1** | In CISA KEV, or used in ransomware campaigns |
| **P2** | EPSS ≥ 50% (likely to be exploited within 30 days) |
| **P3** | CVSS ≥ 7.0 |
| **P4** | Everything else |
| ★ | Matches your `WATCHLIST`, so it moves up one level |

## Risk scoring and enrichment

Every CVE is enriched from its official CVE.org record (vendor, product, affected versions, CVSS 3.1/4.0, CWE, patch and advisory links, CISA ADP SSVC), PoC-in-GitHub and the Nuclei template index, then ranked by the **ThreatPulse risk score**: an explainable 0–100 score (Critical / High / Medium / Low / Informational) whose every point is shown on the card. Source scores (CVSS, EPSS, KEV, SSVC) are never changed. See [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

Indicators from ThreatFox, URLhaus, MalwareBazaar and Feodo Tracker are merged, de-duplicated and expired after 7 days, and published as `data/iocs.json` for the **IOC search** tab. Settings (repository variables, all optional): `IOC_DAYS` (7), `ENRICH_BUDGET` (250 CVE lookups per run), `ENRICH_TTL_HOURS` (24).

## Threat actors and exposure check

The **Threat actors** tab profiles ransomware groups with recent leak-site claims (claim counts, sectors, countries, documented TTPs and tools) and every MITRE ATT&CK group (aliases, techniques by tactic, software). Links between the two are exact name or alias matches only. The **exposure check** in Data breaches searches a company or domain across the claims and breach reports in the browser. Published as `data/groups.json` and `data/actors.json`; ATT&CK is re-read weekly.

## Connections and history

The **Connections** tab is an evidence-based graph linking CVEs, ransomware groups, ATT&CK groups, software, techniques, malware families and countries; every link shows its source and evidence, and nothing is inferred from timing. The Trends tab adds a year of daily history (claims, indicators, risk mix) and rising groups. Published as `data/graph.json` and `data/history.json`.

## Briefings, watchlists and source health

- **Briefing tab:** a daily (last 24 h) and weekly briefing built from the same feeds, with key takeaways, what to patch first, ransomware activity, South Asia, breach reports and malware. No AI: every sentence comes from counts and records, so it costs nothing and cannot invent facts. Copy as text or print to PDF; the last 30 daily and 12 weekly briefings are kept (`data/briefings.json`).
- **Watchlist tab:** track vendors, CVEs, ransomware groups, countries, sectors, your company or suppliers, and keywords. Matches across vulnerabilities, leak-site claims and breach reports, with "new since your last visit". Saved only in your browser; export/import as JSON.
- **Sources tab:** each feed's state (healthy, degraded, stale, failing, down), 7-day uptime, recent runs and the age of the newest item in each dataset (`data/health.json`).

### Telegram (optional, all off unless you set them)

| Repository variable | Effect |
|---|---|
| `WATCHLIST` | Alerts for **new** matches. Plain words match vendors; typed entries: `cve:CVE-2026-1234`, `group:akira`, `country:LK`, `sector:healthcare`, `domain:example.lk`, `keyword:…`. Matches are never written to the public site. |
| `TELEGRAM_DIGEST` = `on` | Sends the daily briefing once a day, the weekly one on Mondays, and a message when a feed goes down (3 failed runs in a row) or recovers. |
| `NEWS_ALERT_TOPICS` | Topics sent as Telegram alerts when a new story appears. Default `account_takeover`; options: `account_takeover, infostealer, phishing_scam, ransomware, exploited, breach, supply_chain, apt, ai, south_asia`; `off` disables. |
| `DIGEST_HOUR_UTC` | Hour (UTC) after which the digest is sent. Default `3` (08:30 in Sri Lanka). |

## News and topic alerts

The **News** tab collects stories from 12 free publisher feeds (BleepingComputer, The Hacker News, SecurityWeek, The Record, Dark Reading, Krebs on Security, Security Affairs, Help Net Security, Malwarebytes Labs, Unit 42, Cisco Talos, Microsoft Security) plus Google News topic searches that catch police, fraud-helpline and regional warnings (messaging account takeover, SIM swap/OTP fraud, South Asia). Search results are kept only when their own title matches the topic. Stories are tagged by topic, de-duplicated across feeds and kept for 7 days; each feed's health shows on the Sources tab.

**Topic alerts (Telegram):** new stories on 🔔 topics are sent even when there is no CVE. Default: *messaging account takeover* (WhatsApp/Telegram/Signal hijacking, GhostPairing, session theft, SIM swap). Change with the `NEWS_ALERT_TOPICS` variable (e.g. `account_takeover,infostealer,supply_chain`, or `off`). `WATCHLIST` entries such as `keyword:whatsapp` now match news too. At most 5 topic alerts per run, and none on the first run after an upgrade, so new feeds can't flood the chat.

## Ask ThreatPulse (assistant)

The **Ask** tab answers questions about CVEs, vendors, ransomware and APT groups, indicators, ATT&CK techniques, countries, outages and "what should I patch first?".

- **Built-in (default, free):** a question router over the site's own data. Instant, no AI, nothing leaves the page, and every answer links to its source.
- **Claude (optional, your key):** the same retrieval selects the matching records; they are screened for prompt-injection text, fenced as untrusted data and sent with your question to Anthropic using an API key you enter. The key stays in your browser. Typical cost per question with Claude Haiku is well under one US cent.

Safeguards are described in [SECURITY.md](SECURITY.md) and implemented in `app/guard.py` (server-side summaries) and `static/app.js` (browser).

## Host free on GitHub Pages (recommended, no card needed)

GitHub Actions runs the refresh every hour and publishes the site to GitHub Pages. Actions minutes are free for public repos.

1. Create a **public** repo named `threatpulse` on GitHub (no README) and upload this folder's contents, including the hidden `.github` folder.
2. Go to **Settings → Pages → Build and deployment → Source:** choose **GitHub Actions**.
3. Optional: go to **Settings → Secrets and variables → Actions** and add free keys as **Secrets**: `NVD_API_KEY`, `ABUSECH_AUTH_KEY`, `ANTHROPIC_API_KEY` (Claude summaries), `LLM_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`. On the **Variables** tab, add `WATCHLIST` (for example `microsoft,fortinet,wordpress`) and `WATCH_SITES` (the sites to monitor, for example `mysite.lk, shop.example.com`).
4. Go to **Actions → Refresh & publish ThreatPulse → Run workflow**. About 2 minutes later the site is live at `https://<your-username>.github.io/threatpulse/` and refreshes every hour.

The workflow has read-only access to your code. It reloads the previous `data.json` from the live site instead of committing it every hour, so the repo history stays small.

## Alternative: deploy to Cloud Run (about 15 minutes)

Prerequisites: a GCP project with billing enabled (needed even for the free tier) and the [gcloud CLI](https://cloud.google.com/sdk/docs/install) logged in. Cloud Shell has gcloud already installed.

```bash
unzip threatpulse.zip && cd threatpulse
export PROJECT_ID=your-project-id
# Optional free keys. Anything you export goes into Secret Manager, never into the image.
export NVD_API_KEY=...          # https://nvd.nist.gov/developers/request-an-api-key
export ABUSECH_AUTH_KEY=...     # https://auth.abuse.ch/  (turns on the IOC feed)
export LLM_API_KEY=...          # https://console.groq.com  (AI summaries)
export TELEGRAM_BOT_TOKEN=... TELEGRAM_CHAT_ID=...   # P1 alerts via @BotFather
export WATCHLIST="microsoft,fortinet,wordpress"
./deploy.sh
```

The script is safe to re-run after code changes. It does the following:
1. Enables the APIs it needs.
2. Creates two least-privilege service accounts.
3. Creates a private bucket.
4. Stores your keys as secrets.
5. Builds and deploys the container.
6. Creates the hourly Cloud Scheduler job and triggers the first refresh.

**Region:** the default is `us-central1`, so Cloud Storage stays in its free tier. To serve Sri Lanka with lower latency, use `REGION=asia-south1` (Mumbai). Storage there costs a few cents a month.

**Cost guard:** `--max-instances 2` caps runaway scaling. Also set a billing budget alert (Billing → Budgets & alerts), for example $1.

**Custom domain:** in Cloud Run → Manage custom domains, or put a free Cloudflare proxy in front.

## Local development

```bash
pip install -r requirements.txt pytest
python -m pytest tests                     # offline: all feeds mocked
DATA_PATH=/tmp/tp.json python -m app.cli   # one real refresh into a local file
DATA_PATH=/tmp/tp.json python -m app.server  # http://127.0.0.1:8080
```

## Security

See [SECURITY.md](SECURITY.md) for the full list of controls and how to report a vulnerability. In short: actions are pinned to SHAs, workflows run with least privilege, CodeQL and Scorecard scan every change, and the site runs under a strict CSP with Trusted Types and Subresource Integrity.

## Data credits
CISA KEV · FIRST EPSS · NIST NVD · Source: Ransomware.live · RansomLook (open source) · abuse.ch ThreatFox · Have I Been Pwned · BleepingComputer · The Hacker News · Sri Lanka CERT|CC.
Use of each source must follow its terms. ransomware.live's keyless v2 API is meant for personal use. Before running this as a business service, switch to its free PRO key and check the commercial-use terms at https://ransomware.live/t&c.

## Roadmap
- [ ] Sri Lanka CERT|CC advisories ingested directly
- [ ] MITRE ATT&CK technique tags per card
- [ ] Weekly email digest
- [ ] Public read-only API with rate limiting
