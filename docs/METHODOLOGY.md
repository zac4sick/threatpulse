# ThreatPulse methodology

ThreatPulse collects public, free threat intelligence, enriches it, and ranks it. This page explains what each number means, where it comes from, and which numbers are ThreatPulse's own.

## Source scores and derived scores

Source scores are shown exactly as the source published them and are never changed:

| Score | Publisher | Meaning |
|---|---|---|
| CVSS 3.1 / 4.0 | The vendor (CNA) via CVE.org, CISA ADP, or NIST NVD | Technical severity if exploited. Says nothing about whether anyone is exploiting it. |
| EPSS | FIRST | Probability (0–100%) of exploitation activity in the next 30 days. |
| KEV | CISA | Listed = exploitation in the wild is confirmed. |
| SSVC | CISA ADP ("Vulnrichment") | Exploitation: none / poc / active · Automatable: yes / no · Technical impact: partial / total. |
| IOC confidence | abuse.ch | The reporter's confidence (ThreatFox) or a fixed confidence per feed (below). |

The **ThreatPulse Risk Score (TRS)** is derived. It is always labelled as ThreatPulse's, and every point it awards is shown on the card under "Why this score".

## ThreatPulse Risk Score (v1.1)

| Factor | Max | Rule |
|---|---|---|
| Exploitation evidence | 35 | 35 if exploitation is confirmed (CISA KEV, or CISA SSVC "active"). 20 if public exploit code exists (SSVC "poc", an exploit-tagged reference in the CVE record, a PoC-in-GitHub repository, or a Nuclei template). |
| Severity | 40 | CVSS base score × 4. Vendor (CNA) score preferred, then CISA ADP, then NVD. |
| Exploit likelihood | 15 | 15 × min(1, EPSS ÷ 30%). |
| Ransomware use | 5 | CISA KEV marks known use in ransomware campaigns. |
| Automatable | 5 | CISA SSVC automatable = yes (an attacker can exploit it at scale without interaction). |
| Floor | — | Confirmed exploitation never scores below 60 (High). |

Categories: **Critical** ≥ 80 · **High** 60–79 · **Medium** 40–59 · **Low** 20–39 · **Informational** < 20.

Why it is weighted this way: most CVEs with a high CVSS are never exploited, and most exploitation hits a small set of CVEs. Evidence of exploitation therefore carries the most weight, and a CVSS 9.8 that nobody is exploiting lands in Medium, not Critical. Known missing inputs score 0 and the card shows how many of the five inputs were known ("4/5 inputs known"), so a low score with few inputs reads as "unknown", not "safe".

The older P1–P4 label is kept only as the Telegram alert rule (P1 = KEV or ransomware-linked).

### Caveats

- **Public PoC repositories are unverified.** Many GitHub "PoC" repos are fake, broken, or malware aimed at researchers. ThreatPulse lists the name, link and star count only; it never downloads or runs them. Do not run them outside an isolated lab.
- A Nuclei template means a scanner can detect the issue at scale; it is evidence of weaponisation, not of attacks.
- Affected versions come from the vendor's CVE record and may be incomplete. Always confirm against the vendor advisory linked on the card.

## Enrichment sources

| Source | What it adds | Refresh |
|---|---|---|
| CVE.org (CVEProject/cvelistV5) | Vendor, product, affected versions, CVSS, CWE, reference tags (patch, vendor advisory, exploit), published and modified dates, CISA ADP container | Each CVE re-checked every 24 h; at most 250 lookups per run |
| PoC-in-GitHub (nomi-sec) | Public repositories claiming an exploit | Same as above |
| Nuclei templates (ProjectDiscovery) | Whether a public scanner template exists | Every run (one index file) |

## Indicators of compromise (IOCs)

| Feed | Types | Confidence used |
|---|---|---|
| ThreatFox | IP:port, domain, URL, hashes | The reporter's own confidence level |
| URLhaus | Malware distribution URLs | 90 if online, 70 if offline |
| MalwareBazaar | SHA-256 (with MD5 and SHA-1) of malware samples | 80 |
| Feodo Tracker | Botnet C2 IP:port | 95 if online, 75 if offline |

- **De-duplication:** one record per type + value. All reporting feeds are kept; an indicator reported by two or more feeds gains +10 confidence (corroboration).
- **Expiry:** an indicator stays only while it was seen in the last 7 days (`IOC_DAYS`). Infrastructure changes hands; old indicators cause false positives.
- **Safety:** ThreatPulse never connects to, downloads from, or resolves an indicator. External lookup links open only when you click them.
- Search accepts defanged input (`hxxp://`, `[.]`).

## Threat actors

| Source | What it adds | Refresh |
|---|---|---|
| MITRE ATT&CK (enterprise, STIX on GitHub) | Groups, aliases, the techniques and software ATT&CK documents each using | Weekly (`ATTACK_TTL_DAYS`) |
| ransomware.live group profiles | Description, documented TTPs and tools per ransomware group | Every run |
| Leak-site claims (ransomware.live, RansomLook) | Claims per group per day, sectors, countries | Every run; 90-day rolling history |

- **Attribution is never ThreatPulse's.** Group descriptions, techniques and software are exactly what ATT&CK or the profile source publishes, and each card names its source.
- **Ransomware group ↔ ATT&CK links** are made only on an exact (case- and punctuation-insensitive) match between the group's name or alternative name and an ATT&CK software or group name or alias. The ATT&CK entry must itself describe ransomware, so a same-named but unrelated actor is never linked. The card shows the match as the evidence. No fuzzy or inferred links.
- "Mentions South Asia" means the country is named in ATT&CK's own description of the group, not that ThreatPulse has assessed targeting.
- Leak-site addresses in the profile source are discarded on read and never stored or published.

## Correlation graph (Connections tab)

Every link records the relation, the source that stated it, a confidence and the evidence text.

| Link | Source | Confidence |
|---|---|---|
| Ransomware group → CVE | The group's ransomware.live profile cites the CVE | 90 (stated) |
| Ransomware group → technique | ransomware.live profile TTPs | 90 (stated) |
| ATT&CK group → software / technique | MITRE ATT&CK "uses" relationships | 90 (stated) |
| Malware family → CVE | A ThreatFox / URLhaus / MalwareBazaar indicator is tagged with the CVE | 90 (stated) |
| Ransomware group or malware family → ATT&CK entry | Exact name or alias match (ransomware groups: ATT&CK entry must describe ransomware) | 70 (name match) |
| Ransomware group → country | Leak-site claims in the current window | 70 (claims) |

Links are never created from co-occurrence (two things trending on the same day) and ThreatPulse never attributes activity itself. "Strongest connections" ranks vulnerabilities and malware families by how many independent sources link them, plus named groups. The graph includes ATT&CK groups only when they connect to software seen in the indicator feeds, to a ransomware group, or when ATT&CK names a South Asian country.

Duplicate group spellings across trackers ("the gentlemen" / "thegentlemen") are merged by comparing names with spaces and punctuation removed, keeping the most common spelling.

## History (Trends tab)

A daily series is kept for one year (`data/history.json`): claims per day (from the per-group claim history), new indicators per day, breach reports per day, and the daily count of Critical/High vulnerabilities. Days still inside a source's window are recomputed each run; older days are carried over unchanged. "Rising groups" compares the last 7 days with the 7 before and only appears once most of the last two weeks are recorded.

## News topics

Stories are tagged by keyword patterns on their title and summary: messaging account takeover, infostealers and session theft, phishing and scams, ransomware, exploited and zero-day, breaches and leaks, supply chain, state-backed and APT, AI security, South Asia. Tags are a reading aid, not a verdict: a story can carry several, and a roundup article may be tagged by one item in it. Topic searches (Google News) are noisy, so a search result is kept only if its title itself matches the topic; publisher feeds are kept whole. The same story in several feeds is kept once (titles compared without publisher suffix and punctuation).

## Briefings

Daily = the last 24 hours; weekly = the last 7 days, compared with the 7 before using the stored history. Leak sites date claims by day only, so the daily claim count covers yesterday and today and says so. Briefings are deterministic templates over ThreatPulse's own data: no language model, no paid API, and feed text (titles) is length-capped and used only as plain text.

## Source health

Every run records, per feed: success or failure, record count and duration, kept for 7 days. States: **down** (3+ failures in a row), **failing** (last run failed), **stale** (no success for 24 h), **degraded** (answered with nothing where it usually returns records, or took over 3× its usual time and more than 10 s), else **healthy**. Data freshness separately checks the age of the newest item in each dataset against what is normal for it (e.g. indicators within 12 h, KEV additions within 10 days), because a feed can answer "OK" while serving data that has stopped updating.

## Assistant and AI

The built-in assistant matches a question to one of: CVE, ATT&CK technique, indicator, named ransomware or ATT&CK group, country/region, briefing, patch priority, outages, or a keyword search across vulnerabilities, claims and breach reports. Answers are assembled from records with their sources. No model is involved.

With the optional Claude mode, only the records the built-in step selected are sent (never the whole dataset), after prompt-injection screening; Claude is told to answer only from them, to treat them as untrusted, to keep claims labelled as allegations and PoCs as unverified, and not to invent URLs, versions or attribution. Its reply is shown next to the built-in answer it was given, so it can be checked.

## Exposure check

The Data breaches tab checks a company name or domain against the ransomware claims, breach reports and Have I Been Pwned breaches ThreatPulse already holds. It runs entirely in your browser; nothing typed is sent anywhere. A miss only means ThreatPulse holds no matching record now.

## Provenance and freshness

Every vulnerability card records its sources, when ThreatPulse first saw it (`first_seen`), when it was last collected (`collected`), and the CVE record's `published` and `modified` dates. The Sources tab shows each feed's health on the last run.

## What ThreatPulse does not do

It does not scrape criminal marketplaces, store stolen data or credentials, download malware, or attribute activity to a threat actor without published evidence.
