"""Security news from many free feeds, tagged by topic, with topic alerts.

Two kinds of source:
  * Publisher feeds (RSS/Atom) from security newsrooms and vendor research teams.
  * Topic searches (Google News RSS) for things publishers often miss: police and fraud-helpline
    warnings, regional press, CERT statements. Searches are noisy, so every search has a "require"
    pattern: a story is kept only if its own title matches the topic.

Each story gets topic tags from its title and summary. Topics marked `alert` (by default messaging
account takeover: WhatsApp/Telegram/Signal hijacking, GhostPairing, session theft, SIM swap) are
sent to Telegram when a new story appears, even though there is no CVE behind it.
Stories are kept for NEWS_DAYS (default 7) and de-duplicated across feeds by title.
"""
from __future__ import annotations

import re
import time
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

PUBLISHERS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "SecurityWeek": "https://www.securityweek.com/feed/",
    "The Record": "https://therecord.media/feed",
    "Dark Reading": "https://www.darkreading.com/rss.xml",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "Security Affairs": "https://securityaffairs.com/feed",
    "Help Net Security": "https://www.helpnetsecurity.com/feed/",
    "Malwarebytes Labs": "https://www.malwarebytes.com/blog/feed/index.xml",
    "Unit 42": "https://unit42.paloaltonetworks.com/feed/",
    "Cisco Talos": "https://blog.talosintelligence.com/rss/",
    "Microsoft Security": "https://www.microsoft.com/en-us/security/blog/feed/",
}

GNEWS = "https://news.google.com/rss/search?q={q}&hl=en-US&gl=US&ceid=US:en"
SA_NAMES = "Sri Lanka|India|Pakistan|Bangladesh|Nepal|Maldives|Bhutan|Afghanistan"
CYBER = r"cyber|hack|ransomware|breach|leak|scam|fraud|phish|malware|CERT|data theft|stolen data|spyware"

TOPICS = {
    "account_takeover": {
        "label": "Messaging account takeover", "alert": True,
        "re": r"(whatsapp|telegram|signal|instagram|facebook|social media|messaging)\b[^.]{0,80}\b(hack|hijack|takeover|take over|"
              r"taken over|stolen|steal|compromis|session|pairing|linked device|account theft)|"
              r"\b(hack|hijack|take over|steal|compromis)\w*\b[^.]{0,60}\b(whatsapp|telegram|signal|instagram) (account|session|user)|"
              r"ghost ?pairing|account takeover|"
              r"session hijack|\bsim[- ]?swap|\botp (fraud|scam|theft)\b|verification code scam",
    },
    "infostealer": {"label": "Infostealers & session theft", "alert": False,
                    "re": r"infostealer|info-stealer|\bstealer\b|steal(s|ing)? [^.]{0,30}(password|cookie|credential|session|token)"},
    "phishing_scam": {"label": "Phishing & scams", "alert": False,
                      "re": r"phish|smish|vishing|\bscam|fraud|deepfake|impersonat|fake invoice|business email compromise|\bBEC\b"},
    "ransomware": {"label": "Ransomware", "alert": False, "re": r"ransomware|extortion|leak site"},
    "exploited": {"label": "Exploited & zero-day", "alert": False,
                  "re": r"zero[- ]day|0-day|actively exploited|exploited in the wild|under attack|emergency patch"},
    "breach": {"label": "Breaches & leaks", "alert": False, "re": r"data breach|breached|data leak|leaked|exposed (data|records|database)|stolen data"},
    "supply_chain": {"label": "Supply chain", "alert": False,
                     "re": r"supply[- ]chain|malicious (package|npm|pypi|extension|repo|model)|typosquat|backdoored"},
    "apt": {"label": "State-backed & APT", "alert": False, "re": r"\bAPT ?\d+|state[- ](sponsored|backed)|nation[- ]state|espionage|cyberespionage"},
    "ai": {"label": "AI security", "alert": False, "re": r"\bAI\b|\bLLM|prompt injection|chatgpt|copilot|claude|gemini|ai agent"},
    "south_asia": {"label": "South Asia", "alert": False, "re": rf"\b({SA_NAMES})\b"},
}
for t in TOPICS.values():
    t["rx"] = re.compile(t["re"], re.I)

SEARCHES = [
    ("Messaging account takeover",
     '(WhatsApp OR Telegram OR Signal) (hijack OR hijacked OR hacked OR takeover OR GhostPairing OR "account theft" OR "linked devices") when:3d',
     TOPICS["account_takeover"]["rx"]),
    ("SIM swap & OTP fraud", '"SIM swap" OR "OTP fraud" OR "verification code" scam when:3d',
     re.compile(r"\bsim[- ]?swap|\botps?\b|\bverification codes?\b", re.I)),
    ("South Asia cyber",
     f'({" OR ".join(chr(34) + n + chr(34) for n in SA_NAMES.split("|"))}) (cyberattack OR ransomware OR "data breach" OR hacked OR CERT OR "cyber attack") when:3d',
     re.compile(rf"\b({SA_NAMES}|Sri Lankan|Indian|Pakistani|Bangladeshi|Nepali)\b[\s\S]*\b({CYBER})|\b({CYBER})\b[\s\S]*\b({SA_NAMES})\b", re.I)),
]

TAG = re.compile(r"<[^>]+>")
ATOM = "{http://www.w3.org/2005/Atom}"


def _clean(s, n) -> str:
    return re.sub(r"\s+", " ", TAG.sub(" ", str(s or ""))).strip()[:n]


def _when(raw: str) -> str:
    raw = (raw or "").strip()
    try:
        dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def key(title: str) -> str:
    """Same story across feeds: compare titles without the publisher suffix and punctuation."""
    t = re.sub(r"\s+[-–|]\s+[^-–|]{2,60}$", "", title or "")
    return re.sub(r"[^a-z0-9]", "", t.lower())[:90]


def tag(text: str) -> list[str]:
    return [k for k, t in TOPICS.items() if t["rx"].search(text or "")]


def parse_feed(raw: bytes, source: str, search: bool = False) -> list[dict]:
    root = ET.fromstring(raw)
    out = []
    items = list(root.iter("item")) or list(root.iter(f"{ATOM}entry"))
    for it in items:
        title = _clean(it.findtext("title") or it.findtext(f"{ATOM}title"), 220)
        link = (it.findtext("link") or "").strip()
        if not link:
            le = it.find(f"{ATOM}link")
            link = (le.get("href") if le is not None else "") or ""
        desc = _clean(it.findtext("description") or it.findtext(f"{ATOM}summary"), 600)
        when = _when(it.findtext("pubDate") or it.findtext(f"{ATOM}updated") or it.findtext(f"{ATOM}published"))
        publisher = source
        if search:
            src = it.find("source")
            publisher = _clean(src.text if src is not None else "", 60) or "news"
            if publisher.startswith("http"):
                publisher = urllib.parse.urlsplit(publisher).hostname or publisher
            title = re.sub(r"\s+-\s+[^-]{2,60}$", "", title)  # Google appends " - Publisher"
            desc = ""  # Google's description is just the title again
        if not title or not link.startswith("https://") or ".onion" in link:
            continue
        out.append({"title": title, "link": link[:600], "source": publisher, "via": source if search else "",
                    "summary": desc[:300], "ts": when, "date": when[:10]})
    return out


def collect(http_get, status: dict, prev_news: list[dict] | None, days: int = 7,
            cve_re: re.Pattern | None = None, sa_names: list[str] | None = None) -> list[dict]:
    fresh: list[dict] = []
    for name, url in PUBLISHERS.items():
        try:
            got = parse_feed(http_get(url), name)
            fresh += got
            status[f"News: {name}"] = {"ok": True, "seconds": 0, "records": len(got)}
        except Exception as e:  # one broken feed must not take down the rest
            status[f"News: {name}"] = {"ok": False, "error": f"HTTP {getattr(e, 'code', '')}".strip() if getattr(e, "code", None) else type(e).__name__}
    for name, q, require in SEARCHES:
        try:
            url = GNEWS.format(q=urllib.parse.quote(q))
            try:
                raw = http_get(url)
            except Exception:  # search endpoints rate-limit now and then: one retry
                time.sleep(3)
                raw = http_get(url)
            got = [n for n in parse_feed(raw, f"Search: {name}", search=True)
                   if require.search(n["title"])]
            fresh += got
            status[f"Search: {name}"] = {"ok": True, "seconds": 0, "records": len(got)}
        except Exception as e:
            status[f"Search: {name}"] = {"ok": False, "error": type(e).__name__}
    now = datetime.now(timezone.utc)
    cut = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    future = (now + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
    by: dict[str, dict] = {}
    for n in fresh + [p for p in (prev_news or []) if p.get("ts")]:
        k = key(n["title"])
        if not k or k in by:
            continue
        if not n.get("ts") or not (cut <= n["ts"] <= future):
            continue
        text = f"{n['title']} {n.get('summary', '')}"
        n = dict(n)
        n["topics"] = tag(text)
        n["cves"] = sorted({c.upper() for c in (cve_re.findall(text) if cve_re else [])})
        n["south_asia"] = "south_asia" in n["topics"]
        n["key"] = k
        by[k] = n
    out = sorted(by.values(), key=lambda n: n["ts"], reverse=True)
    return out[:300]


def alert_topics(env_value: str | None) -> set[str]:
    """NEWS_ALERT_TOPICS: comma list of topic ids, "off", or empty for the defaults."""
    v = (env_value or "").strip().lower()
    if v == "off":
        return set()
    if v:
        return {t.strip() for t in v.split(",") if t.strip() in TOPICS}
    return {k for k, t in TOPICS.items() if t["alert"]}


def topic_alerts(prev: dict, news: list[dict], topics: set[str], limit: int = 5) -> list[str]:
    """Plain-text alerts for stories on alert topics that are new since the previous run.
    Skipped entirely on the first run with this news format, so adding feeds can't flood the chat."""
    if not topics or not prev or prev.get("news_version") != 2:
        return []
    seen = {n.get("key") or key(n.get("title", "")) for n in prev.get("news", [])}
    out = []
    for n in news:
        hit = [TOPICS[t]["label"] for t in n["topics"] if t in topics]
        if hit and n["key"] not in seen:
            via = f" (via {n['via'].replace('Search: ', 'search: ')})" if n.get("via") else ""
            out.append(f"TOPIC ALERT · {', '.join(hit)}\n{n['title']}\n{n['source']}{via} · {n['date']}\n{n['link']}")
    return out[:limit]
