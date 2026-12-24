"""Daily and weekly briefings (Phase 4).

Deterministic: every sentence is filled from counts and records ThreatPulse already holds, so a
briefing costs nothing, cannot hallucinate, and reads the same however often it is rebuilt.
Titles from feeds are untrusted text: they are length-capped and used only as plain text.

Archive (data/briefings.json, carried between runs): the last 30 daily and 12 weekly briefings.
Today's daily (and this week's weekly) briefing is refreshed each run with an "as of" time; earlier
ones are frozen.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

KEEP_DAILY, KEEP_WEEKLY = 30, 12
KIND_LABEL = {"confirmed": "Confirmed breach", "leak": "Leak report", "news": "News"}
CAMPAIGN_TOPICS = {"account_takeover", "infostealer", "phishing_scam", "supply_chain", "apt"}
TOPIC_LABEL = {"account_takeover": "Messaging account takeover", "infostealer": "Infostealers & session theft",
               "phishing_scam": "Phishing & scams", "supply_chain": "Supply chain", "apt": "State-backed & APT",
               "ransomware": "Ransomware", "exploited": "Exploited & zero-day", "breach": "Breaches & leaks", "ai": "AI security"}


def _t(s, n=110) -> str:
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _top(counter: dict, k: int = 5) -> list[list]:
    return [[name, n] for name, n in sorted(counter.items(), key=lambda x: (-x[1], x[0]))[:k]]


def _window(data: dict, iocs: list[dict], history: dict, start: datetime, end: datetime) -> dict:
    """Everything that happened in [start, end)."""
    s_day, s_iso = start.strftime("%Y-%m-%d"), start.strftime("%Y-%m-%dT%H:%M:%SZ")
    vulns = data.get("vulns", [])
    kev_new = [v for v in vulns if v.get("kev") and v.get("date", "") >= s_day]
    risky_new = [v for v in vulns if (v.get("first_seen") or "") >= s_iso and not v.get("kev")
                 and (v.get("risk") or {}).get("category") in ("Critical", "High")]
    claims = [c for c in data.get("ransomware", []) if (c.get("date") or "") >= s_day]
    groups, sectors, countries = {}, {}, {}
    for c in claims:
        groups[c["group"]] = groups.get(c["group"], 0) + 1
        if c.get("sector") and c["sector"].lower() not in ("not found", "unknown", "other"):
            sectors[c["sector"]] = sectors.get(c["sector"], 0) + 1
        if c.get("country"):
            countries[c["country"]] = countries.get(c["country"], 0) + 1
    reports = [b for b in data.get("breach_feed", []) if (b.get("date") or "") >= s_day and b.get("kind") in ("confirmed", "leak")]
    stories = [n for n in data.get("news", []) if (n.get("ts") or "") >= s_iso and n.get("topics")]
    new_iocs = [i for i in iocs if (i.get("fs") or "") >= s_iso]
    fams = {}
    for i in new_iocs:
        if i.get("m") and not i["m"].lower().startswith("unknown"):
            fams[i["m"]] = fams.get(i["m"], 0) + 1
    days = (history or {}).get("days", {})
    claims_hist = sum((v.get("claims") or 0) for d, v in days.items() if s_day <= d < end.strftime("%Y-%m-%d"))
    return {"kev_new": kev_new, "risky_new": risky_new, "claims": claims, "groups": groups, "sectors": sectors,
            "countries": countries, "reports": reports, "iocs": new_iocs, "stories": stories, "families": fams, "claims_hist": claims_hist}


def _vuln_item(v: dict) -> dict:
    r = v.get("risk") or {}
    return {"id": v["id"], "title": _t(v.get("title"), 80), "risk": r.get("category"), "score": r.get("score"),
            "kev": bool(v.get("kev")), "ransomware": bool(v.get("ransomware")), "due": v.get("due", ""),
            "link": (v.get("links") or [f"https://nvd.nist.gov/vuln/detail/{v['id']}"])[0]}


def _common(w: dict, data: dict) -> dict:
    outs = [s for s in (data.get("outages") or {}).get("services", []) if s.get("state") in ("down", "degraded")]
    sites = [s for s in (data.get("outages") or {}).get("sites", []) if s.get("state") == "down"]
    kev = sorted(w["kev_new"], key=lambda v: -(v.get("risk") or {}).get("score", 0))
    return {
        "counts": {"kev_new": len(w["kev_new"]), "critical_high_new": len(w["risky_new"]), "claims": len(w["claims"]),
                   "claims_south_asia": sum(1 for c in w["claims"] if c.get("south_asia")),
                   "groups_active": len(w["groups"]), "breach_reports": len(w["reports"]), "iocs_new": len(w["iocs"]),
                   "outages_now": len(outs) + len(sites)},
        "exploited": [_vuln_item(v) for v in kev[:8]],
        "new_risky": [_vuln_item(v) for v in sorted(w["risky_new"], key=lambda v: -(v.get("risk") or {}).get("score", 0))[:8]],
        "top_groups": _top(w["groups"]), "top_sectors": _top(w["sectors"]), "top_countries": _top(w["countries"]),
        "south_asia_claims": [{"victim": _t(c.get("victim"), 70), "group": c["group"], "country": c.get("country", ""),
                               "date": c.get("date", "")} for c in w["claims"] if c.get("south_asia")][:8],
        "breaches": [{"title": _t(b.get("title")), "kind": b.get("kind"), "source": _t(b.get("source"), 40),
                      "date": b.get("date", ""), "link": b.get("link", "")} for b in w["reports"]][:8],
        "families": _top(w["families"], 6),
        "campaigns": [{"title": _t(n["title"], 120), "source": _t(n.get("source"), 40), "date": n.get("date", ""),
                       "link": n.get("link", ""), "topics": [TOPIC_LABEL.get(t, t) for t in n["topics"] if t != "south_asia"]}
                      for n in w["stories"] if set(n["topics"]) & CAMPAIGN_TOPICS][:10],
        "topic_counts": {TOPIC_LABEL.get(k, k): v for k, v in sorted(
            {t: sum(1 for n in w["stories"] if t in n["topics"]) for t in CAMPAIGN_TOPICS}.items(), key=lambda x: -x[1]) if v},
        "outages": [{"name": _t(s.get("name"), 50), "status": s["state"], "detail": _t(s.get("detail"), 80)} for s in outs][:8]
                   + [{"name": _t(s.get("name") or s.get("url"), 50), "status": "down", "detail": ""} for s in sites][:4],
    }


def _takeaways(b: dict, period: str, compare: dict | None = None) -> list[str]:
    c, out = b["counts"], []
    if b["exploited"]:
        top = b["exploited"][0]
        extra = " and is used by ransomware" if top["ransomware"] else ""
        out.append(f"{_plural(c['kev_new'], 'vulnerability', 'vulnerabilities')} confirmed exploited {period} "
                   f"(CISA KEV). Patch {top['title']} ({top['id']}) first: it scores {top['score']:.0f}/100{extra}.")
    else:
        out.append(f"No new vulnerabilities were confirmed exploited {period}.")
    if c["critical_high_new"]:
        out.append(f"{_plural(c['critical_high_new'], 'new Critical or High vulnerability', 'new Critical or High vulnerabilities')} "
                   f"without confirmed exploitation yet; check whether you run them.")
    if c["claims"]:
        g = b["top_groups"][0] if b["top_groups"] else None
        since = f" since {b['claims_since']}" if b.get("claims_since") else ""
        line = f"{_plural(c['claims'], 'ransomware leak-site claim')}{since} from {_plural(c['groups_active'], 'group')}"
        if g:
            line += f"; {g[0]} posted the most ({g[1]})"
        if b["top_sectors"]:
            line += f"; most-hit sector: {b['top_sectors'][0][0]}"
        out.append(line + ".")
    if c["claims_south_asia"]:
        names = ", ".join(f"{x['victim']} ({x['group']})" for x in b["south_asia_claims"][:3])
        out.append(f"{_plural(c['claims_south_asia'], 'claim')} against South Asian organisations: {names}.")
    if c["breach_reports"]:
        out.append(f"{_plural(c['breach_reports'], 'breach or leak report')}, for example: {b['breaches'][0]['title']}.")
    ato = sorted((x for x in b.get("campaigns", []) if "Messaging account takeover" in x["topics"]),
                 key=lambda x: "whatsapp" not in x["title"].lower())  # a WhatsApp headline makes the best example
    if ato:
        out.append(f"{_plural(len(ato), 'story', 'stories')} on WhatsApp/messaging account takeover, e.g. \"{ato[0]['title']}\" ({ato[0]['source']}). "
                   "Check Linked Devices and turn on two-step verification.")
    if b["families"]:
        out.append(f"{c['iocs_new']:,} new malicious indicators; most active family: {b['families'][0][0]} ({b['families'][0][1]}).")
    if c["outages_now"]:
        out.append(f"{_plural(c['outages_now'], 'service')} reporting problems right now: "
                   + ", ".join(o["name"] for o in b["outages"][:4]) + ".")
    if compare:
        bits = []
        for key, label in (("claims", "ransomware claims"), ("kev_new", "exploited vulnerabilities"), ("iocs_new", "new indicators")):
            a, p = compare["this"].get(key, 0), compare["prev"].get(key, 0)
            if p:
                pct = round(100 * (a - p) / p)
                bits.append(f"{label} {'up' if pct > 0 else 'down'} {abs(pct)}%" if pct else f"{label} flat")
        if bits:
            out.append("Compared with the week before: " + "; ".join(bits) + ".")
    return out[:8]


def daily(data: dict, iocs: list[dict], history: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    w = _window(data, iocs, history, now - timedelta(hours=24), now)
    b = {"type": "daily", "date": now.strftime("%Y-%m-%d"), "as_of": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
         "period": "last 24 hours", **_common(w, data),
         # leak sites date claims by day only, so the daily claim count covers yesterday and today
         "claims_since": (now - timedelta(hours=24)).strftime("%Y-%m-%d")}
    b["takeaways"] = _takeaways(b, "in the last 24 hours")
    b["sources_failed"] = sorted(k for k, v in data.get("source_status", {}).items() if not v.get("ok"))
    return b


def weekly(data: dict, iocs: list[dict], history: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=7)
    w = _window(data, iocs, history, start, now)
    days = (history or {}).get("days", {})
    d0, d1, d2 = ((now - timedelta(days=n)).strftime("%Y-%m-%d") for n in (14, 7, 0))
    this_claims = sum((v.get("claims") or 0) for d, v in days.items() if d1 <= d <= d2) or len(w["claims"])
    prev_claims = sum((v.get("claims") or 0) for d, v in days.items() if d0 <= d < d1)
    this_iocs = sum((v.get("iocs") or 0) for d, v in days.items() if d1 <= d <= d2)
    prev_iocs = sum((v.get("iocs") or 0) for d, v in days.items() if d0 <= d < d1)
    kev_prev = sum(1 for v in data.get("vulns", []) if v.get("kev") and d0 <= v.get("date", "") < d1)
    iso = now.isocalendar()
    b = {"type": "weekly", "date": now.strftime("%Y-%m-%d"), "week": f"{iso[0]}-W{iso[1]:02d}",
         "as_of": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "period": "last 7 days", **_common(w, data)}
    b["counts"]["claims"] = this_claims
    compare = {"this": {"claims": this_claims, "kev_new": len(w["kev_new"]), "iocs_new": this_iocs},
               "prev": {"claims": prev_claims, "kev_new": kev_prev, "iocs_new": prev_iocs}}
    b["compare"] = compare
    b["rising_groups"] = data.get("rising_groups", [])[:5]
    b["connections"] = [{"label": c["label"], "title": _t(c.get("title"), 70), "sources": c["sources"], "actors": c["actors"]}
                        for c in data.get("correlations", [])[:5]]
    b["takeaways"] = _takeaways(b, "this week", compare if any(compare["prev"].values()) else None)
    return b


def to_text(b: dict, site: str = "") -> str:
    """Plain-text rendering for Telegram and the copy button (no markup, so feed text can't inject any)."""
    head = "ThreatPulse daily briefing" if b["type"] == "daily" else f"ThreatPulse weekly briefing · {b.get('week', '')}"
    lines = [f"{head} · {b['date']}", ""]
    lines += [f"• {t}" for t in b["takeaways"]]
    if b["exploited"]:
        lines += ["", "Patch first:"] + [f"- {v['id']} {v['title']} ({v['risk']} {v['score']:.0f})" for v in b["exploited"][:5]]
    if b.get("campaigns"):
        lines += ["", "Campaigns & scams:"] + [f"- {x['title']} ({x['source']})" for x in b["campaigns"][:4]]
    if b["breaches"]:
        lines += ["", "Breach / leak reports:"] + [f"- {x['title']}" for x in b["breaches"][:3]]
    if b.get("sources_failed"):
        lines += ["", "Feeds that failed on the last run: " + ", ".join(b["sources_failed"])]
    if site:
        lines += ["", site]
    text = "\n".join(lines)
    return text if len(text) <= 3900 else text[:3899] + "…"


def archive(prev: dict | None, d: dict, wk: dict) -> dict:
    prev = prev or {}
    dailies = [x for x in prev.get("daily", []) if x.get("date") != d["date"]]
    weeklies = [x for x in prev.get("weekly", []) if x.get("week") != wk["week"]]
    return {"daily": ([d] + dailies)[:KEEP_DAILY], "weekly": ([wk] + weeklies)[:KEEP_WEEKLY],
            "sent": dict(prev.get("sent") or {})}


def due(arch: dict, now: datetime, hour_utc: int, weekday: int = 0) -> tuple[bool, bool]:
    """Should the daily / weekly Telegram digest go out on this run? Once per day at or after
    `hour_utc`, and the weekly one on `weekday` (0 = Monday)."""
    sent = arch.get("sent") or {}
    today = now.strftime("%Y-%m-%d")
    iso = now.isocalendar()
    week = f"{iso[0]}-W{iso[1]:02d}"
    daily_due = now.hour >= hour_utc and sent.get("daily") != today
    weekly_due = now.weekday() == weekday and now.hour >= hour_utc and sent.get("weekly") != week
    return daily_due, weekly_due
