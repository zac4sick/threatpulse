"""Server-side watchlist for Telegram alerts (Phase 4).

The WATCHLIST repository variable is a comma-separated list. Plain words match vendors/products
(the original behaviour); typed entries match other things:

    fortinet, microsoft exchange, cve:CVE-2026-1234, group:akira, country:LK,
    sector:healthcare, domain:example.lk, keyword:dialog

Matches are only ever sent to the owner's Telegram chat. They are never written to the published
data files, so the watchlist (which may name the owner's employer or suppliers) stays private.
"""
from __future__ import annotations

TYPES = ("vendor", "cve", "group", "country", "sector", "domain", "keyword")


def parse(raw: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {t: [] for t in TYPES}
    for part in (raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        kind, sep, val = part.partition(":")
        kind = kind.strip().lower()
        if sep and kind in TYPES and val.strip():
            val = val.strip()
            out[kind].append(val.upper() if kind in ("cve", "country") else val.lower())
        else:
            out["vendor"].append(part.lower())
    return out


def _vuln_hits(v: dict, w: dict) -> list[str]:
    hay = f"{v.get('vendor', '')} {v.get('product', '')} {v.get('title', '')}".lower()
    why = [f"vendor '{t}'" for t in w["vendor"] if t in hay]
    why += [f"CVE {t}" for t in w["cve"] if t == v.get("id")]
    why += [f"keyword '{t}'" for t in w["keyword"] if t in hay]
    return why


def _claim_hits(c: dict, w: dict) -> list[str]:
    victim = f"{c.get('victim', '')} {c.get('domain', '')}".lower()
    why = [f"group '{t}'" for t in w["group"] if t == c.get("group", "").lower()]
    why += [f"country {t}" for t in w["country"] if t == (c.get("country") or "").upper()]
    why += [f"sector '{t}'" for t in w["sector"] if t in (c.get("sector") or "").lower()]
    why += [f"domain '{t}'" for t in w["domain"] if t in victim]
    why += [f"keyword '{t}'" for t in w["keyword"] if t in victim]
    return why


def _report_hits(b: dict, w: dict) -> list[str]:
    hay = f"{b.get('title', '')} {b.get('summary', '')}".lower()
    why = [f"domain '{t}'" for t in w["domain"] if t in hay]
    why += [f"keyword '{t}'" for t in w["keyword"] if t in hay]
    why += [f"group '{t}'" for t in w["group"] if t in hay]
    return why


def new_hits(prev: dict, data: dict, w: dict) -> list[str]:
    """Plain-text alert lines for matches that are new since the previous run."""
    if not any(w.values()) or not prev:
        return []
    out = []
    seen_v = {v["id"] for v in prev.get("vulns", [])}
    for v in data.get("vulns", []):
        why = _vuln_hits(v, w)
        if why and v["id"] not in seen_v:
            r = v.get("risk") or {}
            out.append(f"WATCHLIST ({', '.join(why)}): {v['id']} {v.get('title', '')[:80]} · {r.get('category', '')} "
                       f"{r.get('score', '')}\n{(v.get('links') or [''])[0]}")
    seen_c = {f"{c['group']}|{c.get('victim', '')}".lower() for c in prev.get("ransomware", [])}
    for c in data.get("ransomware", []):
        why = _claim_hits(c, w)
        if why and f"{c['group']}|{c.get('victim', '')}".lower() not in seen_c:
            out.append(f"WATCHLIST ({', '.join(why)}): ransomware group {c['group']} claims {c.get('victim', '')[:80]} "
                       f"({c.get('country', '')}, {c.get('date', '')}). A claim is not a confirmed breach.")
    if prev.get("news_version") == 2:  # skip on the first run with the new feeds, so adding sources can't flood
        seen_n = {n.get("key") or n.get("link") for n in prev.get("news", [])}
        for n in data.get("news", []):
            hay = f"{n.get('title', '')} {n.get('summary', '')}".lower()
            why = [f"keyword '{t}'" for t in w["keyword"] if t in hay]
            why += [f"vendor '{t}'" for t in w["vendor"] if t in hay]
            why += [f"group '{t}'" for t in w["group"] if t in hay]
            why += [f"domain '{t}'" for t in w["domain"] if t in hay]
            if why and (n.get("key") or n.get("link")) not in seen_n:
                out.append(f"WATCHLIST ({', '.join(why)}): {n.get('title', '')[:140]}\n{n.get('source', '')} · {n.get('link', '')}")
    seen_b = {b.get("link") for b in prev.get("breach_feed", [])}
    for b in data.get("breach_feed", []):
        why = _report_hits(b, w)
        if why and b.get("link") not in seen_b:
            out.append(f"WATCHLIST ({', '.join(why)}): {b.get('title', '')[:120]}\n{b.get('link', '')}")
    return out[:15]
