"""Evidence-based correlation graph and long-term history (Phase 3).

Every edge records why it exists and which source said so. Edges are only created from:
  * a source explicitly stating the relationship (ATT&CK "uses", a ransomware.live profile citing a
    CVE or technique, a CISA KEV entry, a ThreatFox/MalwareBazaar tag naming a CVE), or
  * an exact name/alias match (malware family <-> ATT&CK software; ransomware group <-> ATT&CK),
    which is labelled as such and given lower confidence.
Nothing is inferred from co-occurrence in time, and nothing is attributed by ThreatPulse itself.

Edge format (compact, published in data/graph.json):
  [source_id, target_id, relation, source_name, confidence, evidence]
Node ids: cve:CVE-…, rw:<group>, apt:G####, sw:S####, tech:T####, mal:<family>, cc:<country>
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from . import actors

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
HIGH, MEDIUM, LOW = 90, 70, 50


def _norm(s: str) -> str:
    return actors.norm(s)


class Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, dict] = {}
        self.edges: dict[tuple, list] = {}

    def node(self, nid: str, kind: str, label: str, **attrs) -> str:
        n = self.nodes.setdefault(nid, {"id": nid, "type": kind, "label": label})
        n.update({k: v for k, v in attrs.items() if v not in (None, "", [], {})})
        return nid

    def edge(self, s: str, t: str, rel: str, source: str, conf: int, evidence: str = "") -> None:
        key = (s, t, rel)
        old = self.edges.get(key)
        if old is None or conf > old[4]:
            self.edges[key] = [s, t, rel, source, conf, evidence[:240]]

    def export(self) -> dict:
        used = {e[0] for e in self.edges.values()} | {e[1] for e in self.edges.values()}
        return {"nodes": [n for k, n in self.nodes.items() if k in used],
                "edges": list(self.edges.values())}


def build_graph(vulns: list[dict], kev_all: list[dict], profiles: list[dict], rl_groups: dict[str, dict],
                attack: dict, iocs: list[dict], victims: list[dict]) -> dict:
    g = Graph()
    kev = {k["cveID"]: k for k in kev_all}
    cards = {v["id"]: v for v in vulns}

    def cve_node(cid: str) -> str:
        cid = cid.upper()
        c, k = cards.get(cid), kev.get(cid)
        return g.node(f"cve:{cid}", "cve", cid,
                      title=(c or {}).get("title") or (f"{k.get('vendorProject', '')} {k.get('product', '')}".strip() if k else ""),
                      risk=((c or {}).get("risk") or {}).get("category"), kev=bool(k),
                      ransomware=bool(k and k.get("knownRansomwareCampaignUse") == "Known"), on_site=bool(c))

    # 1. Ransomware groups: profile-cited CVEs and techniques, ATT&CK links, countries hit
    for p in profiles:
        rid = g.node(f"rw:{p['name']}", "ransomware", p["name"], claims_30d=p["claims_30d"])
        for cid in (rl_groups.get(_norm(p["name"])) or {}).get("cves", []):
            g.edge(rid, cve_node(cid), "exploits", "ransomware.live profile", HIGH,
                   f"{p['name']} profile cites {cid}")
        for t in p.get("ttps", []):
            known = (attack.get("techniques") or {}).get(t["id"])
            tid = g.node(f"tech:{t['id']}", "technique", t["id"], name=(known or [t.get("name", "")])[0])
            g.edge(rid, tid, "uses", "ransomware.live profile", HIGH, t.get("detail", ""))
        for a in p.get("attack", []):
            target = f"sw:{a['id']}" if a["kind"] == "software" else f"apt:{a['id']}"
            g.node(target, "software" if a["kind"] == "software" else "actor", a["name"], ref=a["id"])
            g.edge(rid, target, "same as", "name match", MEDIUM, a["evidence"])
    for p in profiles:
        for cc, n in (p.get("countries") or {}).items():
            g.node(f"cc:{cc}", "country", cc)
            g.edge(f"rw:{p['name']}", f"cc:{cc}", "claimed victims in", "leak-site claims", MEDIUM,
                   f"{n} claim{'s' if n != 1 else ''} in the current window")

    # 2. ATT&CK: group -> software, group -> technique (only for groups/software already relevant, plus South Asia)
    sw = attack.get("software") or {}
    relevant_sw = {n["ref"] for n in g.nodes.values() if n["type"] == "software" and n.get("ref")}
    fam_to_sw: dict[str, str] = {}
    for sid, s in sw.items():
        for name in [s["name"], *s.get("aliases", [])]:
            fam_to_sw.setdefault(_norm(name), sid)
    families = {i["m"] for i in iocs if i.get("m") and not i["m"].lower().startswith("unknown")}
    for fam in families:
        sid = fam_to_sw.get(_norm(fam))
        if sid:
            relevant_sw.add(sid)
    for a in attack.get("groups") or []:
        linked = any(s in relevant_sw for s in a["software"]) or a.get("south_asia") or f"apt:{a['id']}" in g.nodes
        if not linked:
            continue
        aid = g.node(f"apt:{a['id']}", "actor", a["name"], ref=a["id"], south_asia=a.get("south_asia"))
        for sid in a["software"]:
            if sid in sw:
                g.node(f"sw:{sid}", "software", sw[sid]["name"], ref=sid)
                g.edge(aid, f"sw:{sid}", "uses", "MITRE ATT&CK", HIGH, "")
        for tid in a["techniques"]:
            t = (attack.get("techniques") or {}).get(tid)
            if t:
                g.node(f"tech:{tid}", "technique", tid, name=t[0])
                g.edge(aid, f"tech:{tid}", "uses", "MITRE ATT&CK", HIGH, "")

    # 3. IOC malware families: counts, ATT&CK software (name match), CVE tags
    fam_count: dict[str, int] = {}
    fam_cves: dict[str, dict[str, str]] = {}
    for i in iocs:
        fam = i.get("m") or "unknown"
        if fam.lower().startswith("unknown"):  # feeds' placeholder ("Unknown malware"), not a family
            continue
        fam_count[fam] = fam_count.get(fam, 0) + 1
        for tag in i.get("tags") or []:
            for cid in CVE_RE.findall(tag):
                fam_cves.setdefault(fam, {})[cid.upper()] = ", ".join(i.get("src", []))
    for fam, n in sorted(fam_count.items(), key=lambda x: -x[1])[:60]:
        mid = g.node(f"mal:{fam}", "malware", fam, iocs=n)
        sid = fam_to_sw.get(_norm(fam))
        if sid:
            g.node(f"sw:{sid}", "software", sw[sid]["name"], ref=sid)
            g.edge(mid, f"sw:{sid}", "same as", "name match", MEDIUM, f"Family name matches ATT&CK software {sid}")
        for cid, src in (fam_cves.get(fam) or {}).items():
            g.edge(mid, cve_node(cid), "exploits", src, HIGH, f"Indicator tagged {cid} by {src}")

    # 4. Vulnerabilities on the site: KEV ransomware use (no group named by CISA -> attribute node only)
    for v in vulns:
        if v.get("ransomware") or v.get("nuclei") or ((v.get("enrich") or {}).get("poc") or {}).get("count"):
            cve_node(v["id"])
    return g.export()


def top_correlations(graph: dict, limit: int = 12) -> list[dict]:
    """CVEs and malware families connected to the most independent sources, for the overview."""
    nodes = {n["id"]: n for n in graph["nodes"]}
    by_node: dict[str, list] = {}
    for e in graph["edges"]:
        for end, other in ((e[1], e[0]), (e[0], e[1])):
            by_node.setdefault(end, []).append((other, e))
    out = []
    for nid, links in by_node.items():
        n = nodes.get(nid, {})
        if n.get("type") not in ("cve", "malware"):
            continue
        sources = {e[3] for _, e in links} | ({"CISA KEV"} if n.get("kev") else set())
        actors_ = sorted({nodes[o]["label"] for o, _ in links if nodes.get(o, {}).get("type") in ("ransomware", "actor")})
        if len(sources) < 2 and not actors_:
            continue
        out.append({"id": nid, "label": n["label"], "type": n["type"], "title": n.get("title", ""),
                    "sources": sorted(sources), "actors": actors_[:6], "links": len(links),
                    "kev": n.get("kev", False), "risk": n.get("risk")})
    out.sort(key=lambda x: (-len(x["sources"]), -len(x["actors"]), -x["links"]))
    return out[:limit]


# --------------------------------------------------------------------------- history
def update_history(prev: dict, now: datetime, claim_hist: dict, iocs: list[dict], vulns: list[dict],
                   breach_feed: list[dict], keep_days: int = 365) -> dict:
    """Daily series kept for a year. Days still inside a source's window are recomputed each run;
    older days are carried over unchanged."""
    days: dict[str, dict] = {d: dict(v) for d, v in (prev or {}).get("days", {}).items()}
    today = now.strftime("%Y-%m-%d")
    claims: dict[str, int] = {}
    for dates in claim_hist.values():
        for d, n in dates.items():
            claims[d] = claims.get(d, 0) + n
    for d, n in claims.items():
        days.setdefault(d, {})["claims"] = n
    ioc_days: dict[str, int] = {}
    fam_today: dict[str, int] = {}
    for i in iocs:
        d = (i.get("fs") or "")[:10]
        if d:
            ioc_days[d] = ioc_days.get(d, 0) + 1
        if d == today and i.get("m") not in (None, "unknown"):
            fam_today[i["m"]] = fam_today.get(i["m"], 0) + 1
    for d, n in ioc_days.items():
        days.setdefault(d, {})["iocs"] = max(n, days.get(d, {}).get("iocs", 0))
    rep: dict[str, int] = {}
    for b in breach_feed:
        if b.get("date"):
            rep[b["date"]] = rep.get(b["date"], 0) + 1
    for d, n in rep.items():
        days.setdefault(d, {})["breach_reports"] = max(n, days.get(d, {}).get("breach_reports", 0))
    t = days.setdefault(today, {})
    t["risk"] = {c: sum(1 for v in vulns if (v.get("risk") or {}).get("category") == c) for c in ("Critical", "High", "Medium", "Low")}
    t["kev_30d"] = sum(1 for v in vulns if v.get("kev"))
    t["families"] = dict(sorted(fam_today.items(), key=lambda x: -x[1])[:10])
    cut = (now - timedelta(days=keep_days)).strftime("%Y-%m-%d")
    return {"since": min((d for d in days if d >= cut), default=today),
            "days": {d: days[d] for d in sorted(days) if d >= cut}}


def rising_groups(claim_hist: dict, now: datetime, limit: int = 8) -> list[dict]:
    d7 = (now - timedelta(days=7)).strftime("%Y-%m-%d")
    d14 = (now - timedelta(days=14)).strftime("%Y-%m-%d")
    out = []
    for g, dates in claim_hist.items():
        cur = sum(n for d, n in dates.items() if d >= d7)
        prev = sum(n for d, n in dates.items() if d14 <= d < d7)
        if cur:
            out.append({"group": g, "last_7d": cur, "prior_7d": prev, "change": cur - prev})
    out.sort(key=lambda x: (-x["change"], -x["last_7d"]))
    return out[:limit]


def canonical_groups(*feeds: list[dict]) -> dict[str, str]:
    """Trackers spell some groups differently ("the gentlemen" / "thegentlemen"). Map each
    normalised name to its most common spelling (ties: the spelling with spaces)."""
    counts: dict[str, dict[str, int]] = {}
    for feed in feeds:
        for v in feed:
            counts.setdefault(_norm(v["group"]), {}).setdefault(v["group"], 0)
            counts[_norm(v["group"])][v["group"]] += 1
    return {k: max(sp.items(), key=lambda x: (x[1], " " in x[0], len(x[0])))[0] for k, sp in counts.items()}

