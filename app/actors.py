"""Threat actor and ransomware group profiles (Phase 2).

MITRE ATT&CK (enterprise, STIX 2.1 on GitHub): intrusion sets (G####), the techniques and software
each one is documented as using, and their aliases. Only what ATT&CK states is recorded; nothing is
inferred. The 55 MB bundle is re-read at most once a week (ATTACK_TTL_DAYS); between refreshes the
compact profiles are carried over from the published data/actors.json.

ransomware.live group profiles: description, documented TTPs and tools for each extortion group.
Leak-site addresses (.onion "locations") are dropped on read and never stored or published.

Links between a ransomware group and ATT&CK are made only on an exact name or alias match, and each
link records the match as its evidence.
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone

log = logging.getLogger("threatpulse.actors")

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
RL_GROUPS = "https://api.ransomware.live/v2/groups"
SCHEMA = 2  # bump when the compact ATT&CK format changes, to force one re-parse
SOUTH_ASIA = ["India", "Pakistan", "Sri Lanka", "Bangladesh", "Nepal", "Bhutan", "Maldives", "Afghanistan"]
TAG = re.compile(r"<[^>]+>")
CITE = re.compile(r"\(Citation:[^)]*\)")
MDLINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")


def _txt(s, n=600) -> str:
    s = MDLINK.sub(r"\1", CITE.sub("", TAG.sub(" ", str(s or ""))))
    return re.sub(r"\s+", " ", s).strip()[:n]


def _sentences(s: str, k: int = 3, n: int = 600) -> str:
    parts = re.split(r"(?<=[.!?])\s+", _txt(s, 4000))
    return " ".join(parts[:k])[:n]


def norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def _ext(obj: dict) -> tuple[str, str]:
    for r in obj.get("external_references") or []:
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id", ""), r.get("url", "")
    return "", ""


def _live(o: dict) -> bool:
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def parse_attack(bundle: dict) -> dict:
    """STIX bundle -> {"version", "techniques": {T: [name, [tactics]]}, "groups": [...], "software": {...}}"""
    objs = [o for o in bundle.get("objects") or [] if _live(o)]
    by_id = {o.get("id"): o for o in objs}
    version = next((o.get("x_mitre_version", "") for o in objs if o["type"] == "x-mitre-collection"), "")
    techniques, software = {}, {}
    for o in objs:
        if o["type"] == "attack-pattern":
            tid, _ = _ext(o)
            if tid:
                tactics = [p["phase_name"] for p in o.get("kill_chain_phases") or [] if p.get("kill_chain_name") == "mitre-attack"]
                techniques[tid] = [_txt(o.get("name"), 120), tactics]
        elif o["type"] in ("malware", "tool"):
            sid, url = _ext(o)
            if sid:
                software[sid] = {"name": _txt(o.get("name"), 80), "type": o["type"], "url": url,
                                 "ransomware": "ransom" in str(o.get("description", "")).lower(),
                                 "aliases": [_txt(a, 60) for a in (o.get("x_mitre_aliases") or [])][:8],
                                 "description": _sentences(o.get("description"), 2, 400), "groups": []}
    groups = {}
    for o in objs:
        if o["type"] == "intrusion-set":
            gid, url = _ext(o)
            if not gid:
                continue
            desc = _txt(o.get("description"), 4000)
            groups[o["id"]] = {
                "id": gid, "name": _txt(o.get("name"), 80), "url": url,
                "aliases": [_txt(a, 60) for a in (o.get("aliases") or []) if a != o.get("name")][:12],
                "description": _sentences(desc, 3, 700),
                "modified": (o.get("modified") or "")[:10], "created": (o.get("created") or "")[:10],
                "ransomware": "ransom" in desc.lower(),
                "south_asia": sorted({c for c in SOUTH_ASIA if re.search(rf"\b{re.escape(c)}\b", desc)}),
                "techniques": [], "software": [], "refs": sum(1 for r in o.get("external_references") or [] if r.get("url")),
            }
    for r in objs:
        if r["type"] != "relationship" or r.get("relationship_type") != "uses":
            continue
        g = groups.get(r.get("source_ref"))
        tgt = by_id.get(r.get("target_ref"))
        if not g or not tgt:
            continue
        tid, _ = _ext(tgt)
        if tgt["type"] == "attack-pattern" and tid:
            g["techniques"].append(tid)
        elif tgt["type"] in ("malware", "tool") and tid:
            g["software"].append(tid)
            if tid in software:
                software[tid]["groups"].append(g["id"])
    out = []
    for g in groups.values():
        g["techniques"] = sorted(set(g["techniques"]))
        g["software"] = sorted(set(g["software"]))
        out.append(g)
    out.sort(key=lambda g: g["modified"], reverse=True)
    for s in software.values():
        s["groups"] = sorted(set(s["groups"]))
    return {"version": version, "techniques": techniques, "groups": out, "software": software}


def parse_rl_groups(raw: list) -> dict[str, dict]:
    """ransomware.live groups -> {norm(name): profile}. Leak-site locations are discarded."""
    out = {}
    for g in raw or []:
        name = _txt(g.get("name"), 60)
        if not name:
            continue
        ttps = []
        for t in g.get("ttps") or []:
            for x in t.get("techniques") or []:
                tid = _txt(x.get("technique_id"), 12)
                if re.match(r"^T\d{4}(\.\d{3})?$", tid):
                    ttps.append({"id": tid, "tactic": _txt(t.get("tactic_name"), 40),
                                 "name": _txt(x.get("technique_name"), 100), "detail": _txt(x.get("technique_details"), 200)})
        tools = {}
        for block in g.get("tools") or []:
            if isinstance(block, dict):
                for cat, items in block.items():
                    if isinstance(items, list):
                        tools[_txt(cat, 40)] = [_txt(i, 50) for i in items][:12]
        url = g.get("url") or ""
        cited = json.dumps([g.get("description"), g.get("ttps")])  # CVEs the profile itself cites
        cves = sorted({c.upper() for c in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", cited, re.I)})
        out[norm(name)] = {"cves": cves[:30], "name": name, "altname": _txt(g.get("altname"), 60) if g.get("altname") not in (None, "None") else "",
                           "description": _sentences(g.get("description"), 4, 800), "first_seen": _txt(g.get("added_date"), 10),
                           "ttps": ttps[:40], "tools": tools,
                           "url": url if url.startswith("https://www.ransomware.live/") else ""}
    return out


def attack_links(name: str, altname: str, attack: dict) -> list[dict]:
    """Exact (normalised) name/alias match between a ransomware group and ATT&CK software or groups.
    The ATT&CK entry must itself describe ransomware, so a same-named but unrelated actor (for example
    the 2014 espionage group "Inception") is never linked."""
    keys = {norm(name), norm(altname)} - {""}
    links = []
    for sid, s in (attack.get("software") or {}).items():
        names = {norm(s["name"])} | {norm(a) for a in s.get("aliases", [])}
        if keys & names and s.get("ransomware"):
            links.append({"kind": "software", "id": sid, "name": s["name"], "url": s["url"],
                          "evidence": f"Name match with ATT&CK software {sid}, which ATT&CK describes as ransomware", "groups": s.get("groups", [])})
    for g in attack.get("groups") or []:
        names = {norm(g["name"])} | {norm(a) for a in g.get("aliases", [])}
        if keys & names and g.get("ransomware"):
            links.append({"kind": "group", "id": g["id"], "name": g["name"], "url": g["url"],
                          "evidence": f"Name or alias match with ATT&CK group {g['id']}, which ATT&CK describes as using ransomware"})
    return links


def claim_history(victims: list[dict], prev_hist: dict, days: int = 90, now: datetime | None = None) -> dict:
    """{group: {date: claims}} kept for `days`. Dates inside the current claim window are recomputed;
    older dates come from the previous run, so the history grows beyond the 200-claim window."""
    now = now or datetime.now(timezone.utc)
    cut = (now - timedelta(days=days)).strftime("%Y-%m-%d")
    cur: dict[str, dict[str, int]] = {}
    for v in victims:
        d = (v.get("date") or "")[:10]
        if d:
            cur.setdefault(v["group"], {}).setdefault(d, 0)
            cur[v["group"]][d] += 1
    window_start = min((d for g in cur.values() for d in g), default="9999")
    canon = {norm(g): g for g in cur}
    merged_prev: dict[str, dict[str, int]] = {}
    for g, dates in (prev_hist or {}).items():  # fold old spellings into today's canonical name
        tgt = canon.get(norm(g), g)
        for d, n in dates.items():
            merged_prev.setdefault(tgt, {})[d] = max(int(n), merged_prev.get(tgt, {}).get(d, 0))
    prev_hist = merged_prev
    out: dict[str, dict[str, int]] = {}
    for g, dates in (prev_hist or {}).items():
        for d, n in dates.items():
            if cut <= d < window_start:
                out.setdefault(g, {})[d] = int(n)
    for g, dates in cur.items():
        for d, n in dates.items():
            if d >= cut:
                out.setdefault(g, {})[d] = max(n, (prev_hist or {}).get(g, {}).get(d, 0))
    return {g: dict(sorted(v.items())) for g, v in out.items()}


def ransomware_profiles(victims: list[dict], hist: dict, rl: dict[str, dict], attack: dict,
                        now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    d30 = (now - timedelta(days=30)).strftime("%Y-%m-%d")
    d7 = (now - timedelta(days=7)).strftime("%Y-%m-%d")
    out = []
    for group, dates in hist.items():
        n30 = sum(n for d, n in dates.items() if d >= d30)
        if not n30:
            continue
        mine = [v for v in victims if v["group"] == group]
        sectors, countries = {}, {}
        for v in mine:
            if v.get("sector") and v["sector"].lower() not in ("not found", "unknown"):
                sectors[v["sector"]] = sectors.get(v["sector"], 0) + 1
            if v.get("country"):
                countries[v["country"]] = countries.get(v["country"], 0) + 1
        prof = rl.get(norm(group), {})
        out.append({
            "name": group, "claims_7d": sum(n for d, n in dates.items() if d >= d7), "claims_30d": n30,
            "claims_90d": sum(dates.values()), "last_claim": max(dates), "daily": dates,
            "sectors": dict(sorted(sectors.items(), key=lambda x: -x[1])[:5]),
            "countries": dict(sorted(countries.items(), key=lambda x: -x[1])[:6]),
            "south_asia_claims": sum(1 for v in mine if v.get("south_asia")),
            "description": prof.get("description", ""), "first_seen": prof.get("first_seen", ""),
            "ttps": prof.get("ttps", []), "tools": prof.get("tools", {}), "profile_url": prof.get("url", ""),
            "attack": attack_links(group, prof.get("altname", ""), attack) if attack else [],
            "sources": ["ransomware.live (profile)"] * bool(prof) + ["leak-site claims (ransomware.live, RansomLook)"],
        })
    out.sort(key=lambda g: (-g["claims_30d"], g["name"]))
    return out


def load_attack(http_get, prev_actors: dict | None, status: dict, ttl_days: int = 7) -> dict:
    """Return the compact ATT&CK dataset, re-parsing the bundle only when the cached copy is stale."""
    fetched = (prev_actors or {}).get("fetched", "")
    fresh = fetched and fetched >= (datetime.now(timezone.utc) - timedelta(days=ttl_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if fresh and prev_actors.get("groups") and prev_actors.get("schema") == SCHEMA:
        status["MITRE ATT&CK"] = {"ok": True, "seconds": 0, "records": len(prev_actors["groups"]), "cached": True}
        return prev_actors
    try:
        data = parse_attack(json.loads(http_get(ATTACK_URL)))
        data["fetched"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        data["schema"] = SCHEMA
        status["MITRE ATT&CK"] = {"ok": True, "seconds": 0, "records": len(data["groups"])}
        return data
    except Exception as e:
        log.warning("ATT&CK load failed: %s", type(e).__name__)
        status["MITRE ATT&CK"] = {"ok": False, "error": type(e).__name__}
        return prev_actors or {}
