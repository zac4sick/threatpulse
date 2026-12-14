"""Indicator of compromise (IOC) collection, normalisation, de-duplication and expiry.

Sources (all abuse.ch, community-run, free):
  ThreatFox      IOCs with malware family + confidence     (Auth-Key)  last 1 day per run
  URLhaus        malware distribution URLs + online status (Auth-Key)  most recent 1000
  MalwareBazaar  malware sample hashes (md5/sha1/sha256)   (Auth-Key)  last 60 minutes per run
  Feodo Tracker  botnet C2 IPs with ASN + country          (no key)    current blocklist

Freshness: an indicator stays in the dataset while it was seen within IOC_DAYS (default 7);
after that it drops out, so old infrastructure is never treated as permanently malicious.
Each record keeps every source that reported it, first/last seen (UTC) and a confidence 0-100.
Nothing is downloaded from or connected to the indicators themselves.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

log = logging.getLogger("threatpulse.iocs")

THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"
BAZAAR = "https://mb-api.abuse.ch/api/v1/"
FEODO = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
MAX_RECORDS = 30000
HASH = {32: "md5", 40: "sha1", 64: "sha256"}
HEX = re.compile(r"^[0-9a-f]+$")
DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


def _s(v, n=200) -> str:
    return re.sub(r"\s+", " ", str(v or "")).strip()[:n]


def _ts(v) -> str:
    """abuse.ch dates ('2026-12-10 05:00:00 UTC', '2026-03-07') -> ISO UTC."""
    s = _s(v, 40).replace(" UTC", "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    return ""


def classify(value: str) -> tuple[str, str] | None:
    """Normalise an indicator and return (type, canonical value) or None if not a valid IOC."""
    v = _s(value, 2000).strip().strip("'\"")
    v = re.sub(r"^hxxp", "http", v, flags=re.I).replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    if not v:
        return None
    low = v.lower()
    if re.match(r"^https?://", low):
        p = urllib.parse.urlsplit(v)
        if not p.hostname:
            return None
        return "url", urllib.parse.urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path, p.query, ""))
    if HEX.match(low) and len(low) in HASH:
        return HASH[len(low)], low
    host, _, port = low.rpartition(":") if low.count(":") == 1 else (low, "", "")
    for cand in (low, host):
        try:
            ip = ipaddress.ip_address(cand.strip("[]"))
            kind = "ipv4" if ip.version == 4 else "ipv6"
            return (f"{kind}:port", f"{ip}:{port}") if cand == host and port.isdigit() else (kind, str(ip))
        except ValueError:
            continue
    if DOMAIN.match(low):
        return "domain", low
    return None


def _rec(t, v, source, malware="", first="", last="", conf=50, **extra) -> dict:
    return {"t": t, "v": v, "m": _s(malware, 60) or "unknown", "src": [source], "fs": first, "ls": last or first,
            "c": int(max(0, min(100, conf))), **{k: x for k, x in extra.items() if x not in (None, "", [], 0)}}


def from_threatfox(data: dict) -> list[dict]:
    out = []
    for i in data.get("data") or []:
        cl = classify(i.get("ioc"))
        if not cl:
            continue
        t, v = cl
        out.append(_rec(t, v, "ThreatFox", i.get("malware_printable"), _ts(i.get("first_seen")),
                        _ts(i.get("last_seen")) or _ts(i.get("first_seen")), int(i.get("confidence_level") or 50),
                        threat=_s(i.get("threat_type"), 40), tags=[_s(x, 30) for x in (i.get("tags") or [])][:5],
                        ref=f"https://threatfox.abuse.ch/ioc/{int(i['id'])}/" if str(i.get("id", "")).isdigit() else ""))
    return out


def from_urlhaus(data: dict) -> list[dict]:
    out = []
    for u in data.get("urls") or []:
        cl = classify(u.get("url"))
        if not cl or cl[0] != "url":
            continue
        online = u.get("url_status") == "online"
        tags = [_s(x, 30) for x in (u.get("tags") or [])][:5]
        out.append(_rec("url", cl[1], "URLhaus", tags[0] if tags else u.get("threat"), _ts(u.get("date_added")),
                        _ts(u.get("date_added")), 90 if online else 70, threat=_s(u.get("threat"), 40),
                        status="online" if online else "offline", tags=tags,
                        ref=_s(u.get("urlhaus_reference"), 200) if str(u.get("urlhaus_reference", "")).startswith("https://") else ""))
    return out


def from_bazaar(data: dict) -> list[dict]:
    out = []
    for s in data.get("data") or []:
        sha = _s(s.get("sha256_hash"), 64).lower()
        if not (HEX.match(sha) and len(sha) == 64):
            continue
        out.append(_rec("sha256", sha, "MalwareBazaar", s.get("signature"), _ts(s.get("first_seen")),
                        _ts(s.get("last_seen")) or _ts(s.get("first_seen")), 80,
                        md5=_s(s.get("md5_hash"), 32).lower(), sha1=_s(s.get("sha1_hash"), 40).lower(),
                        ftype=_s(s.get("file_type"), 20), tags=[_s(x, 30) for x in (s.get("tags") or [])][:5],
                        ref=f"https://bazaar.abuse.ch/sample/{sha}/"))
    return out


def from_feodo(data: list, now: str | None = None) -> list[dict]:
    """Feodo's blocklist only lists C2s it still considers relevant; an entry marked "online" is
    treated as seen at collection time, offline ones keep their last_online date and age out."""
    now = now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = []
    for r in data or []:
        cl = classify(r.get("ip_address"))
        if not cl:
            continue
        online = r.get("status") == "online"
        port = r.get("port")
        out.append(_rec(f"{cl[0]}:port" if port else cl[0], f"{cl[1]}:{int(port)}" if port else cl[1], "Feodo Tracker",
                        r.get("malware"), _ts(r.get("first_seen")), now if online else (_ts(r.get("last_online")) or _ts(r.get("first_seen"))),
                        95 if online else 75, threat="botnet_cc", status="online" if online else "offline",
                        asn=int(r.get("as_number") or 0), asname=_s(r.get("as_name"), 60), cc=_s(r.get("country"), 2).upper(),
                        ref=f"https://feodotracker.abuse.ch/browse/host/{cl[1]}/"))
    return out


def merge(records: list[dict], prev: list[dict], days: int, now: datetime | None = None) -> list[dict]:
    """De-duplicate by (type, value); keep every source; newest last-seen wins; expire old ones."""
    now = now or datetime.now(timezone.utc)
    cut = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    by: dict[tuple, dict] = {}
    for r in list(records) + list(prev or []):  # fresh first, history second
        key = (r["t"], r["v"])
        cur = by.get(key)
        if cur is None:
            by[key] = dict(r)
            continue
        cur["src"] = sorted(set(cur["src"]) | set(r.get("src", [])))
        if r.get("fs") and (not cur.get("fs") or r["fs"] < cur["fs"]):
            cur["fs"] = r["fs"]
        if r.get("ls", "") > cur.get("ls", ""):
            cur["ls"] = r["ls"]
        if cur.get("m") in (None, "", "unknown") and r.get("m") not in (None, "", "unknown"):
            cur["m"] = r["m"]
        for k in ("asn", "asname", "cc", "md5", "sha1", "ftype", "threat", "ref", "status"):
            if not cur.get(k) and r.get(k):
                cur[k] = r[k]
        cur["c"] = max(cur.get("c", 0), r.get("c", 0))
    out = []
    for r in by.values():
        if (r.get("ls") or r.get("fs") or "") < cut:
            continue  # expired: not seen within the freshness window
        if len(r["src"]) > 1:
            r["c"] = min(100, r["c"] + 10)  # independent corroboration
        out.append(r)
    out.sort(key=lambda r: r.get("ls", ""), reverse=True)
    return out[:MAX_RECORDS]


def collect(http_get, http_post_json, http_post_form, auth_key: str | None, prev: list[dict], days: int,
            status: dict, http_get_auth=None) -> list[dict]:
    """http_get_auth(url, headers) is a GET that sends headers (URLhaus "recent" is GET-only)."""
    fresh: list[dict] = []

    def run(name, fn):
        t0 = time.time()
        try:
            got = fn()
            fresh.extend(got)
            status[name] = {"ok": True, "seconds": round(time.time() - t0, 1), "records": len(got)}
        except Exception as e:
            code = getattr(e, "code", None)  # HTTP status, never the request (which carries the key)
            log.warning("IOC source %s failed: %s %s", name, type(e).__name__, code or "")
            status[name] = {"ok": False, "error": f"HTTP {code}" if code else type(e).__name__}

    run("abuse.ch Feodo Tracker", lambda: from_feodo(json.loads(http_get(FEODO))))
    if auth_key:
        hdr = {"Auth-Key": auth_key}
        run("abuse.ch ThreatFox", lambda: from_threatfox(json.loads(http_post_json(THREATFOX, {"query": "get_iocs", "days": 1}, hdr))))
        run("abuse.ch URLhaus", lambda: from_urlhaus(json.loads(http_get_auth(URLHAUS, hdr))))
        run("abuse.ch MalwareBazaar", lambda: from_bazaar(json.loads(http_post_form(BAZAAR, {"query": "get_recent", "selector": "time"}, hdr))))
    return merge(fresh, prev, days)


def summary(iocs: list[dict], hours: int = 24) -> dict:
    cut = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    recent = [r for r in iocs if (r.get("fs") or "") >= cut]
    fam: dict[str, int] = {}
    types: dict[str, int] = {}
    for r in recent:
        fam[r["m"]] = fam.get(r["m"], 0) + 1
    for r in iocs:
        types[r["t"]] = types.get(r["t"], 0) + 1
    return {"total": len(iocs), "new_24h": len(recent), "types": types,
            "top_malware": dict(sorted(((k, v) for k, v in fam.items() if k != "unknown"), key=lambda x: -x[1])[:8])}
