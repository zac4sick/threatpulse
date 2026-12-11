"""Vulnerability enrichment from free, authoritative sources.

For each CVE (cached between runs, refreshed every ENRICH_TTL_HOURS):
  * CVE.org record (CVEProject/cvelistV5): vendor, product, affected versions, CVSS 3.x / 4.0,
    CWE, reference tags (patch / vendor-advisory / exploit / mitigation), dates, and the CISA ADP
    "Vulnrichment" container (CVSS and SSVC: exploitation, automatable, technical impact).
  * PoC-in-GitHub (nomi-sec): public GitHub repositories that *claim* to be exploits. Unverified:
    we record name, URL, stars and date only. Nothing is cloned or executed.
  * Nuclei templates (ProjectDiscovery): a CVE with a public detection/exploit template is
    weaponisable at scale. One 2.5 MB index per run.

All external text is treated as untrusted: length-capped and HTML-stripped before storage.
"""
from __future__ import annotations

import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

log = logging.getLogger("threatpulse.enrich")

CVELIST = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json"
POC = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"
NUCLEI_INDEX = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
NUCLEI_FILE = "https://github.com/projectdiscovery/nuclei-templates/blob/main/{path}"
CVE_ID = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
TAG = re.compile(r"<[^>]+>")
KEEP_TAGS = {"patch", "vendor-advisory", "exploit", "mitigation", "third-party-advisory", "technical-description"}


def _clean(s, n: int = 300) -> str:
    return re.sub(r"\s+", " ", TAG.sub(" ", str(s or ""))).strip()[:n]


def _cvss(metric: dict) -> dict | None:
    for key, ver in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0")):
        m = metric.get(key)
        if m and m.get("baseScore") is not None:
            return {"version": ver, "score": float(m["baseScore"]),
                    "severity": _clean(m.get("baseSeverity"), 12).upper(),
                    "vector": _clean(m.get("vectorString"), 200)}
    return None


def parse_cve_record(d: dict) -> dict:
    """CVE JSON 5.x record -> compact enrichment dict."""
    meta = d.get("cveMetadata") or {}
    cont = d.get("containers") or {}
    cna = cont.get("cna") or {}
    adps = cont.get("adp") or []

    affected = []
    for a in cna.get("affected") or []:
        vers = []
        for v in a.get("versions") or []:
            if v.get("status", "affected") != "affected":
                continue
            lt = v.get("lessThan") or v.get("lessThanOrEqual")
            op = "<" if v.get("lessThan") else "<=" if v.get("lessThanOrEqual") else ""
            vers.append(_clean(f"{v.get('version', '')} {op} {lt}" if lt else v.get("version"), 60))
        affected.append({"vendor": _clean(a.get("vendor"), 80), "product": _clean(a.get("product"), 80),
                         "versions": [x for x in vers if x and x != "0"][:4]})

    cvss = {"cna": None, "adp": None}
    for m in cna.get("metrics") or []:
        c = _cvss(m)
        if c and (cvss["cna"] is None or c["version"] > cvss["cna"]["version"]):
            cvss["cna"] = c
    ssvc, kev_adp = None, None
    for adp in adps:
        who = ((adp.get("providerMetadata") or {}).get("shortName") or "").upper()
        for m in adp.get("metrics") or []:
            c = _cvss(m)
            if c and who == "CISA-ADP":
                cvss["adp"] = c
            other = m.get("other") or {}
            if other.get("type") == "ssvc":
                opts = {}
                for o in (other.get("content") or {}).get("options") or []:
                    opts.update({k.lower().replace(" ", "_"): str(v).lower() for k, v in o.items()})
                ssvc = {"exploitation": opts.get("exploitation"), "automatable": opts.get("automatable"),
                        "technical_impact": opts.get("technical_impact"),
                        "date": ((other.get("content") or {}).get("timestamp") or "")[:10]}
            elif other.get("type") == "kev":
                kev_adp = ((other.get("content") or {}).get("dateAdded") or "")[:10]

    cwes = []
    for p in cna.get("problemTypes") or []:
        for x in p.get("descriptions") or []:
            if x.get("cweId"):
                cwes.append({"id": _clean(x["cweId"], 20), "name": _clean(x.get("description"), 120)})
    refs = []
    for r in (cna.get("references") or [])[:40]:
        url = r.get("url") or ""
        if url.startswith("https://") or url.startswith("http://"):
            tags = sorted(set(r.get("tags") or []) & KEEP_TAGS)
            refs.append({"url": url[:500], "tags": tags})
    desc = next((x.get("value") for x in cna.get("descriptions") or [] if (x.get("lang") or "").startswith("en")), "")
    tags_all = {t for r in refs for t in r["tags"]}
    return {
        "state": meta.get("state"),
        "published": (meta.get("datePublished") or "")[:10],
        "modified": (meta.get("dateUpdated") or "")[:10],
        "assigner": _clean(meta.get("assignerShortName"), 40),
        "title": _clean(cna.get("title"), 200),
        "description": _clean(desc, 800),
        "affected": affected[:6],
        "cvss": cvss,
        "cwe": cwes[:4],
        "ssvc": ssvc,
        "kev_adp_date": kev_adp,
        "refs": sorted(refs, key=lambda r: (not r["tags"], r["url"]))[:8],
        "has_patch_ref": "patch" in tags_all,
        "has_vendor_advisory": "vendor-advisory" in tags_all,
        "has_exploit_ref": "exploit" in tags_all,
    }


def parse_poc(d: list) -> dict:
    repos = sorted((r for r in d if isinstance(r, dict) and (r.get("html_url") or "").startswith("https://github.com/")),
                   key=lambda r: -(r.get("stargazers_count") or 0))
    return {"count": len(repos), "top": [{"name": _clean(r.get("full_name"), 100), "url": r["html_url"][:200],
                                         "stars": int(r.get("stargazers_count") or 0),
                                         "created": (r.get("created_at") or "")[:10]} for r in repos[:3]]}


def parse_nuclei_index(raw: bytes) -> dict[str, dict]:
    out = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        cve = str(j.get("ID", "")).upper()
        if CVE_ID.match(cve):
            out[cve] = {"name": _clean((j.get("Info") or {}).get("Name"), 160),
                        "url": NUCLEI_FILE.format(path=_clean(j.get("file_path"), 200))}
    return out


def _url_cve(cve: str) -> tuple[str, str]:
    m = CVE_ID.match(cve)
    year, num = m.group(1), int(m.group(2))
    return (CVELIST.format(year=year, bucket=f"{num // 1000}xxx", cve=cve), POC.format(year=year, cve=cve))


def enrich_one(cve: str, http_get) -> dict:
    rec_url, poc_url = _url_cve(cve)
    out = {"enriched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "errors": []}
    try:
        out["record"] = parse_cve_record(json.loads(http_get(rec_url)))
    except Exception as e:  # 404 = record not published yet; keep going
        out["record"] = None
        out["errors"].append(f"cve.org:{type(e).__name__}")
    try:
        out["poc"] = parse_poc(json.loads(http_get(poc_url)))
    except Exception as e:
        out["poc"] = {"count": 0, "top": []}
        if "404" not in str(e):
            out["errors"].append(f"poc:{type(e).__name__}")
    return out


def enrich_all(cves: list[str], prev: dict[str, dict], http_get, status: dict,
               ttl_hours: int = 24, budget: int = 250, workers: int = 8) -> dict[str, dict]:
    """Return {cve: enrichment}. Reuses cached results younger than ttl_hours; refreshes the rest
    (most stale first) up to `budget` CVEs per run so the first run doesn't hit rate limits."""
    now = datetime.now(timezone.utc)
    fresh_cut = (now - timedelta(hours=ttl_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    result, todo = {}, []
    for c in cves:
        if not CVE_ID.match(c):
            continue
        old = prev.get(c)
        if old and old.get("enriched_at", "") >= fresh_cut and old.get("record"):
            result[c] = old
        else:
            todo.append(c)
            if old:
                result[c] = old  # keep stale data until refreshed
    todo.sort(key=lambda c: (prev.get(c) or {}).get("enriched_at", ""))
    batch = todo[:budget]
    ok = fail = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for cve, res in zip(batch, pool.map(lambda c: enrich_one(c, http_get), batch)):
            if res.get("record") or not (prev.get(cve) or {}).get("record"):
                result[cve] = res
            ok += bool(res.get("record"))
            fail += not res.get("record")
    status["CVE.org records (cvelistV5)"] = {
        "ok": ok > 0 or not batch, "seconds": 0, "fetched": len(batch), "found": ok, "missing": fail,
        "cached": len(cves) - len(batch)}
    log.info("enrichment: %d fetched (%d found, %d not yet published), %d from cache", len(batch), ok, fail,
             len(cves) - len(batch))
    return result
