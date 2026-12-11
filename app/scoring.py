"""ThreatPulse Risk Score (TRS): an explainable 0-100 priority for each CVE.

Source scores (CVSS, EPSS, SSVC, KEV) are kept exactly as published. The TRS is a *derived*
score: every point it awards is listed in `factors` with the evidence behind it, so an analyst
can see why a CVE ranks where it does and disagree with a specific input. See docs/METHODOLOGY.md.

  Factor                         Max  Rule
  Exploitation evidence           35  confirmed in the wild (CISA KEV or SSVC "active") = 35;
                                       public exploit code (SSVC "poc", exploit-tagged reference,
                                       PoC-in-GitHub repo or Nuclei template) = 20
  Severity (CVSS)                 40  base score x 4 (vendor CVSS preferred, then CISA ADP, then NVD)
  Exploit likelihood (EPSS)       15  15 x min(1, EPSS / 0.30)
  Ransomware use                   5  CISA KEV "knownRansomwareCampaignUse" = Known
  Automatable (SSVC)               5  CISA SSVC automatable = yes
  Floor                            -  confirmed exploitation never scores below 60 (High)

  Category: Critical >= 80 · High >= 60 · Medium >= 40 · Low >= 20 · Informational < 20
"""
from __future__ import annotations

CATEGORIES = [(80, "Critical"), (60, "High"), (40, "Medium"), (20, "Low"), (0, "Informational")]
KEV_FLOOR = 60
VERSION = "1.1"


def category(score: float) -> str:
    return next(name for cut, name in CATEGORIES if score >= cut)


def best_cvss(card: dict) -> dict | None:
    """Pick the CVSS to score with: CNA (vendor) 4.0 > CNA 3.x > CISA-ADP 3.x > NVD."""
    rec = (card.get("enrich") or {}).get("record") or {}
    c = rec.get("cvss") or {}
    for cand, src in ((c.get("cna"), "CVE.org (CNA)"), (c.get("adp"), "CISA ADP"),):
        if cand:
            return {**cand, "source": src}
    if card.get("cvss"):
        return {"version": "3.x", "score": float(card["cvss"]), "severity": "", "vector": "", "source": "NVD"}
    return None


def exploit_status(card: dict) -> dict:
    """Facts about exploitation, each with where it came from."""
    rec = (card.get("enrich") or {}).get("record") or {}
    ssvc = rec.get("ssvc") or {}
    poc = (card.get("enrich") or {}).get("poc") or {}
    ev = []
    if card.get("kev"):
        ev.append("Listed in CISA KEV (exploited in the wild)")
    if ssvc.get("exploitation") == "active" and not card.get("kev"):
        ev.append("CISA SSVC: exploitation active")
    active = bool(card.get("kev") or ssvc.get("exploitation") == "active")
    public = []
    if ssvc.get("exploitation") == "poc":
        public.append("CISA SSVC: proof of concept exists")
    if rec.get("has_exploit_ref"):
        public.append("CVE record links an exploit reference")
    if poc.get("count"):
        public.append(f"{poc['count']} public GitHub PoC repo(s), unverified")
    if card.get("nuclei"):
        public.append("Nuclei template available")
    level = "active" if active else "public" if public else "none known"
    return {"level": level, "evidence": ev + public}


def score(card: dict) -> dict:
    rec = (card.get("enrich") or {}).get("record") or {}
    ssvc = rec.get("ssvc") or {}
    ex = exploit_status(card)
    factors = []

    if ex["level"] == "active":
        factors.append({"name": "Exploitation evidence", "points": 35, "max": 35, "evidence": "; ".join(ex["evidence"])})
    elif ex["level"] == "public":
        factors.append({"name": "Exploitation evidence", "points": 20, "max": 35, "evidence": "; ".join(ex["evidence"])})
    else:
        factors.append({"name": "Exploitation evidence", "points": 0, "max": 35, "evidence": "No exploitation or public exploit known"})

    cv = best_cvss(card)
    if cv:
        factors.append({"name": "Severity (CVSS)", "points": round(cv["score"] * 4, 1), "max": 40,
                        "evidence": f"CVSS {cv['version']} {cv['score']} from {cv['source']}"})
    else:
        factors.append({"name": "Severity (CVSS)", "points": 0, "max": 40, "evidence": "No CVSS score published yet"})

    epss = float(card.get("epss") or 0)
    if card.get("epss") is not None and epss > 0:
        factors.append({"name": "Exploit likelihood (EPSS)", "points": round(15 * min(1.0, epss / 0.30), 1), "max": 15,
                        "evidence": f"EPSS {epss:.1%} chance of exploitation in 30 days (FIRST)"})
    else:
        factors.append({"name": "Exploit likelihood (EPSS)", "points": 0, "max": 15, "evidence": "No EPSS score yet"})

    factors.append({"name": "Ransomware use", "points": 5 if card.get("ransomware") else 0, "max": 5,
                    "evidence": "CISA: known use in ransomware campaigns" if card.get("ransomware") else "Not reported"})
    auto = ssvc.get("automatable")
    factors.append({"name": "Automatable (SSVC)", "points": 5 if auto == "yes" else 0, "max": 5,
                    "evidence": f"CISA SSVC automatable: {auto}" if auto else "Not assessed by CISA"})

    total = round(min(100.0, sum(f["points"] for f in factors)), 1)
    floor = None
    if ex["level"] == "active" and total < KEV_FLOOR:
        floor = f"Raised to {KEV_FLOOR}: confirmed exploitation is never below High"
        total = float(KEV_FLOOR)
    known = sum(1 for f in factors if not f["evidence"].startswith(("No ", "Not ")))
    return {"score": total, "category": category(total), "factors": factors, "floor": floor,
            "exploit": {"level": ex["level"]}, "cvss": cv,
            "completeness": f"{known}/{len(factors)} inputs known", "version": VERSION}
