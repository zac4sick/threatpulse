"""Source health monitoring (Phase 4).

Each run appends one entry per source to a rolling 7-day log (data/health.json, carried between
runs) and derives a state:

  down      failed 3 or more runs in a row
  failing   the last run failed
  stale     no successful run for 24 hours
  degraded  answered, but returned nothing where it normally returns records,
            or took more than 3x its usual time (and over 10 s)
  healthy   otherwise

Content freshness (how old the newest item in each dataset is) is tracked separately, because a
feed can answer "OK" every hour while serving data that stopped updating days ago.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from statistics import median

KEEP_DAYS = 7
DOWN_AFTER = 3


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def update(prev: dict | None, status: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    cut = _iso(now - timedelta(days=KEEP_DAYS))
    stamp = _iso(now)
    sources = {k: dict(v) for k, v in ((prev or {}).get("sources") or {}).items()}
    for name, st in status.items():
        rec = st.get("records")
        if rec is None:
            rec = st.get("found", st.get("fetched"))
        entry = [stamp, 1 if st.get("ok") else 0, rec if isinstance(rec, int) else -1, float(st.get("seconds") or 0)]
        s = sources.setdefault(name, {"runs": []})
        s["runs"] = [r for r in s["runs"] if r[0] >= cut] + [entry]
        if not st.get("ok"):
            s["last_error"] = str(st.get("error", "failed"))[:80]
    for name, s in sources.items():
        s.update(summarise(s["runs"], now))
        if name not in status:
            s["state"] = "retired" if not s["runs"] or s["runs"][-1][0] < cut else s["state"]
    return {"updated": stamp, "sources": dict(sorted(sources.items()))}


def summarise(runs: list[list], now: datetime) -> dict:
    if not runs:
        return {"state": "unknown"}
    oks = [r for r in runs if r[1]]
    streak = 0
    for r in reversed(runs):
        if r[1]:
            break
        streak += 1
    last_ok = oks[-1][0] if oks else ""
    last_fail = next((r[0] for r in reversed(runs) if not r[1]), "")
    recs = [r[2] for r in oks[:-1] if r[2] >= 0]
    secs = [r[3] for r in oks[:-1] if r[3] > 0]
    usual_recs = median(recs) if recs else None
    usual_secs = median(secs) if secs else None
    last = runs[-1]
    reason = ""
    if streak >= DOWN_AFTER:
        state, reason = "down", f"failed {streak} runs in a row"
    elif streak:
        state, reason = "failing", "last run failed"
    elif last_ok < _iso(now - timedelta(hours=24)):
        state, reason = "stale", "no success for 24 h"
    elif last[2] == 0 and usual_recs and usual_recs > 0:
        state, reason = "degraded", f"returned nothing (usually {int(usual_recs)})"
    elif usual_secs and last[3] > max(10.0, 3 * usual_secs):
        state, reason = "degraded", f"slow: {last[3]:.0f} s (usually {usual_secs:.0f} s)"
    else:
        state = "healthy"
    return {"state": state, "reason": reason, "uptime_7d": round(100 * len(oks) / len(runs), 1), "runs_7d": len(runs),
            "fail_streak": streak, "last_ok": last_ok, "last_fail": last_fail,
            "usual_records": int(usual_recs) if usual_recs is not None else None,
            "usual_seconds": round(usual_secs, 1) if usual_secs is not None else None}


def newly_down(prev: dict | None, cur: dict) -> list[tuple[str, str]]:
    """Sources that crossed into "down" on this run (alert once, not every hour)."""
    before = (prev or {}).get("sources") or {}
    return [(n, s.get("reason", "")) for n, s in cur["sources"].items()
            if s.get("state") == "down" and (before.get(n) or {}).get("state") != "down"]


def recovered(prev: dict | None, cur: dict) -> list[str]:
    before = (prev or {}).get("sources") or {}
    return [n for n, s in cur["sources"].items()
            if s.get("state") == "healthy" and (before.get(n) or {}).get("state") == "down"]


def freshness(data: dict, iocs: list[dict], now: datetime | None = None) -> dict:
    """Age of the newest item in each dataset, in hours."""
    now = now or datetime.now(timezone.utc)

    def age(ts: str) -> float | None:
        if not ts:
            return None
        try:
            t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            try:
                t = parsedate_to_datetime(ts)  # RSS dates: "Thu, 10 Dec 2026 08:00:00 GMT"
            except (TypeError, ValueError):
                return None
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return round((now - t).total_seconds() / 3600, 1)

    kev = max((v.get("date", "") for v in data.get("vulns", []) if v.get("kev")), default="")
    nvd = max((v.get("date", "") for v in data.get("vulns", []) if not v.get("kev")), default="")
    claims = max((v.get("date", "") for v in data.get("ransomware", [])), default="")
    reports = max((b.get("date", "") for b in data.get("breach_feed", [])), default="")
    ioc = max((i.get("fs", "") for i in iocs), default="")
    news_ts = []
    for n in data.get("news", []):
        if n.get("ts"):
            news_ts.append(n["ts"])
            continue
        try:
            news_ts.append(parsedate_to_datetime(n.get("date", "")).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        except (TypeError, ValueError):
            raw = n.get("date") or ""
            try:  # trimmed RSS date without a time: "Mon, 14 Dec 2026"
                news_ts.append(datetime.strptime(raw.strip(), "%a, %d %b %Y").strftime("%Y-%m-%dT%H:%M:%SZ"))
            except ValueError:
                if raw[:4].isdigit():
                    news_ts.append(raw)
    news = max(news_ts, default="")
    limits = {"CISA KEV additions": (kev, 24 * 10), "NVD vulnerabilities": (nvd, 72), "Ransomware claims": (claims, 48),
              "Breach reports": (reports, 24 * 7), "Malicious indicators": (ioc, 12), "News": (news, 72)}
    out = {}
    for name, (ts, limit_h) in limits.items():
        h = age(ts)
        out[name] = {"newest": ts, "age_hours": h, "expected_within_hours": limit_h,
                     "state": "unknown" if h is None else "stale" if h > limit_h else "fresh"}
    return out
