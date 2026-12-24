"""Run one refresh from the command line: python -m app.cli

Writes to DATA_BUCKET (Cloud Storage) or DATA_PATH (local file). Used by the GitHub Actions workflow.
"""
import json
import logging
import os
from pathlib import Path

from datetime import datetime, timezone

from . import briefing, health, news, pipeline, uptime, watch
from .storage import Store

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
store = Store()
prev = store.load() or {}
ioc_path = Path(os.environ.get("IOC_PATH", store.local.parent / "iocs.json"))
try:
    prev_iocs = json.loads(ioc_path.read_text()).get("iocs", []) if ioc_path.exists() else []
except (ValueError, AttributeError):
    prev_iocs = []
actors_path = ioc_path.parent / "actors.json"
try:
    prev_actors = json.loads(actors_path.read_text()) if actors_path.exists() else None
except ValueError:
    prev_actors = None
def _load(path: Path):
    try:
        return json.loads(path.read_text()) if path.exists() else None
    except ValueError:
        return None


hist_path = ioc_path.parent / "history.json"
try:
    prev_history = json.loads(hist_path.read_text()) if hist_path.exists() else None
except ValueError:
    prev_history = None
data = pipeline.build(prev, prev_iocs=prev_iocs, prev_actors=prev_actors, prev_history=prev_history)
all_iocs = data.pop("_iocs")
groups, attack = data.pop("_groups"), data.pop("_actors")
graph, history = data.pop("_graph"), data.pop("_history")
store.save(data)
dump = lambda obj: json.dumps(obj, ensure_ascii=False, separators=(",", ":"))  # noqa: E731
if attack:
    actors_path.write_text(dump(attack))
(ioc_path.parent / "graph.json").write_text(dump({"generated": data["generated"], **graph}))
hist_path.write_text(dump(history))
(ioc_path.parent / "groups.json").write_text(dump({"generated": data["generated"], "groups": groups}))
ioc_path.parent.mkdir(parents=True, exist_ok=True)
ioc_path.write_text(json.dumps({"generated": data["generated"], "days": int(os.environ.get("IOC_DAYS", 7)),
                                "count": len(all_iocs), "iocs": all_iocs}, ensure_ascii=False, separators=(",", ":")))

# Phase 4: source health, briefings ------------------------------------------
now = datetime.now(timezone.utc)
health_path, brief_path = ioc_path.parent / "health.json", ioc_path.parent / "briefings.json"
prev_health = _load(health_path)
cur_health = health.update(prev_health, data["source_status"], now)
cur_health["freshness"] = health.freshness(data, all_iocs, now)
health_path.write_text(dump(cur_health))

site = f"https://{os.environ.get('GITHUB_REPOSITORY_OWNER', 'zac4sick')}.github.io/{os.environ.get('GITHUB_REPOSITORY', '/threatpulse').split('/')[-1]}/"
day_b = briefing.daily(data, all_iocs, history, now)
week_b = briefing.weekly(data, all_iocs, history, now)
for b in (day_b, week_b):
    b["text"] = briefing.to_text(b, site + "#briefing")
arch = briefing.archive(_load(brief_path), day_b, week_b)

alerts = pipeline.new_p1(prev, data)
token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
if token and chat:
    if alerts:
        pipeline.telegram_alert(alerts, token, chat)
    pipeline.telegram_text(uptime.changes(prev.get("outages"), data["outages"]), token, chat)
    # watchlist matches (typed WATCHLIST entries); sent only to the owner, never published
    pipeline.telegram_text(watch.new_hits(prev, data, watch.parse(os.environ.get("WATCHLIST", ""))), token, chat)
    # topic alerts: new stories on alert topics (default: messaging account takeover), no CVE needed
    pipeline.telegram_text(news.topic_alerts(prev, data["news"], news.alert_topics(os.environ.get("NEWS_ALERT_TOPICS"))), token, chat)
    if os.environ.get("TELEGRAM_DIGEST", "").lower() in ("on", "1", "true", "yes"):
        daily_due, weekly_due = briefing.due(arch, now, int(os.environ.get("DIGEST_HOUR_UTC") or 3))
        if daily_due and pipeline.telegram_send(day_b["text"], token, chat):
            arch["sent"]["daily"] = day_b["date"]
        if weekly_due and pipeline.telegram_send(week_b["text"], token, chat):
            arch["sent"]["weekly"] = week_b["week"]
        down = [f"SOURCE DOWN: {n} ({why}). ThreatPulse keeps showing its last good data." for n, why in health.newly_down(prev_health, cur_health)]
        up = [f"SOURCE RECOVERED: {n} is answering again." for n in health.recovered(prev_health, cur_health)]
        pipeline.telegram_text(down + up, token, chat)
brief_path.write_text(dump(arch))

print("sources:", {k: v["ok"] for k, v in data["source_status"].items()})
print("stats:", data["stats"], "| new P1:", len(alerts), "| IOCs stored:", len(all_iocs))
print("health:", {k: v["state"] for k, v in cur_health["sources"].items() if v["state"] != "healthy"} or "all healthy",
      "| briefing takeaways:", len(day_b["takeaways"]))
