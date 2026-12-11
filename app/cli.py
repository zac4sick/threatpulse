"""Run one refresh from the command line: python -m app.cli

Writes to DATA_BUCKET (Cloud Storage) or DATA_PATH (local file). Used by the GitHub Actions workflow.
"""
import json
import logging
import os
from pathlib import Path

from . import pipeline, uptime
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

alerts = pipeline.new_p1(prev, data)
token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
if token and chat:
    if alerts:
        pipeline.telegram_alert(alerts, token, chat)
    pipeline.telegram_text(uptime.changes(prev.get("outages"), data["outages"]), token, chat)

print("sources:", {k: v["ok"] for k, v in data["source_status"].items()})
print("stats:", data["stats"], "| new P1:", len(alerts), "| IOCs stored:", len(all_iocs))
